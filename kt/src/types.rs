//! Log entries, tree heads, commitments and the answers a log gives
//! (SPEC §27.2, §27.5, §27.6).

use alloc::vec::Vec;

use pqratchet::IdentityKey;
use pqratchet::keys::IdentitySignature;

use crate::codec::{Reader, put_bytes16, put_hashes, put_u16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::{Hash, log_leaf, sha256};
use crate::log_key::{LogKeyId, LogKeys};
use crate::prefix_tree::PrefixProof;

/// Ciphersuite number signed into every tree head: SHA-256 trees, hybrid
/// Ed25519 + ML-DSA-65 signatures, no VRF (SPEC §27.1).
pub const CIPHERSUITE: u16 = 0xF001;

/// Version byte at the start of every encoded message (SPEC §27.6).
/// 2: tree heads carry the signing key's id (SPEC §27.12).
pub const WIRE_VERSION: u8 = 2;

/// Read and check the version byte.
pub(crate) fn read_version(r: &mut Reader<'_>) -> Result<()> {
    if r.u8()? == WIRE_VERSION { Ok(()) } else { Err(Error::Decode) }
}

/// Read a `bytes16` identity key in its typed encoding `Enc(IK)` (SPEC
/// §26.2) only. `IdentityKey::from_bytes` also takes the bare 32-byte v1
/// form; refusing it here keeps every encoding canonical.
pub(crate) fn read_identity(r: &mut Reader<'_>) -> Result<IdentityKey> {
    let bytes = r.bytes16()?;
    let key = IdentityKey::from_bytes(bytes).map_err(|_| Error::Decode)?;
    if key.to_bytes() != bytes {
        return Err(Error::Decode);
    }
    Ok(key)
}

/// Longest label, in bytes.
pub const MAX_LABEL_LEN: usize = 255;

const TBS_LABEL: &[u8] = b"pqratchet_kt_v2_TreeHead";
const INDEX_LABEL: &[u8] = b"pqratchet_kt_v1_SearchKey";
const COMMIT_LABEL: &[u8] = b"pqratchet_kt_v1_Commitment";

/// Check a label (a user or account id chosen by the app).
pub(crate) fn check_label(label: &[u8]) -> Result<()> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN { Err(Error::InvalidLabel) } else { Ok(()) }
}

/// Where a label lives in the prefix tree.
pub(crate) fn search_key(label: &[u8]) -> Hash {
    sha256(&[INDEX_LABEL, &[label.len() as u8], label])
}

/// The commitment the prefix tree holds for `label` at `version`.
/// `opening` is 32 random bytes chosen by the log and kept with the entry.
pub(crate) fn commitment(opening: &[u8; 32], label: &[u8], version: u32, identity: &IdentityKey) -> Hash {
    let ik = identity.to_bytes();
    sha256(&[
        COMMIT_LABEL,
        opening,
        &[label.len() as u8],
        label,
        &version.to_be_bytes(),
        &(ik.len() as u32).to_be_bytes(),
        &ik,
    ])
}

/// One leaf of the log tree: the prefix tree's root as of one epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// When the epoch was sealed, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Root of the prefix tree at that time.
    pub prefix_root: Hash,
}

impl LogEntry {
    /// The RFC 9162 leaf hash: `SHA-256(0x00 || u64 timestamp || prefix_root)`.
    pub fn leaf_hash(&self) -> Hash {
        let mut d = [0u8; 40];
        d[..8].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        d[8..].copy_from_slice(&self.prefix_root);
        log_leaf(&d)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u64(out, self.timestamp_ms);
        out.extend_from_slice(&self.prefix_root);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { timestamp_ms: r.u64()?, prefix_root: r.hash()? })
    }
}

/// A log's signed statement of its size and root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeHead {
    /// Number of log entries.
    pub tree_size: u64,
    /// Log tree root.
    pub root: Hash,
    /// Id of the log key that signed it ([`crate::LogPublicKey::id`]).
    pub key_id: LogKeyId,
    /// Hybrid signature by that key over [`TreeHead::tbs`].
    pub signature: IdentitySignature,
}

impl TreeHead {
    /// The signed body:
    /// `"pqratchet_kt_v2_TreeHead" || u16 ciphersuite || key_id || u64 tree_size || root`.
    /// (The hybrid signature itself also covers `Enc(log key)`.)
    pub fn tbs(tree_size: u64, root: &Hash, key_id: &LogKeyId) -> Vec<u8> {
        let mut m = Vec::with_capacity(TBS_LABEL.len() + 2 + 32 + 8 + 32);
        m.extend_from_slice(TBS_LABEL);
        put_u16(&mut m, CIPHERSUITE);
        m.extend_from_slice(key_id);
        put_u64(&mut m, tree_size);
        m.extend_from_slice(root);
        m
    }

    /// Check the signature: the head must name the key that `keys` says
    /// signs heads of its size.
    ///
    /// # Errors
    ///
    /// As [`LogKeys::verify_head`].
    pub fn verify(&self, keys: &LogKeys) -> Result<()> {
        keys.verify_head(self)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u64(out, self.tree_size);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.key_id);
        put_bytes16(out, &self.signature.to_bytes());
    }

    pub(crate) fn read(r: &mut Reader<'_>, keys: &LogKeys) -> Result<Self> {
        let tree_size = r.u64()?;
        let root = r.hash()?;
        let key_id = r.hash()?;
        let signature = keys.any().read_signature(r.bytes16()?)?;
        Ok(Self { tree_size, root, key_id, signature })
    }

    /// Encode for gossip with other clients or auditors.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.write(&mut out);
        out
    }

    /// Decode a tree head of the log with key history `keys` (the
    /// signature is not checked).
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::new(bytes);
        read_version(&mut r)?;
        let h = Self::read(&mut r, keys)?;
        r.finish()?;
        Ok(h)
    }
}

/// A label's value in one prefix tree, with its proof.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // short-lived; boxing would only add noise
pub enum Lookup {
    /// The label has a key.
    Present {
        /// How many times the key has changed before (0 for the first).
        version: u32,
        /// The identity key.
        identity: IdentityKey,
        /// Commitment opening.
        opening: [u8; 32],
        /// Path to the prefix root.
        proof: PrefixProof,
    },
    /// The label has no key.
    Absent {
        /// Path to the prefix root.
        proof: PrefixProof,
    },
}

impl Lookup {
    /// Check this lookup against `prefix_root` and return the value.
    pub(crate) fn verify(
        &self,
        label: &[u8],
        prefix_root: &Hash,
        empty: &[Hash],
    ) -> Result<Option<(u32, &IdentityKey)>> {
        let key = search_key(label);
        let (root, value) = match self {
            Lookup::Present { version, identity, opening, proof } => {
                let c = commitment(opening, label, *version, identity);
                (proof.root(&key, Some(&c), empty)?, Some((*version, identity)))
            }
            Lookup::Absent { proof } => (proof.root(&key, None, empty)?, None),
        };
        if root != *prefix_root {
            return Err(Error::BadPrefixProof);
        }
        Ok(value)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            Lookup::Present { version, identity, opening, proof } => {
                out.push(1);
                put_u32(out, *version);
                put_bytes16(out, &identity.to_bytes());
                out.extend_from_slice(opening);
                proof.write(out);
            }
            Lookup::Absent { proof } => {
                out.push(0);
                proof.write(out);
            }
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            1 => {
                let version = r.u32()?;
                let identity = read_identity(r)?;
                let opening = r.hash()?;
                Ok(Lookup::Present { version, identity, opening, proof: PrefixProof::read(r)? })
            }
            0 => Ok(Lookup::Absent { proof: PrefixProof::read(r)? }),
            _ => Err(Error::Decode),
        }
    }
}

/// How a client's view moves to a newer tree head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadUpdate {
    /// The log's current tree head.
    pub head: TreeHead,
    /// RFC 9162 consistency proof from the size the client asked from
    /// (empty if it had no head yet or the size did not change).
    pub consistency: Vec<Hash>,
}

impl HeadUpdate {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        self.head.write(out);
        put_hashes(out, &self.consistency);
    }
    pub(crate) fn read(r: &mut Reader<'_>, keys: &LogKeys) -> Result<Self> {
        Ok(Self { head: TreeHead::read(r, keys)?, consistency: r.hashes()? })
    }
}

/// The log's answer to "what is `label`'s key now?".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResponse {
    /// Tree head, and proof that it extends the client's last one.
    pub update: HeadUpdate,
    /// The newest log entry (index `tree_size - 1`).
    pub entry: LogEntry,
    /// Its inclusion proof under the tree head.
    pub entry_proof: Vec<Hash>,
    /// The label's value in that entry's prefix tree.
    pub lookup: Lookup,
}

/// One log entry as seen by a label's owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitoredEntry {
    /// The entry.
    pub entry: LogEntry,
    /// Its inclusion proof under the tree head.
    pub entry_proof: Vec<Hash>,
    /// The owner's label in that entry's prefix tree.
    pub lookup: Lookup,
}

/// The log's answer to "show me my label in every entry from `start`".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorResponse {
    /// Tree head, and proof that it extends the client's last one.
    pub update: HeadUpdate,
    /// Index of the first entry in `entries`.
    pub start: u64,
    /// Consecutive entries from `start`.
    pub entries: Vec<MonitoredEntry>,
}

/// The log's answer to an auditor: consecutive entries from `start`, and
/// the head the log signed when its last one was added (SPEC §27.7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditResponse {
    /// Tree head.
    pub head: TreeHead,
    /// Index of the first entry in `entries`.
    pub start: u64,
    /// Consecutive entries from `start` up to the head's size (at most
    /// [`MAX_ENTRIES`]).
    pub entries: Vec<LogEntry>,
}

fn finish<T>(r: Reader<'_>, v: T) -> Result<T> {
    r.finish()?;
    Ok(v)
}

impl SearchResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.update.write(&mut out);
        self.entry.write(&mut out);
        put_hashes(&mut out, &self.entry_proof);
        self.lookup.write(&mut out);
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::new(bytes);
        read_version(&mut r)?;
        let v = Self {
            update: HeadUpdate::read(&mut r, keys)?,
            entry: LogEntry::read(&mut r)?,
            entry_proof: r.hashes()?,
            lookup: Lookup::read(&mut r)?,
        };
        finish(r, v)
    }
}

/// Most entries in one monitoring or audit answer. Longer histories are
/// fetched in batches (each audit batch ends at a historical head).
pub const MAX_ENTRIES: u32 = 1 << 16;

impl MonitorResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.update.write(&mut out);
        put_u64(&mut out, self.start);
        put_u32(&mut out, self.entries.len() as u32);
        for e in &self.entries {
            e.entry.write(&mut out);
            put_hashes(&mut out, &e.entry_proof);
            e.lookup.write(&mut out);
        }
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::new(bytes);
        read_version(&mut r)?;
        let update = HeadUpdate::read(&mut r, keys)?;
        let start = r.u64()?;
        let n = r.u32()?;
        if n > MAX_ENTRIES {
            return Err(Error::Decode);
        }
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(MonitoredEntry {
                entry: LogEntry::read(&mut r)?,
                entry_proof: r.hashes()?,
                lookup: Lookup::read(&mut r)?,
            });
        }
        finish(r, Self { update, start, entries })
    }
}

impl AuditResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.head.write(&mut out);
        put_u64(&mut out, self.start);
        put_u32(&mut out, self.entries.len() as u32);
        for e in &self.entries {
            e.write(&mut out);
        }
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::new(bytes);
        read_version(&mut r)?;
        let head = TreeHead::read(&mut r, keys)?;
        let start = r.u64()?;
        let n = r.u32()?;
        if n > MAX_ENTRIES {
            return Err(Error::Decode);
        }
        let entries = (0..n).map(|_| LogEntry::read(&mut r)).collect::<Result<Vec<_>>>()?;
        finish(r, Self { head, start, entries })
    }
}

/// Known-answer vectors (SPEC §27.11). Frozen, so any change to a domain
/// label, field order or hash layout fails here. The hash values were
/// reproduced independently from the SPEC text by
/// `kt/vectors/check_vectors.py` (Python `hashlib` only).
#[cfg(test)]
mod vectors {
    use super::*;
    use crate::log_tree;
    use crate::prefix_tree::{build, empty_hashes};

    fn hex(h: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for b in h {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    fn identity() -> IdentityKey {
        // A classic encoding keeps the vector short; the format is the same
        // for hybrid keys (`Enc(IK)` is length-prefixed).
        IdentityKey::from_classic_bytes(&[
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
            0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ])
        .expect("RFC 8032 test 1 public key")
    }

    #[test]
    fn known_answers() {
        let got = [
            hex(&search_key(b"alice")),
            hex(&commitment(&[7; 32], b"alice", 3, &identity())),
            hex(&empty_hashes()[256]),
            hex(&log_tree::root(&[
                LogEntry { timestamp_ms: 1, prefix_root: [1; 32] }.leaf_hash(),
                LogEntry { timestamp_ms: 2, prefix_root: [2; 32] }.leaf_hash(),
                LogEntry { timestamp_ms: 3, prefix_root: [3; 32] }.leaf_hash(),
            ])),
            hex(&build::root(&[([0x00; 32], [1; 32]), ([0x80; 32], [2; 32])], &empty_hashes())),
            hex(&TreeHead::tbs(3, &[9; 32], &[4; 32])),
            hex(&crate::auditor::tbs_body(&[5; 32], 3, &[9; 32], &[4; 32], 7)),
        ];
        let want = [
            "cff12af99be0e4d9c156f551324c77f98a3180c11e82f8cbabe7d6a7577dbe86",
            "3018dbf7b2b24e1ba71ac82655a986b5a064c532cf7e7dbe301b3eb287c0b0d8",
            "cd79c8a48e07b8bb22867112887b9119fae6c630fde88aef82c0ab4a4a73ed68",
            "e3178708ea9f9135c540d0dd5581d6494c8ba6ab1ec8887580bae1ce347f0abe",
            "899fa99e16fbe3ab499599fd8ae2e2e82f3baadac92c588ebfde81de194b1f1a",
            "7071726174636865745f6b745f76325f5472656548656164f001040404040404040404040404040404040404040404040404040404040404040400000000000000030909090909090909090909090909090909090909090909090909090909090909",
            "7071726174636865745f6b745f76325f41756469746f725472656548656164f00105050505050505050505050505050505050505050505050505050505050505057071726174636865745f6b745f76325f5472656548656164f0010404040404040404040404040404040404040404040404040404040404040404000000000000000309090909090909090909090909090909090909090909090909090909090909090000000000000007",
        ];
        assert_eq!(got.iter().map(|s| s.as_str()).collect::<Vec<_>>(), want);
    }
}
