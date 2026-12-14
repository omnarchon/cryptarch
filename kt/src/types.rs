//! Log entries, tree heads, commitments and the answers a log gives
//! (SPEC §27.2, §27.5, §27.6).

use alloc::vec::Vec;

use pqratchet::IdentityKey;
use pqratchet::keys::IdentitySignature;

use crate::codec::{Reader, put_bytes16, put_hashes, put_u16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::{Hash, log_leaf, sha256};
use crate::prefix_tree::PrefixProof;

/// Ciphersuite number signed into every tree head: SHA-256 trees, hybrid
/// Ed25519 + ML-DSA-65 signatures, no VRF (SPEC §27.1).
pub const CIPHERSUITE: u16 = 0xF001;

/// Longest label, in bytes.
pub const MAX_LABEL_LEN: usize = 255;

const TBS_LABEL: &[u8] = b"pqratchet_kt_v1_TreeHead";
const INDEX_LABEL: &[u8] = b"pqratchet_kt_v1_SearchKey";
const COMMIT_LABEL: &[u8] = b"pqratchet_kt_v1_Commitment";

/// Check a label (a user or account id chosen by the app).
pub(crate) fn check_label(label: &[u8]) -> Result<()> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN { Err(Error::Decode) } else { Ok(()) }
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
    /// Hybrid signature by the log key over [`TreeHead::tbs`].
    pub signature: IdentitySignature,
}

impl TreeHead {
    /// The signed body:
    /// `"pqratchet_kt_v1_TreeHead" || u16 ciphersuite || u64 tree_size || root`.
    /// (The hybrid signature itself also covers `Enc(log key)`.)
    pub fn tbs(tree_size: u64, root: &Hash) -> Vec<u8> {
        let mut m = Vec::with_capacity(TBS_LABEL.len() + 2 + 8 + 32);
        m.extend_from_slice(TBS_LABEL);
        put_u16(&mut m, CIPHERSUITE);
        put_u64(&mut m, tree_size);
        m.extend_from_slice(root);
        m
    }

    /// Check the signature under `log_key`.
    ///
    /// # Errors
    ///
    /// [`Error::ClassicLogKey`] or [`Error::BadSignature`].
    pub fn verify(&self, log_key: &IdentityKey) -> Result<()> {
        if !log_key.is_hybrid() {
            return Err(Error::ClassicLogKey);
        }
        if self.tree_size == 0 {
            return Err(Error::BadSignature);
        }
        log_key
            .verify(
                pqratchet::keys::Purpose::TransparencyTreeHead,
                &Self::tbs(self.tree_size, &self.root),
                &self.signature,
            )
            .map_err(|_| Error::BadSignature)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u64(out, self.tree_size);
        out.extend_from_slice(&self.root);
        put_bytes16(out, &self.signature.to_bytes());
    }

    pub(crate) fn read(r: &mut Reader<'_>, log_key: &IdentityKey) -> Result<Self> {
        let tree_size = r.u64()?;
        let root = r.hash()?;
        let signature = log_key.signature_from_slice(r.bytes16()?).map_err(|_| Error::Decode)?;
        Ok(Self { tree_size, root, signature })
    }

    /// Encode for gossip with other clients or auditors.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// Decode a tree head signed by `log_key` (the signature is not checked).
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], log_key: &IdentityKey) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let h = Self::read(&mut r, log_key)?;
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
                let identity = IdentityKey::from_bytes(r.bytes16()?).map_err(|_| Error::Decode)?;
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
    pub(crate) fn read(r: &mut Reader<'_>, log_key: &IdentityKey) -> Result<Self> {
        Ok(Self { head: TreeHead::read(r, log_key)?, consistency: r.hashes()? })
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

/// The log's answer to an auditor: every entry from `start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditResponse {
    /// Tree head.
    pub head: TreeHead,
    /// Index of the first entry in `entries`.
    pub start: u64,
    /// Consecutive entries from `start` up to the head's size.
    pub entries: Vec<LogEntry>,
}

fn finish<T>(r: Reader<'_>, v: T) -> Result<T> {
    r.finish()?;
    Ok(v)
}

impl SearchResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.update.write(&mut out);
        self.entry.write(&mut out);
        put_hashes(&mut out, &self.entry_proof);
        self.lookup.write(&mut out);
        out
    }

    /// Decode an answer from the log with key `log_key`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], log_key: &IdentityKey) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let v = Self {
            update: HeadUpdate::read(&mut r, log_key)?,
            entry: LogEntry::read(&mut r)?,
            entry_proof: r.hashes()?,
            lookup: Lookup::read(&mut r)?,
        };
        finish(r, v)
    }
}

/// Most entries in one monitoring or audit answer.
const MAX_ENTRIES: u32 = 1 << 16;

impl MonitorResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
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

    /// Decode an answer from the log with key `log_key`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], log_key: &IdentityKey) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let update = HeadUpdate::read(&mut r, log_key)?;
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
        let mut out = Vec::new();
        self.head.write(&mut out);
        put_u64(&mut out, self.start);
        put_u32(&mut out, self.entries.len() as u32);
        for e in &self.entries {
            e.write(&mut out);
        }
        out
    }

    /// Decode an answer from the log with key `log_key`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], log_key: &IdentityKey) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let head = TreeHead::read(&mut r, log_key)?;
        let start = r.u64()?;
        let n = r.u32()?;
        if n > MAX_ENTRIES {
            return Err(Error::Decode);
        }
        let entries = (0..n).map(|_| LogEntry::read(&mut r)).collect::<Result<Vec<_>>>()?;
        finish(r, Self { head, start, entries })
    }
}
