//! Log entries, tree heads, commitments and the answers a log gives
//! (SPEC §27.2, §27.5, §27.6).

use alloc::vec::Vec;

use pqratchet::IdentityKey;
use pqratchet::keys::IdentitySignature;

use crate::codec::{Reader, put_bytes16, put_hashes, put_u16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::{Hash, log_leaf, sha256};
use crate::log_key::{KeyTransition, LogKeyId, LogKeys};
use crate::proof::CombinedProof;

/// Ciphersuite number signed into every tree head: SHA-256 trees, hybrid
/// Ed25519 + ML-DSA-65 signatures, no VRF (SPEC §27.1).
pub const CIPHERSUITE: u16 = 0xF001;

/// Version byte at the start of every encoded message (SPEC §27.6).
/// 2: tree heads carry the signing key's id (SPEC §27.12).
/// 3: label-version search keys, binary ladders and distinguished entries
/// (SPEC §27.7), key transitions in log entries (SPEC §27.12).
pub const WIRE_VERSION: u8 = 3;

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

const TBS_LABEL: &[u8] = b"pqratchet_kt_v3_TreeHead";
const INDEX_LABEL: &[u8] = b"pqratchet_kt_v3_SearchKey";
const COMMIT_LABEL: &[u8] = b"pqratchet_kt_v1_Commitment";

/// Check a label (a user or account id chosen by the app).
pub(crate) fn check_label(label: &[u8]) -> Result<()> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN { Err(Error::InvalidLabel) } else { Ok(()) }
}

/// Where one version of a label lives in the prefix tree:
/// `SHA-256("pqratchet_kt_v3_SearchKey" || u8 len || label || u32 version)`.
pub(crate) fn search_key(label: &[u8], version: u32) -> Hash {
    sha256(&[INDEX_LABEL, &[label.len() as u8], label, &version.to_be_bytes()])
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

/// One leaf of the log tree: the prefix tree's root as of one epoch, and
/// the log key transition that takes effect at this entry, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// When the epoch was sealed, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Root of the prefix tree at that time.
    pub prefix_root: Hash,
    /// [`KeyTransition::log_hash`] of the transition whose new key signs
    /// heads from this entry on (`start_size` is this entry's index plus
    /// one), or `None` (SPEC §27.12).
    pub transition: Option<Hash>,
}

impl LogEntry {
    /// An entry without a key transition.
    pub fn new(timestamp_ms: u64, prefix_root: Hash) -> Self {
        Self { timestamp_ms, prefix_root, transition: None }
    }

    /// The leaf hash: `SHA-256(0x00 || u64 timestamp || prefix_root || u8 0)`,
    /// or `... || u8 1 || transition` with a key transition.
    pub fn leaf_hash(&self) -> Hash {
        let mut d = Vec::with_capacity(8 + 32 + 1 + 32);
        self.write(&mut d);
        log_leaf(&d)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u64(out, self.timestamp_ms);
        out.extend_from_slice(&self.prefix_root);
        match &self.transition {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                out.extend_from_slice(t);
            }
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let timestamp_ms = r.u64()?;
        let prefix_root = r.hash()?;
        let transition = match r.u8()? {
            0 => None,
            1 => Some(r.hash()?),
            _ => return Err(Error::Decode),
        };
        Ok(Self { timestamp_ms, prefix_root, transition })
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
    /// `"pqratchet_kt_v3_TreeHead" || u16 ciphersuite || key_id || u64 tree_size || root`.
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
        let mut r = Reader::bounded(bytes, MAX_HEAD_LEN)?;
        read_version(&mut r)?;
        let h = Self::read(&mut r, keys)?;
        r.finish()?;
        Ok(h)
    }
}

/// One version of a label with its commitment opening, which the client
/// checks against the commitment a ladder showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelValue {
    /// The version (0 for the label's first key).
    pub version: u32,
    /// The identity key.
    pub identity: IdentityKey,
    /// Commitment opening.
    pub opening: [u8; 32],
}

impl LabelValue {
    pub(crate) fn commitment(&self, label: &[u8]) -> Hash {
        commitment(&self.opening, label, self.version, &self.identity)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u32(out, self.version);
        put_bytes16(out, &self.identity.to_bytes());
        out.extend_from_slice(&self.opening);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { version: r.u32()?, identity: read_identity(r)?, opening: r.hash()? })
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

/// The log's answer to "what is `label`'s key now?" (greatest-version
/// search, SPEC §27.7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResponse {
    /// Tree head, and proof that it extends the client's last one.
    pub update: HeadUpdate,
    /// The entries and ladders the search inspects.
    pub proof: CombinedProof,
    /// The label's greatest version, or `None` if it has none.
    pub value: Option<LabelValue>,
}

/// A new version of the owner's label, as the log reports it to the owner
/// (KEYTRANS "Updating a Label").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionUpdate {
    /// Index of the log entry where the version was created.
    pub entry: u64,
    /// The version and its value.
    pub value: LabelValue,
}

/// The owner's monitoring request (SPEC §27.7.3): what the owner knows,
/// so the log can run the same checks. Built by [`crate::Monitor::request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorRequest {
    /// The label.
    pub label: Vec<u8>,
    /// For each version the owner knows, from 0, the entry where it was
    /// created (the starting entry for versions accepted at start).
    pub positions: Vec<u64>,
    /// The rightmost distinguished entry the owner has checked.
    pub start: Option<u64>,
    /// Whether the owner still has to check its starting entry.
    pub init: bool,
    /// The owner's contact-monitoring map: entry and version.
    pub contact: Vec<(u64, u32)>,
}

/// The log's answer to a [`MonitorRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorResponse {
    /// Tree head, and proof that it extends the client's last one.
    pub update: HeadUpdate,
    /// Every version of the label newer than the owner knows, in order.
    pub updates: Vec<VersionUpdate>,
    /// The entries and ladders the owner's checks inspect.
    pub proof: CombinedProof,
}

/// A searcher's request to keep monitoring versions it looked up (SPEC
/// §27.7.2). Built by [`crate::ContactMonitor::request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRequest {
    /// The label.
    pub label: Vec<u8>,
    /// Entry and version pairs still being monitored.
    pub entries: Vec<(u64, u32)>,
}

/// The log's answer to a [`ContactRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactResponse {
    /// Tree head, and proof that it extends the client's last one.
    pub update: HeadUpdate,
    /// The entries and ladders contact monitoring inspects.
    pub proof: CombinedProof,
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
    /// The key transitions those entries record, in entry order (SPEC
    /// §27.12).
    pub transitions: Vec<KeyTransition>,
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
        self.proof.write(&mut out);
        put_option(&mut out, self.value.as_ref(), LabelValue::write);
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_MESSAGE_LEN)?;
        read_version(&mut r)?;
        let update = HeadUpdate::read(&mut r, keys)?;
        let proof = CombinedProof::read(&mut r)?;
        let value = read_option(&mut r, LabelValue::read)?;
        finish(r, Self { update, proof, value })
    }
}

fn put_option<T>(out: &mut Vec<u8>, v: Option<&T>, f: impl Fn(&T, &mut Vec<u8>)) {
    match v {
        None => out.push(0),
        Some(x) => {
            out.push(1);
            f(x, out);
        }
    }
}

fn read_option<T>(r: &mut Reader<'_>, f: impl Fn(&mut Reader<'_>) -> Result<T>) -> Result<Option<T>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(f(r)?)),
        _ => Err(Error::Decode),
    }
}

fn put_pairs(out: &mut Vec<u8>, pairs: &[(u64, u32)]) {
    put_u32(out, pairs.len() as u32);
    for (e, v) in pairs {
        put_u64(out, *e);
        put_u32(out, *v);
    }
}

fn read_pairs(r: &mut Reader<'_>) -> Result<Vec<(u64, u32)>> {
    let n = r.u32()? as usize;
    if n > MAX_LIST {
        return Err(Error::Decode);
    }
    (0..n).map(|_| Ok((r.u64()?, r.u32()?))).collect()
}

/// Most items in a list of a request or answer (versions, updates,
/// monitored pairs).
pub const MAX_LIST: usize = 1 << 16;

/// Most entries in one audit answer. Longer histories are fetched in
/// batches (each audit batch ends at a historical head).
pub const MAX_ENTRIES: u32 = 1 << 16;

/// Longest accepted encoding of a tree head, a key transition or a gossiped
/// head, in bytes (1 MiB). An honest hybrid tree head is 3.4 KB, a
/// transition about 8.8 KB, and a [`crate::GossipHead`] with the most
/// transitions it may carry ([`crate::MAX_GOSSIP_TRANSITIONS`]) about
/// 545 KiB. Longer input is [`Error::Decode`] before any parsing (SPEC §27.6).
pub const MAX_HEAD_LEN: usize = 1 << 20;

/// Longest accepted [`MonitorRequest`] or [`ContactRequest`], in bytes
/// (2 MiB): the largest one the list limits allow ([`MAX_LIST`] positions
/// and [`MAX_LIST`] pairs, about 1.3 MB). Longer input is
/// [`Error::Decode`] before any parsing.
pub const MAX_REQUEST_LEN: usize = 2 << 20;

/// Longest accepted [`AuditResponse`], in bytes (8 MiB): the largest one
/// the limits allow ([`MAX_ENTRIES`] entries and [`crate::MAX_LOG_KEYS`]
/// transitions, about 5.1 MiB). Longer input is [`Error::Decode`] before any
/// parsing.
pub const MAX_AUDIT_LEN: usize = 8 << 20;

/// Longest accepted [`SearchResponse`], [`MonitorResponse`] or
/// [`ContactResponse`], in bytes (64 MiB). Typical answers are about 10 to
/// 15 KB (10,000 users, a day's window, SPEC §27.9). The worst honest case
/// is a monitor answer that carries many entries: with every entry
/// distinguished (`rmw_ms = 0`) and a label of 300 versions, an answer with
/// all 1,730 entries of a test log is 12.6 MiB, about 7.5 KB per entry, so
/// one with [`MAX_PROOF_ITEMS`](crate::MAX_PROOF_ITEMS) items is about
/// 30 MB: this cap leaves about a twofold margin there. The count limits
/// ([`MAX_PROOF_ITEMS`](crate::MAX_PROOF_ITEMS), [`MAX_LIST`]) alone would
/// allow answers of gigabytes (a monitor answer with [`MAX_LIST`] updates is
/// 133 MB); this is the binding limit, and a log must split a larger
/// answer, as monitoring answers already can be (`Monitor` accepts partial
/// answers). Longer input is [`Error::Decode`] before any parsing: a 541 MB
/// answer, which used to be parsed in 137 ms into about 500 MB, is refused
/// at once. Applications should also bound how much they read from the
/// network before calling `from_bytes`.
pub const MAX_MESSAGE_LEN: usize = 64 << 20;

impl MonitorRequest {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        put_bytes16(&mut out, &self.label);
        put_u32(&mut out, self.positions.len() as u32);
        for p in &self.positions {
            put_u64(&mut out, *p);
        }
        put_option(&mut out, self.start.as_ref(), |s, o| put_u64(o, *s));
        out.push(u8::from(self.init));
        put_pairs(&mut out, &self.contact);
        out
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_REQUEST_LEN)?;
        read_version(&mut r)?;
        let label = r.bytes16()?.to_vec();
        check_label(&label).map_err(|_| Error::Decode)?;
        let n = r.u32()? as usize;
        if n > MAX_LIST {
            return Err(Error::Decode);
        }
        let positions = (0..n).map(|_| r.u64()).collect::<Result<Vec<_>>>()?;
        let start = read_option(&mut r, |r| r.u64())?;
        let init = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Decode),
        };
        let contact = read_pairs(&mut r)?;
        finish(r, Self { label, positions, start, init, contact })
    }
}

impl MonitorResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.update.write(&mut out);
        put_u32(&mut out, self.updates.len() as u32);
        for u in &self.updates {
            put_u64(&mut out, u.entry);
            u.value.write(&mut out);
        }
        self.proof.write(&mut out);
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_MESSAGE_LEN)?;
        read_version(&mut r)?;
        let update = HeadUpdate::read(&mut r, keys)?;
        let n = r.u32()? as usize;
        if n > MAX_LIST {
            return Err(Error::Decode);
        }
        let updates = (0..n)
            .map(|_| Ok(VersionUpdate { entry: r.u64()?, value: LabelValue::read(&mut r)? }))
            .collect::<Result<Vec<_>>>()?;
        let proof = CombinedProof::read(&mut r)?;
        finish(r, Self { update, updates, proof })
    }
}

impl ContactRequest {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        put_bytes16(&mut out, &self.label);
        put_pairs(&mut out, &self.entries);
        out
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_REQUEST_LEN)?;
        read_version(&mut r)?;
        let label = r.bytes16()?.to_vec();
        check_label(&label).map_err(|_| Error::Decode)?;
        let entries = read_pairs(&mut r)?;
        finish(r, Self { label, entries })
    }
}

impl ContactResponse {
    /// Encode (SPEC §27.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.update.write(&mut out);
        self.proof.write(&mut out);
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_MESSAGE_LEN)?;
        read_version(&mut r)?;
        let update = HeadUpdate::read(&mut r, keys)?;
        let proof = CombinedProof::read(&mut r)?;
        finish(r, Self { update, proof })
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
        put_u16(&mut out, self.transitions.len() as u16);
        for t in &self.transitions {
            put_bytes16(&mut out, &t.to_bytes());
        }
        out
    }

    /// Decode an answer from the log with key history `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_AUDIT_LEN)?;
        read_version(&mut r)?;
        let head = TreeHead::read(&mut r, keys)?;
        let start = r.u64()?;
        let n = r.u32()?;
        if n > MAX_ENTRIES {
            return Err(Error::Decode);
        }
        let entries = (0..n).map(|_| LogEntry::read(&mut r)).collect::<Result<Vec<_>>>()?;
        let k = usize::from(r.u16()?);
        if k > crate::MAX_LOG_KEYS {
            return Err(Error::Decode);
        }
        let transitions = (0..k).map(|_| KeyTransition::from_bytes(r.bytes16()?)).collect::<Result<Vec<_>>>()?;
        finish(r, Self { head, start, entries, transitions })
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
            hex(&search_key(b"alice", 2)),
            hex(&commitment(&[7; 32], b"alice", 3, &identity())),
            hex(&empty_hashes()[256]),
            hex(&log_tree::root(&[
                LogEntry::new(1, [1; 32]).leaf_hash(),
                LogEntry { timestamp_ms: 2, prefix_root: [2; 32], transition: Some([5; 32]) }.leaf_hash(),
                LogEntry::new(3, [3; 32]).leaf_hash(),
            ])),
            hex(&build::root(&[([0x00; 32], [1; 32]), ([0x80; 32], [2; 32])], &empty_hashes())),
            hex(&TreeHead::tbs(3, &[9; 32], &[4; 32])),
            hex(&crate::auditor::tbs_body(&[5; 32], 3, &[9; 32], &[4; 32], 7)),
        ];
        let want = [
            "f1af1e6e7e4a02e8699e4e11aa745d1cdfe071017f054fac8f7bcc216013a500",
            "3018dbf7b2b24e1ba71ac82655a986b5a064c532cf7e7dbe301b3eb287c0b0d8",
            "cd79c8a48e07b8bb22867112887b9119fae6c630fde88aef82c0ab4a4a73ed68",
            "f6b49014ef25f0908eca85600bcd9720c24925e36e8081c2513519894191e5fe",
            "899fa99e16fbe3ab499599fd8ae2e2e82f3baadac92c588ebfde81de194b1f1a",
            "7071726174636865745f6b745f76335f5472656548656164f001040404040404040404040404040404040404040404040404040404040404040400000000000000030909090909090909090909090909090909090909090909090909090909090909",
            "7071726174636865745f6b745f76335f41756469746f725472656548656164f00105050505050505050505050505050505050505050505050505050505050505057071726174636865745f6b745f76335f5472656548656164f0010404040404040404040404040404040404040404040404040404040404040404000000000000000309090909090909090909090909090909090909090909090909090909090909090000000000000007",
        ];
        assert_eq!(got.iter().map(|s| s.as_str()).collect::<Vec<_>>(), want);
    }
}
