//! Auditors: third parties that replay the whole log tree and sign what
//! they saw, so a client can check its head against someone other than
//! the log (SPEC §27.7.4, §27.13).
//!
//! An auditor signs with its own [`AuditorSigningKey`], never a log key or
//! a user identity. Its signed answer, an [`AuditorTreeHead`], carries the
//! log's own signed head, so a client that holds a conflicting head of
//! the same size gets transferable evidence ([`Error::Fork`]) and does not
//! have to trust the auditor for it. The answer also says how far the
//! auditor has checked (`checked_through_ms`); clients refuse answers from
//! an auditor that lags more than [`crate::LogConfig::max_auditor_lag_ms`]
//! (KEYTRANS `max_auditor_lag`, §11.3).

use alloc::vec::Vec;
use core::fmt;

use cryptarch::keys::{IdentitySignature, Purpose};
use cryptarch::{IdentityKey, IdentityKeyPair};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::codec::{Reader, put_bytes16, put_u16, put_u64};
use crate::error::{Error, Result};
use crate::hash::{Hash, log_node, sha256};
use crate::log_key::{KeyTransition, LogKeys};
use crate::log_tree;
use crate::types::{AuditResponse, CIPHERSUITE, LogEntry, MAX_HEAD_LEN, TreeHead, WIRE_VERSION, read_version};
use crate::verifier::{LogConfig, add_transition};

/// An auditor key's id: `SHA-256("cryptarch_kt_v3_AuditorKeyId" || Enc(auditor key))`.
pub type AuditorKeyId = Hash;

const KEY_ID_LABEL: &[u8] = b"cryptarch_kt_v3_AuditorKeyId";
const TBS_LABEL: &[u8] = b"cryptarch_kt_v3_AuditorTreeHead";
/// Prefix of a stored [`AuditorSigningKey`] secret. Like the log key's
/// prefix, it makes the encoding 72 bytes, which neither
/// `IdentityKeyPair::from_secret_bytes` nor
/// [`crate::LogSigningKey::from_secret_bytes`] accepts.
const SECRET_MAGIC: &[u8; 8] = b"PQKTAUD1";
/// Version byte of [`Auditor::to_bytes`].
const AUDITOR_STORAGE_VERSION: u8 = 1;

/// An auditor's public key: a hybrid Ed25519 + ML-DSA-65 key. Clients
/// ship it with the app, next to the log's key.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditorPublicKey {
    key: IdentityKey,
    id: AuditorKeyId,
}

impl fmt::Debug for AuditorPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditorPublicKey(")?;
        for b in &self.id[..8] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…)")
    }
}

impl AuditorPublicKey {
    /// Wrap a hybrid public key as an auditor key.
    ///
    /// # Errors
    ///
    /// [`Error::ClassicLogKey`] if `key` is not hybrid.
    pub fn new(key: IdentityKey) -> Result<Self> {
        if !key.is_hybrid() {
            return Err(Error::ClassicLogKey);
        }
        let id = sha256(&[KEY_ID_LABEL, &key.to_bytes()]);
        Ok(Self { key, id })
    }

    /// The key's id, as [`AuditorTreeHead`]s carry it.
    pub fn id(&self) -> &AuditorKeyId {
        &self.id
    }

    /// Encode: `Enc(auditor key)`, the typed identity encoding (SPEC §26.2).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.key.to_bytes()
    }

    /// Decode [`AuditorPublicKey::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Decode`], or [`Error::ClassicLogKey`] for a classic key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let key = IdentityKey::from_bytes(bytes).map_err(|_| Error::Decode)?;
        if key.to_bytes() != bytes {
            return Err(Error::Decode);
        }
        Self::new(key)
    }

    fn verify(&self, ath: &AuditorTreeHead) -> Result<()> {
        if ath.auditor_id != self.id {
            return Err(Error::BadSignature);
        }
        let body = AuditorTreeHead::tbs(&self.id, &ath.head, ath.checked_through_ms);
        self.key.verify(Purpose::TransparencyTreeHead, &body, &ath.signature).map_err(|_| Error::BadSignature)
    }
}

/// An auditor's private signing key. Only signs [`AuditorTreeHead`]s.
pub struct AuditorSigningKey {
    pair: IdentityKeyPair,
    public: AuditorPublicKey,
}

impl fmt::Debug for AuditorSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditorSigningKey").field("public", &self.public).finish_non_exhaustive()
    }
}

impl AuditorSigningKey {
    /// A new random hybrid auditor key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self::from_pair(IdentityKeyPair::generate(rng)).unwrap_or_else(|_| unreachable!("generate makes hybrid keys"))
    }

    fn from_pair(pair: IdentityKeyPair) -> Result<Self> {
        let public = AuditorPublicKey::new(pair.public().clone())?;
        Ok(Self { pair, public })
    }

    /// The public key, for clients.
    pub fn public(&self) -> &AuditorPublicKey {
        &self.public
    }

    /// The secret, for the auditor to store encrypted.
    /// `"PQKTAUD1" || seed_ml || seed_ed`, 72 bytes.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let inner = self.pair.to_secret_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_MAGIC.len() + inner.len()));
        out.extend_from_slice(SECRET_MAGIC);
        out.extend_from_slice(&inner);
        out
    }

    /// Restore a key from [`AuditorSigningKey::to_secret_bytes`]. A user
    /// identity's or a log key's secret is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] for anything else.
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self> {
        let inner = secret.strip_prefix(SECRET_MAGIC.as_slice()).ok_or(Error::Decode)?;
        let pair = IdentityKeyPair::from_secret_bytes(inner).map_err(|_| Error::Decode)?;
        Self::from_pair(pair).map_err(|_| Error::Decode)
    }

    fn sign<R: CryptoRng + ?Sized>(
        &self,
        head: &TreeHead,
        checked_through_ms: u64,
        rng: &mut R,
    ) -> Result<AuditorTreeHead> {
        let body = AuditorTreeHead::tbs(&self.public.id, head, checked_through_ms);
        let signature = self.pair.sign_tree_head(&body, rng).map_err(|_| Error::BadSignature)?;
        Ok(AuditorTreeHead { head: head.clone(), checked_through_ms, auditor_id: self.public.id, signature })
    }
}

/// An auditor's signed statement: "the log tree I replayed, through an
/// entry stamped `checked_through_ms`, contains the log's signed `head`"
/// (KEYTRANS `AuditorTreeHead`, §11.3, SPEC §27.13).
///
/// It carries the log's own signed head, so a client holding a different
/// root for the same size has two log-signed heads: [`Error::Fork`],
/// evidence anyone can check without trusting the auditor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditorTreeHead {
    /// The log's head the auditor vouches for.
    pub head: TreeHead,
    /// Timestamp of the newest log entry the auditor had checked when it
    /// signed: how current the auditor is.
    pub checked_through_ms: u64,
    /// Id of the auditor key that signed it.
    pub auditor_id: AuditorKeyId,
    /// Hybrid signature by that key over [`AuditorTreeHead::tbs`].
    pub signature: IdentitySignature,
}

impl AuditorTreeHead {
    /// The signed body:
    /// `"cryptarch_kt_v3_AuditorTreeHead" || u16 ciphersuite || auditor_id[32] || TreeHeadTBS(head) || u64 checked_through_ms`.
    /// The log head's own signature is not covered: the auditor vouches
    /// for the size, root and log key, which the log's signature covers.
    pub fn tbs(auditor_id: &AuditorKeyId, head: &TreeHead, checked_through_ms: u64) -> Vec<u8> {
        tbs_body(auditor_id, head.tree_size, &head.root, &head.key_id, checked_through_ms)
    }

    /// Check the auditor's signature only (not the log's head, its size
    /// against anything, or the lag). Clients use
    /// [`crate::Verifier::check_auditor_head`], which does all of that.
    ///
    /// # Errors
    ///
    /// [`Error::BadSignature`] if it is not signed by `auditor`.
    pub fn verify(&self, auditor: &AuditorPublicKey) -> Result<()> {
        auditor.verify(self)
    }

    /// Encode:
    /// `0x03 || TreeHead || u64 checked_through_ms || auditor_id[32] || bytes16 signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.head.write(&mut out);
        put_u64(&mut out, self.checked_through_ms);
        out.extend_from_slice(&self.auditor_id);
        put_bytes16(&mut out, &self.signature.to_bytes());
        out
    }

    /// Decode an auditor head about the log with key history `keys`, from
    /// the auditor `auditor` (no signature is checked).
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys, auditor: &AuditorPublicKey) -> Result<Self> {
        let mut r = Reader::bounded(bytes, MAX_HEAD_LEN)?;
        read_version(&mut r)?;
        let head = TreeHead::read(&mut r, keys)?;
        let checked_through_ms = r.u64()?;
        let auditor_id = r.hash()?;
        let signature = auditor.key.signature_from_slice(r.bytes16()?).map_err(|_| Error::Decode)?;
        r.finish()?;
        Ok(Self { head, checked_through_ms, auditor_id, signature })
    }
}

/// [`AuditorTreeHead::tbs`] from the head's fields.
pub(crate) fn tbs_body(
    auditor_id: &AuditorKeyId,
    tree_size: u64,
    root: &Hash,
    log_key_id: &Hash,
    checked_through_ms: u64,
) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(TBS_LABEL);
    put_u16(&mut m, CIPHERSUITE);
    m.extend_from_slice(auditor_id);
    m.extend_from_slice(&TreeHead::tbs(tree_size, root, log_key_id));
    put_u64(&mut m, checked_through_ms);
    m
}

/// Every complete, aligned subtree of the log tree: `levels[k][i]` is the
/// root of leaves `i * 2^k .. (i + 1) * 2^k`. About twice the leaves in
/// memory; the root of any prefix of the log costs O(log n) hashes.
#[derive(Clone, Debug, Default)]
struct Subtrees {
    levels: Vec<Vec<Hash>>,
}

impl Subtrees {
    fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    fn leaves(&self) -> &[Hash] {
        self.levels.first().map_or(&[], Vec::as_slice)
    }

    fn push(&mut self, leaf: Hash) {
        let mut node = leaf;
        let mut k = 0;
        loop {
            if self.levels.len() == k {
                self.levels.push(Vec::new());
            }
            let level = &mut self.levels[k];
            level.push(node);
            let n = level.len();
            if n % 2 == 1 {
                return;
            }
            node = log_node(&level[n - 2], &level[n - 1]);
            k += 1;
        }
    }

    /// Drop everything past the first `n` leaves.
    fn truncate(&mut self, n: usize) {
        for (k, level) in self.levels.iter_mut().enumerate() {
            level.truncate(n >> k);
        }
        while self.levels.last().is_some_and(Vec::is_empty) {
            self.levels.pop();
        }
    }

    /// RFC 9162 `MTH` of the first `n` leaves (`n <= len`): the complete
    /// subtrees that `n`'s binary digits name, folded from the right.
    fn root(&self, n: usize) -> Hash {
        debug_assert!(n <= self.len());
        if n == 0 {
            return log_tree::root(&[]);
        }
        let mut peaks = Vec::new();
        let mut offset = 0usize;
        for k in (0..usize::BITS as usize).rev() {
            if n >> k & 1 == 1 {
                peaks.push(self.levels[k][offset >> k]);
                offset += 1 << k;
            }
        }
        let mut acc = peaks.pop().unwrap_or_else(|| unreachable!("n > 0"));
        while let Some(p) = peaks.pop() {
            acc = log_node(&p, &acc);
        }
        acc
    }
}

/// An auditor (strictly, a witness): fetches every log entry, recomputes
/// the log root, and vouches for (or refutes) tree heads that clients
/// gossip to it (SPEC §27.7.4, §27.13).
///
/// It checks that everyone sees the same log tree. It does not see prefix
/// trees, so it cannot check their contents; owners' monitors do that.
/// It keeps every complete subtree root, so checking a batch and vouching
/// for a head cost O(log n) hashes beyond the batch itself. Answers can be
/// signed ([`Auditor::sign_head`], [`Auditor::vouch_signed`]), and the
/// state survives restarts ([`Auditor::to_bytes`]).
#[derive(Clone, Debug)]
pub struct Auditor {
    config: LogConfig,
    tree: Subtrees,
    last_ts: u64,
    head: Option<TreeHead>,
}

impl Auditor {
    /// An auditor that has seen nothing yet.
    pub fn new(config: LogConfig) -> Self {
        Self { config, tree: Subtrees::default(), last_ts: 0, head: None }
    }

    /// The log's key history as this auditor knows it. Persist its
    /// transitions ([`LogKeys::transitions`]) with [`Auditor::to_bytes`].
    pub fn keys(&self) -> &LogKeys {
        &self.config.keys
    }

    /// Apply a log key transition, as [`crate::Verifier::add_transition`].
    /// An auditor replaying the log from the start needs every transition
    /// before it reaches the entries the new key signed.
    ///
    /// # Errors
    ///
    /// As [`crate::Verifier::add_transition`].
    pub fn add_transition(&mut self, t: &KeyTransition) -> Result<()> {
        add_transition(self.head.as_ref(), &mut self.config.keys, t)
    }

    /// Entries checked so far; ask the log for entries from here.
    pub fn size(&self) -> u64 {
        self.tree.len() as u64
    }

    /// The newest head the auditor has checked.
    pub fn head(&self) -> Option<&TreeHead> {
        self.head.as_ref()
    }

    /// Timestamp of the newest entry checked (0 before the first batch).
    pub fn checked_through_ms(&self) -> u64 {
        self.last_ts
    }

    /// Take the next batch of entries and the head the log signed when the
    /// last of them was added. Logs serve historical heads, so an auditor
    /// far behind catches up in batches of at most
    /// [`crate::MAX_ENTRIES`].
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] for a gap, an empty batch, or a batch that does
    /// not end at the head; [`Error::UnloggedTransition`] if a key
    /// transition taking effect in the batch is not recorded in its entry,
    /// or a recorded one is missing; as [`LogKeys::apply`] for a recorded
    /// transition that does not follow the key history;
    /// [`Error::BadTimestamp`]; [`Error::Inconsistent`] if the entries do
    /// not hash to the signed root. Nothing changes on error. Recorded
    /// transitions are applied: an auditor replaying the log learns every
    /// key change from the log itself.
    pub fn update(&mut self, resp: &AuditResponse, now_ms: u64) -> Result<()> {
        let end = resp.start.checked_add(resp.entries.len() as u64).ok_or(Error::BadRange)?;
        if resp.start != self.size() || resp.entries.is_empty() || end != resp.head.tree_size {
            return Err(Error::BadRange);
        }
        let keys = self.logged_transitions(resp)?;
        resp.head.verify(&keys)?;
        let mut last_ts = self.last_ts;
        for e in &resp.entries {
            if e.timestamp_ms < last_ts {
                return Err(Error::BadTimestamp);
            }
            self.config.check_future(e.timestamp_ms, now_ms)?;
            last_ts = e.timestamp_ms;
        }
        let old_len = self.tree.len();
        for e in &resp.entries {
            self.tree.push(LogEntry::leaf_hash(e));
        }
        if self.tree.root(self.tree.len()) != resp.head.root {
            self.tree.truncate(old_len);
            return Err(Error::Inconsistent);
        }
        self.last_ts = last_ts;
        self.head = Some(resp.head.clone());
        self.config.keys = keys;
        Ok(())
    }

    /// The key history after the transitions this batch records (SPEC
    /// §27.12): each recorded transition must be supplied, take effect at
    /// its own entry, and follow the history; and every transition the
    /// auditor already knows that takes effect in this batch must be
    /// recorded there.
    fn logged_transitions(&self, resp: &AuditResponse) -> Result<LogKeys> {
        let mut keys = self.config.keys.clone();
        let mut supplied = resp.transitions.iter();
        for (i, e) in resp.entries.iter().enumerate() {
            let idx = resp.start + i as u64;
            if let Some(h) = e.transition {
                let t = supplied.next().ok_or(Error::UnloggedTransition)?;
                if t.log_hash() != h || t.start_size != idx + 1 {
                    return Err(Error::UnloggedTransition);
                }
                add_transition(self.head.as_ref(), &mut keys, t)?;
            }
        }
        if supplied.next().is_some() {
            return Err(Error::UnloggedTransition);
        }
        for t in keys.transitions() {
            let Some(idx) = t.start_size.checked_sub(1) else { continue };
            if idx >= resp.start && idx - resp.start < resp.entries.len() as u64 {
                let e = &resp.entries[(idx - resp.start) as usize];
                if e.transition != Some(t.log_hash()) {
                    return Err(Error::UnloggedTransition);
                }
            }
        }
        Ok(keys)
    }

    /// Whether a head a client saw belongs to the log the auditor saw.
    /// `Ok(true)`: it does. `Ok(false)`: it is newer than anything the
    /// auditor has; ask again after the next [`Auditor::update`].
    ///
    /// # Errors
    ///
    /// As [`LogKeys::verify_head`]; [`Error::Fork`] if the log signed a
    /// different root for that size: keep both heads as evidence.
    pub fn vouch(&self, head: &TreeHead) -> Result<bool> {
        self.vouch_with(&self.config.keys, head)
    }

    /// [`Auditor::vouch`] for a head that comes with the client's key
    /// transitions, as [`crate::Verifier::check_peer_gossip`].
    ///
    /// # Errors
    ///
    /// As [`LogKeys::with_peer_transitions`]; then
    /// [`Error::RetiredKeyStillSigning`] (evidence) if the client's
    /// transitions retire the key of this auditor's own head below its
    /// size; then as [`Auditor::vouch`].
    pub fn vouch_gossip(&self, head: &TreeHead, transitions: &[KeyTransition]) -> Result<bool> {
        let keys = self.config.keys.with_peer_transitions(transitions)?;
        if let Some(mine) = &self.head {
            mine.verify(&keys)?;
        }
        self.vouch_with(&keys, head)
    }

    /// [`Auditor::vouch_gossip`], with the answer signed: `Some` with an
    /// [`AuditorTreeHead`] for `head` if it belongs to the log the
    /// auditor saw, `None` if it is newer than anything the auditor has.
    ///
    /// The answer carries the auditor's *current* newest checked timestamp,
    /// whatever the age of `head`: `checked_through_ms` says how current the
    /// auditor is, not how recent the vouched head is. A client therefore
    /// accepts it as vouching for its own log only when the vouched head is
    /// at least as large as the client's ([`crate::AuditorCoverage`]).
    /// Pass an empty `transitions` for a client that sent none.
    ///
    /// # Errors
    ///
    /// As [`Auditor::vouch_gossip`].
    pub fn vouch_signed<R: CryptoRng + ?Sized>(
        &self,
        head: &TreeHead,
        transitions: &[KeyTransition],
        key: &AuditorSigningKey,
        rng: &mut R,
    ) -> Result<Option<AuditorTreeHead>> {
        if !self.vouch_gossip(head, transitions)? {
            return Ok(None);
        }
        key.sign(head, self.last_ts, rng).map(Some)
    }

    /// The auditor's own newest head, signed, to publish or to hand to
    /// clients with log answers (KEYTRANS §11.3). `None` before the first
    /// [`Auditor::update`].
    ///
    /// # Errors
    ///
    /// Signing errors from `cryptarch` (none in practice).
    pub fn sign_head<R: CryptoRng + ?Sized>(
        &self,
        key: &AuditorSigningKey,
        rng: &mut R,
    ) -> Result<Option<AuditorTreeHead>> {
        match &self.head {
            None => Ok(None),
            Some(h) => key.sign(h, self.last_ts, rng).map(Some),
        }
    }

    fn vouch_with(&self, keys: &LogKeys, head: &TreeHead) -> Result<bool> {
        head.verify(keys)?;
        let Ok(size) = usize::try_from(head.tree_size) else { return Ok(false) };
        if size > self.tree.len() {
            return Ok(false);
        }
        if self.tree.root(size) == head.root { Ok(true) } else { Err(Error::Fork) }
    }

    /// Encode for storage: the leaf hashes, the newest head and the newest
    /// timestamp (32 bytes per entry). The key history is not included:
    /// store [`LogKeys::transitions`] beside it, as for a
    /// [`crate::Verifier`], and rebuild it with [`LogKeys::restore`].
    ///
    /// `0x01 || u64 checked_through_ms || u8 has_head || [TreeHead] || u64 n || n × leaf[32]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let leaves = self.tree.leaves();
        let mut out = Vec::with_capacity(1 + 8 + 1 + 3600 + 8 + 32 * leaves.len());
        out.push(AUDITOR_STORAGE_VERSION);
        put_u64(&mut out, self.last_ts);
        match &self.head {
            None => out.push(0),
            Some(h) => {
                out.push(1);
                h.write(&mut out);
            }
        }
        put_u64(&mut out, leaves.len() as u64);
        for l in leaves {
            out.extend_from_slice(l);
        }
        out
    }

    /// Resume an auditor from [`Auditor::to_bytes`], with `config` holding
    /// the restored key history. Rebuilds the subtree cache (O(n)) and
    /// checks that the leaves hash to the stored head, which must verify
    /// under `config`.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] for a malformed blob, or leaves that do not match
    /// the stored head; as [`LogKeys::verify_head`] if the stored head does
    /// not verify under `config` (for [`Error::UnknownLogKey`], restore
    /// the stored transitions first).
    pub fn from_bytes(bytes: &[u8], config: LogConfig) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != AUDITOR_STORAGE_VERSION {
            return Err(Error::Decode);
        }
        let last_ts = r.u64()?;
        let head = match r.u8()? {
            0 => None,
            1 => Some(TreeHead::read(&mut r, &config.keys)?),
            _ => return Err(Error::Decode),
        };
        let n = usize::try_from(r.u64()?).map_err(|_| Error::Decode)?;
        // Bound n by the bytes actually left before allocating anything.
        let want = n.checked_mul(32).ok_or(Error::Decode)?;
        let raw = r.take(want)?;
        r.finish()?;
        let mut tree = Subtrees::default();
        for h in raw.as_chunks::<32>().0 {
            tree.push(*h);
        }
        match &head {
            None if n != 0 || last_ts != 0 => return Err(Error::Decode),
            None => {}
            Some(h) => {
                if h.tree_size != n as u64 || tree.root(n) != h.root {
                    return Err(Error::Decode);
                }
                h.verify(&config.keys)?;
            }
        }
        Ok(Self { config, tree, last_ts, head })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: u8) -> Vec<Hash> {
        (0..n).map(|i| LogEntry::new(u64::from(i), [i; 32]).leaf_hash()).collect()
    }

    /// The cached roots agree with the plain RFC 9162 `MTH` for every
    /// prefix, and survive truncation.
    #[test]
    fn subtree_roots_match_mth() {
        let ls = leaves(70);
        let mut t = Subtrees::default();
        assert_eq!(t.root(0), log_tree::root(&[]));
        for (i, l) in ls.iter().enumerate() {
            t.push(*l);
            for n in 0..=i + 1 {
                assert_eq!(t.root(n), log_tree::root(&ls[..n]), "prefix {n} of {}", i + 1);
            }
        }
        for keep in [69usize, 64, 33, 1, 0] {
            let mut u = t.clone();
            u.truncate(keep);
            assert_eq!(u.len(), keep);
            for n in 0..=keep {
                assert_eq!(u.root(n), log_tree::root(&ls[..n]));
            }
            // Growing again after a truncation gives the same tree.
            for l in &ls[keep..] {
                u.push(*l);
            }
            assert_eq!(u.levels, t.levels);
        }
    }

    #[test]
    fn tbs_layout() {
        // Read the TBS back field by field (SPEC §27.13).
        let key_id = [4u8; 32];
        let sig_src = AuditorTreeHead::tbs(&[5; 32], &dummy_head(3, [9; 32], key_id), 7);
        let mut want = Vec::new();
        want.extend_from_slice(b"cryptarch_kt_v3_AuditorTreeHead");
        want.extend_from_slice(&0xF001u16.to_be_bytes());
        want.extend_from_slice(&[5; 32]);
        want.extend_from_slice(&TreeHead::tbs(3, &[9; 32], &key_id));
        want.extend_from_slice(&7u64.to_be_bytes());
        assert_eq!(sig_src, want);
    }

    /// The key id label is pinned (review of PR #41: no vector covered it).
    #[test]
    fn auditor_key_id_label() {
        use rand_core::SeedableRng;
        let mut rng = chacha20::ChaCha20Rng::from_seed([3; 32]);
        let a = AuditorSigningKey::generate(&mut rng);
        let want = crate::hash::sha256(&[b"cryptarch_kt_v3_AuditorKeyId", &a.public().to_bytes()]);
        assert_eq!(a.public().id(), &want);
    }

    fn dummy_head(tree_size: u64, root: Hash, key_id: Hash) -> TreeHead {
        use rand_core::SeedableRng;
        let mut rng = chacha20::ChaCha20Rng::from_seed([1; 32]);
        let pair = IdentityKeyPair::generate(&mut rng);
        let signature = pair.sign_tree_head(b"x", &mut rng).expect("hybrid");
        TreeHead { tree_size, root, key_id, signature }
    }

    #[test]
    fn identity_and_log_secrets_are_refused() {
        use rand_core::SeedableRng;
        let mut rng = chacha20::ChaCha20Rng::from_seed([2; 32]);
        let a = AuditorSigningKey::generate(&mut rng);
        let back = AuditorSigningKey::from_secret_bytes(&a.to_secret_bytes()).expect("round trip");
        assert_eq!(back.public(), a.public());
        // An auditor secret is not a log key or a user identity, and back.
        assert!(crate::LogSigningKey::from_secret_bytes(&a.to_secret_bytes()).is_err());
        assert!(IdentityKeyPair::from_secret_bytes(&a.to_secret_bytes()).is_err());
        let log = crate::LogSigningKey::generate(&mut rng);
        assert!(AuditorSigningKey::from_secret_bytes(&log.to_secret_bytes()).is_err());
        let id = IdentityKeyPair::generate(&mut rng);
        assert!(AuditorSigningKey::from_secret_bytes(&id.to_secret_bytes()).is_err());
        // Public key round trip, and a classic key is refused.
        assert_eq!(AuditorPublicKey::from_bytes(&a.public().to_bytes()).as_ref(), Ok(a.public()));
        let classic = IdentityKey::from_classic_bytes(&[
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
            0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ])
        .expect("RFC 8032 test 1 public key");
        assert_eq!(AuditorPublicKey::new(classic), Err(Error::ClassicLogKey));
    }
}
