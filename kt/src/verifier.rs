//! The client side: following a log's tree heads, looking up a contact's
//! key, monitoring one's own label, and auditing (SPEC §27.7).

use alloc::vec::Vec;

use pqratchet::IdentityKey;

use crate::codec::{Reader, put_bytes16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::log_tree::{root, verify_consistency, verify_inclusion};
use crate::prefix_tree::empty_hashes;
use crate::types::{AuditResponse, HeadUpdate, MonitorResponse, SearchResponse, TreeHead, check_label};

/// Default for [`LogConfig::max_age_ms`]: one day.
pub const DEFAULT_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// Default for [`LogConfig::max_ahead_ms`]: ten minutes.
pub const DEFAULT_MAX_AHEAD_MS: u64 = 10 * 60 * 1000;

/// What a client knows about a log before it talks to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogConfig {
    /// The log's signing key. Must be hybrid. Ship it with the app.
    pub log_key: IdentityKey,
    /// A search answer whose newest entry is older than this is refused
    /// ([`Error::Stale`]), so a log cannot keep showing an old key forever.
    pub max_age_ms: u64,
    /// How far in the future an entry's timestamp may be (clock skew).
    pub max_ahead_ms: u64,
}

impl LogConfig {
    /// A config with the default time limits.
    ///
    /// # Errors
    ///
    /// [`Error::ClassicLogKey`] if `log_key` is not hybrid.
    pub fn new(log_key: IdentityKey) -> Result<Self> {
        if !log_key.is_hybrid() {
            return Err(Error::ClassicLogKey);
        }
        Ok(Self { log_key, max_age_ms: DEFAULT_MAX_AGE_MS, max_ahead_ms: DEFAULT_MAX_AHEAD_MS })
    }

    fn check_future(&self, ts: u64, now_ms: u64) -> Result<()> {
        if ts > now_ms.saturating_add(self.max_ahead_ms) { Err(Error::BadTimestamp) } else { Ok(()) }
    }
}

/// A label's key, as the log shows it to everyone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResult {
    /// How many times the key has changed before.
    pub version: u32,
    /// The identity key.
    pub identity: IdentityKey,
}

/// A client's view of one log: the newest tree head it has verified.
///
/// Persist it with [`Verifier::head`] and restore it with
/// [`Verifier::resume`], so the append-only check survives restarts.
#[derive(Clone, Debug)]
pub struct Verifier {
    config: LogConfig,
    head: Option<TreeHead>,
    empty: Vec<Hash>,
}

impl Verifier {
    /// A verifier that has seen no tree head yet. The first head it gets
    /// is taken on trust; gossip ([`Verifier::check_peer_head`]) and
    /// auditors ([`Auditor`]) are what catch a log that forks a new
    /// client off from the start.
    ///
    /// # Errors
    ///
    /// [`Error::ClassicLogKey`] if the config's key is not hybrid.
    pub fn new(config: LogConfig) -> Result<Self> {
        if !config.log_key.is_hybrid() {
            return Err(Error::ClassicLogKey);
        }
        Ok(Self { config, head: None, empty: empty_hashes() })
    }

    /// A verifier that continues from a head saved earlier.
    ///
    /// # Errors
    ///
    /// As [`Verifier::new`], or [`Error::BadSignature`] if `head` is not
    /// signed by the log.
    pub fn resume(config: LogConfig, head: TreeHead) -> Result<Self> {
        let mut v = Self::new(config)?;
        head.verify(&v.config.log_key)?;
        v.head = Some(head);
        Ok(v)
    }

    /// The config.
    pub fn config(&self) -> &LogConfig {
        &self.config
    }

    /// The newest verified tree head, if any.
    pub fn head(&self) -> Option<&TreeHead> {
        self.head.as_ref()
    }

    /// The tree size to send with each request, so the log can prove
    /// consistency from it. 0 before the first head.
    pub fn known_size(&self) -> u64 {
        self.head.as_ref().map_or(0, |h| h.tree_size)
    }

    /// Check that `u` is signed and extends the current head.
    fn check_update(&self, u: &HeadUpdate) -> Result<()> {
        u.head.verify(&self.config.log_key)?;
        match &self.head {
            None => Ok(()),
            Some(old) if u.head.tree_size < old.tree_size => Err(Error::Rollback),
            Some(old) => {
                if verify_consistency(old.tree_size, u.head.tree_size, &old.root, &u.head.root, &u.consistency) {
                    Ok(())
                } else {
                    Err(Error::Inconsistent)
                }
            }
        }
    }

    /// Verify the log's answer to a search for `label` and return the
    /// label's current key (`None` if it has none). On success the
    /// verifier moves to the answer's tree head; on any error it is
    /// unchanged and the error means the log misbehaved (or the client's
    /// clock is badly wrong, for [`Error::Stale`] and [`Error::BadTimestamp`]).
    ///
    /// # Errors
    ///
    /// Any [`Error`] except [`Error::UnexpectedValue`].
    pub fn search(&mut self, label: &[u8], resp: &SearchResponse, now_ms: u64) -> Result<Option<SearchResult>> {
        check_label(label).map_err(|_| Error::BadPrefixProof)?;
        self.check_update(&resp.update)?;
        let head = &resp.update.head;
        let last = head.tree_size - 1;
        if !verify_inclusion(last, head.tree_size, &resp.entry.leaf_hash(), &resp.entry_proof, &head.root) {
            return Err(Error::BadInclusion);
        }
        let ts = resp.entry.timestamp_ms;
        self.config.check_future(ts, now_ms)?;
        if now_ms.saturating_sub(ts) > self.config.max_age_ms {
            return Err(Error::Stale);
        }
        let value = resp
            .lookup
            .verify(label, &resp.entry.prefix_root, &self.empty)?
            .map(|(version, identity)| SearchResult { version, identity: identity.clone() });
        self.head = Some(head.clone());
        Ok(value)
    }

    /// Compare this client's head with one another client or auditor saw
    /// (gossip). `consistency` is the log's RFC 9162 proof between the
    /// smaller and the larger of the two (empty if they are the same size).
    ///
    /// # Errors
    ///
    /// [`Error::BadSignature`] if `peer` is not signed by the log;
    /// [`Error::Fork`] if the two heads cannot belong to one log. Two
    /// validly signed heads of the same size with different roots are
    /// proof, checkable by anyone, that the log lied.
    pub fn check_peer_head(&self, peer: &TreeHead, consistency: &[Hash]) -> Result<()> {
        match &self.head {
            None => peer.verify(&self.config.log_key),
            Some(mine) => compare_heads(&self.config.log_key, mine, peer, consistency),
        }
    }

    /// Advance to a newer head without a search (for example after
    /// gossip), checking that it extends the current one.
    ///
    /// # Errors
    ///
    /// As for [`Verifier::search`]'s head checks.
    pub fn update_head(&mut self, update: &HeadUpdate) -> Result<()> {
        self.check_update(update)?;
        self.head = Some(update.head.clone());
        Ok(())
    }
}

/// Check that two signed heads of the same log can both be honest.
///
/// # Errors
///
/// [`Error::BadSignature`] or [`Error::Fork`].
pub fn compare_heads(log_key: &IdentityKey, a: &TreeHead, b: &TreeHead, consistency: &[Hash]) -> Result<()> {
    a.verify(log_key)?;
    b.verify(log_key)?;
    let (small, large) = if a.tree_size <= b.tree_size { (a, b) } else { (b, a) };
    if verify_consistency(small.tree_size, large.tree_size, &small.root, &large.root, consistency) {
        Ok(())
    } else {
        Err(Error::Fork)
    }
}

/// What [`Monitor::verify`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorProgress {
    /// Next entry to ask for.
    pub next_entry: u64,
    /// Whether every entry up to the current tree head has been checked.
    pub caught_up: bool,
}

/// The owner's check of their own label (SPEC §27.7.3).
///
/// A log that shows anyone a key for this label that the owner did not
/// publish must put it in some log entry, and the owner checks every
/// entry. So the owner finds out, as long as every client sees the same
/// log (which gossip and auditors check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Monitor {
    label: Vec<u8>,
    accepted: Option<(u32, IdentityKey)>,
    pending: Option<(u32, IdentityKey)>,
    next: u64,
    last_ts: u64,
}

impl Monitor {
    /// Start monitoring `label` from the log's first entry.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] if the label is empty or over 255 bytes.
    pub fn new(label: &[u8]) -> Result<Self> {
        check_label(label)?;
        Ok(Self { label: label.to_vec(), accepted: None, pending: None, next: 0, last_ts: 0 })
    }

    /// The label.
    pub fn label(&self) -> &[u8] {
        &self.label
    }

    /// The key the log holds for this label as of the last checked entry.
    pub fn current(&self) -> Option<(u32, &IdentityKey)> {
        self.accepted.as_ref().map(|(v, k)| (*v, k))
    }

    /// The next entry to ask the log for.
    pub fn next_entry(&self) -> u64 {
        self.next
    }

    /// Say that the owner is about to publish `identity` (their first key,
    /// or a new one). Call before sending it to the log, and persist the
    /// monitor. The expected version is one more than the current one.
    pub fn expect(&mut self, identity: IdentityKey) {
        let version = self.accepted.as_ref().map_or(0, |(v, _)| v.saturating_add(1));
        self.pending = Some((version, identity));
    }

    /// Check the log's monitoring answer. On success the monitor and
    /// `verifier` move forward; on error neither changes.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedValue`] if any entry holds a key or version for
    /// this label that the owner did not publish (or drops their key):
    /// the log, or someone with access to it, swapped the key. Show the
    /// user a warning. Other errors mean a malformed or dishonest answer.
    pub fn verify(&mut self, verifier: &mut Verifier, resp: &MonitorResponse, now_ms: u64) -> Result<MonitorProgress> {
        verifier.check_update(&resp.update)?;
        let head = &resp.update.head;
        if resp.start != self.next {
            return Err(Error::BadRange);
        }
        let end = resp.start.checked_add(resp.entries.len() as u64).ok_or(Error::BadRange)?;
        if end > head.tree_size {
            return Err(Error::BadRange);
        }
        let (mut accepted, mut pending, mut last_ts) = (self.accepted.clone(), self.pending.clone(), self.last_ts);
        for (i, e) in resp.entries.iter().enumerate() {
            let index = resp.start + i as u64;
            if !verify_inclusion(index, head.tree_size, &e.entry.leaf_hash(), &e.entry_proof, &head.root) {
                return Err(Error::BadInclusion);
            }
            if e.entry.timestamp_ms < last_ts {
                return Err(Error::BadTimestamp);
            }
            verifier.config.check_future(e.entry.timestamp_ms, now_ms)?;
            last_ts = e.entry.timestamp_ms;
            let found = e.lookup.verify(&self.label, &e.entry.prefix_root, &verifier.empty)?;
            let same = |want: &Option<(u32, IdentityKey)>, v: u32, k: &IdentityKey| {
                want.as_ref().is_some_and(|(wv, wk)| *wv == v && wk == k)
            };
            match found {
                None if accepted.is_none() => {}
                None => return Err(Error::UnexpectedValue),
                Some((v, k)) if same(&accepted, v, k) => {}
                Some((v, k)) if same(&pending, v, k) => accepted = pending.take(),
                Some(_) => return Err(Error::UnexpectedValue),
            }
        }
        verifier.head = Some(head.clone());
        self.accepted = accepted;
        self.pending = pending;
        self.next = end;
        self.last_ts = last_ts;
        Ok(MonitorProgress { next_entry: end, caught_up: end == head.tree_size })
    }

    /// Encode for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_bytes16(&mut out, &self.label);
        put_u64(&mut out, self.next);
        put_u64(&mut out, self.last_ts);
        for slot in [&self.accepted, &self.pending] {
            match slot {
                None => out.push(0),
                Some((v, k)) => {
                    out.push(1);
                    put_u32(&mut out, *v);
                    put_bytes16(&mut out, &k.to_bytes());
                }
            }
        }
        out
    }

    /// Decode from storage.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let label = r.bytes16()?.to_vec();
        check_label(&label)?;
        let next = r.u64()?;
        let last_ts = r.u64()?;
        let mut slot = || -> Result<Option<(u32, IdentityKey)>> {
            match r.u8()? {
                0 => Ok(None),
                1 => {
                    let v = r.u32()?;
                    Ok(Some((v, IdentityKey::from_bytes(r.bytes16()?).map_err(|_| Error::Decode)?)))
                }
                _ => Err(Error::Decode),
            }
        };
        let accepted = slot()?;
        let pending = slot()?;
        r.finish()?;
        Ok(Self { label, accepted, pending, next, last_ts })
    }
}

/// An auditor: fetches every log entry, recomputes the root, and vouches
/// for (or refutes) tree heads that clients gossip to it (SPEC §27.7.4).
#[derive(Clone, Debug)]
pub struct Auditor {
    config: LogConfig,
    leaves: Vec<Hash>,
    last_ts: u64,
    head: Option<TreeHead>,
}

impl Auditor {
    /// An auditor that has seen nothing yet.
    ///
    /// # Errors
    ///
    /// [`Error::ClassicLogKey`].
    pub fn new(config: LogConfig) -> Result<Self> {
        if !config.log_key.is_hybrid() {
            return Err(Error::ClassicLogKey);
        }
        Ok(Self { config, leaves: Vec::new(), last_ts: 0, head: None })
    }

    /// Entries checked so far; ask the log for entries from here.
    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The newest head the auditor has checked.
    pub fn head(&self) -> Option<&TreeHead> {
        self.head.as_ref()
    }

    /// Take the next batch of entries and the head that covers them.
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] for a gap or a batch that does not end at the
    /// head; [`Error::BadTimestamp`]; [`Error::Inconsistent`] if the
    /// entries do not hash to the signed root.
    pub fn update(&mut self, resp: &AuditResponse, now_ms: u64) -> Result<()> {
        resp.head.verify(&self.config.log_key)?;
        if resp.start != self.size() || resp.start + resp.entries.len() as u64 != resp.head.tree_size {
            return Err(Error::BadRange);
        }
        let mut last_ts = self.last_ts;
        let mut leaves = self.leaves.clone();
        for e in &resp.entries {
            if e.timestamp_ms < last_ts {
                return Err(Error::BadTimestamp);
            }
            self.config.check_future(e.timestamp_ms, now_ms)?;
            last_ts = e.timestamp_ms;
            leaves.push(e.leaf_hash());
        }
        if root(&leaves) != resp.head.root {
            return Err(Error::Inconsistent);
        }
        self.leaves = leaves;
        self.last_ts = last_ts;
        self.head = Some(resp.head.clone());
        Ok(())
    }

    /// Whether a head a client saw belongs to the log the auditor saw.
    /// `Ok(true)`: it does. `Ok(false)`: it is newer than anything the
    /// auditor has; ask again after the next [`Auditor::update`].
    ///
    /// # Errors
    ///
    /// [`Error::BadSignature`]; [`Error::Fork`] if the log signed a
    /// different root for that size: keep both heads as evidence.
    pub fn vouch(&self, head: &TreeHead) -> Result<bool> {
        head.verify(&self.config.log_key)?;
        let size = usize::try_from(head.tree_size).map_err(|_| Error::Fork)?;
        if size > self.leaves.len() {
            return Ok(false);
        }
        if root(&self.leaves[..size]) == head.root { Ok(true) } else { Err(Error::Fork) }
    }
}
