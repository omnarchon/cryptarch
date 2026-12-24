//! The client side: following a log's tree heads, looking up a contact's
//! key, monitoring one's own label, and auditing (SPEC §27.7).

use alloc::vec::Vec;

use cryptarch::IdentityKey;

use crate::algo::{Oracle, greatest_version_search, update_view};
use crate::auditor::{AuditorPublicKey, AuditorTreeHead};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::log_key::{GossipHead, KeyTransition, LogKeys, LogPublicKey};
use crate::log_tree::{verify_consistency, verify_inclusion};
use crate::prefix_tree::empty_hashes;
use crate::proof::{ClientOracle, CombinedProof, ProvenEntry};
use crate::types::{HeadUpdate, SearchResponse, TreeHead, check_label};

/// Default for [`LogConfig::max_age_ms`]: one day.
pub const DEFAULT_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// Default for [`LogConfig::max_ahead_ms`]: ten minutes.
pub const DEFAULT_MAX_AHEAD_MS: u64 = 10 * 60 * 1000;
/// Default for [`LogConfig::max_head_lag_ms`]: one hour.
pub const DEFAULT_MAX_HEAD_LAG_MS: u64 = 60 * 60 * 1000;
/// Default for [`LogConfig::max_auditor_lag_ms`]: one day, as
/// [`DEFAULT_MAX_AGE_MS`].
pub const DEFAULT_MAX_AUDITOR_LAG_MS: u64 = 24 * 60 * 60 * 1000;
/// Default for [`LogConfig::rmw_ms`], the reasonable monitoring window:
/// one day.
pub const DEFAULT_RMW_MS: u64 = 24 * 60 * 60 * 1000;

/// What a client knows about a log before it talks to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogConfig {
    /// The log's signing keys: the key shipped with the app, then any
    /// successors (SPEC §27.12). Persist the transitions applied
    /// ([`LogKeys::transitions`]) with the head, and rebuild the history
    /// with [`LogKeys::restore`] on start-up.
    pub keys: LogKeys,
    /// A search answer whose newest entry is older than this is refused
    /// ([`Error::Stale`]), so a log cannot keep showing an old key forever.
    pub max_age_ms: u64,
    /// How far in the future an entry's timestamp may be (clock skew).
    pub max_ahead_ms: u64,
    /// How stale the head a client was shown may have been, compared with
    /// the log's real state (replica lag), plus clock skew. An entry added
    /// after the head a client saw cannot honestly be stamped earlier than
    /// the moment the client saw that head, less this slack; an answer whose
    /// newest entry is stamped earlier is refused ([`Error::BadTimestamp`]).
    /// This stops a log from
    /// stamping new entries up to `max_age_ms` in the past to slow the
    /// owner's detection of a hidden key by up to `max_age_ms` more (SPEC
    /// §27.7). Set it to at least the log's replica lag: a client served a
    /// head older than this and then the primary's newer entries is refused
    /// until it updates, which is a false alarm.
    pub max_head_lag_ms: u64,
    /// An auditor's signed answer is refused ([`Error::Stale`]) if the
    /// newest entry the auditor had checked is older than this (KEYTRANS
    /// `max_auditor_lag`, SPEC §27.13).
    pub max_auditor_lag_ms: u64,
    /// The log's reasonable monitoring window (KEYTRANS RMW, SPEC §27.7):
    /// distinguished entries are about this far apart, and owners should
    /// monitor about this often. Part of the log's configuration: every
    /// client of a log must use the log's value.
    pub rmw_ms: u64,
}

impl LogConfig {
    /// A config with one log key and the default time limits.
    pub fn new(log_key: LogPublicKey) -> Self {
        Self::with_keys(LogKeys::new(log_key))
    }

    /// A config with a key history (the shipped key, keys pinned by app
    /// updates, and stored transitions) and the default time limits.
    pub fn with_keys(keys: LogKeys) -> Self {
        Self {
            keys,
            max_age_ms: DEFAULT_MAX_AGE_MS,
            max_ahead_ms: DEFAULT_MAX_AHEAD_MS,
            max_head_lag_ms: DEFAULT_MAX_HEAD_LAG_MS,
            max_auditor_lag_ms: DEFAULT_MAX_AUDITOR_LAG_MS,
            rmw_ms: DEFAULT_RMW_MS,
        }
    }

    pub(crate) fn check_future(&self, ts: u64, now_ms: u64) -> Result<()> {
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
    /// `Some` if the version was found right of every distinguished entry:
    /// the owner may not have checked it yet, so the searcher must keep
    /// monitoring it with a [`crate::ContactMonitor`] until a
    /// distinguished entry covers it (SPEC §27.7.2).
    pub monitor: Option<ContactEntry>,
}

/// A version a searcher must keep monitoring: where the search found it,
/// and its commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactEntry {
    /// The search's terminal entry.
    pub entry: u64,
    /// The version found.
    pub version: u32,
    /// Its commitment there.
    pub commitment: Hash,
}

/// What an auditor's signed answer says about this client's log
/// ([`Verifier::check_auditor_coverage`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditorCoverage {
    /// The auditor's head is at least as large as this client's and
    /// consistent with it: the auditor saw this client's log.
    Covered,
    /// The auditor's head is consistent with this client's but smaller: it
    /// saw only an earlier part of the log, and says nothing about the
    /// entries after it. Not vouched for yet.
    NotYetCovered,
    /// This client has no head yet. The log's head inside the answer was
    /// checked; nothing was compared.
    NoLocalHead,
}

/// A client's view of one log: the newest tree head it has verified.
///
/// Persist it with [`Verifier::head`] and restore it with
/// [`Verifier::resume`], so the append-only check survives restarts.
#[derive(Clone, Debug)]
pub struct Verifier {
    config: LogConfig,
    head: Option<TreeHead>,
    /// This client's clock when it last accepted a head (even one of the
    /// same size as before): every entry added after that moment, less the
    /// replica lag, is stamped no earlier. `None` after [`Verifier::resume`]
    /// or [`Verifier::update_head`]: the backdating check
    /// ([`LogConfig::max_head_lag_ms`]) waits for the next accepted head.
    observed_ms: Option<u64>,
    empty: Vec<Hash>,
}

impl Verifier {
    /// A verifier that has seen no tree head yet. The first head it gets
    /// is taken on trust; gossip ([`Verifier::check_gossip`]) and
    /// auditors ([`crate::Auditor`]) are what catch a log that forks a new
    /// client off from the start.
    pub fn new(config: LogConfig) -> Self {
        Self { config, head: None, observed_ms: None, empty: empty_hashes() }
    }

    /// A verifier that continues from a head saved earlier.
    ///
    /// Apply the stored key transitions to `config` first.
    ///
    /// # Errors
    ///
    /// As [`LogKeys::verify_head`] if `head` is not signed by the log. A
    /// [`Error::RetiredLogKey`] after an app update pinned a new key means
    /// the pin replaced the key that signed `head`: drop the saved head
    /// and start with [`Verifier::new`]; fetching transitions cannot help.
    pub fn resume(config: LogConfig, head: TreeHead) -> Result<Self> {
        let mut v = Self::new(config);
        head.verify(&v.config.keys)?;
        v.head = Some(head);
        Ok(v)
    }

    /// [`Verifier::resume`], also restoring when this client accepted `head`
    /// ([`Verifier::observed_ms`]), so the backdating check
    /// ([`LogConfig::max_head_lag_ms`]) works from the first answer after a
    /// restart.
    ///
    /// # Errors
    ///
    /// As [`Verifier::resume`].
    pub fn resume_observed(config: LogConfig, head: TreeHead, observed_ms: u64) -> Result<Self> {
        let mut v = Self::resume(config, head)?;
        v.observed_ms = Some(observed_ms);
        Ok(v)
    }

    /// This client's clock when it last accepted a head: persist it
    /// with [`Verifier::head`] and restore both with
    /// [`Verifier::resume_observed`]. `None` before the first head, and
    /// after [`Verifier::resume`] or [`Verifier::update_head`]. The
    /// backdating check uses the lesser of this and the clock of the answer
    /// it checks, so a value recorded under a clock that was too fast does
    /// not outlive the fault.
    pub fn observed_ms(&self) -> Option<u64> {
        self.observed_ms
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

    /// Apply a log key transition (SPEC §27.12), after
    /// [`Error::UnknownLogKey`]: fetch the log's transitions from
    /// [`LogKeys::current`] and apply them in order. Persist them.
    ///
    /// A transition applied here is pending until
    /// [`Verifier::check_transition_logged`] returns `Ok` for it, once
    /// this client's head reaches its `start_size` (SPEC §27.12, client
    /// rule): an auditor does not see a transition the log never
    /// recorded unless a client shows it one.
    ///
    /// # Errors
    ///
    /// As [`LogKeys::apply`], or [`Error::RetiredKeyStillSigning`] if
    /// this verifier's head was signed by the retiring key at or after the
    /// transition's start (the head and the transition together are
    /// evidence: keep both). Nothing changes on error.
    pub fn add_transition(&mut self, t: &KeyTransition) -> Result<()> {
        add_transition(self.head.as_ref(), &mut self.config.keys, t)
    }

    /// Compare this client's head with one another client or auditor saw
    /// (gossip, SPEC §27.12), given the peer's key transitions
    /// ([`LogKeys::transitions`] of the peer), so heads signed by keys this
    /// client has not seen are compared too, and a log that forks its key
    /// history is caught. `consistency` is the RFC 9162 proof between the
    /// smaller and the larger head (empty if they are the same size).
    /// `Ok(true)`: consistent; `Ok(false)`: this client has no head yet.
    /// This client's own history does not change.
    ///
    /// # Errors
    ///
    /// As [`LogKeys::with_peer_transitions`] (a
    /// [`Error::ConflictingTransition`] is evidence that the log forked its
    /// key history: keep both transitions), then as [`compare_heads`]. A
    /// [`Error::RetiredKeyStillSigning`] is evidence too: one of the two
    /// heads is signed by a key the other side's transitions retired (the
    /// log rotated for only some clients).
    pub fn check_peer_gossip(
        &self,
        peer: &TreeHead,
        peer_transitions: &[KeyTransition],
        consistency: &[Hash],
    ) -> Result<bool> {
        let keys = self.config.keys.with_peer_transitions(peer_transitions)?;
        match &self.head {
            None => peer.verify(&keys).map(|()| false),
            Some(mine) => compare_heads(&keys, mine, peer, consistency).map(|()| true),
        }
    }

    /// [`Verifier::check_peer_gossip`] for a decoded [`GossipHead`].
    ///
    /// # Errors
    ///
    /// As [`Verifier::check_peer_gossip`].
    pub fn check_gossip(&self, peer: &GossipHead, consistency: &[Hash]) -> Result<bool> {
        self.check_peer_gossip(peer.head(), peer.transitions(), consistency)
    }

    /// This client's head as a [`GossipHead`], to send to peers and
    /// auditors. `None` before the first head.
    pub fn gossip(&self) -> Option<GossipHead> {
        self.head.as_ref().map(|h| GossipHead::new(h.clone(), &self.config.keys))
    }

    /// Check that `u` is signed and extends the current head.
    pub(crate) fn check_update(&self, u: &HeadUpdate) -> Result<()> {
        u.head.verify(&self.config.keys)?;
        match &self.head {
            None => Ok(()),
            Some(old) if u.head.tree_size < old.tree_size => Err(Error::Rollback),
            Some(old) if u.head.tree_size == old.tree_size && u.head.root != old.root => Err(Error::Fork),
            Some(old) => {
                if verify_consistency(old.tree_size, u.head.tree_size, &old.root, &u.head.root, &u.consistency) {
                    Ok(())
                } else {
                    Err(Error::Inconsistent)
                }
            }
        }
    }

    /// Verify the log's answer to a search for `label` (greatest-version
    /// search, SPEC §27.7.2) and return the label's current key (`None` if
    /// it has none). On success the verifier moves to the answer's tree
    /// head; on any error it is unchanged and the error means the log
    /// misbehaved (or the client's clock is badly wrong, for
    /// [`Error::Stale`] and [`Error::BadTimestamp`]). When the result has
    /// [`SearchResult::monitor`], add it to a [`crate::ContactMonitor`].
    ///
    /// # Errors
    ///
    /// Any [`Error`] except [`Error::UnexpectedValue`].
    pub fn search(&mut self, label: &[u8], resp: &SearchResponse, now_ms: u64) -> Result<Option<SearchResult>> {
        check_label(label)?;
        let (mut o, head) = self.open(&resp.update, &resp.proof, label)?;
        let n = head.tree_size;
        let target = resp.value.as_ref().map(|v| v.version);
        let outcome = greatest_version_search(&mut o, n, self.config.rmw_ms, target)?;
        o.finish()?;
        o.check_seen_consistent()?;
        self.check_fresh(&mut o, n, now_ms)?;
        let result = match &resp.value {
            None => None,
            Some(v) => {
                let c = o.commitment_at(n - 1, v.version).ok_or(Error::BadPrefixProof)?;
                if c != v.commitment(label) {
                    return Err(Error::BadPrefixProof);
                }
                let monitor =
                    outcome.needs_monitoring().map(|entry| ContactEntry { entry, version: v.version, commitment: c });
                Some(SearchResult { version: v.version, identity: v.identity.clone(), monitor })
            }
        };
        self.accept_head(head.clone(), now_ms);
        Ok(result)
    }

    /// Check `update` against this client's head, the proof's entries and
    /// ladders against the new head, and request the entries a view update
    /// needs. The caller runs its algorithm next, then
    /// [`ClientOracle::finish`].
    pub(crate) fn open<'a>(
        &self,
        update: &'a HeadUpdate,
        proof: &'a CombinedProof,
        label: &[u8],
    ) -> Result<(ClientOracle<'a>, &'a TreeHead)> {
        self.check_update(update)?;
        let head = &update.head;
        if head.tree_size == 0 {
            return Err(Error::BadRange);
        }
        let mut o = ClientOracle::new(proof, head, label, &self.empty)?;
        update_view(&mut o, self.known_size(), head.tree_size)?;
        Ok((o, head))
    }

    /// The newest entry is neither in the future nor older than
    /// `max_age_ms`.
    pub(crate) fn check_fresh(&self, o: &mut ClientOracle<'_>, n: u64, now_ms: u64) -> Result<()> {
        let ts = o.timestamp(n - 1)?;
        self.config.check_future(ts, now_ms)?;
        self.check_not_backdated(ts, n, now_ms)?;
        if now_ms.saturating_sub(ts) > self.config.max_age_ms { Err(Error::Stale) } else { Ok(()) }
    }

    /// The newest entry of a head of `new_size` is not stamped earlier than
    /// this client's last observation allows
    /// ([`LogConfig::max_head_lag_ms`]). Applies only when the head grew:
    /// every entry from the old size on was added after the head this
    /// client saw, so an honest log stamps the newest at or after that
    /// moment (the last answer this client accepted), less the replica lag
    /// and clock skew the slack covers.
    ///
    /// The stored observation is capped at `now_ms`, this client's clock
    /// for the answer being checked. An answer accepted while the clock was
    /// ahead (a bad RTC, a changed date) would otherwise leave an
    /// observation in the future, and every honest answer stamped with the
    /// true time would be refused until real time caught up. Capping never
    /// makes the check stricter than the current clock allows, and an
    /// observation in the future of the clock that is checking it cannot be
    /// a lower bound on anything the log did.
    pub(crate) fn check_not_backdated(&self, newest_ts: u64, new_size: u64, now_ms: u64) -> Result<()> {
        if let (Some(old), Some(seen)) = (&self.head, self.observed_ms)
            && new_size > old.tree_size
            && newest_ts.saturating_add(self.config.max_head_lag_ms) < seen.min(now_ms)
        {
            return Err(Error::BadTimestamp);
        }
        Ok(())
    }

    /// Move to `head`, noting this client's clock. Done for every accepted
    /// answer, also when the tree did not grow: at `now_ms` the log had
    /// this many entries (a replica may lag by [`LogConfig::max_head_lag_ms`]),
    /// so any entry it adds later is stamped no earlier than that.
    pub(crate) fn accept_head(&mut self, head: TreeHead, now_ms: u64) {
        self.observed_ms = Some(now_ms);
        self.head = Some(head);
    }

    /// Check that a log key transition this client applied is recorded in
    /// the log (issue #38, SPEC §27.12): `entry` is entry
    /// `start_size - 1`, records [`KeyTransition::log_hash`], and is
    /// included under this client's head. Ask the log for the proof at
    /// this client's [`Verifier::known_size`]
    /// ([`crate::reference::ReferenceLog::transition_entry`]); a proof
    /// for another size does not verify.
    ///
    /// # Errors
    ///
    /// [`Error::Unproven`] if this client's head does not reach
    /// `start_size` yet (update the head and retry);
    /// [`Error::BadInclusion`] for a bad inclusion proof;
    /// [`Error::UnloggedTransition`] if the entry is not that entry or does
    /// not record this transition.
    pub fn check_transition_logged(&self, t: &KeyTransition, entry: &ProvenEntry) -> Result<()> {
        let head = self.head.as_ref().ok_or(Error::Unproven)?;
        if head.tree_size < t.start_size || t.start_size == 0 {
            return Err(Error::Unproven);
        }
        if entry.index != t.start_size - 1 || entry.entry.transition != Some(t.log_hash()) {
            return Err(Error::UnloggedTransition);
        }
        if !verify_inclusion(entry.index, head.tree_size, &entry.entry.leaf_hash(), &entry.inclusion, &head.root) {
            return Err(Error::BadInclusion);
        }
        Ok(())
    }

    /// Compare this client's head with one another client or auditor saw
    /// (gossip). `consistency` is the RFC 9162 proof between the smaller
    /// and the larger of the two (empty if they are the same size), from
    /// the log or from an auditor, which holds every leaf.
    ///
    /// `Ok(true)`: the heads are consistent. `Ok(false)`: this client has
    /// no head yet, so nothing was compared.
    ///
    /// # Errors
    ///
    /// As [`compare_heads`].
    ///
    /// A peer head signed by a key this client does not know gives
    /// [`Error::UnknownLogKey`]: ask the peer, not the log, for its
    /// transitions and use [`Verifier::check_peer_gossip`].
    #[deprecated(
        note = "blind to a log that forks its key history; gossip a GossipHead and use check_gossip or check_peer_gossip"
    )]
    pub fn check_peer_head(&self, peer: &TreeHead, consistency: &[Hash]) -> Result<bool> {
        match &self.head {
            None => peer.verify(&self.config.keys).map(|()| false),
            Some(mine) => compare_heads(&self.config.keys, mine, peer, consistency).map(|()| true),
        }
    }

    /// Check an auditor's signed answer ([`AuditorTreeHead`]) against this
    /// client's head (SPEC §27.13). `auditor` is an auditor key the app
    /// trusts. `consistency` is the RFC 9162 proof between this client's
    /// head and the auditor's (empty when the auditor vouched for this
    /// client's own head, as [`crate::Auditor::vouch_signed`] does).
    /// `Ok(true)`: the auditor saw this client's log, that is, its head is
    /// at least as large as this client's and consistent with it.
    /// `Ok(false)`: nothing was vouched for: this client has no head yet
    /// (the log's head inside was checked, nothing was compared), or the
    /// auditor's head is *smaller* than this client's. Use
    /// [`Verifier::check_auditor_coverage`] to tell the two apart.
    ///
    /// An auditor head smaller than this client's says nothing about the
    /// entries after it: a log that forked this client off long ago shares
    /// its early history with every other branch, so a consistency proof
    /// from an old shared head to the client's forked head is genuine.
    /// `checked_through_ms` does not help: it is the auditor's clock when
    /// it signed, not the timestamp of the head it signed
    /// ([`crate::Auditor::vouch_signed`] puts its newest checked timestamp
    /// on any head it vouches for, however old), so `max_auditor_lag_ms`
    /// bounds the auditor's currency, not the head's.
    ///
    /// # Errors
    ///
    /// In this order:
    /// * [`Error::BadSignature`] if `auditor` did not sign it.
    /// * [`Error::BadTimestamp`] if `checked_through_ms` is further in
    ///   the future than [`LogConfig::max_ahead_ms`]; [`Error::Stale`] if
    ///   it is older than [`LogConfig::max_auditor_lag_ms`]: the auditor
    ///   is too far behind to vouch for anything recent.
    /// * As [`compare_heads`]: a [`Error::Fork`] is evidence that does
    ///   not depend on the auditor (both heads are signed by the log).
    ///   An [`Error::UnknownLogKey`] means the auditor's head is signed by
    ///   a log key this client has not seen: fetch the transitions.
    pub fn check_auditor_head(
        &self,
        ath: &AuditorTreeHead,
        auditor: &AuditorPublicKey,
        consistency: &[Hash],
        now_ms: u64,
    ) -> Result<bool> {
        self.check_auditor_coverage(ath, auditor, consistency, now_ms).map(|c| c == AuditorCoverage::Covered)
    }

    /// [`Verifier::check_auditor_head`] with the outcome named: whether the
    /// auditor's head [covers](AuditorCoverage::Covered) this client's, is
    /// [older](AuditorCoverage::NotYetCovered) than it, or this client has
    /// [no head](AuditorCoverage::NoLocalHead) to compare. Same checks and
    /// errors. A client that wants to be sure the auditor saw its log asks
    /// again, later, with a newer auditor answer when it gets
    /// [`AuditorCoverage::NotYetCovered`].
    ///
    /// # Errors
    ///
    /// As [`Verifier::check_auditor_head`].
    pub fn check_auditor_coverage(
        &self,
        ath: &AuditorTreeHead,
        auditor: &AuditorPublicKey,
        consistency: &[Hash],
        now_ms: u64,
    ) -> Result<AuditorCoverage> {
        ath.verify(auditor)?;
        self.config.check_future(ath.checked_through_ms, now_ms)?;
        if now_ms.saturating_sub(ath.checked_through_ms) > self.config.max_auditor_lag_ms {
            return Err(Error::Stale);
        }
        match &self.head {
            None => ath.head.verify(&self.config.keys).map(|()| AuditorCoverage::NoLocalHead),
            Some(mine) => {
                // Evidence of a fork is evidence whichever head is larger.
                compare_heads(&self.config.keys, mine, &ath.head, consistency)?;
                Ok(if ath.head.tree_size >= mine.tree_size {
                    AuditorCoverage::Covered
                } else {
                    AuditorCoverage::NotYetCovered
                })
            }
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
        if self.head.as_ref().is_none_or(|h| h.tree_size != update.head.tree_size) {
            // No clock here: the backdating check restarts with the next head.
            self.observed_ms = None;
        }
        self.head = Some(update.head.clone());
        Ok(())
    }
}

/// Apply `t` to `keys` unless the head held (signed by the retiring key at
/// or after the new start) no longer verifies with it. Nothing changes on
/// error.
pub(crate) fn add_transition(head: Option<&TreeHead>, keys: &mut LogKeys, t: &KeyTransition) -> Result<()> {
    let mut next = keys.clone();
    next.apply(t)?;
    if let Some(h) = head {
        h.verify(&next)?;
    }
    *keys = next;
    Ok(())
}

/// Check that two signed heads of the same log can both be honest. The
/// heads may be signed by different keys of the log's history `keys`.
///
/// # Errors
///
/// * [`Error::BadSignature`], [`Error::UnknownLogKey`] or
///   [`Error::RetiredLogKey`] if either head is not signed by the right
///   log key (see [`LogKeys::verify_head`]).
/// * [`Error::Fork`] if they have the same size and different roots: the
///   two heads together prove the log equivocated. Keep both.
/// * [`Error::Unproven`] if they have different sizes and `consistency`
///   is not a valid proof between them. That proves nothing by itself
///   (the proof may just be missing or corrupted); get one from the log
///   or an auditor. A log that cannot produce one has forked.
pub fn compare_heads(keys: &LogKeys, a: &TreeHead, b: &TreeHead, consistency: &[Hash]) -> Result<()> {
    a.verify(keys)?;
    b.verify(keys)?;
    let (small, large) = if a.tree_size <= b.tree_size { (a, b) } else { (b, a) };
    if small.tree_size == large.tree_size {
        return if small.root == large.root { Ok(()) } else { Err(Error::Fork) };
    }
    if verify_consistency(small.tree_size, large.tree_size, &small.root, &large.root, consistency) {
        Ok(())
    } else {
        Err(Error::Unproven)
    }
}
