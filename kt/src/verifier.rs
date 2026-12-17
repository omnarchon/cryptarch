//! The client side: following a log's tree heads, looking up a contact's
//! key, monitoring one's own label, and auditing (SPEC §27.7).

use alloc::vec::Vec;

use pqratchet::IdentityKey;

use crate::codec::{Reader, put_bytes16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::log_key::{GossipHead, KeyTransition, LogKeys, LogPublicKey};
use crate::log_tree::{root, verify_consistency, verify_inclusion};
use crate::prefix_tree::empty_hashes;
use crate::types::{
    AuditResponse, HeadUpdate, LogEntry, MonitorResponse, SearchResponse, TreeHead, check_label, read_identity,
};

/// Default for [`LogConfig::max_age_ms`]: one day.
pub const DEFAULT_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// Default for [`LogConfig::max_ahead_ms`]: ten minutes.
pub const DEFAULT_MAX_AHEAD_MS: u64 = 10 * 60 * 1000;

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
}

impl LogConfig {
    /// A config with one log key and the default time limits.
    pub fn new(log_key: LogPublicKey) -> Self {
        Self::with_keys(LogKeys::new(log_key))
    }

    /// A config with a key history (the shipped key, keys pinned by app
    /// updates, and stored transitions) and the default time limits.
    pub fn with_keys(keys: LogKeys) -> Self {
        Self { keys, max_age_ms: DEFAULT_MAX_AGE_MS, max_ahead_ms: DEFAULT_MAX_AHEAD_MS }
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
    /// is taken on trust; gossip ([`Verifier::check_gossip`]) and
    /// auditors ([`Auditor`]) are what catch a log that forks a new
    /// client off from the start.
    pub fn new(config: LogConfig) -> Self {
        Self { config, head: None, empty: empty_hashes() }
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
    fn check_update(&self, u: &HeadUpdate) -> Result<()> {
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
        check_label(label)?;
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

/// Apply `t` to `keys` unless the head held (signed by the retiring key at
/// or after the new start) no longer verifies with it. Nothing changes on
/// error.
fn add_transition(head: Option<&TreeHead>, keys: &mut LogKeys, t: &KeyTransition) -> Result<()> {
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

/// What [`Monitor::verify`] found. Check `disputed` and `caught_up`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct MonitorProgress {
    /// Next entry to ask for.
    pub next_entry: u64,
    /// Whether every entry up to the current tree head has been checked.
    pub caught_up: bool,
    /// The label still holds a value from an acknowledged [`Incident`],
    /// not the owner's key. Keep warning the user until this clears (when
    /// the log shows the owner's key again).
    pub disputed: bool,
}

/// A key or version for the owner's label that the owner never announced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incident {
    /// Index of the log entry where it was found.
    pub entry: u64,
    /// That entry's timestamp.
    pub timestamp_ms: u64,
    /// What the label held there (`None`: the owner's key was removed).
    pub found: Option<(u32, IdentityKey)>,
}

/// Most keys announced with [`Monitor::expect`] and not yet seen in the log.
const MAX_ANNOUNCED: usize = 8;
/// 2: adds the `disputed` field (1 was never released).
const MONITOR_STORAGE_VERSION: u8 = 2;

/// The owner's check of their own label (SPEC §27.7.3).
///
/// A log that shows anyone a key for this label that the owner did not
/// publish must put it in some log entry, and the owner checks every
/// entry. So the owner finds out, as long as every client sees the same
/// log (which gossip and auditors check) **and** the owner keeps
/// monitoring: an app must warn when [`Monitor::checked_through_ms`] falls
/// more than [`LogConfig::max_age_ms`] behind, because a log can also
/// simply stop answering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Monitor {
    label: Vec<u8>,
    accepted: Option<(u32, IdentityKey)>,
    announced: Vec<IdentityKey>,
    next: u64,
    last_ts: u64,
    incident: Option<Incident>,
    /// After [`Monitor::acknowledge`]: the foreign value tolerated (with a
    /// `disputed` warning) until the owner's key is back.
    disputed: Option<Option<(u32, IdentityKey)>>,
}

impl Monitor {
    /// Start monitoring `label` from the log's first entry. Use this on the
    /// device that first registers the label.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] if the label is empty or over 255 bytes.
    pub fn new(label: &[u8]) -> Result<Self> {
        Self::start_at(label, 0, None)
    }

    /// Start monitoring at entry `next_entry`, taking `current` as the
    /// label's value there. For a new device or a reinstall: the app first
    /// shows the owner their key history (for example from one monitoring
    /// pass that only displays what it finds), the owner confirms it, and
    /// monitoring continues from there instead of raising alarms for the
    /// owner's own earlier keys.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`].
    pub fn start_at(label: &[u8], next_entry: u64, current: Option<(u32, IdentityKey)>) -> Result<Self> {
        check_label(label)?;
        Ok(Self {
            label: label.to_vec(),
            accepted: current,
            announced: Vec::new(),
            next: next_entry,
            last_ts: 0,
            incident: None,
            disputed: None,
        })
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

    /// Log time (the newest checked entry's timestamp) up to which every
    /// entry has been checked. Warn the user if this is more than
    /// [`LogConfig::max_age_ms`] old.
    pub fn checked_through_ms(&self) -> u64 {
        self.last_ts
    }

    /// The unacknowledged incident, if monitoring found one.
    pub fn incident(&self) -> Option<&Incident> {
        self.incident.as_ref()
    }

    /// Whether the label still holds an acknowledged foreign value.
    pub fn is_disputed(&self) -> bool {
        self.disputed.is_some()
    }

    /// Take back a key announced with [`Monitor::expect`] that will not be
    /// published after all (a cancelled registration). Returns whether it
    /// was waiting. If it does appear later, that is an incident.
    pub fn withdraw(&mut self, identity: &IdentityKey) -> bool {
        let before = self.announced.len();
        self.announced.retain(|k| k != identity);
        before != self.announced.len()
    }

    /// Say that the owner is about to publish `identity` (their first key,
    /// or a new one). Call before sending it to the log, and persist the
    /// monitor. Announcing again (a retry, possibly with another key) is
    /// fine: any announced key may appear, at any version above the current
    /// one. Once one appears, it and every key announced before it are
    /// used up. At most 8 keys wait at once; the oldest is dropped.
    pub fn expect(&mut self, identity: IdentityKey) {
        if !self.announced.contains(&identity) {
            if self.announced.len() == MAX_ANNOUNCED {
                self.announced.remove(0);
            }
            self.announced.push(identity);
        }
    }

    /// Check the log's monitoring answer and move forward.
    ///
    /// # Errors
    ///
    /// * [`Error::UnexpectedValue`]: an entry holds a key or version for
    ///   this label that the owner did not announce (or drops their key):
    ///   the log, or someone with access to it, swapped the key. Progress
    ///   up to that entry is kept, the details are in
    ///   [`Monitor::incident`], and every later call returns this error
    ///   until the app calls [`Monitor::acknowledge`]. Warn the user.
    /// * [`Error::Stale`]: every entry has been checked, but the newest one
    ///   is older than `max_age_ms`, so the log may be hiding newer ones.
    ///   Progress is kept. Warn if it persists.
    /// * [`Error::BadRange`]: the answer does not start at
    ///   [`Monitor::next_entry`], or returns no entries although the head
    ///   has more.
    /// * Any other error: a malformed or dishonest answer; neither the
    ///   monitor nor `verifier` changes.
    pub fn verify(&mut self, verifier: &mut Verifier, resp: &MonitorResponse, now_ms: u64) -> Result<MonitorProgress> {
        if self.incident.is_some() {
            return Err(Error::UnexpectedValue);
        }
        verifier.check_update(&resp.update)?;
        let head = &resp.update.head;
        if resp.start != self.next {
            return Err(Error::BadRange);
        }
        let end = resp.start.checked_add(resp.entries.len() as u64).ok_or(Error::BadRange)?;
        if end > head.tree_size || (resp.entries.is_empty() && resp.start < head.tree_size) {
            return Err(Error::BadRange);
        }
        let mut next = self.clone();
        for (i, e) in resp.entries.iter().enumerate() {
            let index = resp.start + i as u64;
            if !verify_inclusion(index, head.tree_size, &e.entry.leaf_hash(), &e.entry_proof, &head.root) {
                return Err(Error::BadInclusion);
            }
            if e.entry.timestamp_ms < next.last_ts {
                return Err(Error::BadTimestamp);
            }
            verifier.config.check_future(e.entry.timestamp_ms, now_ms)?;
            let found = e.lookup.verify(&self.label, &e.entry.prefix_root, &verifier.empty)?;
            if !next.accept(found) {
                next.incident = Some(Incident {
                    entry: index,
                    timestamp_ms: e.entry.timestamp_ms,
                    found: found.map(|(v, k)| (v, k.clone())),
                });
                *self = next;
                verifier.head = Some(head.clone());
                return Err(Error::UnexpectedValue);
            }
            next.last_ts = e.entry.timestamp_ms;
            next.next = index + 1;
        }
        *self = next;
        verifier.head = Some(head.clone());
        let caught_up = end == head.tree_size;
        if caught_up && now_ms.saturating_sub(self.last_ts) > verifier.config.max_age_ms {
            return Err(Error::Stale);
        }
        Ok(MonitorProgress { next_entry: end, caught_up, disputed: self.disputed.is_some() })
    }

    /// Whether the label may hold `found` in the next entry; updates the
    /// accepted value and the announced keys if so.
    fn accept(&mut self, found: Option<(u32, &IdentityKey)>) -> bool {
        let ok = match (found, &self.accepted) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some((v, k)), Some((av, ak))) if v == *av && k == ak => true,
            (Some((v, k)), acc) => {
                let newer = acc.as_ref().is_none_or(|(av, _)| v > *av);
                match self.announced.iter().position(|a| a == k) {
                    Some(pos) if newer => {
                        self.announced.drain(..=pos);
                        self.accepted = Some((v, k.clone()));
                        true
                    }
                    _ => false,
                }
            }
        };
        if ok {
            // The owner's value is back: the dispute is over.
            self.disputed = None;
            return true;
        }
        // Still the acknowledged foreign value: tolerated, but disputed.
        let same = |d: &Option<(u32, IdentityKey)>| match (d, found) {
            (None, None) => true,
            (Some((dv, dk)), Some((v, k))) => *dv == v && dk == k,
            _ => false,
        };
        self.disputed.as_ref().is_some_and(same)
    }

    /// Acknowledge the current incident, after the app has warned the user,
    /// and continue monitoring after it. The owner's own key stays the
    /// baseline: while the label keeps the foreign value found, monitoring
    /// goes on but reports [`MonitorProgress::disputed`], so the app keeps
    /// warning; any other foreign value is a new incident. The owner should
    /// announce ([`Monitor::expect`]) and republish their key; when the log
    /// shows it, the dispute clears. Returns the incident, for the app's
    /// records.
    ///
    /// If the owner recognises the key as their own (published from
    /// another device), call this and then [`Monitor::expect`] with that
    /// key: the next entry that holds it is accepted and the dispute
    /// clears. Apps should only offer that after the user confirms the key
    /// on the other device, for example by comparing its safety-number
    /// digits.
    pub fn acknowledge(&mut self) -> Option<Incident> {
        let incident = self.incident.take()?;
        self.next = incident.entry + 1;
        self.last_ts = incident.timestamp_ms;
        self.disputed = Some(incident.found.clone());
        Some(incident)
    }

    /// Encode for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        fn put_value(out: &mut Vec<u8>, v: &Option<(u32, IdentityKey)>) {
            match v {
                None => out.push(0),
                Some((v, k)) => {
                    out.push(1);
                    put_u32(out, *v);
                    put_bytes16(out, &k.to_bytes());
                }
            }
        }
        let mut out = alloc::vec![MONITOR_STORAGE_VERSION];
        put_bytes16(&mut out, &self.label);
        put_u64(&mut out, self.next);
        put_u64(&mut out, self.last_ts);
        put_value(&mut out, &self.accepted);
        out.push(self.announced.len() as u8);
        for k in &self.announced {
            put_bytes16(&mut out, &k.to_bytes());
        }
        match &self.incident {
            None => out.push(0),
            Some(i) => {
                out.push(1);
                put_u64(&mut out, i.entry);
                put_u64(&mut out, i.timestamp_ms);
                put_value(&mut out, &i.found);
            }
        }
        match &self.disputed {
            None => out.push(0),
            Some(d) => {
                out.push(1);
                put_value(&mut out, d);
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
        fn key(r: &mut Reader<'_>) -> Result<IdentityKey> {
            read_identity(r)
        }
        fn value(r: &mut Reader<'_>) -> Result<Option<(u32, IdentityKey)>> {
            match r.u8()? {
                0 => Ok(None),
                1 => {
                    let v = r.u32()?;
                    Ok(Some((v, key(r)?)))
                }
                _ => Err(Error::Decode),
            }
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != MONITOR_STORAGE_VERSION {
            return Err(Error::Decode);
        }
        let label = r.bytes16()?.to_vec();
        check_label(&label).map_err(|_| Error::Decode)?;
        let next = r.u64()?;
        let last_ts = r.u64()?;
        let accepted = value(&mut r)?;
        let n = usize::from(r.u8()?);
        if n > MAX_ANNOUNCED {
            return Err(Error::Decode);
        }
        let announced = (0..n).map(|_| key(&mut r)).collect::<Result<Vec<_>>>()?;
        let incident = match r.u8()? {
            0 => None,
            1 => Some(Incident { entry: r.u64()?, timestamp_ms: r.u64()?, found: value(&mut r)? }),
            _ => return Err(Error::Decode),
        };
        let disputed = match r.u8()? {
            0 => None,
            1 => Some(value(&mut r)?),
            _ => return Err(Error::Decode),
        };
        r.finish()?;
        Ok(Self { label, accepted, announced, next, last_ts, incident, disputed })
    }
}

/// An auditor (strictly, a witness): fetches every log entry, recomputes
/// the log root, and vouches for (or refutes) tree heads that clients
/// gossip to it (SPEC §27.7.4).
///
/// It checks that everyone sees the same log tree. It does not see prefix
/// trees, so it cannot check their contents; owners' monitors do that.
/// Its answers are unsigned, and [`Auditor::vouch`] costs O(n) hashing,
/// so it is a building block, not a public service as it stands.
#[derive(Clone, Debug)]
pub struct Auditor {
    config: LogConfig,
    leaves: Vec<Hash>,
    last_ts: u64,
    head: Option<TreeHead>,
}

impl Auditor {
    /// An auditor that has seen nothing yet.
    pub fn new(config: LogConfig) -> Self {
        Self { config, leaves: Vec::new(), last_ts: 0, head: None }
    }

    /// The log's key history as this auditor knows it.
    pub fn keys(&self) -> &LogKeys {
        &self.config.keys
    }

    /// Apply a log key transition, as [`Verifier::add_transition`]. An
    /// auditor replaying the log from the start needs every transition
    /// before it reaches the entries the new key signed.
    ///
    /// # Errors
    ///
    /// As [`Verifier::add_transition`].
    pub fn add_transition(&mut self, t: &KeyTransition) -> Result<()> {
        add_transition(self.head.as_ref(), &mut self.config.keys, t)
    }

    /// Entries checked so far; ask the log for entries from here.
    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The newest head the auditor has checked.
    pub fn head(&self) -> Option<&TreeHead> {
        self.head.as_ref()
    }

    /// Take the next batch of entries and the head the log signed when the
    /// last of them was added. Logs serve historical heads, so an auditor
    /// far behind catches up in batches of at most
    /// [`crate::MAX_ENTRIES`].
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] for a gap, an empty batch, or a batch that does
    /// not end at the head; [`Error::BadTimestamp`]; [`Error::Inconsistent`]
    /// if the entries do not hash to the signed root.
    pub fn update(&mut self, resp: &AuditResponse, now_ms: u64) -> Result<()> {
        resp.head.verify(&self.config.keys)?;
        let end = resp.start.checked_add(resp.entries.len() as u64).ok_or(Error::BadRange)?;
        if resp.start != self.size() || resp.entries.is_empty() || end != resp.head.tree_size {
            return Err(Error::BadRange);
        }
        let mut last_ts = self.last_ts;
        for e in &resp.entries {
            if e.timestamp_ms < last_ts {
                return Err(Error::BadTimestamp);
            }
            self.config.check_future(e.timestamp_ms, now_ms)?;
            last_ts = e.timestamp_ms;
        }
        let old_len = self.leaves.len();
        self.leaves.extend(resp.entries.iter().map(LogEntry::leaf_hash));
        if root(&self.leaves) != resp.head.root {
            self.leaves.truncate(old_len);
            return Err(Error::Inconsistent);
        }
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
    /// As [`LogKeys::verify_head`]; [`Error::Fork`] if the log signed a
    /// different root for that size: keep both heads as evidence.
    pub fn vouch(&self, head: &TreeHead) -> Result<bool> {
        self.vouch_with(&self.config.keys, head)
    }

    /// [`Auditor::vouch`] for a head that comes with the client's key
    /// transitions, as [`Verifier::check_peer_gossip`].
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

    fn vouch_with(&self, keys: &LogKeys, head: &TreeHead) -> Result<bool> {
        head.verify(keys)?;
        let Ok(size) = usize::try_from(head.tree_size) else { return Ok(false) };
        if size > self.leaves.len() {
            return Ok(false);
        }
        if root(&self.leaves[..size]) == head.root { Ok(true) } else { Err(Error::Fork) }
    }
}
