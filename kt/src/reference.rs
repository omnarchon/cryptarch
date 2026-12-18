//! A small in-memory log server (feature `reference-log`), for tests,
//! demos and as a model for a real one. It keeps every epoch's prefix
//! tree in memory and recomputes trees from scratch, so it suits
//! thousands of users, not millions. Running a production log is the
//! app's or server's job (roadmap Phase 4).
//!
//! It builds each answer's proof by running the client's own algorithms
//! (`algo`) against its true state and recording what they ask for, so
//! the proof holds exactly what a client needs.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use pqratchet::IdentityKey;
use rand_core::CryptoRng;

use crate::algo::{
    Oracle, OwnerWalk, contact_monitor, distinguished, greatest_version_search, owner_update, update_view,
};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::ladder::{Kind, LadderStep, monitor_versions, search_steps};
use crate::log_key::{KeyTransition, LogKeys, LogPublicKey, LogSigningKey};
use crate::log_tree::{build, root};
use crate::prefix_tree::{build as pt, empty_hashes};
use crate::proof::{CombinedProof, Ladder, ProvenEntry};
use crate::types::{
    AuditResponse, ContactRequest, ContactResponse, HeadUpdate, LabelValue, LogEntry, MonitorRequest, MonitorResponse,
    SearchResponse, TreeHead, VersionUpdate, check_label, commitment, search_key,
};
use crate::verifier::DEFAULT_RMW_MS;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Value {
    identity: IdentityKey,
    opening: [u8; 32],
    commitment: Hash,
}

/// One label-version pair's prefix-tree state: search key -> value.
type State = BTreeMap<Hash, Value>;

/// An in-memory key-transparency log.
pub struct ReferenceLog {
    key: LogSigningKey,
    /// Every key the log has used, and the transitions between them.
    keys: LogKeys,
    /// A transition made since the last seal, recorded in the next entry.
    pending: Option<KeyTransition>,
    /// Transitions recorded in entries: entry index -> transition.
    logged: BTreeMap<u64, KeyTransition>,
    /// Current (unsealed) state.
    current: State,
    /// Greatest version of each label in `current`.
    greatest: BTreeMap<Vec<u8>, u32>,
    /// State as of each sealed entry.
    epochs: Vec<State>,
    entries: Vec<LogEntry>,
    leaves: Vec<Hash>,
    heads: Vec<TreeHead>,
    empty: Vec<Hash>,
    rmw_ms: u64,
}

impl fmt::Debug for ReferenceLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReferenceLog").field("entries", &self.entries.len()).finish_non_exhaustive()
    }
}

impl ReferenceLog {
    /// A new, empty log signing with `key`, with the default reasonable
    /// monitoring window ([`crate::DEFAULT_RMW_MS`]).
    pub fn new(key: LogSigningKey) -> Self {
        Self {
            keys: LogKeys::new(key.public().clone()),
            key,
            pending: None,
            logged: BTreeMap::new(),
            current: BTreeMap::new(),
            greatest: BTreeMap::new(),
            epochs: Vec::new(),
            entries: Vec::new(),
            leaves: Vec::new(),
            heads: Vec::new(),
            empty: empty_hashes(),
            rmw_ms: DEFAULT_RMW_MS,
        }
    }

    /// Set the reasonable monitoring window. Clients must use the same
    /// value ([`crate::LogConfig::rmw_ms`]).
    pub fn set_rmw_ms(&mut self, rmw_ms: u64) {
        self.rmw_ms = rmw_ms;
    }

    /// The log's current public key. Clients ship with the first one, for
    /// [`crate::LogConfig::new`].
    pub fn public_key(&self) -> &LogPublicKey {
        self.key.public()
    }

    /// The log's whole key history.
    pub fn keys(&self) -> &LogKeys {
        &self.keys
    }

    /// Move to signing key `next` from the next sealed entry on, and
    /// return the transition (also kept for [`ReferenceLog::transitions`]
    /// and recorded in that entry).
    ///
    /// # Errors
    ///
    /// [`Error::BadTransition`] if `next` was used by this log before, if
    /// no entry has been sealed yet (the first head must be signed by the
    /// shipped key), or if the log already rotated since its last seal.
    pub fn rotate_key<R: CryptoRng + ?Sized>(&mut self, next: LogSigningKey, rng: &mut R) -> Result<KeyTransition> {
        let t = self.key.transition_to(&next, self.size() + 1, rng)?;
        self.keys.apply(&t)?;
        self.key = next;
        self.pending = Some(t.clone());
        Ok(t)
    }

    /// Answer "how did the log move on from key `from`?": every transition
    /// after it, oldest first. Empty if `from` is the current key.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownLogKey`] if `from` was never this log's key.
    pub fn transitions(&self, from: &crate::LogKeyId) -> Result<Vec<KeyTransition>> {
        if !self.keys.knows(from) {
            return Err(Error::UnknownLogKey);
        }
        Ok(self.keys.transitions().skip_while(|t| t.from != *from).cloned().collect())
    }

    /// The entry recording transition `t`, with its inclusion proof under
    /// the head of `tree_size` entries: the client's
    /// [`crate::Verifier::known_size`], for
    /// [`crate::Verifier::check_transition_logged`].
    ///
    /// # Errors
    ///
    /// [`Error::UnloggedTransition`] if no sealed entry records it;
    /// [`Error::Unproven`] if `tree_size` does not reach the entry or is
    /// past the log's size.
    pub fn transition_entry(&self, t: &KeyTransition, tree_size: u64) -> Result<ProvenEntry> {
        let idx = t.start_size.checked_sub(1).ok_or(Error::UnloggedTransition)?;
        match self.logged.get(&idx) {
            Some(x) if x == t => {}
            _ => return Err(Error::UnloggedTransition),
        }
        let size = usize::try_from(tree_size).map_err(|_| Error::Unproven)?;
        if tree_size <= idx || size > self.leaves.len() {
            return Err(Error::Unproven);
        }
        let i = idx as usize;
        Ok(ProvenEntry { index: idx, entry: self.entries[i], inclusion: build::inclusion(i, &self.leaves[..size]) })
    }

    /// An exact copy of this log, including its signing key. Tests use it
    /// to play a log that shows different clients different histories.
    #[cfg(feature = "test-util")]
    pub fn fork(&self) -> Self {
        let key = LogSigningKey::from_secret_bytes(&self.key.to_secret_bytes())
            .unwrap_or_else(|_| unreachable!("a key's own encoding always parses"));
        Self {
            key,
            keys: self.keys.clone(),
            pending: self.pending.clone(),
            logged: self.logged.clone(),
            current: self.current.clone(),
            greatest: self.greatest.clone(),
            epochs: self.epochs.clone(),
            entries: self.entries.clone(),
            leaves: self.leaves.clone(),
            heads: self.heads.clone(),
            empty: self.empty.clone(),
            rmw_ms: self.rmw_ms,
        }
    }

    /// Add the next version of `label` (version 0, or one more than
    /// before) with key `identity`. Takes effect at the next
    /// [`ReferenceLog::seal`]. A real log must authenticate the owner
    /// first; this one does not.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] for an empty or over-long label;
    /// [`Error::BadRange`] past version `u32::MAX`.
    pub fn publish<R: CryptoRng + ?Sized>(&mut self, label: &[u8], identity: &IdentityKey, rng: &mut R) -> Result<u32> {
        check_label(label)?;
        let version = match self.greatest.get(label) {
            None => 0,
            Some(v) => v.checked_add(1).ok_or(Error::BadRange)?,
        };
        self.insert(label, version, identity, rng);
        Ok(version)
    }

    fn insert<R: CryptoRng + ?Sized>(&mut self, label: &[u8], version: u32, identity: &IdentityKey, rng: &mut R) {
        let mut opening = [0u8; 32];
        rng.fill_bytes(&mut opening);
        let c = commitment(&opening, label, version, identity);
        self.current.insert(search_key(label, version), Value { identity: identity.clone(), opening, commitment: c });
        let g = self.greatest.entry(label.to_vec()).or_insert(version);
        *g = (*g).max(version);
    }

    /// Set version `version` of `label` to `identity`, replacing any
    /// value it had. Only for building misbehaving logs in tests (feature
    /// `test-util`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] for an empty or over-long label.
    #[cfg(feature = "test-util")]
    pub fn set<R: CryptoRng + ?Sized>(
        &mut self,
        label: &[u8],
        version: u32,
        identity: &IdentityKey,
        rng: &mut R,
    ) -> Result<()> {
        check_label(label)?;
        self.insert(label, version, identity, rng);
        Ok(())
    }

    /// Remove version `version` of `label`. Only for building misbehaving
    /// logs in tests (feature `test-util`).
    #[cfg(feature = "test-util")]
    pub fn remove_version(&mut self, label: &[u8], version: u32) {
        self.current.remove(&search_key(label, version));
        let left = (0..=version).rev().find(|v| self.current.contains_key(&search_key(label, *v)));
        match left {
            Some(v) if self.greatest.get(label).is_some_and(|g| *g == version) => {
                self.greatest.insert(label.to_vec(), v);
            }
            None if self.greatest.get(label).is_some_and(|g| *g == version) => {
                self.greatest.remove(label);
            }
            _ => {}
        }
    }

    /// Remove every version of `label`. Only for building misbehaving
    /// logs in tests (feature `test-util`).
    #[cfg(feature = "test-util")]
    pub fn remove(&mut self, label: &[u8]) {
        if let Some(g) = self.greatest.remove(label) {
            for v in 0..=g {
                self.current.remove(&search_key(label, v));
            }
        }
    }

    /// Close an epoch: append one log entry with the current prefix root
    /// (and the key transition made since the last seal, if any) and sign
    /// the new head. A log must seal at least once per client
    /// `max_age_ms` (default 24 hours) even with no changes, or searches
    /// fail with `Stale` and owners' monitors report `Stale`.
    ///
    /// # Errors
    ///
    /// Signing errors from `pqratchet` (none in practice).
    pub fn seal<R: CryptoRng + ?Sized>(&mut self, timestamp_ms: u64, rng: &mut R) -> Result<TreeHead> {
        let leaves: Vec<(Hash, Hash)> = self.current.iter().map(|(k, v)| (*k, v.commitment)).collect();
        let transition = self.pending.take();
        let entry = LogEntry {
            timestamp_ms,
            prefix_root: pt::root(&leaves, &self.empty),
            transition: transition.as_ref().map(KeyTransition::log_hash),
        };
        if let Some(t) = transition {
            self.logged.insert(self.entries.len() as u64, t);
        }
        self.entries.push(entry);
        self.leaves.push(entry.leaf_hash());
        self.epochs.push(self.current.clone());
        let tree_size = self.entries.len() as u64;
        let r = root(&self.leaves);
        let head = self.key.sign_head(tree_size, &r, rng)?;
        self.heads.push(head.clone());
        Ok(head)
    }

    /// Number of sealed entries.
    pub fn size(&self) -> u64 {
        self.entries.len() as u64
    }

    /// The newest signed head.
    pub fn head(&self) -> Option<&TreeHead> {
        self.heads.last()
    }

    /// The head signed when the log had `size` entries.
    pub fn head_at(&self, size: u64) -> Option<&TreeHead> {
        self.heads.get(usize::try_from(size).ok()?.checked_sub(1)?)
    }

    /// RFC 9162 consistency proof between two sizes.
    pub fn consistency(&self, old_size: u64, new_size: u64) -> Vec<Hash> {
        let (o, n) = (old_size as usize, (new_size as usize).min(self.leaves.len()));
        build::consistency(o, &self.leaves[..n])
    }

    fn update(&self, known_size: u64) -> Result<HeadUpdate> {
        let head = self.head().ok_or(Error::BadRange)?.clone();
        // A replica behind the client still answers with its own head (the
        // client then reports a rollback).
        let consistency =
            if known_size < head.tree_size { self.consistency(known_size, head.tree_size) } else { Vec::new() };
        Ok(HeadUpdate { consistency, head })
    }

    fn proven(&self, idx: usize) -> ProvenEntry {
        ProvenEntry { index: idx as u64, entry: self.entries[idx], inclusion: build::inclusion(idx, &self.leaves) }
    }

    /// Versions of `label` present in the last entry, from `from` up, as
    /// long as they are consecutive.
    fn versions_from(&self, label: &[u8], from: u32) -> Vec<u32> {
        let Some(state) = self.epochs.last() else { return Vec::new() };
        let mut out = Vec::new();
        let mut v = from;
        while state.contains_key(&search_key(label, v)) {
            out.push(v);
            match v.checked_add(1) {
                Some(n) => v = n,
                None => break,
            }
        }
        out
    }

    fn value_at(&self, epoch: usize, label: &[u8], version: u32) -> Option<&Value> {
        self.epochs.get(epoch)?.get(&search_key(label, version))
    }

    /// The first entry holding `version` of `label` with its current value.
    fn created_at(&self, label: &[u8], version: u32) -> Option<u64> {
        let key = search_key(label, version);
        let last = self.epochs.last()?.get(&key)?;
        let mut idx = self.epochs.len() - 1;
        while idx > 0 && self.epochs[idx - 1].get(&key) == Some(last) {
            idx -= 1;
        }
        Some(idx as u64)
    }

    /// Answer a search for `label` from a client whose newest head has
    /// `known_size` entries (greatest-version search, SPEC §27.7.2).
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] before the first [`ReferenceLog::seal`].
    pub fn search(&self, label: &[u8], known_size: u64) -> Result<SearchResponse> {
        check_label(label)?;
        let update = self.update(known_size)?;
        let n = update.head.tree_size;
        let last = (n - 1) as usize;
        let greatest = self.versions_from(label, 0).last().copied();
        let mut o = ServerOracle::new(self, label, 0);
        let _ =
            update_view(&mut o, known_size, n).and_then(|()| greatest_version_search(&mut o, n, self.rmw_ms, greatest));
        let value = greatest.and_then(|v| {
            self.value_at(last, label, v).map(|x| LabelValue {
                version: v,
                identity: x.identity.clone(),
                opening: x.opening,
            })
        });
        Ok(SearchResponse { update, proof: o.finish(), value })
    }

    /// Answer an owner's [`MonitorRequest`] from a client whose newest head
    /// has `known_size` entries, checking at most `max` distinguished
    /// entries in the owner's walk.
    ///
    /// A log may bound its answer, but must check at least one
    /// distinguished entry while one is left: the client refuses an answer
    /// that checks none (`BadRange`, SPEC §27.7.3). So `max` must be at
    /// least 1 for an answer that verifies; tests use 0 to build a stalled
    /// answer.
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] before the first seal.
    pub fn monitor(&self, req: &MonitorRequest, known_size: u64, max: usize) -> Result<MonitorResponse> {
        check_label(&req.label)?;
        let update = self.update(known_size)?;
        let n = update.head.tree_size;
        let label = req.label.as_slice();
        let rmw = self.rmw_ms;
        let mut positions = req.positions.clone();
        let mut updates = Vec::new();
        for v in self.versions_from(label, positions.len() as u32) {
            let Some(entry) = self.created_at(label, v) else { break };
            let Some(x) = self.value_at((n - 1) as usize, label, v) else { break };
            updates.push(VersionUpdate {
                entry,
                value: LabelValue { version: v, identity: x.identity.clone(), opening: x.opening },
            });
        }
        let mut o = ServerOracle::new(self, label, max);
        let mut yes = |_: &mut ServerOracle<'_>, _: u64, _: Ordering| -> Result<bool> { Ok(true) };
        let mut run = |o: &mut ServerOracle<'_>, positions: &mut Vec<u64>| -> Result<()> {
            update_view(o, known_size, n)?;
            if req.init {
                let s = req.start.ok_or(Error::BadRange)?;
                distinguished(o, s, n, rmw)?;
                o.search(s, expected_at(positions, s))?;
            }
            let map: BTreeMap<u64, u32> = req.contact.iter().copied().collect();
            contact_monitor(o, n, rmw, &map)?;
            let mut i = 0;
            while i < updates.len() {
                let p = updates[i].entry;
                let mut j = i;
                while j < updates.len() && updates[j].entry == p {
                    j += 1;
                }
                let prev = positions.last().map(|lp| ((positions.len() - 1) as u32, *lp));
                let vs: Vec<u32> = updates[i..j].iter().map(|u| u.value.version).collect();
                owner_update(o, n, rmw, prev, p, &vs, &mut yes)?;
                positions.extend(core::iter::repeat_n(p, j - i));
                i = j;
            }
            let ps = positions.clone();
            let expected = move |x: u64| expected_at(&ps, x);
            OwnerWalk::new(o, n, rmw, req.start).run(&expected, &mut yes)
        };
        // A failed check stops the client at the same point, so stop here.
        let _ = run(&mut o, &mut positions);
        Ok(MonitorResponse { update, updates, proof: o.finish() })
    }

    /// Answer a searcher's [`ContactRequest`].
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] before the first seal.
    pub fn contact_monitor(&self, req: &ContactRequest, known_size: u64) -> Result<ContactResponse> {
        check_label(&req.label)?;
        let update = self.update(known_size)?;
        let n = update.head.tree_size;
        let map: BTreeMap<u64, u32> = req.entries.iter().copied().collect();
        let mut o = ServerOracle::new(self, &req.label, 0);
        let _ = update_view(&mut o, known_size, n).and_then(|()| contact_monitor(&mut o, n, self.rmw_ms, &map));
        Ok(ContactResponse { update, proof: o.finish() })
    }

    /// Answer an auditor: up to `max` entries from `start` (and at most
    /// [`crate::MAX_ENTRIES`]), with the head signed when the last of them
    /// was added, and the key transitions they record.
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] if `start` is not before the end, or `max` is 0.
    pub fn audit(&self, start: u64, max: usize) -> Result<AuditResponse> {
        let s = usize::try_from(start).map_err(|_| Error::BadRange)?;
        let max = max.min(crate::MAX_ENTRIES as usize);
        if s >= self.entries.len() || max == 0 {
            return Err(Error::BadRange);
        }
        let end = self.entries.len().min(s + max);
        let head = self.heads[end - 1].clone();
        let transitions = self.logged.range(start..end as u64).map(|(_, t)| t.clone()).collect();
        Ok(AuditResponse { head, start, entries: self.entries[s..end].to_vec(), transitions })
    }
}

fn expected_at(positions: &[u64], x: u64) -> Option<u32> {
    positions.partition_point(|p| *p <= x).checked_sub(1).map(|v| v as u32)
}

/// Answers the algorithms from the log's true state and records the
/// proof they need.
struct ServerOracle<'a> {
    log: &'a ReferenceLog,
    label: &'a [u8],
    entries: BTreeSet<u64>,
    ladders: Vec<Ladder>,
    done: BTreeMap<(u64, Kind), Option<u32>>,
    budget: usize,
    walked: usize,
}

impl<'a> ServerOracle<'a> {
    fn new(log: &'a ReferenceLog, label: &'a [u8], budget: usize) -> Self {
        Self { log, label, entries: BTreeSet::new(), ladders: Vec::new(), done: BTreeMap::new(), budget, walked: 0 }
    }

    fn present(&self, idx: u64, v: u32) -> bool {
        self.log.value_at(idx as usize, self.label, v).is_some()
    }

    fn steps(&self, idx: u64, versions: &[u32]) -> Vec<LadderStep> {
        let state = &self.log.epochs[idx as usize];
        let leaves: Vec<(Hash, Hash)> = state.iter().map(|(k, v)| (*k, v.commitment)).collect();
        versions
            .iter()
            .map(|&v| {
                let key = search_key(self.label, v);
                LadderStep {
                    version: v,
                    commitment: state.get(&key).map(|x| x.commitment),
                    proof: pt::proof(&key, &leaves, &self.log.empty),
                }
            })
            .collect()
    }

    fn record(&mut self, idx: u64, kind: Kind, target: Option<u32>, versions: &[u32]) -> Result<()> {
        if idx >= self.log.size() {
            return Err(Error::BadRange);
        }
        match self.done.get(&(idx, kind)) {
            Some(t) if *t == target => return Ok(()),
            Some(_) => return Err(Error::BadRange),
            None => {}
        }
        self.done.insert((idx, kind), target);
        self.entries.insert(idx);
        let steps = self.steps(idx, versions);
        self.ladders.push(Ladder { index: idx, kind: kind as u8, steps });
        Ok(())
    }

    fn finish(self) -> CombinedProof {
        CombinedProof {
            entries: self.entries.iter().map(|&i| self.log.proven(i as usize)).collect(),
            ladders: self.ladders,
        }
    }
}

impl Oracle for ServerOracle<'_> {
    fn timestamp(&mut self, idx: u64) -> Result<u64> {
        let e = self.log.entries.get(idx as usize).ok_or(Error::BadRange)?;
        self.entries.insert(idx);
        Ok(e.timestamp_ms)
    }

    fn search(&mut self, idx: u64, target: Option<u32>) -> Result<Ordering> {
        let (versions, ord) = search_steps(target, |v| self.present(idx, v));
        self.record(idx, Kind::Search, target, &versions)?;
        Ok(ord)
    }

    fn walk(&mut self, idx: u64, target: Option<u32>) -> Result<Ordering> {
        let (versions, ord) = search_steps(target, |v| self.present(idx, v));
        self.walked += 1;
        self.record(idx, Kind::Walk, target, &versions)?;
        Ok(ord)
    }

    fn monitor(&mut self, idx: u64, target: u32) -> Result<bool> {
        let versions = monitor_versions(target);
        let all = versions.iter().all(|v| self.present(idx, *v));
        self.record(idx, Kind::Monitor, Some(target), &versions)?;
        Ok(all)
    }

    fn versions(&mut self, idx: u64, versions: &[u32]) -> Result<bool> {
        let all = versions.iter().all(|v| self.present(idx, *v));
        self.record(idx, Kind::Versions, None, versions)?;
        Ok(all)
    }

    fn more(&mut self, _idx: u64) -> bool {
        self.walked < self.budget
    }
}
