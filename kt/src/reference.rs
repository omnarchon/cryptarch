//! A small in-memory log server (feature `reference-log`), for tests,
//! demos and as a model for a real one. It keeps every epoch's prefix
//! tree in memory and recomputes trees from scratch, so it suits
//! thousands of users, not millions. Running a production log is the
//! app's or server's job (roadmap Phase 4).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use pqratchet::IdentityKey;
use rand_core::CryptoRng;

use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::log_key::{KeyTransition, LogKeys, LogPublicKey, LogSigningKey};
use crate::log_tree::{build, root};
use crate::prefix_tree::{build as pt, empty_hashes};
use crate::types::{
    AuditResponse, HeadUpdate, LogEntry, Lookup, MonitorResponse, MonitoredEntry, SearchResponse, TreeHead,
    check_label, commitment, search_key,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Value {
    version: u32,
    identity: IdentityKey,
    opening: [u8; 32],
    commitment: Hash,
}

/// An in-memory key-transparency log.
pub struct ReferenceLog {
    key: LogSigningKey,
    /// Every key the log has used, and the transitions between them.
    keys: LogKeys,
    /// Current (unsealed) state: search key -> value.
    current: BTreeMap<Hash, Value>,
    /// State as of each sealed entry.
    epochs: Vec<BTreeMap<Hash, Value>>,
    entries: Vec<LogEntry>,
    leaves: Vec<Hash>,
    heads: Vec<TreeHead>,
    empty: Vec<Hash>,
}

impl fmt::Debug for ReferenceLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReferenceLog").field("entries", &self.entries.len()).finish_non_exhaustive()
    }
}

impl ReferenceLog {
    /// A new, empty log signing with `key`.
    pub fn new(key: LogSigningKey) -> Self {
        Self {
            keys: LogKeys::new(key.public().clone()),
            key,
            current: BTreeMap::new(),
            epochs: Vec::new(),
            entries: Vec::new(),
            leaves: Vec::new(),
            heads: Vec::new(),
            empty: empty_hashes(),
        }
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
    /// return the transition (also kept for [`ReferenceLog::transitions`]).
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

    /// An exact copy of this log, including its signing key. Tests use it
    /// to play a log that shows different clients different histories.
    #[cfg(feature = "test-util")]
    pub fn fork(&self) -> Self {
        let key = LogSigningKey::from_secret_bytes(&self.key.to_secret_bytes())
            .unwrap_or_else(|_| unreachable!("a key's own encoding always parses"));
        Self {
            key,
            keys: self.keys.clone(),
            current: self.current.clone(),
            epochs: self.epochs.clone(),
            entries: self.entries.clone(),
            leaves: self.leaves.clone(),
            heads: self.heads.clone(),
            empty: self.empty.clone(),
        }
    }

    /// Set `label`'s key (version 0, or one more than before). Takes
    /// effect at the next [`ReferenceLog::seal`]. A real log must
    /// authenticate the owner first; this one does not.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] for an empty or over-long label.
    pub fn publish<R: CryptoRng + ?Sized>(&mut self, label: &[u8], identity: &IdentityKey, rng: &mut R) -> Result<u32> {
        check_label(label)?;
        let key = search_key(label);
        let version = self.current.get(&key).map_or(0, |v| v.version.saturating_add(1));
        self.insert(label, version, identity, rng);
        Ok(version)
    }

    fn insert<R: CryptoRng + ?Sized>(&mut self, label: &[u8], version: u32, identity: &IdentityKey, rng: &mut R) {
        let mut opening = [0u8; 32];
        rng.fill_bytes(&mut opening);
        let c = commitment(&opening, label, version, identity);
        self.current.insert(search_key(label), Value { version, identity: identity.clone(), opening, commitment: c });
    }

    /// Set `label` to exactly `(version, identity)`. Only for building
    /// misbehaving logs in tests (feature `test-util`).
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

    /// Remove `label`. Only for building misbehaving logs in tests
    /// (feature `test-util`).
    #[cfg(feature = "test-util")]
    pub fn remove(&mut self, label: &[u8]) {
        self.current.remove(&search_key(label));
    }

    /// Close an epoch: append one log entry with the current prefix root
    /// and sign the new head. A log must seal at least once per client
    /// `max_age_ms` (default 24 hours) even with no changes, or searches
    /// fail with `Stale` and owners' monitors report `Stale`.
    ///
    /// # Errors
    ///
    /// Signing errors from `pqratchet` (none in practice).
    pub fn seal<R: CryptoRng + ?Sized>(&mut self, timestamp_ms: u64, rng: &mut R) -> Result<TreeHead> {
        let leaves: Vec<(Hash, Hash)> = self.current.iter().map(|(k, v)| (*k, v.commitment)).collect();
        let entry = LogEntry { timestamp_ms, prefix_root: pt::root(&leaves, &self.empty) };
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
        Ok(HeadUpdate { consistency: self.consistency(known_size, head.tree_size), head })
    }

    fn lookup(&self, epoch: usize, label: &[u8]) -> Lookup {
        let state = &self.epochs[epoch];
        let key = search_key(label);
        let leaves: Vec<(Hash, Hash)> = state.iter().map(|(k, v)| (*k, v.commitment)).collect();
        let proof = pt::proof(&key, &leaves, &self.empty);
        match state.get(&key) {
            Some(v) => Lookup::Present { version: v.version, identity: v.identity.clone(), opening: v.opening, proof },
            None => Lookup::Absent { proof },
        }
    }

    /// Answer a search for `label` from a client whose newest head has
    /// `known_size` entries.
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] before the first [`ReferenceLog::seal`].
    pub fn search(&self, label: &[u8], known_size: u64) -> Result<SearchResponse> {
        let update = self.update(known_size)?;
        let last = self.entries.len() - 1;
        Ok(SearchResponse {
            update,
            entry: self.entries[last],
            entry_proof: build::inclusion(last, &self.leaves),
            lookup: self.lookup(last, label),
        })
    }

    /// Answer an owner's monitoring request: `label` in every entry from
    /// `start` (at most `max` of them).
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] before the first seal or if `start` is past the end.
    pub fn monitor(&self, label: &[u8], start: u64, known_size: u64, max: usize) -> Result<MonitorResponse> {
        let update = self.update(known_size)?;
        let start_i = usize::try_from(start).map_err(|_| Error::BadRange)?;
        if start_i > self.entries.len() {
            return Err(Error::BadRange);
        }
        let end = self.entries.len().min(start_i.saturating_add(max));
        let entries = (start_i..end)
            .map(|i| MonitoredEntry {
                entry: self.entries[i],
                entry_proof: build::inclusion(i, &self.leaves),
                lookup: self.lookup(i, label),
            })
            .collect();
        Ok(MonitorResponse { update, start, entries })
    }

    /// Answer an auditor: up to `max` entries from `start` (and at most
    /// [`crate::MAX_ENTRIES`]), with the head signed when the last of them
    /// was added.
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
        Ok(AuditResponse { head, start, entries: self.entries[s..end].to_vec() })
    }
}
