//! The proof a log sends with each answer: the log entries and ladders a
//! client's algorithms ask for (SPEC §27.6), and the client's side of
//! answering those algorithms from it.
//!
//! KEYTRANS sends a `CombinedTreeProof` whose items are matched to entries
//! by replaying the algorithm. This prototype labels each item with its
//! entry index instead and gives each entry its own inclusion proof: a
//! larger answer, but one that is easy to check and to read. Every item
//! must be used, and every timestamp the client sees must be in order.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::algo::Oracle;
use crate::codec::{Reader, put_hashes, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::ladder::{Kind, LadderStep, MAX_STEPS, check_monitor, check_search};
use crate::log_tree::verify_inclusion;
use crate::types::{LogEntry, TreeHead, search_key};

/// Most entries or ladders in one proof.
pub const MAX_PROOF_ITEMS: usize = 1 << 12;

/// A log entry with its inclusion proof under the answer's tree head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenEntry {
    /// The entry's index.
    pub index: u64,
    /// The entry.
    pub entry: LogEntry,
    /// RFC 9162 inclusion proof.
    pub inclusion: Vec<Hash>,
}

impl ProvenEntry {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u64(out, self.index);
        self.entry.write(out);
        put_hashes(out, &self.inclusion);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { index: r.u64()?, entry: LogEntry::read(r)?, inclusion: r.hashes()? })
    }
}

/// A ladder from one log entry's prefix tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ladder {
    /// The entry's index.
    pub index: u64,
    /// 0: search ladder, 1: monitoring ladder, 2: explicit lookups,
    /// 3: search ladder of the owner's walk.
    pub kind: u8,
    /// The lookups, in order.
    pub steps: Vec<LadderStep>,
}

/// The entries and ladders behind one answer (SPEC §27.6).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CombinedProof {
    /// Log entries, each with its inclusion proof.
    pub entries: Vec<ProvenEntry>,
    /// Ladders from those entries' prefix trees.
    pub ladders: Vec<Ladder>,
}

impl CombinedProof {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u32(out, self.entries.len() as u32);
        for e in &self.entries {
            e.write(out);
        }
        put_u32(out, self.ladders.len() as u32);
        for l in &self.ladders {
            put_u64(out, l.index);
            out.push(l.kind);
            out.push(l.steps.len() as u8);
            for s in &l.steps {
                s.write(out);
            }
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let n = r.u32()? as usize;
        if n > MAX_PROOF_ITEMS {
            return Err(Error::Decode);
        }
        let entries = (0..n).map(|_| ProvenEntry::read(r)).collect::<Result<Vec<_>>>()?;
        let m = r.u32()? as usize;
        if m > MAX_PROOF_ITEMS {
            return Err(Error::Decode);
        }
        let mut ladders = Vec::new();
        for _ in 0..m {
            let index = r.u64()?;
            let kind = r.u8()?;
            Kind::from_u8(kind)?;
            let k = usize::from(r.u8()?);
            if k > MAX_STEPS {
                return Err(Error::Decode);
            }
            let steps = (0..k).map(|_| LadderStep::read(r)).collect::<Result<Vec<_>>>()?;
            ladders.push(Ladder { index, kind, steps });
        }
        Ok(Self { entries, ladders })
    }
}

/// A commitment seen in a ladder: entry, version, commitment.
pub(crate) type Seen = (u64, u32, Hash);

/// Answers algorithms from a [`CombinedProof`]. Every entry's inclusion
/// proof is checked up front; a ladder's prefix proofs are checked the
/// first time an algorithm uses that ladder, before anything in it is
/// believed (an unused ladder fails the whole answer in
/// [`ClientOracle::finish`] without being hashed).
pub(crate) struct ClientOracle<'a> {
    n: u64,
    entries: BTreeMap<u64, LogEntry>,
    ladders: BTreeMap<(u64, Kind), &'a [LadderStep]>,
    /// The label the ladders are for, and the empty-subtree hashes, kept to
    /// check a ladder's prefix proofs when it is first used.
    label: Vec<u8>,
    empty: Vec<Hash>,
    used_entries: BTreeSet<u64>,
    /// Ladders used, with the target they were used for (`None` for
    /// explicit lookups and searches for "no version").
    used_ladders: BTreeMap<(u64, Kind), Option<u32>>,
    /// Commitments seen in used ladders.
    pub(crate) seen: Vec<Seen>,
}

impl<'a> ClientOracle<'a> {
    /// Check `proof` against `head` for `label`: the entries' inclusion
    /// proofs and the shape of the ladders. A ladder's prefix proofs are
    /// checked when it is used, so the work done before the first failure
    /// is bounded by what the client's algorithms ask for, not by the size
    /// of the answer (security audit, G-07: 4,096 ladders of 66 steps cost
    /// about 69 million hashes to refuse when all were checked up front).
    ///
    /// # Errors
    ///
    /// [`Error::BadInclusion`], [`Error::BadPrefixProof`] for a ladder with
    /// more steps than any algorithm asks for, or [`Error::BadRange`] for
    /// duplicate or out-of-range items.
    pub(crate) fn new(proof: &'a CombinedProof, head: &TreeHead, label: &[u8], empty: &[Hash]) -> Result<Self> {
        let n = head.tree_size;
        let mut entries = BTreeMap::new();
        for e in &proof.entries {
            if !verify_inclusion(e.index, n, &e.entry.leaf_hash(), &e.inclusion, &head.root) {
                return Err(Error::BadInclusion);
            }
            if entries.insert(e.index, e.entry).is_some() {
                return Err(Error::BadRange);
            }
        }
        let mut ladders = BTreeMap::new();
        for l in &proof.ladders {
            let kind = Kind::from_u8(l.kind)?;
            if !entries.contains_key(&l.index) {
                return Err(Error::BadRange);
            }
            if l.steps.len() > MAX_STEPS {
                return Err(Error::BadPrefixProof);
            }
            if ladders.insert((l.index, kind), l.steps.as_slice()).is_some() {
                return Err(Error::BadRange);
            }
        }
        Ok(Self {
            n,
            entries,
            ladders,
            label: label.to_vec(),
            empty: empty.to_vec(),
            used_entries: BTreeSet::new(),
            used_ladders: BTreeMap::new(),
            seen: Vec::new(),
        })
    }

    /// Check every prefix proof of a ladder against the entry's prefix root.
    fn verify_steps(&self, idx: u64, steps: &[LadderStep]) -> Result<()> {
        let entry = self.entries.get(&idx).ok_or(Error::BadRange)?;
        for s in steps {
            let key = search_key(&self.label, s.version);
            if s.proof.root(&key, s.commitment.as_ref(), &self.empty)? != entry.prefix_root {
                return Err(Error::BadPrefixProof);
            }
        }
        Ok(())
    }

    fn ladder(&mut self, idx: u64, kind: Kind, target: Option<u32>) -> Result<&'a [LadderStep]> {
        let steps = *self.ladders.get(&(idx, kind)).ok_or(Error::BadRange)?;
        match self.used_ladders.get(&(idx, kind)) {
            Some(t) if *t != target => return Err(Error::BadRange),
            Some(_) => return Ok(steps),
            None => {}
        }
        // First use: nothing in the ladder is believed before its proofs check.
        self.verify_steps(idx, steps)?;
        self.used_ladders.insert((idx, kind), target);
        self.used_entries.insert(idx);
        for s in steps {
            if let Some(c) = s.commitment {
                self.seen.push((idx, s.version, c));
            }
        }
        Ok(steps)
    }

    /// The entry at `idx`, if the proof has it (marks it used).
    pub(crate) fn entry(&mut self, idx: u64) -> Result<LogEntry> {
        let e = *self.entries.get(&idx).ok_or(Error::BadRange)?;
        self.used_entries.insert(idx);
        Ok(e)
    }

    /// The first present version above the target in the search (or
    /// walk) ladder used at `idx`, after it returned `Greater`.
    pub(crate) fn greater_version(&self, idx: u64, walk: bool) -> Option<u32> {
        let kind = if walk { Kind::Walk } else { Kind::Search };
        // Only a ladder that was used has been checked.
        if !self.used_ladders.contains_key(&(idx, kind)) {
            return None;
        }
        let steps = self.ladders.get(&(idx, kind))?;
        let t = self.used_ladders.get(&(idx, kind)).copied().flatten();
        steps.iter().find(|s| s.commitment.is_some() && t.is_none_or(|t| s.version > t)).map(|s| s.version)
    }

    /// The commitment a used ladder showed for `version` at `idx`.
    pub(crate) fn commitment_at(&self, idx: u64, version: u32) -> Option<Hash> {
        self.seen.iter().find(|(i, v, _)| *i == idx && *v == version).map(|(_, _, c)| *c)
    }

    /// After the algorithms: every item was used, and the timestamps of
    /// all entries are in index order.
    ///
    /// # Errors
    ///
    /// [`Error::BadRange`] for unused items; [`Error::BadTimestamp`].
    pub(crate) fn finish(&self) -> Result<()> {
        if self.used_entries.len() != self.entries.len() || self.used_ladders.len() != self.ladders.len() {
            return Err(Error::BadRange);
        }
        self.check_order()
    }

    /// Timestamps never go backwards across the entries in the proof.
    pub(crate) fn check_order(&self) -> Result<()> {
        let mut last = 0;
        for e in self.entries.values() {
            if e.timestamp_ms < last {
                return Err(Error::BadTimestamp);
            }
            last = e.timestamp_ms;
        }
        Ok(())
    }

    /// Commitments for the same version agree in every ladder.
    pub(crate) fn check_seen_consistent(&self) -> Result<()> {
        let mut by_version: BTreeMap<u32, Hash> = BTreeMap::new();
        for (_, v, c) in &self.seen {
            if *by_version.entry(*v).or_insert(*c) != *c {
                return Err(Error::InconsistentLabel);
            }
        }
        Ok(())
    }
}

impl Oracle for ClientOracle<'_> {
    fn timestamp(&mut self, idx: u64) -> Result<u64> {
        if idx >= self.n {
            return Err(Error::BadRange);
        }
        Ok(self.entry(idx)?.timestamp_ms)
    }

    fn search(&mut self, idx: u64, target: Option<u32>) -> Result<Ordering> {
        let steps = self.ladder(idx, Kind::Search, target)?;
        check_search(steps, target)
    }

    fn monitor(&mut self, idx: u64, target: u32) -> Result<bool> {
        let steps = self.ladder(idx, Kind::Monitor, Some(target))?;
        check_monitor(steps, target)
    }

    fn versions(&mut self, idx: u64, versions: &[u32]) -> Result<bool> {
        let steps = self.ladder(idx, Kind::Versions, None)?;
        if steps.len() != versions.len() || steps.iter().zip(versions).any(|(s, v)| s.version != *v) {
            return Err(Error::BadPrefixProof);
        }
        Ok(steps.iter().all(|s| s.commitment.is_some()))
    }

    fn walk(&mut self, idx: u64, target: Option<u32>) -> Result<Ordering> {
        let steps = self.ladder(idx, Kind::Walk, target)?;
        check_search(steps, target)
    }

    fn more(&mut self, idx: u64) -> bool {
        self.ladders.contains_key(&(idx, Kind::Walk))
    }
}
