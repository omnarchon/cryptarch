//! Contact monitoring (SPEC §27.7.2, KEYTRANS "Contact Algorithm"): a
//! searcher that found a version right of every distinguished entry keeps
//! checking it until a distinguished entry, which the label's owner
//! checks, covers it. Otherwise a log could show a fake key to one
//! searcher and take it out again before the owner looks.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::algo::{Oracle, contact_monitor};
use crate::codec::{Reader, put_bytes16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::types::{ContactRequest, ContactResponse, check_label};
use crate::verifier::{ContactEntry, Verifier};

/// Version byte of [`ContactMonitor::to_bytes`].
const CONTACT_STORAGE_VERSION: u8 = 1;
/// Most versions one contact monitor tracks.
const MAX_TRACKED: usize = 1 << 12;

/// A searcher's monitoring of one contact's label, after searches whose
/// [`crate::SearchResult::monitor`] was set. Ask the log regularly (about
/// once per reasonable monitoring window) until [`ContactMonitor::is_done`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactMonitor {
    label: Vec<u8>,
    map: BTreeMap<u64, u32>,
    commitments: BTreeMap<u32, Hash>,
}

impl ContactMonitor {
    /// A contact monitor for `label` with nothing to monitor yet.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`].
    pub fn new(label: &[u8]) -> Result<Self> {
        check_label(label)?;
        Ok(Self { label: label.to_vec(), map: BTreeMap::new(), commitments: BTreeMap::new() })
    }

    /// The label.
    pub fn label(&self) -> &[u8] {
        &self.label
    }

    /// Add a version a search returned.
    ///
    /// # Errors
    ///
    /// [`Error::InconsistentLabel`] if an earlier search showed another
    /// commitment for the same version (keep both answers);
    /// [`Error::BadRange`] past 4096 tracked versions.
    pub fn add(&mut self, found: &ContactEntry) -> Result<()> {
        if self.commitments.get(&found.version).is_some_and(|c| *c != found.commitment) {
            return Err(Error::InconsistentLabel);
        }
        if self.map.values().any(|v| *v == found.version) {
            return Ok(());
        }
        if self.map.len() >= MAX_TRACKED {
            return Err(Error::BadRange);
        }
        self.commitments.insert(found.version, found.commitment);
        let v = self.map.entry(found.entry).or_insert(found.version);
        *v = (*v).max(found.version);
        Ok(())
    }

    /// Whether nothing is left to monitor.
    pub fn is_done(&self) -> bool {
        self.map.is_empty()
    }

    /// What to send the log ([`crate::reference::ReferenceLog::contact_monitor`]).
    pub fn request(&self) -> ContactRequest {
        ContactRequest { label: self.label.clone(), entries: self.map.iter().map(|(e, v)| (*e, *v)).collect() }
    }

    /// Check the log's answer to [`ContactMonitor::request`]. Returns
    /// whether monitoring is done. On error nothing changes.
    ///
    /// # Errors
    ///
    /// [`Error::InconsistentLabel`] if a monitored version is gone or its
    /// commitment changed: the log showed the searcher a version it later
    /// hid. Keep the answers and warn the user. [`Error::Stale`] if the
    /// newest entry is older than `max_age_ms`, as for a search. Otherwise
    /// as [`Verifier::search`].
    pub fn verify(&mut self, verifier: &mut Verifier, resp: &ContactResponse, now_ms: u64) -> Result<bool> {
        let rmw = verifier.config().rmw_ms;
        let (mut o, head) = verifier.open(&resp.update, &resp.proof, &self.label)?;
        let n = head.tree_size;
        let map = contact_monitor(&mut o, n, rmw, &self.map)?;
        o.finish()?;
        o.check_seen_consistent()?;
        let mut commitments = self.commitments.clone();
        for (_, v, c) in &o.seen {
            if *commitments.entry(*v).or_insert(*c) != *c {
                return Err(Error::InconsistentLabel);
            }
        }
        let newest = o.timestamp(n - 1)?;
        verifier.config().check_future(newest, now_ms)?;
        // As for a search: a log must not freeze the searcher on an old
        // head (review of PR #41, M1).
        if now_ms.saturating_sub(newest) > verifier.config().max_age_ms {
            return Err(Error::Stale);
        }
        commitments.retain(|v, _| map.values().any(|m| v <= m));
        self.map = map;
        self.commitments = commitments;
        verifier.set_head(head.clone());
        Ok(self.is_done())
    }

    /// Encode for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![CONTACT_STORAGE_VERSION];
        put_bytes16(&mut out, &self.label);
        put_u32(&mut out, self.map.len() as u32);
        for (e, v) in &self.map {
            put_u64(&mut out, *e);
            put_u32(&mut out, *v);
        }
        put_u32(&mut out, self.commitments.len() as u32);
        for (v, c) in &self.commitments {
            put_u32(&mut out, *v);
            out.extend_from_slice(c);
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
        if r.u8()? != CONTACT_STORAGE_VERSION {
            return Err(Error::Decode);
        }
        let label = r.bytes16()?.to_vec();
        check_label(&label).map_err(|_| Error::Decode)?;
        let n = r.u32()? as usize;
        if n > MAX_TRACKED {
            return Err(Error::Decode);
        }
        let mut map = BTreeMap::new();
        for _ in 0..n {
            let e = r.u64()?;
            let v = r.u32()?;
            if map.keys().next_back().is_some_and(|last| e <= *last) {
                return Err(Error::Decode);
            }
            map.insert(e, v);
        }
        let m = r.u32()? as usize;
        if m > MAX_TRACKED * 66 {
            return Err(Error::Decode);
        }
        let mut commitments = BTreeMap::new();
        for _ in 0..m {
            let v = r.u32()?;
            let c = r.hash()?;
            if commitments.keys().next_back().is_some_and(|last| v <= *last) {
                return Err(Error::Decode);
            }
            commitments.insert(v, c);
        }
        r.finish()?;
        Ok(Self { label, map, commitments })
    }
}
