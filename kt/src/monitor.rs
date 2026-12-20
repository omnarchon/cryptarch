//! The owner's check of their own label (SPEC §27.7.3), following KEYTRANS
//! "Owner Algorithm": the log reports every new version of the label, the
//! owner checks how each was inserted, keeps monitoring the ones created
//! between distinguished entries, and checks every distinguished entry
//! once. The cost grows with the number of distinguished entries (about
//! one per reasonable monitoring window), not with the number of entries.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;

use pqratchet::IdentityKey;

use crate::algo::{Oracle, OwnerWalk, contact_monitor, distinguished, owner_update};
use crate::codec::{Reader, put_bytes16, put_u32, put_u64};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::ibst::path_to;
use crate::proof::ClientOracle;
use crate::types::{MonitorRequest, MonitorResponse, VersionUpdate, check_label, read_identity};
use crate::verifier::Verifier;

/// What [`Monitor::verify`] found. Check `disputed` and `caught_up`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct MonitorProgress {
    /// The rightmost distinguished entry checked so far.
    pub checked_through: Option<u64>,
    /// Whether every distinguished entry of the current tree head has been
    /// checked. If not, ask again.
    pub caught_up: bool,
    /// The label still holds a value from an acknowledged [`Incident`],
    /// not the owner's key. Keep warning the user until this clears (when
    /// the log shows a newer key of the owner's).
    pub disputed: bool,
}

/// Something in the log for the owner's label that the owner did not
/// publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incident {
    /// Index of the log entry where it was found.
    pub entry: u64,
    /// That entry's timestamp.
    pub timestamp_ms: u64,
    /// The unexpected version, or `None` when a version of the owner's is
    /// missing (removed or rolled back).
    pub version: Option<u32>,
    /// The key the log reported for that version, when it reported one.
    /// `None` when monitoring found a version the log did not report, or
    /// found an existing version's commitment changed.
    pub identity: Option<IdentityKey>,
}

/// Most keys announced with [`Monitor::expect`] and not yet seen in the log.
const MAX_ANNOUNCED: usize = 8;
/// 3: KEYTRANS-style monitoring (wire version 3). 2 was the per-entry
/// monitor of wire version 2.
const MONITOR_STORAGE_VERSION: u8 = 3;
/// Most versions of one label a monitor keeps.
const MAX_VERSIONS: usize = 1 << 16;

/// The owner's check of their own label (SPEC §27.7.3).
///
/// A log that shows anyone a version of this label that the owner did not
/// publish must either report it to the owner, keep it until a
/// distinguished entry that the owner checks, or remove it before then,
/// which the searcher who saw it catches with its
/// [`crate::ContactMonitor`]. So the owner finds out, as long as every
/// client sees the same log (which gossip and auditors check) **and** the
/// owner keeps monitoring: an app must warn when
/// [`Monitor::checked_through_ms`] falls more than
/// [`crate::LogConfig::max_age_ms`] behind, because a log can also simply
/// stop answering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Monitor {
    label: Vec<u8>,
    /// For each known version, from 0: the entry where it was created
    /// (the starting entry for versions accepted by `start_at`), and its
    /// commitment once seen.
    versions: Vec<(u64, Option<Hash>)>,
    accepted: Option<(u32, IdentityKey)>,
    announced: Vec<IdentityKey>,
    start: Option<u64>,
    init: bool,
    contact: BTreeMap<u64, u32>,
    last_ts: u64,
    incident: Option<Incident>,
    /// An acknowledged foreign version the log reported, accepted when it
    /// is reported again.
    ack: Option<(u32, IdentityKey)>,
    disputed: bool,
    /// `now_ms` of the first answer since the last caught-up one that
    /// left the owner not caught up.
    behind_since: Option<u64>,
}

impl Monitor {
    /// Monitor `label` from the start of the log: every version is
    /// checked as the log reports it. Use this on the device that first
    /// registers the label.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] if the label is empty or over 255 bytes.
    pub fn new(label: &[u8]) -> Result<Self> {
        check_label(label)?;
        Ok(Self {
            label: label.to_vec(),
            versions: Vec::new(),
            accepted: None,
            announced: Vec::new(),
            start: None,
            init: false,
            contact: BTreeMap::new(),
            last_ts: 0,
            incident: None,
            ack: None,
            disputed: false,
            behind_since: None,
        })
    }

    /// Monitor from the distinguished entry `entry`, taking `current` as
    /// the label's greatest version there. For a new device or a
    /// reinstall: the app first shows the owner their key history, the
    /// owner confirms it, and monitoring continues from there instead of
    /// raising alarms for the owner's own earlier keys. The first
    /// [`Monitor::verify`] checks that `entry` is distinguished
    /// ([`Error::BadRange`] if not) and holds exactly that version.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`].
    pub fn start_at(label: &[u8], entry: u64, current: Option<(u32, IdentityKey)>) -> Result<Self> {
        let mut m = Self::new(label)?;
        if let Some((v, _)) = &current {
            let count = usize::try_from(*v).ok().and_then(|v| v.checked_add(1)).ok_or(Error::InvalidLabel)?;
            if count > MAX_VERSIONS {
                return Err(Error::InvalidLabel);
            }
            m.versions = alloc::vec![(entry, None); count];
        }
        m.accepted = current;
        m.start = Some(entry);
        m.init = true;
        Ok(m)
    }

    /// The label.
    pub fn label(&self) -> &[u8] {
        &self.label
    }

    /// The owner's newest key the log holds, as far as checked.
    pub fn current(&self) -> Option<(u32, &IdentityKey)> {
        self.accepted.as_ref().map(|(v, k)| (*v, k))
    }

    /// The rightmost distinguished entry checked so far.
    pub fn checked_through(&self) -> Option<u64> {
        if self.init { None } else { self.start }
    }

    /// Log time (the timestamp of [`Monitor::checked_through`]) up to which
    /// the label has been checked. Warn the user if this is much more than
    /// [`crate::LogConfig::max_age_ms`] old.
    pub fn checked_through_ms(&self) -> u64 {
        self.last_ts
    }

    /// The unacknowledged incident, if monitoring found one.
    pub fn incident(&self) -> Option<&Incident> {
        self.incident.as_ref()
    }

    /// Whether the label still holds an acknowledged foreign value.
    pub fn is_disputed(&self) -> bool {
        self.disputed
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
    /// fine: any announced key may appear as the next version. Once one
    /// appears, it and every key announced before it are used up. At most
    /// 8 keys wait at once; the oldest is dropped.
    pub fn expect(&mut self, identity: IdentityKey) {
        if !self.announced.contains(&identity) {
            if self.announced.len() == MAX_ANNOUNCED {
                self.announced.remove(0);
            }
            self.announced.push(identity);
        }
    }

    /// What to send the log ([`crate::reference::ReferenceLog::monitor`]),
    /// with this client's [`Verifier::known_size`].
    pub fn request(&self) -> MonitorRequest {
        MonitorRequest {
            label: self.label.clone(),
            positions: self.versions.iter().map(|(p, _)| *p).collect(),
            start: self.start,
            init: self.init,
            contact: self.contact.iter().map(|(e, v)| (*e, *v)).collect(),
        }
    }

    /// Check the log's answer to [`Monitor::request`] and move forward.
    ///
    /// # Errors
    ///
    /// * [`Error::UnexpectedValue`]: the log reported a key the owner did
    ///   not announce, holds a version the owner does not know, lost one
    ///   of the owner's versions, or changed one: the log, or someone with
    ///   access to it, tampered with the label. The details are in
    ///   [`Monitor::incident`], and every later call returns this error
    ///   until the app calls [`Monitor::acknowledge`]. Warn the user.
    /// * [`Error::Stale`]: every distinguished entry has been checked, but
    ///   the newest entry is older than `max_age_ms`, so the log may be
    ///   hiding newer ones; or answers have left the owner not caught up
    ///   for more than `max_age_ms` (`now_ms` since the first such
    ///   answer), so the log may be holding the owner back. Progress is
    ///   kept: ask again, and warn if it persists.
    /// * [`Error::BadRange`]: the answer does not match the request (for
    ///   example updates out of order, or a starting entry that is not
    ///   distinguished), or a distinguished entry is left to check and the
    ///   answer checks none (a stalled walk).
    /// * Any other error: a malformed or dishonest answer; neither the
    ///   monitor nor `verifier` changes.
    pub fn verify(&mut self, verifier: &mut Verifier, resp: &MonitorResponse, now_ms: u64) -> Result<MonitorProgress> {
        if self.incident.is_some() {
            return Err(Error::UnexpectedValue);
        }
        let rmw = verifier.config().rmw_ms;
        let (mut o, head) = verifier.open(&resp.update, &resp.proof, &self.label)?;
        let n = head.tree_size;
        let mut next = self.clone();
        let mut found: Option<Incident> = None;

        // 1. A new start: its entry must be distinguished and hold exactly
        //    the version accepted there.
        if next.init {
            let s = next.start.ok_or(Error::BadRange)?;
            if !distinguished(&mut o, s, n, rmw)? {
                return Err(Error::BadRange);
            }
            let t = next.expected(s);
            let ord = o.search(s, t)?;
            next.judge(&mut o, s, ord, false, &mut found)?;
            next.init = false;
            next.last_ts = o.timestamp(s)?;
        }

        // 2. Versions created between distinguished entries (before this
        //    answer's new versions add to the map).
        if found.is_none() {
            match contact_monitor(&mut o, n, rmw, &next.contact) {
                Ok(map) => {
                    next.contact = map;
                    next.check_cache_all(&mut o, &mut found)?;
                }
                Err(Error::InconsistentLabel) => {
                    let ts = o.timestamp(n - 1)?;
                    found = Some(Incident { entry: n - 1, timestamp_ms: ts, version: None, identity: None });
                }
                Err(e) => return Err(e),
            }
        }

        // 3. New versions, grouped by the entry that created them.
        if found.is_none() {
            next.process_updates(&mut o, n, rmw, &resp.updates, &mut found)?;
        }

        // 4. Every distinguished entry right of the start, in order.
        let mut caught_up = false;
        if found.is_none() {
            let positions: Vec<u64> = next.versions.iter().map(|(p, _)| *p).collect();
            let expected = move |x: u64| expected_at(&positions, x);
            let mut cache = core::mem::take(&mut next.versions);
            let (incomplete, last) = {
                let mut check = |o: &mut ClientOracle<'_>, x: u64, ord: Ordering| -> Result<bool> {
                    if found.is_some() {
                        return Ok(false);
                    }
                    judge_with(&mut cache, o, x, ord, true, &mut found)?;
                    Ok(found.is_none())
                };
                let mut walk = OwnerWalk::new(&mut o, n, rmw, next.start);
                walk.run(&expected, &mut check)?;
                (walk.incomplete, walk.last)
            };
            next.versions = cache;
            caught_up = !incomplete;
            // A distinguished entry is left to check, but the answer checks
            // none: no progress. Refused, so a log cannot stall the owner
            // with answers that look fine (review of PR #41, M1).
            if incomplete && last.is_none() && found.is_none() {
                return Err(Error::BadRange);
            }
            if let Some(last) = last {
                next.start = Some(last);
                if found.is_none() {
                    next.last_ts = o.timestamp(last)?;
                }
            }
        }

        if let Some(i) = found {
            // The view itself verified: keep the head, record the incident.
            o.check_order()?;
            self.incident = Some(i);
            verifier.accept_head(head.clone(), now_ms);
            return Err(Error::UnexpectedValue);
        }
        o.finish()?;
        let newest = o.timestamp(n - 1)?;
        verifier.config().check_future(newest, now_ms)?;
        verifier.check_not_backdated(newest, n, now_ms)?;
        *self = next;
        verifier.accept_head(head.clone(), now_ms);
        let max_age = verifier.config().max_age_ms;
        if caught_up {
            // Cleared before the age check below, so a caught-up `Stale`
            // does not leave an old start behind for the next partial answer.
            self.behind_since = None;
            if now_ms.saturating_sub(newest) > max_age {
                return Err(Error::Stale);
            }
        } else {
            // Not caught up for longer than `max_age_ms` (by the client's
            // clock): a log that walks one entry per answer must not keep
            // the owner behind forever without an error (review of PR #41,
            // M1). An owner catching up asks again at once, so this does
            // not fire for an honest log. Progress is kept.
            let since = *self.behind_since.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) > max_age {
                return Err(Error::Stale);
            }
        }
        Ok(MonitorProgress { checked_through: self.checked_through(), caught_up, disputed: self.disputed })
    }

    fn expected(&self, x: u64) -> Option<u32> {
        let positions: Vec<u64> = self.versions.iter().map(|(p, _)| *p).collect();
        expected_at(&positions, x)
    }

    fn judge(
        &mut self,
        o: &mut ClientOracle<'_>,
        x: u64,
        ord: Ordering,
        walk: bool,
        found: &mut Option<Incident>,
    ) -> Result<()> {
        judge_with(&mut self.versions, o, x, ord, walk, found)
    }

    /// Every commitment seen so far matches the versions known.
    fn check_cache_all(&mut self, o: &mut ClientOracle<'_>, found: &mut Option<Incident>) -> Result<()> {
        let seen = o.seen.clone();
        for (idx, v, c) in seen {
            if let Some(slot) = self.versions.get_mut(v as usize) {
                match slot.1 {
                    None => slot.1 = Some(c),
                    Some(known) if known != c => {
                        let ts = o.timestamp(idx)?;
                        *found = Some(Incident { entry: idx, timestamp_ms: ts, version: Some(v), identity: None });
                        return Ok(());
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }

    fn process_updates(
        &mut self,
        o: &mut ClientOracle<'_>,
        n: u64,
        rmw: u64,
        updates: &[VersionUpdate],
        found: &mut Option<Incident>,
    ) -> Result<()> {
        let mut i = 0;
        while i < updates.len() {
            let p = updates[i].entry;
            let mut j = i;
            while j < updates.len() && updates[j].entry == p {
                j += 1;
            }
            let group = &updates[i..j];
            i = j;
            // Numbering and placement.
            let first = self.versions.len();
            if self.versions.len() + group.len() > MAX_VERSIONS {
                return Err(Error::BadRange);
            }
            for (k, u) in group.iter().enumerate() {
                if u.value.version as usize != first + k {
                    return Err(Error::BadRange);
                }
            }
            let last_pos = self.versions.last().map(|(pos, _)| *pos);
            if p >= n || last_pos.is_some_and(|lp| p <= lp) || self.start.is_some_and(|s| p <= s) {
                return Err(Error::BadRange);
            }
            let prev = last_pos.map(|lp| ((first - 1) as u32, lp));
            let new_versions: Vec<u32> = group.iter().map(|u| u.value.version).collect();
            let mut cache = core::mem::take(&mut self.versions);
            let mut check = |o: &mut ClientOracle<'_>, x: u64, ord: Ordering| -> Result<bool> {
                if x == p {
                    // The newest version must be the greatest at `p`; its
                    // commitment is checked against the report below. Fewer
                    // versions than reported: the report itself is wrong.
                    // More: a version the log hides from the owner.
                    return match ord {
                        Ordering::Equal => Ok(true),
                        Ordering::Less => Err(Error::BadRange),
                        Ordering::Greater => {
                            incident_for(o, x, ord, false, found)?;
                            Ok(false)
                        }
                    };
                }
                judge_with(&mut cache, o, x, ord, false, found)?;
                Ok(found.is_none())
            };
            let dist = owner_update(o, n, rmw, prev, p, &new_versions, &mut check)?;
            self.versions = cache;
            let Some(dist) = dist else { return Ok(()) };
            if found.is_some() {
                return Ok(());
            }
            // The reported values must match the commitments in the tree.
            for u in group {
                let c = o.commitment_at(p, u.value.version).ok_or(Error::BadPrefixProof)?;
                if c != u.value.commitment(&self.label) {
                    return Err(Error::BadPrefixProof);
                }
            }
            // Whose keys are they?
            for u in group {
                let v = &u.value;
                let own = self.announced.iter().position(|a| *a == v.identity);
                let acked = self.ack.as_ref().is_some_and(|(av, ak)| *av == v.version && *ak == v.identity);
                if let Some(pos) = own {
                    self.announced.drain(..=pos);
                    self.accepted = Some((v.version, v.identity.clone()));
                    self.disputed = false;
                } else if acked {
                    self.ack = None;
                    self.disputed = true;
                } else {
                    let ts = o.timestamp(p)?;
                    *found = Some(Incident {
                        entry: p,
                        timestamp_ms: ts,
                        version: Some(v.version),
                        identity: Some(v.identity.clone()),
                    });
                    return Ok(());
                }
                self.versions.push((p, Some(v.commitment(&self.label))));
            }
            if !dist {
                let newest = *new_versions.last().unwrap_or(&0);
                let ancestors = path_to(p, n);
                self.contact.retain(|e, v| !(ancestors.contains(e) && *e > p && *v <= newest));
                self.contact.insert(p, newest);
            }
        }
        Ok(())
    }

    /// Acknowledge the current incident, after the app has warned the user,
    /// and continue monitoring. If the log reported the foreign key, it is
    /// tolerated from now on, but monitoring reports
    /// [`MonitorProgress::disputed`] so the app keeps warning, until the
    /// owner announces ([`Monitor::expect`]) and republishes a key of their
    /// own. A version the log did not report, or a lost or changed version,
    /// cannot be tolerated: if the log still shows it, the next check finds
    /// it again. Returns the incident, for the app's records.
    pub fn acknowledge(&mut self) -> Option<Incident> {
        let i = self.incident.take()?;
        if let (Some(v), Some(k)) = (i.version, &i.identity) {
            self.ack = Some((v, k.clone()));
        }
        Some(i)
    }

    /// Encode for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![MONITOR_STORAGE_VERSION];
        put_bytes16(&mut out, &self.label);
        put_u32(&mut out, self.versions.len() as u32);
        for (p, c) in &self.versions {
            put_u64(&mut out, *p);
            put_opt_hash(&mut out, c.as_ref());
        }
        put_value(&mut out, self.accepted.as_ref());
        out.push(self.announced.len() as u8);
        for k in &self.announced {
            put_bytes16(&mut out, &k.to_bytes());
        }
        match self.start {
            None => out.push(0),
            Some(s) => {
                out.push(1);
                put_u64(&mut out, s);
            }
        }
        out.push(u8::from(self.init));
        put_u32(&mut out, self.contact.len() as u32);
        for (e, v) in &self.contact {
            put_u64(&mut out, *e);
            put_u32(&mut out, *v);
        }
        put_u64(&mut out, self.last_ts);
        match &self.incident {
            None => out.push(0),
            Some(i) => {
                out.push(1);
                put_u64(&mut out, i.entry);
                put_u64(&mut out, i.timestamp_ms);
                match i.version {
                    None => out.push(0),
                    Some(v) => {
                        out.push(1);
                        put_u32(&mut out, v);
                    }
                }
                match &i.identity {
                    None => out.push(0),
                    Some(k) => {
                        out.push(1);
                        put_bytes16(&mut out, &k.to_bytes());
                    }
                }
            }
        }
        put_value(&mut out, self.ack.as_ref());
        out.push(u8::from(self.disputed));
        match self.behind_since {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                put_u64(&mut out, t);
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
        if r.u8()? != MONITOR_STORAGE_VERSION {
            return Err(Error::Decode);
        }
        let label = r.bytes16()?.to_vec();
        check_label(&label).map_err(|_| Error::Decode)?;
        let nv = r.u32()? as usize;
        if nv > MAX_VERSIONS {
            return Err(Error::Decode);
        }
        let mut versions = Vec::new();
        for _ in 0..nv {
            let p = r.u64()?;
            if versions.last().is_some_and(|(lp, _)| p < *lp) {
                return Err(Error::Decode);
            }
            versions.push((p, read_opt_hash(&mut r)?));
        }
        let accepted = read_value(&mut r)?;
        let na = usize::from(r.u8()?);
        if na > MAX_ANNOUNCED {
            return Err(Error::Decode);
        }
        let announced = (0..na).map(|_| read_identity(&mut r)).collect::<Result<Vec<_>>>()?;
        let start = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(Error::Decode),
        };
        let init = read_bool(&mut r)?;
        let nc = r.u32()? as usize;
        if nc > MAX_VERSIONS {
            return Err(Error::Decode);
        }
        let mut contact = BTreeMap::new();
        for _ in 0..nc {
            let e = r.u64()?;
            let v = r.u32()?;
            if contact.keys().next_back().is_some_and(|last| e <= *last) {
                return Err(Error::Decode);
            }
            contact.insert(e, v);
        }
        let last_ts = r.u64()?;
        let incident = match r.u8()? {
            0 => None,
            1 => {
                let entry = r.u64()?;
                let timestamp_ms = r.u64()?;
                let version = match r.u8()? {
                    0 => None,
                    1 => Some(r.u32()?),
                    _ => return Err(Error::Decode),
                };
                let identity = match r.u8()? {
                    0 => None,
                    1 => Some(read_identity(&mut r)?),
                    _ => return Err(Error::Decode),
                };
                Some(Incident { entry, timestamp_ms, version, identity })
            }
            _ => return Err(Error::Decode),
        };
        let ack = read_value(&mut r)?;
        let disputed = read_bool(&mut r)?;
        let behind_since = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(Error::Decode),
        };
        r.finish()?;
        if init && start.is_none() {
            return Err(Error::Decode);
        }
        Ok(Self {
            label,
            versions,
            accepted,
            announced,
            start,
            init,
            contact,
            last_ts,
            incident,
            ack,
            disputed,
            behind_since,
        })
    }
}

/// The greatest version created at or before entry `x`.
fn expected_at(positions: &[u64], x: u64) -> Option<u32> {
    let count = positions.partition_point(|p| *p <= x);
    count.checked_sub(1).map(|v| v as u32)
}

/// Judge one ladder result for the owner: it must show exactly the
/// expected version, with the commitments the owner knows.
fn judge_with(
    cache: &mut [(u64, Option<Hash>)],
    o: &mut ClientOracle<'_>,
    x: u64,
    ord: Ordering,
    walk: bool,
    found: &mut Option<Incident>,
) -> Result<()> {
    if ord != Ordering::Equal {
        return incident_for(o, x, ord, walk, found);
    }
    let seen: Vec<(u32, Hash)> = o.seen.iter().filter(|(i, _, _)| *i == x).map(|(_, v, c)| (*v, *c)).collect();
    for (v, c) in seen {
        if let Some(slot) = cache.get_mut(v as usize) {
            match slot.1 {
                None => slot.1 = Some(c),
                Some(known) if known != c => {
                    let ts = o.timestamp(x)?;
                    *found = Some(Incident { entry: x, timestamp_ms: ts, version: Some(v), identity: None });
                    return Ok(());
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

fn incident_for(
    o: &mut ClientOracle<'_>,
    x: u64,
    ord: Ordering,
    walk: bool,
    found: &mut Option<Incident>,
) -> Result<()> {
    let ts = o.timestamp(x)?;
    let version = if ord == Ordering::Greater { o.greater_version(x, walk) } else { None };
    *found = Some(Incident { entry: x, timestamp_ms: ts, version, identity: None });
    Ok(())
}

fn put_opt_hash(out: &mut Vec<u8>, h: Option<&Hash>) {
    match h {
        None => out.push(0),
        Some(h) => {
            out.push(1);
            out.extend_from_slice(h);
        }
    }
}

fn read_opt_hash(r: &mut Reader<'_>) -> Result<Option<Hash>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.hash()?)),
        _ => Err(Error::Decode),
    }
}

fn put_value(out: &mut Vec<u8>, v: Option<&(u32, IdentityKey)>) {
    match v {
        None => out.push(0),
        Some((ver, k)) => {
            out.push(1);
            put_u32(out, *ver);
            put_bytes16(out, &k.to_bytes());
        }
    }
}

fn read_value(r: &mut Reader<'_>) -> Result<Option<(u32, IdentityKey)>> {
    match r.u8()? {
        0 => Ok(None),
        1 => {
            let v = r.u32()?;
            Ok(Some((v, read_identity(r)?)))
        }
        _ => Err(Error::Decode),
    }
}

fn read_bool(r: &mut Reader<'_>) -> Result<bool> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Decode),
    }
}
