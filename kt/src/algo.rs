//! The KEYTRANS algorithms that decide which log entries a client inspects
//! and which ladders it needs (SPEC §27.7): updating a view, finding
//! distinguished entries, greatest-version search, contact monitoring,
//! and the owner's checks.
//!
//! Each algorithm runs against an [`Oracle`]. The client's oracle answers
//! from a log's [`crate::CombinedProof`] and verifies as it goes; the
//! reference log's oracle computes the true answers and records them, which
//! is how it builds that proof. Running the same code on both sides means
//! the two always agree on which entries and ladders a proof holds.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::error::{Error, Result};
use crate::ibst::{frontier, left, path_to, right, root};
use crate::ladder::search_versions;

/// Where an algorithm gets timestamps and ladders.
pub(crate) trait Oracle {
    /// Timestamp of entry `idx`.
    fn timestamp(&mut self, idx: u64) -> Result<u64>;
    /// A search ladder from entry `idx` for `target`: how the greatest
    /// version there compares with it.
    fn search(&mut self, idx: u64, target: Option<u32>) -> Result<Ordering>;
    /// A monitoring ladder from entry `idx` for `target`: whether every
    /// version in it is present.
    fn monitor(&mut self, idx: u64, target: u32) -> Result<bool>;
    /// Explicit lookups of `versions` (ascending) in entry `idx`: whether
    /// all are present.
    fn versions(&mut self, idx: u64, versions: &[u32]) -> Result<bool>;
    /// A search ladder for the owner's walk (kept apart from other search
    /// ladders).
    fn walk(&mut self, idx: u64, target: Option<u32>) -> Result<Ordering>;
    /// Whether the owner's walk may inspect entry `idx` in this answer
    /// (the log limits how many it serves at once).
    fn more(&mut self, idx: u64) -> bool;
}

/// Request the timestamps a client needs to move from a head of
/// `old_size` entries to one of `n`: the new frontier, and when the head
/// grew, the old last entry and the new entries on its path. Checking
/// that all timestamps the client sees are in order (done by the client's
/// oracle) then covers the KEYTRANS monotonicity rule.
pub(crate) fn update_view<O: Oracle>(o: &mut O, old_size: u64, n: u64) -> Result<()> {
    for f in frontier(n) {
        o.timestamp(f)?;
    }
    if old_size > 0 && old_size < n {
        let last = old_size - 1;
        o.timestamp(last)?;
        for a in path_to(last, n) {
            if a >= old_size {
                o.timestamp(a)?;
            }
        }
    }
    Ok(())
}

/// Whether entry `x` is distinguished in the tree of `n` entries, for the
/// reasonable monitoring window `rmw` (KEYTRANS "Reasonable Monitoring
/// Window"): every entry on the path from the root to `x` has bounding
/// timestamps at least `rmw` apart. Needs the timestamps of `x`'s
/// ancestors and of the last entry.
pub(crate) fn distinguished<O: Oracle>(o: &mut O, x: u64, n: u64, rmw: u64) -> Result<bool> {
    if x >= n {
        return Err(Error::BadRange);
    }
    let (mut lo, mut hi) = (0u64, o.timestamp(n - 1)?);
    let mut cur = root(n);
    loop {
        if hi.saturating_sub(lo) < rmw {
            return Ok(false);
        }
        if cur == x {
            return Ok(true);
        }
        let ts = o.timestamp(cur)?;
        let next = if x < cur {
            hi = ts;
            left(cur)
        } else {
            lo = ts;
            right(cur, n)
        };
        cur = next.ok_or(Error::BadRange)?;
    }
}

/// What a greatest-version search found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SearchOutcome {
    /// The leftmost inspected entry that holds the target version.
    pub(crate) terminal: Option<u64>,
    /// The rightmost distinguished entry on the frontier.
    pub(crate) rightmost_distinguished: Option<u64>,
}

impl SearchOutcome {
    /// Whether the searcher must monitor the version it found: its
    /// terminal entry is right of every distinguished entry.
    pub(crate) fn needs_monitoring(&self) -> Option<u64> {
        let t = self.terminal?;
        match self.rightmost_distinguished {
            Some(d) if t <= d => None,
            _ => Some(t),
        }
    }
}

/// Greatest-version search (KEYTRANS "Greatest-Version Search"): a search
/// ladder for `target` from each frontier entry, starting at the
/// rightmost distinguished one.
///
/// # Errors
///
/// [`Error::InconsistentLabel`] if an entry holds a greater version, the
/// last entry does not hold exactly `target`, or the target version
/// disappears again after appearing.
pub(crate) fn greatest_version_search<O: Oracle>(
    o: &mut O,
    n: u64,
    rmw: u64,
    target: Option<u32>,
) -> Result<SearchOutcome> {
    let fr = frontier(n);
    let mut first = 0;
    let mut rightmost_distinguished = None;
    for (i, &f) in fr.iter().enumerate() {
        if !distinguished(o, f, n, rmw)? {
            break;
        }
        first = i;
        rightmost_distinguished = Some(f);
    }
    let mut terminal = None;
    for (i, &f) in fr.iter().enumerate().skip(first) {
        let last = i + 1 == fr.len();
        match o.search(f, target)? {
            Ordering::Greater => return Err(Error::InconsistentLabel),
            Ordering::Less if last || terminal.is_some() => return Err(Error::InconsistentLabel),
            Ordering::Less => {}
            Ordering::Equal => {
                if terminal.is_none() {
                    terminal = Some(f);
                }
            }
        }
    }
    Ok(SearchOutcome { terminal: target.and(terminal), rightmost_distinguished })
}

/// Contact monitoring (KEYTRANS "Contact Algorithm"): move each
/// `entry -> version` pair up its path to the right with monitoring
/// ladders, until it reaches a distinguished entry, where it is dropped.
/// Returns the new map.
///
/// # Errors
///
/// [`Error::InconsistentLabel`] if a ladder shows a monitored version
/// gone, or two monitored versions contradict each other.
pub(crate) fn contact_monitor<O: Oracle>(
    o: &mut O,
    n: u64,
    rmw: u64,
    map: &BTreeMap<u64, u32>,
) -> Result<BTreeMap<u64, u32>> {
    let mut out = map.clone();
    let mut provided: BTreeMap<u64, u32> = BTreeMap::new();
    for (&pos, &version) in map.iter().rev() {
        if distinguished(o, pos, n, rmw)? {
            continue;
        }
        let mut list: Vec<u64> = path_to(pos, n).into_iter().filter(|a| *a > pos).collect();
        list.sort_unstable();
        let mut cur = pos;
        for y in list {
            if let Some(&prior) = map.get(&y).or_else(|| provided.get(&y)) {
                if prior > version {
                    out.remove(&cur);
                    break;
                }
                return Err(Error::InconsistentLabel);
            }
            if !o.monitor(y, version)? {
                return Err(Error::InconsistentLabel);
            }
            out.remove(&cur);
            out.insert(y, version);
            provided.insert(y, version);
            cur = y;
            if distinguished(o, y, n, rmw)? {
                break;
            }
        }
    }
    let mut kept = BTreeMap::new();
    for (pos, version) in out {
        if !distinguished(o, pos, n, rmw)? {
            kept.insert(pos, version);
        }
    }
    Ok(kept)
}

/// The owner's walk over distinguished entries (KEYTRANS "Owner
/// Algorithm, Monitoring"): in order, every distinguished entry right of
/// `start`, with a search ladder for the version the owner expects there.
/// `check` sees each result and returns whether to go on.
pub(crate) struct OwnerWalk<'a, O: Oracle> {
    pub(crate) o: &'a mut O,
    pub(crate) n: u64,
    pub(crate) rmw: u64,
    pub(crate) start: Option<u64>,
    stopped: bool,
    /// Whether the walk stopped early (a limit or a failed check).
    pub(crate) incomplete: bool,
    /// The rightmost entry checked.
    pub(crate) last: Option<u64>,
}

impl<'a, O: Oracle> OwnerWalk<'a, O> {
    pub(crate) fn new(o: &'a mut O, n: u64, rmw: u64, start: Option<u64>) -> Self {
        Self { o, n, rmw, start, stopped: false, incomplete: false, last: None }
    }

    pub(crate) fn run(
        &mut self,
        expected: &dyn Fn(u64) -> Option<u32>,
        check: &mut dyn FnMut(&mut O, u64, Ordering) -> Result<bool>,
    ) -> Result<()> {
        if self.n == 0 {
            return Ok(());
        }
        self.visit(root(self.n), expected, check)
    }

    fn visit(
        &mut self,
        x: u64,
        expected: &dyn Fn(u64) -> Option<u32>,
        check: &mut dyn FnMut(&mut O, u64, Ordering) -> Result<bool>,
    ) -> Result<()> {
        if self.stopped || !distinguished(self.o, x, self.n, self.rmw)? {
            return Ok(());
        }
        if self.start.is_some_and(|s| x <= s) {
            if let Some(r) = right(x, self.n) {
                self.visit(r, expected, check)?;
            }
            return Ok(());
        }
        if let Some(l) = left(x) {
            self.visit(l, expected, check)?;
        }
        if self.stopped {
            return Ok(());
        }
        if !self.o.more(x) {
            self.stopped = true;
            self.incomplete = true;
            return Ok(());
        }
        let ord = self.o.walk(x, expected(x))?;
        if !check(self.o, x, ord)? {
            self.stopped = true;
            self.incomplete = true;
            return Ok(());
        }
        self.last = Some(x);
        if let Some(r) = right(x, self.n) {
            self.visit(r, expected, check)?;
        }
        Ok(())
    }
}

/// Checks for the new versions of a label created in entry `p`
/// (KEYTRANS "Updating a Label"): first a greatest-version search for the
/// previous greatest version `prev` in the tree before `p` (from its
/// first frontier entry that is not distinguished now, skipping entries
/// at or before `prev`'s own entry), then a search ladder for the newest
/// version at `p` and explicit lookups of any other new versions there.
/// `check` sees each ladder's result and returns whether to go on.
/// Returns whether `p` is distinguished, and `false` from `check` stops
/// early with `Ok(None)`.
pub(crate) fn owner_update<O: Oracle>(
    o: &mut O,
    n: u64,
    rmw: u64,
    prev: Option<(u32, u64)>,
    p: u64,
    new_versions: &[u32],
    check: &mut dyn FnMut(&mut O, u64, Ordering) -> Result<bool>,
) -> Result<Option<bool>> {
    let (&newest, _) = new_versions.split_last().ok_or(Error::BadRange)?;
    if p >= n {
        return Err(Error::BadRange);
    }
    if p > 0 {
        let pf = frontier(p);
        let mut from = pf.len();
        for (i, &f) in pf.iter().enumerate() {
            if !distinguished(o, f, n, rmw)? {
                from = i;
                break;
            }
        }
        for &f in &pf[from..] {
            if prev.is_some_and(|(_, pp)| f <= pp) {
                continue;
            }
            let ord = o.search(f, prev.map(|(v, _)| v))?;
            if !check(o, f, ord)? {
                return Ok(None);
            }
        }
    }
    let ord = o.search(p, Some(newest))?;
    if !check(o, p, ord)? {
        return Ok(None);
    }
    let in_ladder = search_versions(Some(newest), Some(newest)).0;
    let extra: Vec<u32> = new_versions.iter().copied().filter(|v| !in_ladder.contains(v)).collect();
    if !extra.is_empty() && !o.versions(p, &extra)? {
        // Report as "the version is missing".
        if !check(o, p, Ordering::Less)? {
            return Ok(None);
        }
    }
    Ok(Some(distinguished(o, p, n, rmw)?))
}
