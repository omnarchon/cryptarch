//! Binary ladders (KEYTRANS "Binary Ladder", SPEC §27.4): series of
//! lookups of one label's versions in one prefix tree that bound the
//! greatest version present.
//!
//! The lookups a ladder makes depend only on the outcomes so far: versions
//! `0, 1, 3, 7, ...` until the first absent one, then a binary search
//! between the greatest present and the first absent. A search ladder for
//! a target version stops at the first outcome that already decides how
//! the greatest version compares with the target; a monitoring ladder
//! only looks up versions up to the target, and all must be present.

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::codec::{Reader, put_u32};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::prefix_tree::PrefixProof;

/// Versions at or above this do not exist (versions are `u32`).
const VERSION_LIMIT: u64 = 1 << 32;

/// Most lookups in one ladder: 33 doublings and 32 halvings.
pub(crate) const MAX_STEPS: usize = 66;

/// One lookup of a ladder: a version of the label, the commitment the
/// prefix tree holds for it (`None`: absent), and the path to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LadderStep {
    /// The version looked up.
    pub version: u32,
    /// Its commitment, or `None` if the prefix tree does not hold it.
    pub commitment: Option<Hash>,
    /// Path from the version's search key to the prefix root.
    pub proof: PrefixProof,
}

impl LadderStep {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        put_u32(out, self.version);
        match &self.commitment {
            Some(c) => {
                out.push(1);
                out.extend_from_slice(c);
            }
            None => out.push(0),
        }
        self.proof.write(out);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let version = r.u32()?;
        let commitment = match r.u8()? {
            0 => None,
            1 => Some(r.hash()?),
            _ => return Err(Error::Decode),
        };
        Ok(Self { version, commitment, proof: PrefixProof::read(r)? })
    }
}

/// Which ladder: a search ladder (stops once the comparison with the
/// target is decided), a monitoring ladder (versions up to the target,
/// all present), explicit lookups of the given versions, or a search
/// ladder from the owner's walk (kept apart so that the client knows
/// exactly where the log stopped the walk).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Search = 0,
    Monitor = 1,
    Versions = 2,
    /// A search ladder from the owner's walk over distinguished entries.
    Walk = 3,
}

impl Kind {
    pub(crate) fn from_u8(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Kind::Search),
            1 => Ok(Kind::Monitor),
            2 => Ok(Kind::Versions),
            3 => Ok(Kind::Walk),
            _ => Err(Error::Decode),
        }
    }
}

/// Walks the adaptive lookup sequence: feed it outcomes, it says which
/// version comes next.
#[derive(Clone, Copy, Debug)]
struct Sequence {
    /// Phase 1 counter: next doubling is `2^k - 1`.
    k: u32,
    /// Greatest version known present (phase 2), and first known absent.
    bounds: Option<(u64, u64)>,
    last_present: Option<u64>,
}

impl Sequence {
    fn new() -> Self {
        Self { k: 0, bounds: None, last_present: None }
    }

    /// The next version to look up, or `None` when the greatest version is
    /// determined. Versions past `u32::MAX` are skipped as absent.
    fn next(&mut self) -> Option<u64> {
        loop {
            match self.bounds {
                None => {
                    let v = (1u64 << self.k) - 1;
                    if v >= VERSION_LIMIT {
                        // Absent without a lookup: start the binary search.
                        let lower = self.last_present?;
                        self.bounds = Some((lower, v));
                        continue;
                    }
                    return Some(v);
                }
                Some((lower, upper)) => {
                    if lower + 1 >= upper {
                        return None;
                    }
                    let mid = (lower + upper) / 2;
                    if mid >= VERSION_LIMIT {
                        self.bounds = Some((lower, mid));
                        continue;
                    }
                    return Some(mid);
                }
            }
        }
    }

    fn observe(&mut self, v: u64, present: bool) {
        match self.bounds {
            None => {
                if present {
                    self.last_present = Some(v);
                    self.k += 1;
                } else {
                    // The first absent version: binary search between the
                    // last present one and it (or stop if none was present).
                    self.bounds = Some(match self.last_present {
                        Some(p) => (p, v),
                        None => (v, v),
                    });
                }
            }
            Some((lower, upper)) => {
                self.bounds = Some(if present { (v, upper) } else { (lower, v) });
            }
        }
    }
}

/// The lookups of a search ladder for `target` in a prefix tree where
/// `present(v)` says whether version `v` is there, and how the greatest
/// version compares with the target. `target: None` means "no version":
/// the ladder is one lookup of version 0, and `Equal` means it is absent.
pub(crate) fn search_steps(target: Option<u32>, present: impl Fn(u32) -> bool) -> (Vec<u32>, Ordering) {
    let mut out = Vec::new();
    let Some(t) = target else {
        out.push(0);
        let ord = if present(0) { Ordering::Greater } else { Ordering::Equal };
        return (out, ord);
    };
    let t = u64::from(t);
    let mut seq = Sequence::new();
    while let Some(v) = seq.next() {
        out.push(v as u32);
        let p = present(v as u32);
        if p && v > t {
            return (out, Ordering::Greater);
        }
        if !p && v <= t {
            return (out, Ordering::Less);
        }
        seq.observe(v, p);
    }
    (out, Ordering::Equal)
}

/// [`search_steps`] when the label holds exactly versions `0..=greatest`.
pub(crate) fn search_versions(target: Option<u32>, greatest: Option<u32>) -> (Vec<u32>, Ordering) {
    search_steps(target, |v| greatest.is_some_and(|g| v <= g))
}

/// The versions in a monitoring ladder for `target`: the full ladder for
/// a greatest version of `target`, without the lookups above it.
pub(crate) fn monitor_versions(target: u32) -> Vec<u32> {
    let (all, _) = search_versions(Some(target), Some(target));
    // A search ladder that finds exactly `target` continues past it with
    // absent versions above it; a monitoring ladder drops those.
    all.into_iter().filter(|v| *v <= target).collect()
}

/// Check that `steps` are exactly the lookups a search ladder for
/// `target` makes given their own outcomes, and return the comparison.
///
/// # Errors
///
/// [`Error::BadPrefixProof`] if the steps are not that sequence (missing,
/// extra or out-of-order lookups).
pub(crate) fn check_search(steps: &[LadderStep], target: Option<u32>) -> Result<Ordering> {
    let Some(t) = target else {
        // As below: a present version 0 decides a mismatch, and anything
        // after it is not needed.
        return match steps {
            [s, ..] if s.version == 0 && s.commitment.is_some() => Ok(Ordering::Greater),
            [s] if s.version == 0 => Ok(Ordering::Equal),
            _ => Err(Error::BadPrefixProof),
        };
    };
    let t = u64::from(t);
    let mut seq = Sequence::new();
    let mut it = steps.iter();
    while let Some(v) = seq.next() {
        let s = it.next().ok_or(Error::BadPrefixProof)?;
        if u64::from(s.version) != v {
            return Err(Error::BadPrefixProof);
        }
        let p = s.commitment.is_some();
        let decided = if p && v > t {
            Some(Ordering::Greater)
        } else if !p && v <= t {
            Some(Ordering::Less)
        } else {
            None
        };
        if let Some(ord) = decided {
            // A log that ran the ladder for another target (it thinks the
            // label holds other versions) may go on past this point; the
            // mismatch is the finding, so the rest is not needed.
            return Ok(ord);
        }
        seq.observe(v, p);
    }
    if it.next().is_none() { Ok(Ordering::Equal) } else { Err(Error::BadPrefixProof) }
}

/// Check that `steps` are the lookups of [`monitor_versions`] for
/// `target`. Returns whether all were present.
///
/// # Errors
///
/// [`Error::BadPrefixProof`] if the versions are wrong.
pub(crate) fn check_monitor(steps: &[LadderStep], target: u32) -> Result<bool> {
    let want = monitor_versions(target);
    if steps.len() != want.len() || steps.iter().zip(&want).any(|(s, v)| s.version != *v) {
        return Err(Error::BadPrefixProof);
    }
    Ok(steps.iter().all(|s| s.commitment.is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The draft's Python `base_binary_ladder` / `search_binary_ladder` /
    /// `monitoring_binary_ladder` (appendix), transcribed.
    fn base(n: u64) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        loop {
            let v = (1u64 << out.len()) - 1;
            out.push(v);
            if v > n {
                break;
            }
        }
        let (mut lo, mut hi) = (out[out.len() - 2], out[out.len() - 1]);
        while lo + 1 < hi {
            let v = (lo + hi) / 2;
            out.push(v);
            if v <= n && v < VERSION_LIMIT {
                lo = v;
            } else {
                hi = v;
            }
        }
        out.into_iter().filter(|v| *v < VERSION_LIMIT).collect()
    }

    fn draft_search(t: u64, n: u64) -> Vec<u64> {
        let would_end = |v: u64| (v <= n && v > t) || (v > n && v <= t);
        let out = base(n);
        let end = out.iter().position(|v| would_end(*v)).map_or(out.len(), |i| i + 1);
        out[..end].to_vec()
    }

    #[test]
    fn the_drafts_example() {
        // Greatest version 6: 0, 1, 3 present, 7 absent, then 5 and 6.
        let (v, ord) = search_versions(Some(6), Some(6));
        assert_eq!(v, [0, 1, 3, 7, 5, 6]);
        assert_eq!(ord, Ordering::Equal);
        assert_eq!(monitor_versions(6), [0, 1, 3, 5, 6]);
    }

    #[test]
    fn agrees_with_the_drafts_python() {
        let interesting = [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 100, 1023, 1024, 65535, 1 << 31, (1 << 32) - 1];
        for &n in &interesting {
            for &t in &interesting {
                let (got, ord) = search_versions(Some(t as u32), Some(n as u32));
                let want = draft_search(t, n);
                assert_eq!(got.iter().map(|v| u64::from(*v)).collect::<Vec<_>>(), want, "t={t} n={n}");
                assert_eq!(ord, n.cmp(&t), "t={t} n={n}");
            }
            let mon: Vec<u64> = base(n).into_iter().filter(|v| *v <= n).collect();
            assert_eq!(monitor_versions(n as u32).iter().map(|v| u64::from(*v)).collect::<Vec<_>>(), mon);
        }
        // No version at all: one absent lookup of version 0 is "less" for
        // any target.
        for &t in &interesting {
            let (got, ord) = search_versions(Some(t as u32), None);
            assert_eq!(got, [0]);
            assert_eq!(ord, Ordering::Less);
        }
        assert_eq!(search_versions(None, None), (alloc::vec![0], Ordering::Equal));
        assert_eq!(search_versions(None, Some(0)), (alloc::vec![0], Ordering::Greater));
        assert!(search_versions(Some(u32::MAX), Some(u32::MAX)).0.len() <= MAX_STEPS);
    }

    fn steps(versions: &[u32], greatest: Option<u32>) -> Vec<LadderStep> {
        versions
            .iter()
            .map(|&v| LadderStep {
                version: v,
                commitment: greatest.filter(|g| v <= *g).map(|_| [v as u8; 32]),
                proof: PrefixProof::default(),
            })
            .collect()
    }

    #[test]
    fn checking_accepts_exactly_the_sequence() {
        for g in [None, Some(0), Some(1), Some(6), Some(40)] {
            for t in [None, Some(0), Some(1), Some(6), Some(40), Some(41)] {
                let (v, ord) = search_versions(t, g);
                let s = steps(&v, g);
                assert_eq!(check_search(&s, t), Ok(ord), "t={t:?} g={g:?}");
                // A missing, extra or changed lookup is refused.
                assert_eq!(check_search(&s[..s.len() - 1], t), Err(Error::BadPrefixProof));
                let mut more = s.clone();
                more.push(s[0].clone());
                // Extra lookups after a mismatch are ignored; after a match
                // they are refused.
                let want = if ord == Ordering::Equal { Err(Error::BadPrefixProof) } else { Ok(ord) };
                assert_eq!(check_search(&more, t), want);
                let mut changed = s.clone();
                changed[0].version = 9;
                assert_eq!(check_search(&changed, t), Err(Error::BadPrefixProof));
            }
        }
        let s = steps(&monitor_versions(6), Some(6));
        assert_eq!(check_monitor(&s, 6), Ok(true));
        let s = steps(&monitor_versions(6), Some(4));
        assert_eq!(check_monitor(&s, 6), Ok(false));
        assert_eq!(check_monitor(&s[1..], 6), Err(Error::BadPrefixProof));
    }
}
