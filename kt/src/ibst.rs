//! The implicit binary search tree over log entries (KEYTRANS "Updating
//! Views of the Tree", SPEC §27.3): entry indices arranged as a binary
//! tree whose root is the largest `2^k - 1` below the log size. Searches,
//! monitoring and the choice of distinguished entries all walk it.

use alloc::vec::Vec;

/// Exponent of the largest power of two `<= x` (0 for 0).
fn log2(x: u64) -> u32 {
    if x == 0 { 0 } else { 63 - x.leading_zeros() }
}

/// Level of entry `x`: 0 for even indices, else the number of trailing
/// one bits.
pub(crate) fn level(x: u64) -> u32 {
    x.trailing_ones()
}

/// Root of the tree of `n >= 1` entries.
pub(crate) fn root(n: u64) -> u64 {
    (1u64 << log2(n)) - 1
}

/// Left child of `x`, if it has one.
pub(crate) fn left(x: u64) -> Option<u64> {
    let k = level(x);
    if k == 0 { None } else { Some(x ^ (1u64 << (k - 1))) }
}

/// Right child of `x` in the tree of `n` entries, if it has one.
pub(crate) fn right(x: u64, n: u64) -> Option<u64> {
    let k = level(x);
    if k == 0 || x + 1 >= n {
        return None;
    }
    let mut y = x ^ (3u64 << (k - 1));
    while y >= n {
        y = left(y)?;
    }
    Some(y)
}

/// The entries from the root down to `x` (inclusive) in the tree of `n`
/// entries. `x < n`.
pub(crate) fn path_to(x: u64, n: u64) -> Vec<u64> {
    debug_assert!(x < n);
    let mut out = Vec::new();
    let mut cur = root(n);
    loop {
        out.push(cur);
        if cur == x {
            return out;
        }
        let next = if x < cur { left(cur) } else { right(cur, n) };
        match next {
            Some(c) => cur = c,
            None => {
                debug_assert!(false, "x is in the tree");
                return out;
            }
        }
    }
}

/// The frontier of the tree of `n >= 1` entries: the root, its right
/// child, and so on to the last entry.
pub(crate) fn frontier(n: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut cur = Some(root(n));
    while let Some(c) = cur {
        out.push(c);
        cur = right(c, n);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_drafts_examples() {
        // A log of 50 entries: root 31, frontier 31, 47, 49.
        assert_eq!(root(50), 31);
        assert_eq!(frontier(50), [31, 47, 49]);
        // 14 entries (the draft's figure): root 7, children 3 and 11.
        assert_eq!(root(14), 7);
        assert_eq!(left(7), Some(3));
        assert_eq!(right(7, 14), Some(11));
        assert_eq!(right(11, 14), Some(13));
        assert_eq!(left(13), Some(12));
        assert_eq!(right(13, 14), None);
        assert_eq!(frontier(1), [0]);
        assert_eq!(frontier(2), [1]);
        assert_eq!(frontier(3), [1, 2]);
    }

    /// Every entry is reached exactly once from the root, and in-order
    /// traversal gives 0..n: it is a binary search tree over the indices.
    #[test]
    fn in_order_is_sorted() {
        fn walk(x: u64, n: u64, out: &mut Vec<u64>) {
            if let Some(l) = left(x) {
                walk(l, n, out);
            }
            out.push(x);
            if let Some(r) = right(x, n) {
                walk(r, n, out);
            }
        }
        for n in 1..200u64 {
            let mut out = Vec::new();
            walk(root(n), n, &mut out);
            assert_eq!(out, (0..n).collect::<Vec<_>>(), "n = {n}");
            for x in 0..n {
                let p = path_to(x, n);
                assert_eq!(p[0], root(n));
                assert_eq!(*p.last().expect("path"), x);
            }
            assert_eq!(*frontier(n).last().expect("frontier"), n - 1);
        }
    }
}
