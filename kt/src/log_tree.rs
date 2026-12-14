//! The log tree: an append-only Merkle tree over log entries, with the
//! hashing and proof algorithms of RFC 9162 §2.1 (SPEC §27.3).
//!
//! The tree is left-balanced: for `n > 1` leaves, the left subtree holds
//! the largest power of two below `n`. That is the same shape KEYTRANS
//! uses for its log tree.

use alloc::vec::Vec;

use crate::hash::{Hash, log_node};

/// RFC 9162 §2.1.3.2: does `proof` show that the leaf with hash
/// `leaf_hash` sits at `index` in the tree of `size` leaves with `root`?
pub(crate) fn verify_inclusion(index: u64, size: u64, leaf_hash: &Hash, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnode, mut snode) = (index, size - 1);
    let mut r = *leaf_hash;
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = log_node(p, &r);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = log_node(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r == *root
}

/// RFC 9162 §2.1.4.2: does `proof` show that the tree of `new_size`
/// leaves with `new_root` extends the tree of `old_size` leaves with
/// `old_root`? `old_size` must be at least 1.
pub(crate) fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if proof.is_empty() {
        return false;
    }
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    let (mut fnode, mut snode) = (old_size - 1, new_size - 1);
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = log_node(c, &fr);
            sr = log_node(c, &sr);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            sr = log_node(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    fr == *old_root && sr == *new_root && snode == 0
}

fn split(n: usize) -> usize {
    // Largest power of two strictly below n (n >= 2).
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// RFC 9162 `MTH` over leaf hashes (used by auditors and the reference log).
pub(crate) fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => crate::hash::sha256(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            log_node(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Server side: RFC 9162 `PATH` and `PROOF` over leaf hashes.
#[cfg(any(test, feature = "reference-log"))]
pub(crate) mod build {
    use super::*;

    /// Inclusion proof for leaf `m`.
    pub(crate) fn inclusion(m: usize, leaves: &[Hash]) -> Vec<Hash> {
        let n = leaves.len();
        if n <= 1 {
            return Vec::new();
        }
        let k = split(n);
        if m < k {
            let mut p = inclusion(m, &leaves[..k]);
            p.push(root(&leaves[k..]));
            p
        } else {
            let mut p = inclusion(m - k, &leaves[k..]);
            p.push(root(&leaves[..k]));
            p
        }
    }

    /// Consistency proof from the first `m` leaves to all of them.
    pub(crate) fn consistency(m: usize, leaves: &[Hash]) -> Vec<Hash> {
        if m == 0 || m >= leaves.len() {
            return Vec::new();
        }
        subproof(m, leaves, true)
    }

    fn subproof(m: usize, leaves: &[Hash], whole: bool) -> Vec<Hash> {
        let n = leaves.len();
        if m == n {
            return if whole { Vec::new() } else { alloc::vec![root(leaves)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = subproof(m, &leaves[..k], whole);
            p.push(root(&leaves[k..]));
            p
        } else {
            let mut p = subproof(m - k, &leaves[k..], false);
            p.push(root(&leaves[..k]));
            p
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::hash::log_leaf;
    use alloc::vec::Vec;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| log_leaf(&(i as u64).to_be_bytes())).collect()
    }

    #[test]
    fn inclusion_all_sizes() {
        for n in 1..40 {
            let l = leaves(n);
            let r = root(&l);
            for m in 0..n {
                let p = inclusion(m, &l);
                assert!(verify_inclusion(m as u64, n as u64, &l[m], &p, &r), "n={n} m={m}");
                assert!(!verify_inclusion(m as u64, n as u64, &l[(m + 1) % n], &p, &r) || n == 1);
                if !p.is_empty() {
                    let mut bad = p.clone();
                    bad[0][0] ^= 1;
                    assert!(!verify_inclusion(m as u64, n as u64, &l[m], &bad, &r));
                }
            }
        }
    }

    #[test]
    fn consistency_all_sizes() {
        for n in 1..40 {
            let l = leaves(n);
            let r = root(&l);
            for m in 1..=n {
                let rm = root(&l[..m]);
                let p = consistency(m, &l);
                assert!(verify_consistency(m as u64, n as u64, &rm, &r, &p), "n={n} m={m}");
                // A different old tree of the same size is not consistent.
                let mut other = l[..m].to_vec();
                other[m - 1][0] ^= 1;
                assert!(!verify_consistency(m as u64, n as u64, &root(&other), &r, &p), "n={n} m={m}");
                if !p.is_empty() {
                    let mut bad = p.clone();
                    let last = bad.len() - 1;
                    bad[last][5] ^= 1;
                    assert!(!verify_consistency(m as u64, n as u64, &rm, &r, &bad));
                }
            }
        }
    }

    /// An empty old tree and a shrinking tree are never "consistent".
    #[test]
    fn rejects_shrinking_and_empty_old() {
        let l = leaves(8);
        assert!(!verify_consistency(0, 8, &[0; 32], &root(&l), &[]));
        assert!(!verify_consistency(8, 7, &root(&l), &root(&l[..7]), &[]));
    }
}
