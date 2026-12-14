//! The prefix tree: a sparse Merkle tree of depth 256 that maps each
//! label's search key to a commitment to its current identity key
//! (SPEC §27.4).
//!
//! Every possible 256-bit search key has a fixed leaf position, so each
//! key has exactly one path and a proof is the 256 siblings on it. Empty
//! subtrees have fixed hashes, and a bitmap says which siblings are
//! empty, so a proof carries only the non-empty ones (about `log2(n)` of
//! them for `n` labels).

use alloc::vec::Vec;

use crate::codec::{Reader, put_hashes};
use crate::error::{Error, Result};
use crate::hash::{Hash, pt_empty_leaf, pt_leaf, pt_node};

/// Depth of the tree: one level per bit of a search key.
pub(crate) const DEPTH: usize = 256;

/// `empty[h]`: hash of an empty subtree of height `h` (0 = a leaf).
pub(crate) fn empty_hashes() -> Vec<Hash> {
    let mut e = Vec::with_capacity(DEPTH + 1);
    e.push(pt_empty_leaf());
    for h in 0..DEPTH {
        let x = e[h];
        e.push(pt_node(&x, &x));
    }
    e
}

/// Bit `d` of `key`, most significant first. Bit 0 picks the root's child.
pub(crate) fn bit(key: &Hash, d: usize) -> bool {
    (key[d / 8] >> (7 - d % 8)) & 1 == 1
}

/// The siblings on one search key's path.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PrefixProof {
    /// Bit `d` (most significant first) is set when the sibling at depth
    /// `d + 1` is non-empty.
    pub present: [u8; 32],
    /// The non-empty siblings, from the top of the tree down.
    pub siblings: Vec<Hash>,
}

impl PrefixProof {
    /// The prefix root this proof gives for `key`, holding `commitment`
    /// there or (for `None`) nothing.
    pub(crate) fn root(&self, key: &Hash, commitment: Option<&Hash>, empty: &[Hash]) -> Result<Hash> {
        let mut node = match commitment {
            Some(c) => pt_leaf(key, c),
            None => empty[0],
        };
        let mut next = self.siblings.len();
        for d in (0..DEPTH).rev() {
            let sib = if bit(&self.present, d) {
                next = next.checked_sub(1).ok_or(Error::BadPrefixProof)?;
                self.siblings[next]
            } else {
                empty[DEPTH - 1 - d]
            };
            node = if bit(key, d) { pt_node(&sib, &node) } else { pt_node(&node, &sib) };
        }
        if next != 0 {
            return Err(Error::BadPrefixProof);
        }
        Ok(node)
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.present);
        put_hashes(out, &self.siblings);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let present = r.hash()?;
        let siblings = r.hashes()?;
        let count: u32 = present.iter().map(|b| b.count_ones()).sum();
        if count as usize != siblings.len() {
            return Err(Error::Decode);
        }
        Ok(Self { present, siblings })
    }
}

/// Server side: roots and proofs from a sorted list of `(key, commitment)`.
#[cfg(any(test, feature = "reference-log"))]
pub(crate) mod build {
    use super::*;

    /// Hash of the subtree at `depth` holding exactly `leaves`, all of
    /// which share the first `depth` bits.
    pub(crate) fn subtree(leaves: &[(Hash, Hash)], depth: usize, empty: &[Hash]) -> Hash {
        match leaves {
            [] => empty[DEPTH - depth],
            [(k, c)] => {
                let mut node = pt_leaf(k, c);
                for d in (depth..DEPTH).rev() {
                    let e = &empty[DEPTH - 1 - d];
                    node = if bit(k, d) { pt_node(e, &node) } else { pt_node(&node, e) };
                }
                node
            }
            _ => {
                let mid = leaves.partition_point(|(k, _)| !bit(k, depth));
                pt_node(&subtree(&leaves[..mid], depth + 1, empty), &subtree(&leaves[mid..], depth + 1, empty))
            }
        }
    }

    /// Root of the whole tree. `leaves` must be sorted by key, no duplicates.
    pub(crate) fn root(leaves: &[(Hash, Hash)], empty: &[Hash]) -> Hash {
        subtree(leaves, 0, empty)
    }

    /// Proof for `key`, whether or not it is in `leaves`.
    pub(crate) fn proof(key: &Hash, leaves: &[(Hash, Hash)], empty: &[Hash]) -> PrefixProof {
        let mut p = PrefixProof::default();
        let mut cur = leaves;
        for d in 0..DEPTH {
            let mid = cur.partition_point(|(k, _)| !bit(k, d));
            let (left, right) = cur.split_at(mid);
            let (same, other) = if bit(key, d) { (right, left) } else { (left, right) };
            if !other.is_empty() {
                p.present[d / 8] |= 1 << (7 - d % 8);
                p.siblings.push(subtree(other, d + 1, empty));
            }
            if same.is_empty() {
                break;
            }
            cur = same;
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::hash::sha256;

    fn leaves(n: u32) -> Vec<(Hash, Hash)> {
        let mut v: Vec<_> = (0..n).map(|i| (sha256(&[&i.to_be_bytes()]), sha256(&[b"c", &i.to_be_bytes()]))).collect();
        v.sort();
        v
    }

    #[test]
    fn inclusion_and_absence() {
        let e = empty_hashes();
        for n in [0u32, 1, 2, 3, 17] {
            let l = leaves(n);
            let r = root(&l, &e);
            for (k, c) in &l {
                let p = proof(k, &l, &e);
                assert_eq!(p.root(k, Some(c), &e), Ok(r));
                // Same path, different value: wrong root.
                assert_ne!(p.root(k, Some(&[7; 32]), &e), Ok(r));
                assert_ne!(p.root(k, None, &e), Ok(r));
            }
            let missing = sha256(&[b"missing"]);
            let p = proof(&missing, &l, &e);
            assert_eq!(p.root(&missing, None, &e), Ok(r));
            assert_ne!(p.root(&missing, Some(&[1; 32]), &e), Ok(r));
        }
    }

    #[test]
    fn malformed_proofs() {
        let e = empty_hashes();
        let l = leaves(5);
        let (k, c) = l[2];
        let mut p = proof(&k, &l, &e);
        p.siblings.push([0; 32]);
        assert_eq!(p.root(&k, Some(&c), &e), Err(Error::BadPrefixProof));
        let mut p = proof(&k, &l, &e);
        p.siblings.pop();
        assert_eq!(p.root(&k, Some(&c), &e), Err(Error::BadPrefixProof));
    }

    /// Random key sets, including keys that share long prefixes: every
    /// member verifies only with its own value, every non-member only as
    /// absent, and random bitmap flips never verify.
    #[test]
    fn random_sets_and_adversarial_bitmaps() {
        use chacha20::ChaCha20Rng;
        use rand_core::{Rng, SeedableRng};
        let e = empty_hashes();
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        for round in 0..30 {
            let n = (rng.next_u32() % 12) as usize;
            let mut l: Vec<(Hash, Hash)> = Vec::new();
            let base = sha256(&[&[round as u8]]);
            for i in 0..n {
                let mut k = base;
                // Half the keys differ from `base` only in a late bit.
                if i % 2 == 0 {
                    let d = 200 + (rng.next_u32() % 56) as usize;
                    k[d / 8] ^= 1 << (7 - d % 8);
                } else {
                    rng.fill_bytes(&mut k);
                }
                let mut c = [0u8; 32];
                rng.fill_bytes(&mut c);
                if !l.iter().any(|(x, _)| *x == k) {
                    l.push((k, c));
                }
            }
            l.sort();
            let r = root(&l, &e);
            for (k, c) in &l {
                let p = proof(k, &l, &e);
                assert_eq!(p.root(k, Some(c), &e), Ok(r));
                assert_ne!(p.root(k, None, &e), Ok(r));
                let mut bad = p.clone();
                let d = (rng.next_u32() % 256) as usize;
                bad.present[d / 8] ^= 1 << (7 - d % 8);
                assert_ne!(bad.root(k, Some(c), &e), Ok(r));
            }
            let mut missing = base;
            missing[31] ^= 0x01;
            if !l.iter().any(|(x, _)| *x == missing) {
                let p = proof(&missing, &l, &e);
                assert_eq!(p.root(&missing, None, &e), Ok(r));
                for (_, c) in &l {
                    assert_ne!(p.root(&missing, Some(c), &e), Ok(r));
                }
            }
        }
    }
}
