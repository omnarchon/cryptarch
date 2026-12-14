//! Domain-separated SHA-256 for the two trees (SPEC §27.2).

use sha2::{Digest, Sha256};

/// A 32-byte SHA-256 value.
pub type Hash = [u8; 32];

/// RFC 9162 leaf prefix.
const LOG_LEAF: u8 = 0x00;
/// RFC 9162 interior-node prefix.
const LOG_NODE: u8 = 0x01;
const PT_LEAF: u8 = 0x10;
const PT_NODE: u8 = 0x11;
const PT_EMPTY: u8 = 0x12;

pub(crate) fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn log_leaf(data: &[u8]) -> Hash {
    sha256(&[&[LOG_LEAF], data])
}

pub(crate) fn log_node(l: &Hash, r: &Hash) -> Hash {
    sha256(&[&[LOG_NODE], l, r])
}

pub(crate) fn pt_leaf(index: &Hash, commitment: &Hash) -> Hash {
    sha256(&[&[PT_LEAF], index, commitment])
}

pub(crate) fn pt_node(l: &Hash, r: &Hash) -> Hash {
    sha256(&[&[PT_NODE], l, r])
}

pub(crate) fn pt_empty_leaf() -> Hash {
    sha256(&[&[PT_EMPTY]])
}
