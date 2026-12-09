//! SHA-256 and SHA-512 (FIPS 180-4), from `sha2`.
//!
//! Used only for public values: safety numbers and handshake identifiers.
//! Keys are always derived with HKDF ([`super::kdf`]), never with a bare hash.

use sha2::{Digest, Sha256, Sha512};

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// SHA-512 over the concatenation of `parts`.
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 180-4 examples ("abc").
    #[test]
    fn abc_vectors() {
        let h = sha256(&[b"a", b"bc"]);
        assert_eq!(h[..4], [0xba, 0x78, 0x16, 0xbf]);
        assert_eq!(h[28..], [0xf2, 0x00, 0x15, 0xad]);
        let h = sha512(&[b"abc"]);
        assert_eq!(h[..4], [0xdd, 0xaf, 0x35, 0xa1]);
        assert_eq!(h[60..], [0xa5, 0x4c, 0xa4, 0x9f]);
    }
}
