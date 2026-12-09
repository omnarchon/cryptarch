//! HMAC-SHA-256 (RFC 2104 / FIPS 198-1), from `hmac` + `sha2`.
//!
//! A MAC ("message authentication code") is a keyed hash. The Double Ratchet
//! uses it as its chain-key KDF: HMAC with the chain key, over one constant
//! byte, gives the next chain key or a message key.

use hmac::{KeyInit, Mac};
use sha2::Sha256;

/// Output length in bytes.
pub const OUTPUT_LEN: usize = 32;

/// HMAC-SHA-256 of `data` under `key`. Returned in a buffer wiped on drop.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> zeroize::Zeroizing<[u8; OUTPUT_LEN]> {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut m = match hmac::Hmac::<Sha256>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC takes keys of any length"),
    };
    m.update(data);
    zeroize::Zeroizing::new(m.finalize().into_bytes().into())
}
