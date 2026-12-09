//! Authenticated encryption (AEAD): ChaCha20-Poly1305 (RFC 8439) by default,
//! AES-256-GCM behind the `aes-gcm` feature.
//!
//! AEAD both hides a message and detects any change to it. "Associated data"
//! is extra context that is checked but not hidden. Higher layers of this crate
//! pick keys and nonces; applications never do.

use alloc::vec::Vec;

use crate::error::{Error, Result};

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// An AEAD algorithm with a 256-bit key, 96-bit nonce and 128-bit tag.
///
/// **A (key, nonce) pair must never be used twice.** The ratchet guarantees
/// this by using every message key exactly once.
pub trait Aead {
    /// Algorithm name.
    const NAME: &'static str;

    /// Encrypt `plaintext`; returns ciphertext with the tag appended.
    ///
    /// # Errors
    ///
    /// [`Error::Encrypt`] if the plaintext is too long for the algorithm.
    fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Decrypt and check `ciphertext` (with tag). Returns [`Error::Decrypt`]
    /// on any mismatch, without saying what was wrong.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] if the tag does not match (wrong key, nonce or data) or the input is
    /// shorter than a tag.
    fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;
}

/// ChaCha20-Poly1305, the default.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChaCha20Poly1305;

impl Aead for ChaCha20Poly1305 {
    const NAME: &'static str = "ChaCha20-Poly1305";

    fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
        let c = chacha20poly1305::ChaCha20Poly1305::new(&(*key).into());
        c.encrypt(&(*nonce).into(), Payload { msg: plaintext, aad }).map_err(|_| Error::Encrypt)
    }

    fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
        let c = chacha20poly1305::ChaCha20Poly1305::new(&(*key).into());
        c.decrypt(&(*nonce).into(), Payload { msg: ciphertext, aad }).map_err(|_| Error::Decrypt)
    }
}

/// AES-256-GCM (feature `aes-gcm`).
#[cfg(feature = "aes-gcm")]
#[derive(Clone, Copy, Debug, Default)]
pub struct Aes256Gcm;

#[cfg(feature = "aes-gcm")]
impl Aead for Aes256Gcm {
    const NAME: &'static str = "AES-256-GCM";

    fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead as _, KeyInit, Payload};
        let c = aes_gcm::Aes256Gcm::new(&(*key).into());
        c.encrypt(&(*nonce).into(), Payload { msg: plaintext, aad }).map_err(|_| Error::Encrypt)
    }

    fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead as _, KeyInit, Payload};
        let c = aes_gcm::Aes256Gcm::new(&(*key).into());
        c.decrypt(&(*nonce).into(), Payload { msg: ciphertext, aad }).map_err(|_| Error::Decrypt)
    }
}
