//! HKDF (RFC 5869) with SHA-256 or SHA-512, from `hkdf` + `sha2`.
//!
//! A KDF ("key derivation function") turns raw shared secrets into clean,
//! independent keys. The `info` label makes keys for different jobs
//! unrelated even when they come from the same input.

use hkdf::Hkdf;
use sha2::{Sha256, Sha512};

use crate::error::{Error, Result};

/// Which hash HKDF uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256 (32-byte output).
    Sha256,
    /// SHA-512 (64-byte output).
    Sha512,
}

impl Hash {
    /// Output length of the hash in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }

    /// Name used in protocol info strings.
    pub const fn name(self) -> &'static str {
        match self {
            Hash::Sha256 => "SHA-256",
            Hash::Sha512 => "SHA-512",
        }
    }
}

/// HKDF extract-then-expand into `out`.
///
/// `salt: None` means the RFC 5869 default (all zeros of the hash length).
/// Fails only if `out` is longer than 255 × hash length.
///
/// # Errors
///
/// [`Error::KdfOutputLength`] if `out` is longer than 255 × the hash length.
pub fn hkdf(hash: Hash, salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    match hash {
        Hash::Sha256 => Hkdf::<Sha256>::new(salt, ikm).expand(info, out),
        Hash::Sha512 => Hkdf::<Sha512>::new(salt, ikm).expand(info, out),
    }
    .map_err(|_| Error::KdfOutputLength)
}
