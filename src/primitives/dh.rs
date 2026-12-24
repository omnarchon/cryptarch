//! X25519 Diffie-Hellman (RFC 7748), from `x25519-dalek`.
//!
//! Two people each combine their own private key with the other's public key
//! and get the same 32-byte secret. We reject all-zero results, which happen
//! only when someone sends a deliberately bad ("low-order") public key.

use core::fmt;
use rand_core::CryptoRng;
use zeroize::ZeroizeOnDrop;

use crate::error::{Error, Result};
use crate::primitives::SharedSecret;

/// One-byte type identifier for X25519 keys when encoded for signing
/// (PQXDH `EncodeEC`). Same value Signal uses.
pub const KEY_TYPE_ID: u8 = 0x05;

/// An X25519 private key. Wiped on drop; `Debug` never shows it; not `Clone`.
pub struct PrivateKey(x25519_dalek::StaticSecret);

impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519 PrivateKey(<redacted>)")
    }
}

impl PrivateKey {
    /// Generate a new random private key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self(x25519_dalek::StaticSecret::random_from_rng(rng))
    }

    /// Wrap 32 raw bytes (clamping happens inside X25519).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(x25519_dalek::StaticSecret::from(bytes))
    }

    /// Raw bytes, for storage. Treat as highly sensitive.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// A second copy of this key, for when two owners each need one (the
    /// signed prekey also becomes Bob's first ratchet key). Both copies wipe
    /// themselves on drop. Crate-internal so that copying stays deliberate.
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(x25519_dalek::PublicKey::from(&self.0))
    }

    /// Compute the shared secret with someone's public key.
    ///
    /// Returns [`Error::NonContributoryDh`] if the result is all zeros.
    ///
    /// # Errors
    ///
    /// [`Error::NonContributoryDh`] if the result is all zeros (a low-order public key).
    pub fn diffie_hellman(&self, their_public: &PublicKey) -> Result<SharedSecret> {
        let ss = self.0.diffie_hellman(&their_public.0);
        if !ss.was_contributory() {
            return Err(Error::NonContributoryDh);
        }
        Ok(SharedSecret::from_bytes(ss.to_bytes()))
    }
}

/// Whether `u` (little-endian) is below p = 2^255 − 19. Public data only.
fn is_canonical_u(u: &[u8; 32]) -> bool {
    if u[31] & 0x80 != 0 {
        return false;
    }
    // Below 2^255: only 2^255 − 19 ..= 2^255 − 1 remain to exclude, which are
    // 0x7f, then 30 bytes of 0xff, then a low byte of 0xed or more.
    !(u[31] == 0x7f && u[1..31].iter().all(|&b| b == 0xff) && u[0] >= 0xed)
}

/// An X25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(x25519_dalek::PublicKey);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "X25519 PublicKey(")?;
        for b in &self.0.as_bytes()[..4] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("..)")
    }
}

impl PublicKey {
    /// Wrap 32 bytes. Any 32 bytes are accepted here; bad keys are caught by
    /// [`PrivateKey::diffie_hellman`].
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(x25519_dalek::PublicKey::from(bytes))
    }

    /// Like [`Self::from_bytes`], but only for the one canonical encoding of
    /// each point **in the prime-order subgroup**: the little-endian
    /// u-coordinate must be below p = 2^255 − 19 (so bit 255 is clear), and
    /// the point must be on the curve with no small-order component.
    ///
    /// X25519 ignores bit 255 and reduces mod p, so without the first check
    /// one key has several encodings that give the same DH result. Every
    /// X25519 private key is a multiple of 8, so adding a point of order 2, 4
    /// or 8 to a public key (a different, still canonical encoding) changes
    /// nothing either; without the second check a message could be re-encoded
    /// up to eight ways. An honest key (a clamped scalar times the base
    /// point) always passes. Use it for keys that are not otherwise
    /// authenticated byte for byte (Alice's ephemeral key in a prekey
    /// message), so that a re-encoded message cannot pose as a new one.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a non-canonical encoding, a point off the
    /// curve, or one with a small-order component.
    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Result<Self> {
        let key = Self::from_bytes(bytes);
        if !key.is_canonical() || !key.is_torsion_free() {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    /// Whether this is the canonical encoding (see [`Self::from_canonical_bytes`]).
    pub fn is_canonical(&self) -> bool {
        is_canonical_u(self.0.as_bytes())
    }

    /// Whether this is a point on the curve in the prime-order subgroup (no
    /// small-order component). Public data only; costs one scalar
    /// multiplication.
    pub fn is_torsion_free(&self) -> bool {
        curve25519_dalek::montgomery::MontgomeryPoint(self.0.to_bytes())
            .to_edwards(0)
            .is_some_and(|point| point.is_torsion_free())
    }

    /// Like [`Self::from_bytes`] but from a slice.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is exactly 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_bytes(arr))
    }

    /// The 32 raw bytes (little-endian u-coordinate).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// PQXDH `EncodeEC`: type byte followed by the 32 key bytes.
    pub fn encode(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = KEY_TYPE_ID;
        out[1..].copy_from_slice(self.0.as_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encodings() {
        let mut p = [0xffu8; 32];
        p[31] = 0x7f;
        p[0] = 0xed; // p itself
        // The encoding rule alone (`is_canonical`): u must be below p, bit 255 clear.
        assert!(!PublicKey::from_bytes(p).is_canonical());
        assert!(PublicKey::from_canonical_bytes(p).is_err());
        p[0] = 0xec; // p - 1
        assert!(PublicKey::from_bytes(p).is_canonical());
        let mut high = [9u8; 32];
        high[31] |= 0x80;
        assert!(!PublicKey::from_bytes(high).is_canonical());
        assert!(PublicKey::from_canonical_bytes(high).is_err());
        high[31] &= 0x7f;
        assert!(PublicKey::from_bytes(high).is_canonical());
        // Every honestly generated public key is canonical and in the prime-order subgroup.
        let mut r = rand_core::UnwrapErr(getrandom::SysRng);
        for _ in 0..64 {
            let k = PrivateKey::generate(&mut r).public_key().to_bytes();
            assert!(PublicKey::from_canonical_bytes(k).is_ok());
        }
    }

    #[test]
    fn small_order_and_off_curve_keys_are_not_torsion_free() {
        // u = 0 (order 2) and u = 1 (order 4) are canonical but have small order.
        for u in [0u8, 1] {
            let mut b = [0u8; 32];
            b[0] = u;
            assert!(PublicKey::from_bytes(b).is_canonical());
            assert!(!PublicKey::from_bytes(b).is_torsion_free(), "u = {u}");
            assert!(PublicKey::from_canonical_bytes(b).is_err(), "u = {u}");
        }
        // The base point (u = 9) is fine.
        let mut base = [0u8; 32];
        base[0] = 9;
        assert!(PublicKey::from_canonical_bytes(base).is_ok());
    }
}
