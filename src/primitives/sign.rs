//! Ed25519 signatures (RFC 8032), from `ed25519-dalek`.
//!
//! Signatures let Bob prove that the prekeys on the server really are his, so
//! a malicious server cannot swap in its own. We always verify in *strict*
//! mode, which also rejects weak keys and malleable signatures.

use core::fmt;
use ed25519_dalek::{Signer, SigningKey as Inner};
use rand_core::CryptoRng;
use zeroize::ZeroizeOnDrop;

use crate::error::{Error, Result};
use crate::primitives::dh;

/// Length of a signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 private signing key. Wiped on drop; not `Clone`; redacted `Debug`.
pub struct SigningKey(Inner);

impl ZeroizeOnDrop for SigningKey {}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519 SigningKey(<redacted>)")
    }
}

impl SigningKey {
    /// Generate a new random key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self(Inner::generate(rng))
    }

    /// Rebuild from the 32-byte secret seed (RFC 8032 private key).
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self(Inner::from_bytes(seed))
    }

    /// The 32-byte secret seed, for storage. Treat as highly sensitive.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message))
    }

    /// The X25519 private key that corresponds to this Ed25519 key
    /// (the clamped scalar from RFC 8032 key expansion).
    ///
    /// Using one key for both signing and DH is what Signal does too (via
    /// XEdDSA). See `docs/SPEC.md` for why this conversion is used instead.
    pub fn to_x25519(&self) -> dh::PrivateKey {
        let mut scalar = self.0.to_scalar_bytes();
        let key = dh::PrivateKey::from_bytes(scalar);
        zeroize::Zeroize::zeroize(&mut scalar);
        key
    }
}

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519 VerifyingKey(")?;
        for b in &self.0.as_bytes()[..4] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("..)")
    }
}

impl VerifyingKey {
    /// Parse a 32-byte public key. Accepts exactly one encoding of each key in
    /// the prime-order subgroup: the encoding must be canonical (y below
    /// p = 2^255 − 19, no "negative zero"), the point must be on the curve,
    /// and it must have no small-order component. An honest key (a scalar
    /// times the base point) always passes.
    ///
    /// Without the last two checks one identity has up to eight encodings
    /// that all verify, and each would give a different `Enc(IK)`, safety
    /// number, [`SenderId`](crate::sealed::SenderId) and pin for the same person.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for an invalid or non-canonical encoding, a weak
    /// key, or a key with a small-order component.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let k = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?;
        if k.is_weak() || k.to_bytes() != *bytes {
            return Err(Error::InvalidKey);
        }
        let torsion_free = curve25519_dalek::edwards::CompressedEdwardsY(*bytes)
            .decompress()
            .is_some_and(|point| point.is_torsion_free());
        if !torsion_free {
            return Err(Error::InvalidKey);
        }
        Ok(Self(k))
    }

    /// The 32 raw bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Verify a signature in strict mode.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if the signature does not verify in strict mode.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        self.0.verify_strict(message, &signature.0).map_err(|_| Error::InvalidSignature)
    }

    /// The X25519 public key that corresponds to this Ed25519 key
    /// (birational map from Edwards to Montgomery form).
    pub fn to_x25519(&self) -> dh::PublicKey {
        dh::PublicKey::from_bytes(self.0.to_montgomery().to_bytes())
    }
}

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signature(ed25519_dalek::Signature);

impl Signature {
    /// Wrap 64 bytes. Validity is checked by [`VerifyingKey::verify`].
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        Self(ed25519_dalek::Signature::from_bytes(bytes))
    }

    /// Like [`Self::from_bytes`] but from a slice.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is exactly [`SIGNATURE_LEN`] bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_bytes(&arr))
    }

    /// The 64 raw bytes.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::EIGHT_TORSION;
    use curve25519_dalek::edwards::CompressedEdwardsY;

    fn honest() -> [u8; 32] {
        let mut r = rand_core::UnwrapErr(getrandom::SysRng);
        SigningKey::generate(&mut r).verifying_key().to_bytes()
    }

    #[test]
    fn honest_keys_parse_and_round_trip() {
        for _ in 0..32 {
            let b = honest();
            assert_eq!(VerifyingKey::from_bytes(&b).expect("honest key").to_bytes(), b);
        }
    }

    #[test]
    fn torsion_aliases_of_an_identity_are_refused() {
        let b = honest();
        let point = CompressedEdwardsY(b).decompress().expect("on the curve");
        let mut refused = 0;
        for t in EIGHT_TORSION.iter().skip(1) {
            let alias = (point + t).compress().to_bytes();
            assert_ne!(alias, b);
            // Dalek alone would accept it (that was the gap); we must not.
            assert!(VerifyingKey::from_bytes(&alias).is_err(), "alias {alias:02x?} accepted");
            refused += 1;
        }
        assert_eq!(refused, 7);
    }

    #[test]
    fn non_canonical_encodings_are_refused() {
        // y + p still fits in 255 bits for small y: the same point, a second encoding.
        // Take an honest key's y, add p, and keep the sign bit.
        let b = honest();
        let sign = b[31] & 0x80;
        let mut y = b;
        y[31] &= 0x7f;
        // 2^255 - 19 as little-endian bytes.
        let mut p = [0xffu8; 32];
        p[31] = 0x7f;
        p[0] = 0xed;
        // y + p, only meaningful when it stays below 2^255 (y < 19); otherwise skip to the fixed case.
        let mut carry = 0u16;
        let mut sum = [0u8; 32];
        for i in 0..32 {
            let s = u16::from(y[i]) + u16::from(p[i]) + carry;
            sum[i] = (s & 0xff) as u8;
            carry = s >> 8;
        }
        if carry == 0 && sum[31] & 0x80 == 0 {
            sum[31] |= sign;
            assert!(VerifyingKey::from_bytes(&sum).is_err());
        }
        // The fixed case: y = 1 (the identity point, weak anyway) written as p + 1 must also fail.
        let mut one_plus_p = p;
        one_plus_p[0] = 0xee;
        assert!(VerifyingKey::from_bytes(&one_plus_p).is_err());
        // Negative zero: x = 0 with the sign bit set (y = 1 -> weak, y = -1 -> weak); both refused.
        let mut neg_zero = [0u8; 32];
        neg_zero[0] = 1;
        neg_zero[31] = 0x80;
        assert!(VerifyingKey::from_bytes(&neg_zero).is_err());
    }
}
