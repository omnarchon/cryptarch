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
    /// Parse a 32-byte public key. Rejects invalid encodings and weak
    /// (small-order) keys.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for an invalid encoding or a weak key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let k = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?;
        if k.is_weak() {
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
