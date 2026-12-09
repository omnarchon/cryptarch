//! Long-term identity keys.
//!
//! Each user has one identity key pair for life (or until they reinstall).
//! It is an Ed25519 key: it *signs* prekeys, and the same key, converted to
//! X25519, takes part in the handshake's Diffie-Hellman exchanges.

use core::fmt;
use rand_core::CryptoRng;

use crate::error::Result;
use crate::primitives::{dh, sign};

/// A user's long-term identity: private and public parts.
///
/// Wiped on drop, not `Clone`, `Debug` is redacted.
pub struct IdentityKeyPair {
    signing: sign::SigningKey,
    public: IdentityKey,
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair").field("public", &self.public).finish_non_exhaustive()
    }
}

impl IdentityKeyPair {
    /// Create a new random identity.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self::from_signing_key(sign::SigningKey::generate(rng))
    }

    /// Restore an identity from its 32-byte secret (see [`Self::to_secret_bytes`]).
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self::from_signing_key(sign::SigningKey::from_bytes(secret))
    }

    /// The 32-byte secret, for the app to store encrypted. Highly sensitive.
    pub fn to_secret_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        self.signing.to_bytes()
    }

    /// Encrypt the identity secret under `key` for storage.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLarge`](crate::Error::MessageTooLarge) if the state is larger than [`crate::storage::MAX_STATE_LEN`];
    /// [`Error::Encrypt`](crate::Error::Encrypt) only if the AEAD itself fails.
    pub fn export_encrypted<R: CryptoRng + ?Sized>(
        &self,
        key: &crate::storage::StorageKey,
        rng: &mut R,
    ) -> Result<alloc::vec::Vec<u8>> {
        crate::storage::seal(key, crate::storage::Kind::Identity, self.to_secret_bytes().as_ref(), rng)
    }

    /// Restore an identity saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`](crate::Error::Decrypt) for a wrong key or a modified blob, [`Error::Malformed`](crate::Error::Malformed) if it is not a
    /// blob of this kind or its contents do not parse, [`Error::UnsupportedVersion`](crate::Error::UnsupportedVersion) for a newer
    /// format, and [`Error::MessageTooLarge`](crate::Error::MessageTooLarge) for a blob over [`crate::storage::MAX_STATE_LEN`].
    pub fn import_encrypted(key: &crate::storage::StorageKey, bytes: &[u8]) -> Result<Self> {
        let secret = crate::storage::open(key, crate::storage::Kind::Identity, bytes)?;
        let arr: &[u8; 32] = secret.as_slice().try_into().map_err(|_| crate::Error::Malformed)?;
        Ok(Self::from_secret_bytes(arr))
    }

    fn from_signing_key(signing: sign::SigningKey) -> Self {
        let vk = signing.verifying_key();
        Self { public: IdentityKey { ed25519: vk, x25519: vk.to_x25519() }, signing }
    }

    /// The public identity key, which others see.
    pub fn public(&self) -> &IdentityKey {
        &self.public
    }

    /// Sign data with the identity key.
    pub(crate) fn sign(&self, message: &[u8]) -> sign::Signature {
        self.signing.sign(message)
    }

    /// The identity key as an X25519 private key, for PQXDH's DH1.
    pub(crate) fn x25519_private(&self) -> dh::PrivateKey {
        self.signing.to_x25519()
    }
}

/// A user's public identity key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityKey {
    ed25519: sign::VerifyingKey,
    x25519: dh::PublicKey,
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityKey({:?})", self.ed25519)
    }
}

impl IdentityKey {
    /// Parse a 32-byte Ed25519 public key. Rejects invalid and weak keys.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`](crate::Error::InvalidKey) for an invalid encoding or a weak (small-order) key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let ed25519 = sign::VerifyingKey::from_bytes(bytes)?;
        Ok(Self { x25519: ed25519.to_x25519(), ed25519 })
    }

    /// The 32-byte Ed25519 public key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.ed25519.to_bytes()
    }

    /// Verify a signature made by this identity (strict Ed25519).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`](crate::Error::InvalidSignature) if the signature does not verify.
    pub fn verify(&self, message: &[u8], signature: &sign::Signature) -> Result<()> {
        self.ed25519.verify(message, signature)
    }

    /// The identity key converted to X25519, for the handshake's DH steps.
    pub fn x25519(&self) -> &dh::PublicKey {
        &self.x25519
    }

    /// The Ed25519 public key.
    pub fn ed25519(&self) -> &sign::VerifyingKey {
        &self.ed25519
    }
}
