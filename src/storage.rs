//! Encrypted storage for identities, prekeys and sessions.
//!
//! The application owns persistence: this crate only turns state into an
//! opaque, encrypted, authenticated blob and back. The application supplies
//! a 32-byte [`StorageKey`], typically kept in the platform keystore (macOS
//! Keychain, Android Keystore, a browser's non-extractable `CryptoKey`
//! wrapping it, ...).
//!
//! Blob layout (version 1):
//!
//! ```text
//! "pqrs" (4) | version = 1 (1) | kind (1) | salt (32) | ChaCha20-Poly1305 ciphertext + tag
//! ```
//!
//! Each blob gets a fresh random 32-byte salt. HKDF-SHA-256 (salt = salt,
//! input = storage key, info = `pqratchet_Storage_v1`) gives a one-off AEAD
//! key and nonce, so no nonce is ever reused under the same storage key. The
//! 38-byte prefix is the associated data, so the kind and version cannot be
//! swapped without detection.
//!
//! **Rollback.** This layer cannot tell an older blob from the newest one.
//! A restored session never reuses a message key, even from an older blob:
//! [`crate::Session::import_encrypted`] salts its message keys with fresh
//! randomness until its next ratchet step (`docs/SPEC.md` §30). But the
//! messages an older state had already sent are lost (the peer refuses
//! their numbers as duplicates), and a state older than a ratchet step
//! of its own (a reply the peer has read) cannot talk to the peer at all any more; in the Triple Ratchet, neither
//! can one whose ML-KEM exchange the peer has already finished
//! ([`Error::SessionBehind`], `docs/SPEC.md` §30.3). In the Triple
//! Ratchet the peer then refuses the restored state's messages as
//! duplicates, so only the restored side sees a clear error. So
//! still overwrite the stored blob after every `encrypt` / `decrypt`, and
//! delete old copies (backups included).

use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::primitives::aead::{Aead, ChaCha20Poly1305, KEY_LEN, NONCE_LEN};
use crate::primitives::{SharedSecret, kdf};

/// Magic bytes at the start of every storage blob.
pub const MAGIC: &[u8; 4] = b"pqrs";
/// Storage format version.
pub const VERSION: u8 = 1;
const PREFIX_LEN: usize = 4 + 1 + 1 + 32;
const INFO: &[u8] = b"pqratchet_Storage_v1";
/// Largest decrypted state accepted (16 MiB), against memory exhaustion.
pub const MAX_STATE_LEN: usize = 16 << 20;

/// What a blob holds. Stored in (and authenticated by) the blob header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind {
    Identity = 1,
    PreKeys = 2,
    Session = 3,
    SealedSender = 4,
}

/// The application's key for encrypting saved state. Wiped on drop, not
/// `Clone`, redacted `Debug`.
pub struct StorageKey(SharedSecret);

impl fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StorageKey(<redacted>)")
    }
}

impl StorageKey {
    /// A new random storage key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut b = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(b.as_mut());
        Self(SharedSecret::from_bytes(*b))
    }

    /// Wrap 32 bytes the application keeps (for example in a keystore).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SharedSecret::from_bytes(bytes))
    }

    /// The 32 bytes, for the application to put in its keystore.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.0.as_bytes())
    }
}

impl zeroize::ZeroizeOnDrop for StorageKey {}

fn derive(key: &StorageKey, salt: &[u8]) -> Result<(Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN])> {
    let mut okm = Zeroizing::new([0u8; KEY_LEN + NONCE_LEN]);
    kdf::hkdf(kdf::Hash::Sha256, Some(salt), key.0.as_bytes(), INFO, okm.as_mut())?;
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(&okm[..KEY_LEN]);
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(&okm[KEY_LEN..]);
    Ok((k, n))
}

pub(crate) fn seal<R: CryptoRng + ?Sized>(key: &StorageKey, kind: Kind, state: &[u8], rng: &mut R) -> Result<Vec<u8>> {
    if state.len() > MAX_STATE_LEN {
        return Err(Error::MessageTooLarge);
    }
    let mut prefix = [0u8; PREFIX_LEN];
    prefix[..4].copy_from_slice(MAGIC);
    prefix[4] = VERSION;
    prefix[5] = kind as u8;
    rng.fill_bytes(&mut prefix[6..]);
    let (k, n) = derive(key, &prefix[6..])?;
    let ct = ChaCha20Poly1305::seal(&k, &n, &prefix, state)?;
    let mut out = Vec::with_capacity(PREFIX_LEN + ct.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn open(key: &StorageKey, kind: Kind, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < PREFIX_LEN + crate::primitives::aead::TAG_LEN || &blob[..4] != MAGIC {
        return Err(Error::Malformed);
    }
    if blob[4] != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if blob[5] != kind as u8 {
        return Err(Error::Malformed);
    }
    if blob.len() > PREFIX_LEN + MAX_STATE_LEN + crate::primitives::aead::TAG_LEN {
        return Err(Error::MessageTooLarge);
    }
    let (prefix, ct) = blob.split_at(PREFIX_LEN);
    let (k, n) = derive(key, &prefix[6..])?;
    Ok(Zeroizing::new(ChaCha20Poly1305::open(&k, &n, prefix, ct)?))
}

/// Fuzzing hook (built only under `cargo fuzz`): seal `state` as each kind
/// of blob and import it, so the state parsers behind the AEAD are reached.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_seal_and_import(key: &StorageKey, state: &[u8]) -> bool {
    struct Zero;
    impl rand_core::TryRng for Zero {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
            dst.fill(0);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Zero {}
    let mut ok = false;
    if let Ok(b) = seal(key, Kind::Session, state, &mut Zero) {
        ok |= crate::Session::import_encrypted(key, &b, &mut Zero).is_ok();
    }
    if let Ok(b) = seal(key, Kind::PreKeys, state, &mut Zero) {
        ok |= crate::handshake::PreKeySecrets::import_encrypted(key, &b).is_ok();
    }
    if let Ok(b) = seal(key, Kind::Identity, state, &mut Zero) {
        ok |= crate::IdentityKeyPair::import_encrypted(key, &b).is_ok();
    }
    if let Ok(b) = seal(key, Kind::SealedSender, state, &mut Zero) {
        ok |= crate::sealed::RecipientKeyPair::import_encrypted(key, &b).is_ok();
    }
    ok
}
