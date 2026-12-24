//! Prekeys and prekey bundles: what Bob publishes so strangers can reach him.
//!
//! A "prekey" is a key Bob makes *ahead of time* and uploads to a server, so
//! Alice can start a conversation while Bob is offline. There are four kinds:
//!
//! | Kind | Type | Signed? | Lifetime |
//! |------|------|---------|----------|
//! | signed prekey | X25519 | yes | weeks, then rotated |
//! | one-time prekey | X25519 | no | used once, then deleted |
//! | one-time KEM prekey | ML-KEM-1024 | yes | used once, then deleted |
//! | last-resort KEM prekey | ML-KEM-1024 | yes | used when one-time KEM prekeys run out |

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::codec;
use crate::error::{Error, Result};
use crate::keys::{IdentityKey, IdentityKeyPair, IdentitySignature, Purpose};
use crate::primitives::dh;
use crate::primitives::kem::mlkem1024;
use crate::storage::{self, StorageKey};

/// Identifies a prekey so Bob knows which private key Alice used.
/// Not secret and not security-critical (PQXDH §4.10).
pub type PreKeyId = u32;

/// An X25519 prekey signed by Bob's identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPreKey {
    /// Identifier.
    pub id: PreKeyId,
    /// The public key.
    pub public: dh::PublicKey,
    /// Bob's identity signature over `EncodeEC(public)` (Ed25519 for a
    /// classic identity, composite for a hybrid one; SPEC §26.1).
    pub signature: IdentitySignature,
}

/// An X25519 one-time prekey (not signed, as in the spec).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimePreKey {
    /// Identifier.
    pub id: PreKeyId,
    /// The public key.
    pub public: dh::PublicKey,
}

/// An ML-KEM-1024 prekey signed by Bob's identity key (one-time or last-resort).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedKemPreKey {
    /// Identifier.
    pub id: PreKeyId,
    /// The public (encapsulation) key.
    pub public: mlkem1024::EncapsulationKey,
    /// Bob's identity signature over `EncodeKEM(public)`.
    pub signature: IdentitySignature,
}

/// What Alice downloads to start a conversation with Bob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyBundle {
    /// Bob's identity key.
    pub identity: IdentityKey,
    /// Bob's current signed X25519 prekey.
    pub signed_prekey: SignedPreKey,
    /// A one-time KEM prekey if the server has one left, else the last-resort one.
    pub kem_prekey: SignedKemPreKey,
    /// An X25519 one-time prekey, if the server has one left.
    pub one_time_prekey: Option<OneTimePreKey>,
}

impl PreKeyBundle {
    /// Check both prekey signatures against the bundle's identity key.
    /// [`crate::handshake::initiate`] always calls this first.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if either prekey signature does not verify.
    pub fn verify(&self) -> Result<()> {
        let spk = self.identity.verify(
            Purpose::SignedPreKey,
            &self.signed_prekey.public.encode(),
            &self.signed_prekey.signature,
        );
        let kem =
            self.identity.verify(Purpose::KemPreKey, &encode_kem(&self.kem_prekey.public), &self.kem_prekey.signature);
        spk.and(kem)
    }
}

/// PQXDH `EncodeKEM`: a one-byte KEM type identifier followed by the key.
pub(crate) fn encode_kem(key: &mlkem1024::EncapsulationKey) -> Vec<u8> {
    let bytes = key.to_bytes();
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(mlkem1024::KEY_TYPE_ID);
    out.extend_from_slice(&bytes);
    out
}

/// Everything public that Bob uploads to the server.
///
/// [`Self::next_bundle`] does the server's job in tests and examples: hand
/// out one bundle, giving each one-time prekey to at most one person.
#[derive(Clone, Debug)]
pub struct PreKeyUpload {
    /// Bob's identity key.
    pub identity: IdentityKey,
    /// Current signed X25519 prekey.
    pub signed_prekey: SignedPreKey,
    /// Last-resort ML-KEM prekey.
    pub last_resort_kem_prekey: SignedKemPreKey,
    /// X25519 one-time prekeys.
    pub one_time_prekeys: Vec<OneTimePreKey>,
    /// ML-KEM one-time prekeys.
    pub kem_one_time_prekeys: Vec<SignedKemPreKey>,
}

impl PreKeyUpload {
    /// Hand out one bundle, removing the one-time prekeys it uses.
    pub fn next_bundle(&mut self) -> PreKeyBundle {
        let kem_prekey = if self.kem_one_time_prekeys.is_empty() {
            self.last_resort_kem_prekey.clone()
        } else {
            self.kem_one_time_prekeys.remove(0)
        };
        let one_time_prekey =
            if self.one_time_prekeys.is_empty() { None } else { Some(self.one_time_prekeys.remove(0)) };
        PreKeyBundle {
            identity: self.identity.clone(),
            signed_prekey: self.signed_prekey.clone(),
            kem_prekey,
            one_time_prekey,
        }
    }
}

/// How many one-time prekeys to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreKeyOptions {
    /// Number of X25519 one-time prekeys.
    pub one_time_prekeys: usize,
    /// Number of ML-KEM-1024 one-time prekeys.
    pub kem_one_time_prekeys: usize,
}

impl Default for PreKeyOptions {
    fn default() -> Self {
        Self { one_time_prekeys: 10, kem_one_time_prekeys: 10 }
    }
}

/// The ids of the private prekeys a [`PreKeySecrets::resign_rotated`] left in
/// the store for the grace period; give it back to
/// [`PreKeySecrets::remove_retired`] to delete them. Not secret, but it is
/// state worth saving until the grace period ends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetiredPreKeys {
    ids: Vec<PreKeyId>,
}

impl RetiredPreKeys {
    /// The retired prekey ids.
    pub fn ids(&self) -> &[PreKeyId] {
        &self.ids
    }

    /// Rebuild from saved ids ([`Self::ids`]).
    pub fn from_ids(ids: Vec<PreKeyId>) -> Self {
        Self { ids }
    }
}

/// Bob's private prekeys. Keep these on Bob's device only.
///
/// One-time keys are removed by [`crate::handshake::accept`] after use, which
/// is what stops a one-time prekey from being used twice.
pub struct PreKeySecrets {
    next_id: PreKeyId,
    // Keys are boxed so they keep one heap address: a `BTreeMap` moves its
    // values between nodes as it grows and shrinks, and each move would
    // leave an unwiped copy in freed memory (security review F2).
    signed: BTreeMap<PreKeyId, Box<dh::PrivateKey>>,
    one_time: BTreeMap<PreKeyId, Box<dh::PrivateKey>>,
    kem_one_time: BTreeMap<PreKeyId, Box<mlkem1024::DecapsulationKey>>,
    kem_last_resort: BTreeMap<PreKeyId, Box<mlkem1024::DecapsulationKey>>,
}

impl fmt::Debug for PreKeySecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreKeySecrets")
            .field("signed", &self.signed.len())
            .field("one_time", &self.one_time.len())
            .field("kem_one_time", &self.kem_one_time.len())
            .field("kem_last_resort", &self.kem_last_resort.len())
            .finish_non_exhaustive()
    }
}

/// Where a KEM prekey was found.
pub(crate) enum KemSlot {
    OneTime,
    LastResort,
}

impl PreKeySecrets {
    /// Create a full set of prekeys for `identity`: one signed prekey, one
    /// last-resort KEM prekey and the requested one-time prekeys.
    ///
    /// Returns the public part to upload and the private part to keep.
    pub fn generate<R: CryptoRng + ?Sized>(
        identity: &IdentityKeyPair,
        options: PreKeyOptions,
        rng: &mut R,
    ) -> (PreKeyUpload, PreKeySecrets) {
        let mut secrets = PreKeySecrets {
            next_id: 1,
            signed: BTreeMap::new(),
            one_time: BTreeMap::new(),
            kem_one_time: BTreeMap::new(),
            kem_last_resort: BTreeMap::new(),
        };
        let signed_prekey = secrets.rotate_signed_prekey(identity, rng);
        let last_resort_kem_prekey = secrets.rotate_last_resort_kem_prekey(identity, rng);
        let kem_one_time_prekeys = secrets.add_kem_one_time_prekeys(identity, options.kem_one_time_prekeys, rng);
        let one_time_prekeys = secrets.add_one_time_prekeys(options.one_time_prekeys, rng);
        let upload = PreKeyUpload {
            identity: identity.public().clone(),
            signed_prekey,
            last_resort_kem_prekey,
            one_time_prekeys,
            kem_one_time_prekeys,
        };
        (upload, secrets)
    }

    fn take_id(&mut self) -> PreKeyId {
        let id = self.next_id;
        // u32 ids: 4 billion prekeys per device is far beyond any real use.
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    /// Make a new signed X25519 prekey. Old ones are kept so messages already
    /// in flight still work; delete them later with [`Self::remove_signed_prekey`].
    pub fn rotate_signed_prekey<R: CryptoRng + ?Sized>(
        &mut self,
        identity: &IdentityKeyPair,
        rng: &mut R,
    ) -> SignedPreKey {
        let id = self.take_id();
        let sk = dh::PrivateKey::generate(rng);
        let public = sk.public_key();
        let signature = identity.sign_prekey(Purpose::SignedPreKey, &public.encode(), rng);
        self.signed.insert(id, Box::new(sk));
        SignedPreKey { id, public, signature }
    }

    /// Delete an old signed prekey (forward secrecy for its past sessions).
    pub fn remove_signed_prekey(&mut self, id: PreKeyId) -> bool {
        self.signed.remove(&id).is_some()
    }

    /// Make a new last-resort KEM prekey. Old ones are kept until removed.
    pub fn rotate_last_resort_kem_prekey<R: CryptoRng + ?Sized>(
        &mut self,
        identity: &IdentityKeyPair,
        rng: &mut R,
    ) -> SignedKemPreKey {
        let (id, prekey, dk) = self.new_kem_prekey(identity, rng);
        self.kem_last_resort.insert(id, dk);
        prekey
    }

    /// Delete an old last-resort KEM prekey.
    pub fn remove_last_resort_kem_prekey(&mut self, id: PreKeyId) -> bool {
        self.kem_last_resort.remove(&id).is_some()
    }

    fn new_kem_prekey<R: CryptoRng + ?Sized>(
        &mut self,
        identity: &IdentityKeyPair,
        rng: &mut R,
    ) -> (PreKeyId, SignedKemPreKey, Box<mlkem1024::DecapsulationKey>) {
        let id = self.take_id();
        let dk = Box::new(mlkem1024::DecapsulationKey::generate(rng));
        let public = dk.encapsulation_key();
        let signature = identity.sign_prekey(Purpose::KemPreKey, &encode_kem(&public), rng);
        (id, SignedKemPreKey { id, public, signature }, dk)
    }

    /// Add `n` X25519 one-time prekeys; upload the returned public parts.
    pub fn add_one_time_prekeys<R: CryptoRng + ?Sized>(&mut self, n: usize, rng: &mut R) -> Vec<OneTimePreKey> {
        (0..n)
            .map(|_| {
                let id = self.take_id();
                let sk = dh::PrivateKey::generate(rng);
                let public = sk.public_key();
                self.one_time.insert(id, Box::new(sk));
                OneTimePreKey { id, public }
            })
            .collect()
    }

    /// Add `n` ML-KEM-1024 one-time prekeys; upload the returned public parts.
    pub fn add_kem_one_time_prekeys<R: CryptoRng + ?Sized>(
        &mut self,
        identity: &IdentityKeyPair,
        n: usize,
        rng: &mut R,
    ) -> Vec<SignedKemPreKey> {
        (0..n)
            .map(|_| {
                let (id, prekey, dk) = self.new_kem_prekey(identity, rng);
                self.kem_one_time.insert(id, dk);
                prekey
            })
            .collect()
    }

    /// Re-sign every prekey held with `identity` and return a full upload.
    /// This signs the **same** keys again, which is right for an ordinary
    /// re-upload but not for an identity upgrade: use
    /// [`Self::resign_rotated`] then, or a classic bundle signed earlier stays
    /// valid (SPEC §26.6). The newest signed and
    /// last-resort prekeys become the current ones. Replace everything the
    /// server holds for this user with the result.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownPreKey`] if there is no signed or no last-resort KEM prekey.
    pub fn resign<R: CryptoRng + ?Sized>(&self, identity: &IdentityKeyPair, rng: &mut R) -> Result<PreKeyUpload> {
        let sign_kem = |id: PreKeyId, dk: &mlkem1024::DecapsulationKey, rng: &mut R| {
            let public = dk.encapsulation_key();
            let signature = identity.sign_prekey(Purpose::KemPreKey, &encode_kem(&public), rng);
            SignedKemPreKey { id, public, signature }
        };
        let (&spk_id, spk) = self.signed.iter().next_back().ok_or(Error::UnknownPreKey)?;
        let public = spk.public_key();
        let signature = identity.sign_prekey(Purpose::SignedPreKey, &public.encode(), rng);
        let (&lr_id, lr) = self.kem_last_resort.iter().next_back().ok_or(Error::UnknownPreKey)?;
        let last_resort_kem_prekey = sign_kem(lr_id, lr, rng);
        let kem_one_time_prekeys = self.kem_one_time.iter().map(|(&id, dk)| sign_kem(id, dk, rng)).collect();
        let one_time_prekeys =
            self.one_time.iter().map(|(&id, k)| OneTimePreKey { id, public: k.public_key() }).collect();
        Ok(PreKeyUpload {
            identity: identity.public().clone(),
            signed_prekey: SignedPreKey { id: spk_id, public, signature },
            last_resort_kem_prekey,
            one_time_prekeys,
            kem_one_time_prekeys,
        })
    }

    /// Like [`Self::resign`], but with **new** signed, last-resort and ML-KEM
    /// one-time prekeys, so the upload shares no signed key with any bundle
    /// signed by the old (classic) identity. Use it, not `resign`, when
    /// upgrading to a hybrid identity ([`IdentityKeyPair::upgrade`], SPEC
    /// §26.6): `resign` signs the *same* keys again, so a classic bundle the
    /// server still holds keeps working and a server can serve it to
    /// contacts who have not seen the upgrade, who then authenticate Bob
    /// with Ed25519 alone. Once the old private prekeys are gone, those
    /// bundles are dead.
    ///
    /// The old private prekeys stay in this store, so contacts who already
    /// fetched the old bundle can still reach Bob during the grace period
    /// (accept with [`IdentityKeyPair::to_classic`], SPEC §26.6). The second
    /// return value names them: pass it to [`Self::remove_retired`] when the
    /// grace period ends. Until then, a plain [`Self::resign`] would sign
    /// the old ML-KEM one-time prekeys again, so keep the value and remove
    /// them promptly. X25519 one-time prekeys are unsigned and carry over.
    /// Replace everything the server holds for this user with the upload.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownPreKey`] if there is no signed or no last-resort KEM
    /// prekey (nothing is changed).
    pub fn resign_rotated<R: CryptoRng + ?Sized>(
        &mut self,
        identity: &IdentityKeyPair,
        rng: &mut R,
    ) -> Result<(PreKeyUpload, RetiredPreKeys)> {
        if self.signed.is_empty() || self.kem_last_resort.is_empty() {
            return Err(Error::UnknownPreKey);
        }
        let retired = RetiredPreKeys {
            ids: self
                .signed
                .keys()
                .chain(self.kem_last_resort.keys())
                .chain(self.kem_one_time.keys())
                .copied()
                .collect(),
        };
        let kem_count = self.kem_one_time.len();
        let signed_prekey = self.rotate_signed_prekey(identity, rng);
        let last_resort_kem_prekey = self.rotate_last_resort_kem_prekey(identity, rng);
        let kem_one_time_prekeys = self.add_kem_one_time_prekeys(identity, kem_count, rng);
        let one_time_prekeys =
            self.one_time.iter().map(|(&id, k)| OneTimePreKey { id, public: k.public_key() }).collect();
        let upload = PreKeyUpload {
            identity: identity.public().clone(),
            signed_prekey,
            last_resort_kem_prekey,
            one_time_prekeys,
            kem_one_time_prekeys,
        };
        Ok((upload, retired))
    }

    /// Delete the private prekeys a [`Self::resign_rotated`] retired (those
    /// still present), ending their grace period. Returns how many were
    /// deleted. Forward secrecy for sessions begun with them starts here.
    pub fn remove_retired(&mut self, retired: &RetiredPreKeys) -> usize {
        let mut n = 0;
        for id in &retired.ids {
            n += usize::from(self.signed.remove(id).is_some());
            n += usize::from(self.kem_last_resort.remove(id).is_some());
            n += usize::from(self.kem_one_time.remove(id).is_some());
        }
        n
    }

    /// How many X25519 one-time prekeys are left (so the app knows when to top up).
    pub fn one_time_prekey_count(&self) -> usize {
        self.one_time.len()
    }

    /// How many ML-KEM one-time prekeys are left.
    pub fn kem_one_time_prekey_count(&self) -> usize {
        self.kem_one_time.len()
    }

    /// Serialise every private prekey for encrypted storage
    /// ([`Self::export_encrypted`]). Wiped on drop.
    ///
    /// Layout: `next_id u32`, then four lists (signed, one-time,
    /// KEM one-time, KEM last-resort), each `count u32 | count × (id u32 |
    /// key)` where X25519 keys are 32 bytes and ML-KEM keys their 64-byte seed.
    pub(crate) fn to_state_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let len = 4
            + 4 * 4
            + (self.signed.len() + self.one_time.len()) * 36
            + (self.kem_one_time.len() + self.kem_last_resort.len()) * (4 + mlkem1024::SEED_LEN);
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        codec::put_u32(&mut out, self.next_id);
        for map in [&self.signed, &self.one_time] {
            codec::put_u32(&mut out, codec::len_u32(map.len())?);
            for (id, k) in map {
                codec::put_u32(&mut out, *id);
                out.extend_from_slice(k.to_bytes().as_ref());
            }
        }
        for map in [&self.kem_one_time, &self.kem_last_resort] {
            codec::put_u32(&mut out, codec::len_u32(map.len())?);
            for (id, k) in map {
                codec::put_u32(&mut out, *id);
                out.extend_from_slice(k.to_seed().as_ref());
            }
        }
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    /// Strict inverse of [`Self::to_state_bytes`].
    pub(crate) fn from_state_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = codec::Reader::new(bytes);
        let next_id = r.u32()?;
        let dh_map = |r: &mut codec::Reader<'_>| -> Result<BTreeMap<PreKeyId, Box<dh::PrivateKey>>> {
            let n = r.count(36)?;
            let mut m = BTreeMap::new();
            for _ in 0..n {
                let id = r.u32()?;
                if m.insert(id, Box::new(dh::PrivateKey::from_bytes(r.array()?))).is_some() {
                    return Err(Error::Malformed);
                }
            }
            Ok(m)
        };
        let signed = dh_map(&mut r)?;
        let one_time = dh_map(&mut r)?;
        let kem_map = |r: &mut codec::Reader<'_>| -> Result<BTreeMap<PreKeyId, Box<mlkem1024::DecapsulationKey>>> {
            let n = r.count(4 + mlkem1024::SEED_LEN)?;
            let mut m = BTreeMap::new();
            for _ in 0..n {
                let id = r.u32()?;
                let seed = Zeroizing::new(r.array::<{ mlkem1024::SEED_LEN }>()?);
                if m.insert(id, Box::new(mlkem1024::DecapsulationKey::from_seed(&seed))).is_some() {
                    return Err(Error::Malformed);
                }
            }
            Ok(m)
        };
        let kem_one_time = kem_map(&mut r)?;
        let kem_last_resort = kem_map(&mut r)?;
        r.finish()?;
        Ok(Self { next_id, signed, one_time, kem_one_time, kem_last_resort })
    }

    /// Encrypt all private prekeys under `key` for storage (see
    /// [`crate::storage`]). Store the result in place of the previous export.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLarge`] if the state is larger than [`crate::storage::MAX_STATE_LEN`];
    /// [`Error::Encrypt`] only if the AEAD itself fails.
    pub fn export_encrypted<R: CryptoRng + ?Sized>(&self, key: &StorageKey, rng: &mut R) -> Result<Vec<u8>> {
        storage::seal(key, storage::Kind::PreKeys, &self.to_state_bytes()?, rng)
    }

    /// Restore prekeys saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong key or a modified blob, [`Error::Malformed`] if it is not a
    /// blob of this kind or its contents do not parse, [`Error::UnsupportedVersion`] for a newer
    /// format, and [`Error::MessageTooLarge`] for a blob over [`crate::storage::MAX_STATE_LEN`].
    pub fn import_encrypted(key: &StorageKey, bytes: &[u8]) -> Result<Self> {
        Self::from_state_bytes(&storage::open(key, storage::Kind::PreKeys, bytes)?)
    }

    pub(crate) fn signed(&self, id: PreKeyId) -> Result<&dh::PrivateKey> {
        self.signed.get(&id).map(|k| &**k).ok_or(Error::UnknownPreKey)
    }

    pub(crate) fn one_time(&self, id: PreKeyId) -> Result<&dh::PrivateKey> {
        self.one_time.get(&id).map(|k| &**k).ok_or(Error::UnknownPreKey)
    }

    pub(crate) fn kem(&self, id: PreKeyId) -> Result<(&mlkem1024::DecapsulationKey, KemSlot)> {
        if let Some(k) = self.kem_one_time.get(&id) {
            Ok((&**k, KemSlot::OneTime))
        } else if let Some(k) = self.kem_last_resort.get(&id) {
            Ok((&**k, KemSlot::LastResort))
        } else {
            Err(Error::UnknownPreKey)
        }
    }

    /// Delete used one-time keys. Dropping them wipes the private bytes.
    pub(crate) fn consume(&mut self, one_time: Option<PreKeyId>, kem: (PreKeyId, KemSlot)) {
        if let Some(id) = one_time {
            self.one_time.remove(&id);
        }
        if let (id, KemSlot::OneTime) = kem {
            self.kem_one_time.remove(&id);
        }
    }
}
