//! Long-term identity keys.
//!
//! Each user has one identity key pair for life (or until they reinstall).
//! There are two kinds (SPEC §2, §26.2):
//!
//! * **Hybrid** (v2, the default): an Ed25519 key *and* an ML-DSA-65 key.
//!   Every signature is an RFC 10073 composite signature that is valid only
//!   if both halves verify, so a forger has to break both algorithms.
//! * **Classic** (v1): Ed25519 only. Still accepted, so existing users and
//!   sessions keep working; [`IdentityKeyPair::upgrade`] migrates one.
//!
//! In both, the Ed25519 key, converted to X25519, takes part in the
//! handshake's Diffie-Hellman exchanges. The ML-DSA key only signs.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::primitives::{composite, dh, mldsa, sign};

/// Type byte of an encoded classic identity key.
pub const CLASSIC_TYPE: u8 = 0x01;
/// Type byte of an encoded hybrid identity key.
pub const HYBRID_TYPE: u8 = 0x02;
/// `Enc(IK)` length of a classic identity: type byte + Ed25519 key.
pub const CLASSIC_ENCODED_LEN: usize = 1 + 32;
/// `Enc(IK)` length of a hybrid identity: type byte + `pk_ml || pk_ed`.
pub const HYBRID_ENCODED_LEN: usize = 1 + composite::PUBLIC_KEY_LEN;

/// What a signature by an identity key is for. Each purpose has its own
/// RFC 10073 context string (SPEC §26.1), so a signature made for one
/// purpose never verifies for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Purpose {
    /// A signed X25519 prekey. Body: `EncodeEC(SPK)`.
    SignedPreKey,
    /// A signed ML-KEM prekey. Body: `EncodeKEM(PQPK)`.
    KemPreKey,
    /// The cross-signature of an identity upgrade (§26.6). Empty body.
    IdentityUpgrade,
    /// Alice's optional signature over the handshake transcript (§26.4).
    Initiator,
    /// The binding of an MLS leaf signature key to this identity, carried
    /// in a `pqratchet-groups` credential (§28.3). Hybrid identities only.
    GroupCredential,
    /// A key-transparency log's signed tree head (SPEC §27). Body:
    /// `TreeHeadTBS`. Only hybrid keys may sign for it.
    TransparencyTreeHead,
    /// A sealed-sender recipient key (§29.5). Body: `id || EncodeEC(X) ||
    /// EncodeKEM(K)`. Hybrid identities only.
    SealedSenderKey,
    /// A transport's proof that the peer holds the identity it claims: a
    /// signature over a fresh challenge from the other side. Body: whatever
    /// the transport binds (the demo chat signs `challenge || Enc(IK_verifier)
    /// || Enc(IK_prover)`). Hybrid identities only. Its own purpose, so a
    /// verifier who picks the challenge can never obtain a signature that is
    /// valid for any other purpose (for example a handshake transcript).
    ConnectionChallenge,
}

impl Purpose {
    /// The RFC 10073 `ctx` for this purpose.
    pub fn context(self) -> &'static [u8] {
        match self {
            Purpose::SignedPreKey => b"pqratchet_v2_SignedPreKey",
            Purpose::KemPreKey => b"pqratchet_v2_KemPreKey",
            Purpose::IdentityUpgrade => b"pqratchet_v2_IdentityUpgrade",
            Purpose::Initiator => b"pqratchet_v2_Initiator",
            Purpose::GroupCredential => b"pqratchet_v2_GroupCredential",
            Purpose::TransparencyTreeHead => b"pqratchet_v2_TransparencyTreeHead",
            Purpose::SealedSenderKey => b"pqratchet_v2_SealedSenderKey",
            Purpose::ConnectionChallenge => b"pqratchet_v2_ConnectionChallenge",
        }
    }

    /// Whether a classic (v1) identity may sign for this purpose.
    fn classic_allowed(self) -> bool {
        matches!(self, Purpose::SignedPreKey | Purpose::KemPreKey)
    }
}

/// A signature by an identity key: plain Ed25519 for a classic identity,
/// a composite ML-DSA-65 + Ed25519 signature for a hybrid one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentitySignature {
    /// Ed25519 over the bare body, exactly as in v1.
    Classic(sign::Signature),
    /// RFC 10073 composite signature over `Enc(IK) || body` with the
    /// purpose's context string.
    Hybrid(composite::Signature),
}

impl IdentitySignature {
    /// Encoded length: 64 (classic) or 3373 (hybrid).
    pub fn len(&self) -> usize {
        match self {
            IdentitySignature::Classic(_) => sign::SIGNATURE_LEN,
            IdentitySignature::Hybrid(_) => composite::SIGNATURE_LEN,
        }
    }

    /// Never empty; present for API completeness.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Append the raw signature bytes to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        match self {
            IdentitySignature::Classic(s) => out.extend_from_slice(&s.to_bytes()),
            IdentitySignature::Hybrid(s) => s.write_to(out),
        }
    }

    /// The raw signature bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len());
        self.write_to(&mut out);
        out
    }
}

/// A user's long-term identity: private and public parts.
///
/// Wiped on drop, not `Clone`, `Debug` is redacted.
pub struct IdentityKeyPair {
    signing: sign::SigningKey,
    mldsa: Option<Box<mldsa::SigningKey>>,
    public: IdentityKey,
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair").field("public", &self.public).finish_non_exhaustive()
    }
}

impl IdentityKeyPair {
    /// Create a new random **hybrid** identity (Ed25519 + ML-DSA-65).
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let ed = sign::SigningKey::generate(rng);
        let ml = mldsa::SigningKey::generate(rng);
        Self::from_parts(ed, Some(Box::new(ml)))
    }

    /// Create a new random **classic** (v1, Ed25519-only) identity.
    ///
    /// Only for tests and for applications that must still talk to
    /// pqratchet 0.1 peers. New identities should use [`Self::generate`].
    #[deprecated(note = "classic identities are not quantum-safe; use `generate` (SPEC §26.2)")]
    pub fn generate_classic<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self::from_parts(sign::SigningKey::generate(rng), None)
    }

    /// Restore an identity from its secret (see [`Self::to_secret_bytes`]):
    /// 32 bytes for a classic identity, 64 (`seed_ml || seed_ed`, the RFC
    /// 10073 private-key format) for a hybrid one.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for any other length.
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self> {
        match secret.len() {
            32 => {
                let ed: &[u8; 32] = secret.try_into().map_err(|_| Error::InvalidLength)?;
                Ok(Self::from_parts(sign::SigningKey::from_bytes(ed), None))
            }
            composite::PRIVATE_KEY_LEN => {
                let (ml, ed) = secret.split_at(mldsa::SEED_LEN);
                let ml: &[u8; mldsa::SEED_LEN] = ml.try_into().map_err(|_| Error::InvalidLength)?;
                let ed: &[u8; 32] = ed.try_into().map_err(|_| Error::InvalidLength)?;
                Ok(Self::from_parts(sign::SigningKey::from_bytes(ed), Some(Box::new(mldsa::SigningKey::from_seed(ml)))))
            }
            _ => Err(Error::InvalidLength),
        }
    }

    /// The secret, for the app to store encrypted. Highly sensitive.
    /// 32 bytes (classic) or 64 bytes (hybrid: `seed_ml || seed_ed`).
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(composite::PRIVATE_KEY_LEN));
        if let Some(ml) = &self.mldsa {
            out.extend_from_slice(ml.to_seed().as_ref());
        }
        out.extend_from_slice(self.signing.to_bytes().as_ref());
        out
    }

    /// Encrypt the identity secret under `key` for storage.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLarge`] if the state is larger than [`crate::storage::MAX_STATE_LEN`];
    /// [`Error::Encrypt`] only if the AEAD itself fails.
    pub fn export_encrypted<R: CryptoRng + ?Sized>(
        &self,
        key: &crate::storage::StorageKey,
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        crate::storage::seal(key, crate::storage::Kind::Identity, &self.to_secret_bytes(), rng)
    }

    /// Restore an identity saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong key or a modified blob, [`Error::Malformed`] if it is not a
    /// blob of this kind or its contents do not parse, [`Error::UnsupportedVersion`] for a newer
    /// format, and [`Error::MessageTooLarge`] for a blob over [`crate::storage::MAX_STATE_LEN`].
    pub fn import_encrypted(key: &crate::storage::StorageKey, bytes: &[u8]) -> Result<Self> {
        let secret = crate::storage::open(key, crate::storage::Kind::Identity, bytes)?;
        Self::from_secret_bytes(&secret).map_err(|_| Error::Malformed)
    }

    fn from_parts(signing: sign::SigningKey, mldsa: Option<Box<mldsa::SigningKey>>) -> Self {
        let vk = signing.verifying_key();
        let public = IdentityKey {
            ed25519: vk,
            x25519: vk.to_x25519(),
            mldsa: mldsa.as_ref().map(|k| k.verifying_key().clone()),
        };
        Self { signing, mldsa, public }
    }

    /// The public identity key, which others see.
    pub fn public(&self) -> &IdentityKey {
        &self.public
    }

    /// Whether this is a hybrid (post-quantum) identity.
    pub fn is_hybrid(&self) -> bool {
        self.mldsa.is_some()
    }

    /// Migrate a classic identity (SPEC §26.6): keep the same Ed25519 key,
    /// add a fresh ML-DSA-65 key, and cross-sign the new public key.
    ///
    /// Publish the returned [`IdentityUpgrade`] so contacts who pinned the
    /// old key can accept the new one without a warning, and re-sign the
    /// prekeys with [`crate::handshake::PreKeySecrets::resign`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if this identity is already hybrid.
    pub fn upgrade<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> Result<(IdentityKeyPair, IdentityUpgrade)> {
        if self.is_hybrid() {
            return Err(Error::InvalidKey);
        }
        let ed = sign::SigningKey::from_bytes(&self.signing.to_bytes());
        let new = Self::from_parts(ed, Some(Box::new(mldsa::SigningKey::generate(rng))));
        let signature = new.sign_for(Purpose::IdentityUpgrade, &[], rng)?;
        let upgrade = IdentityUpgrade { identity: new.public.clone(), signature };
        Ok((new, upgrade))
    }

    /// The classic (v1) identity with the same Ed25519 key: for the grace
    /// period after [`Self::upgrade`], to accept version-1 prekey messages
    /// that contacts built from the old bundle before they saw the upgrade
    /// (SPEC §26.6). Keep the old prekeys only as long as such messages may
    /// still arrive.
    pub fn to_classic(&self) -> IdentityKeyPair {
        Self::from_parts(sign::SigningKey::from_bytes(&self.signing.to_bytes()), None)
    }

    /// Sign a key-transparency tree head (SPEC §27) with this key, acting
    /// as a log's signing key. Used by the `pqratchet-kt` crate, whose
    /// `LogSigningKey` wraps it (SPEC §27.12); a user's own identity
    /// should never be a log key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if this is a classic identity: log signatures
    /// are always hybrid.
    pub fn sign_tree_head<R: CryptoRng + ?Sized>(&self, body: &[u8], rng: &mut R) -> Result<IdentitySignature> {
        self.sign_for(Purpose::TransparencyTreeHead, body, rng)
    }

    /// Sign `body` for `purpose` (SPEC §26.1).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if a classic identity is asked to sign for a
    /// purpose only hybrid identities have.
    pub(crate) fn sign_for<R: CryptoRng + ?Sized>(
        &self,
        purpose: Purpose,
        body: &[u8],
        rng: &mut R,
    ) -> Result<IdentitySignature> {
        match &self.mldsa {
            None if purpose.classic_allowed() => Ok(IdentitySignature::Classic(self.signing.sign(body))),
            None => Err(Error::InvalidKey),
            Some(ml) => {
                let m = self.public.signed_message(body);
                Ok(IdentitySignature::Hybrid(composite::sign(ml, &self.signing, purpose.context(), &m, rng)?))
            }
        }
    }

    /// [`Self::sign_for`] for the prekey purposes, which cannot fail: the
    /// context strings are fixed and short, a classic key may sign them,
    /// and an ML-DSA signature fails only after 4 × 814 rejected attempts
    /// (probability below 2^-1000, FIPS 204 Appendix C).
    pub(crate) fn sign_prekey<R: CryptoRng + ?Sized>(
        &self,
        purpose: Purpose,
        body: &[u8],
        rng: &mut R,
    ) -> IdentitySignature {
        match self.sign_for(purpose, body, rng) {
            Ok(s) => s,
            Err(_) => unreachable!("prekey signatures cannot fail (see doc comment)"),
        }
    }

    /// Sign the body of a group credential (SPEC §28.3): the binding of an
    /// MLS leaf signature key to this identity, used by the
    /// `pqratchet-groups` crate. Only [`Purpose::GroupCredential`] can be
    /// signed this way, so the result can never pass as a prekey,
    /// upgrade or initiator signature.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a classic identity: group chats need a
    /// hybrid one.
    pub fn sign_group_credential<R: CryptoRng + ?Sized>(&self, body: &[u8], rng: &mut R) -> Result<IdentitySignature> {
        self.sign_for(Purpose::GroupCredential, body, rng)
    }

    /// Prove to a verifier that this side holds its identity key, by signing
    /// a transport's challenge (`Purpose::ConnectionChallenge`). The verifier
    /// checks it with `IdentityKey::verify(Purpose::ConnectionChallenge, ..)`.
    /// Only that purpose can be signed this way, so the result can never pass
    /// as a prekey, upgrade, initiator or group-credential signature, even
    /// when the verifier chose the body.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a classic identity: this purpose is hybrid
    /// only.
    pub fn sign_connection_challenge<R: CryptoRng + ?Sized>(
        &self,
        body: &[u8],
        rng: &mut R,
    ) -> Result<IdentitySignature> {
        self.sign_for(Purpose::ConnectionChallenge, body, rng)
    }

    /// The identity key as an X25519 private key, for PQXDH's DH1.
    pub(crate) fn x25519_private(&self) -> dh::PrivateKey {
        self.signing.to_x25519()
    }
}

/// A user's public identity key: classic (Ed25519) or hybrid
/// (ML-DSA-65 + Ed25519).
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityKey {
    ed25519: sign::VerifyingKey,
    x25519: dh::PublicKey,
    mldsa: Option<mldsa::VerifyingKey>,
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.mldsa {
            None => write!(f, "IdentityKey(classic, {:?})", self.ed25519),
            Some(ml) => write!(f, "IdentityKey(hybrid, {:?}, {ml:?})", self.ed25519),
        }
    }
}

impl IdentityKey {
    /// Parse a 32-byte v1 Ed25519 public key. Rejects invalid and weak keys.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for an invalid encoding or a weak (small-order) key.
    pub fn from_classic_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let ed25519 = sign::VerifyingKey::from_bytes(bytes)?;
        Ok(Self { x25519: ed25519.to_x25519(), ed25519, mldsa: None })
    }

    /// Parse `Enc(IK)`: `0x01 || pk_ed` (33 bytes) or
    /// `0x02 || pk_ml || pk_ed` (1985 bytes).
    ///
    /// A bare 32-byte Ed25519 key, which is what `to_bytes()` returned
    /// before v2 and what apps may have stored as a pin, is also accepted as
    /// a classic identity (the same as [`Self::from_classic_bytes`]). The
    /// three lengths cannot be confused. `to_bytes()` of the result is the
    /// 33-byte `Enc(IK)`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for an unknown type byte or a wrong length,
    /// [`Error::InvalidKey`] for an invalid or weak Ed25519 key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if let Ok(legacy) = <&[u8; 32]>::try_from(bytes) {
            return Self::from_classic_bytes(legacy);
        }
        match (bytes.first(), bytes.len()) {
            (Some(&CLASSIC_TYPE), CLASSIC_ENCODED_LEN) => {
                let ed: &[u8; 32] = bytes[1..].try_into().map_err(|_| Error::Malformed)?;
                Self::from_classic_bytes(ed)
            }
            (Some(&HYBRID_TYPE), HYBRID_ENCODED_LEN) => {
                let (ml, ed) = bytes[1..].split_at(mldsa::PUBLIC_KEY_LEN);
                let ed: &[u8; 32] = ed.try_into().map_err(|_| Error::Malformed)?;
                let ed25519 = sign::VerifyingKey::from_bytes(ed)?;
                Ok(Self {
                    x25519: ed25519.to_x25519(),
                    ed25519,
                    mldsa: Some(mldsa::VerifyingKey::from_slice(ml).map_err(|_| Error::Malformed)?),
                })
            }
            _ => Err(Error::Malformed),
        }
    }

    /// `Enc(IK)` (SPEC §26.2): what is hashed into transcripts, safety
    /// numbers and pins. Compare identities with this (or `==`), never
    /// with [`Self::ed25519_bytes`] alone.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.write_to(&mut out);
        out
    }

    /// Append `Enc(IK)` to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        match &self.mldsa {
            None => out.push(CLASSIC_TYPE),
            Some(ml) => {
                out.push(HYBRID_TYPE);
                out.extend_from_slice(ml.as_bytes());
            }
        }
        out.extend_from_slice(&self.ed25519.to_bytes());
    }

    /// Length of `Enc(IK)`.
    pub fn encoded_len(&self) -> usize {
        if self.is_hybrid() { HYBRID_ENCODED_LEN } else { CLASSIC_ENCODED_LEN }
    }

    /// The 32-byte Ed25519 half. This is the whole key for a classic
    /// identity, and what the v1 wire format carries.
    pub fn ed25519_bytes(&self) -> [u8; 32] {
        self.ed25519.to_bytes()
    }

    /// Whether this is a hybrid (post-quantum) identity.
    pub fn is_hybrid(&self) -> bool {
        self.mldsa.is_some()
    }

    /// `Enc(IK) || body`: the message a hybrid identity signs (SPEC §26.1).
    fn signed_message(&self, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(self.encoded_len() + body.len());
        self.write_to(&mut m);
        m.extend_from_slice(body);
        m
    }

    /// Verify a signature this identity made for `purpose` over `body`.
    /// A classic key accepts only a classic signature, a hybrid key only a
    /// composite one, which needs **both** halves to verify.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if the signature does not verify or is
    /// of the wrong type for this key or purpose.
    pub fn verify(&self, purpose: Purpose, body: &[u8], signature: &IdentitySignature) -> Result<()> {
        match (&self.mldsa, signature) {
            (None, IdentitySignature::Classic(s)) if purpose.classic_allowed() => self.ed25519.verify(body, s),
            (Some(ml), IdentitySignature::Hybrid(s)) => {
                composite::verify(ml, &self.ed25519, purpose.context(), &self.signed_message(body), s)
                    .map_err(|_| Error::InvalidSignature)
            }
            _ => Err(Error::InvalidSignature),
        }
    }

    /// Parse a signature of the type this key makes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for the wrong length.
    pub fn signature_from_slice(&self, bytes: &[u8]) -> Result<IdentitySignature> {
        if self.is_hybrid() {
            Ok(IdentitySignature::Hybrid(composite::Signature::from_slice(bytes)?))
        } else {
            Ok(IdentitySignature::Classic(sign::Signature::from_slice(bytes)?))
        }
    }

    /// Length of a signature this key makes.
    pub fn signature_len(&self) -> usize {
        if self.is_hybrid() { composite::SIGNATURE_LEN } else { sign::SIGNATURE_LEN }
    }

    /// The identity key converted to X25519, for the handshake's DH steps.
    pub fn x25519(&self) -> &dh::PublicKey {
        &self.x25519
    }

    /// The Ed25519 public key.
    pub fn ed25519(&self) -> &sign::VerifyingKey {
        &self.ed25519
    }

    /// The ML-DSA-65 public key, for a hybrid identity.
    pub fn mldsa(&self) -> Option<&mldsa::VerifyingKey> {
        self.mldsa.as_ref()
    }
}

/// A classic identity's cross-signed move to a hybrid one (SPEC §26.6).
///
/// The new key's Ed25519 half is the old key, so its composite signature
/// over `Enc(IK_new)` contains an Ed25519 signature by the old identity
/// and an ML-DSA signature by the new half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityUpgrade {
    /// The new hybrid identity.
    pub identity: IdentityKey,
    /// Composite signature, purpose [`Purpose::IdentityUpgrade`], empty body.
    pub signature: IdentitySignature,
}

impl IdentityUpgrade {
    /// Check that this upgrade is a valid move away from `old`: `old` is
    /// classic, the new key is hybrid with `old` as its Ed25519 half, and
    /// the cross-signature verifies.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if any of that does not hold.
    pub fn verify_from(&self, old: &IdentityKey) -> Result<()> {
        if old.is_hybrid() || !self.identity.is_hybrid() || old.ed25519 != self.identity.ed25519 {
            return Err(Error::InvalidSignature);
        }
        self.identity.verify(Purpose::IdentityUpgrade, &[], &self.signature)
    }
}

/// What [`check_identity`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityCheck {
    /// The presented identity is the pinned one.
    Same,
    /// A valid, cross-signed upgrade of a pinned classic identity: pin the
    /// new key and do not warn the user.
    Upgraded,
}

/// Compare the identity a contact presents with the one pinned for them
/// (SPEC §26.8). Run this whenever a contact's identity is seen.
///
/// # Errors
///
/// [`Error::Downgrade`] if `pinned` is hybrid and `presented` is classic,
/// or if `upgrade` is a valid upgrade of the classic `pinned` key and the
/// contact still presents that classic key (someone, for example the
/// server, keeps serving the old identity after the contact moved on);
/// [`Error::IdentityChanged`] if the key differs and is not a valid
/// upgrade (warn the user, as for any changed safety number).
///
/// Once an app has seen a valid upgrade it should pin the new key; passing
/// the upgrade here keeps the result safe if it has not yet.
pub fn check_identity(
    pinned: &IdentityKey,
    presented: &IdentityKey,
    upgrade: Option<&IdentityUpgrade>,
) -> Result<IdentityCheck> {
    if pinned.is_hybrid() && !presented.is_hybrid() {
        return Err(Error::Downgrade);
    }
    let valid_upgrade = upgrade.filter(|u| u.verify_from(pinned).is_ok());
    if composite::ct_eq(&pinned.to_bytes(), &presented.to_bytes()) {
        // `pinned` is classic here whenever `valid_upgrade` is set.
        return match valid_upgrade {
            Some(_) => Err(Error::Downgrade),
            None => Ok(IdentityCheck::Same),
        };
    }
    match valid_upgrade {
        Some(u) if u.identity == *presented => Ok(IdentityCheck::Upgraded),
        _ => Err(Error::IdentityChanged),
    }
}
