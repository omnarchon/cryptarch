//! PQXDH: the post-quantum extended triple Diffie-Hellman handshake.
//!
//! Follows Signal's specification, revision 3 (2023-05-24, updated
//! 2024-01-23): <https://signal.org/docs/specifications/pqxdh/>. Our
//! parameter choices and the few places we differ are listed in
//! `docs/SPEC.md`.
//!
//! In plain words: Alice combines three or four X25519 exchanges with one
//! ML-KEM-1024 exchange, all mixed by HKDF. An attacker has to break **both**
//! X25519 and ML-KEM to learn the result. Bob can do the same calculation
//! later from Alice's [`InitialMessage`], even if Alice has gone offline.

mod bundle;

pub use bundle::{
    OneTimePreKey, PreKeyBundle, PreKeyId, PreKeyOptions, PreKeySecrets, PreKeyUpload, RetiredPreKeys, SignedKemPreKey,
    SignedPreKey,
};

use alloc::vec::Vec;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{IdentityKey, IdentityKeyPair, Purpose};
use crate::primitives::aead::{self, Aead, ChaCha20Poly1305};
use crate::primitives::kem::mlkem1024;
use crate::primitives::{SharedSecret, composite, dh, hash, kdf};

/// HKDF info string: `<name>_CURVE25519_<hash>_<kem>` as the spec prescribes.
pub const INFO: &[u8] = b"pqratchet_CURVE25519_SHA-512_ML-KEM-1024";

/// HKDF info prefix for v2 handshakes (hybrid identities); the transcript
/// hash `TH` follows it (SPEC §26.3).
pub const INFO_V2: &[u8] = b"pqratchet_v2_CURVE25519_SHA-512_ML-KEM-1024_MLDSA65-Ed25519";

/// Label hashed first into the v2 transcript hash.
const TRANSCRIPT_LABEL: &[u8] = b"pqratchet_v2_Transcript";

/// Prekey-message flag: a one-time prekey id is present.
pub(crate) const FLAG_ONE_TIME: u8 = 0x01;
/// Prekey-message flag: the session uses the post-quantum Triple Ratchet.
pub(crate) const FLAG_PQ_RATCHET: u8 = 0x02;
/// Prekey-message flag (v2 only): an initiator signature is present.
pub(crate) const FLAG_INITIATOR_SIG: u8 = 0x04;
/// Prekey-message flag: every message of the session is framed and padded
/// (SPEC §29.2).
pub(crate) const FLAG_PADDED: u8 = 0x08;
/// HKDF info prefix for the key that seals the initiator signature
/// (followed by `TH`; SPEC §26.4).
const INITIATOR_SIG_KEY_LABEL: &[u8] = b"pqratchet_v2_InitiatorSignatureKey";
/// Length of a sealed initiator signature on the wire: the composite
/// signature plus the AEAD tag.
pub const SEALED_INITIATOR_SIGNATURE_LEN: usize = composite::SIGNATURE_LEN + aead::TAG_LEN;

/// Protocol version of a handshake between two identities: 2 if either is
/// hybrid, else 1 (byte-for-byte the v1 protocol). SPEC §26.3.
pub fn protocol_version(a: &IdentityKey, b: &IdentityKey) -> u8 {
    if a.is_hybrid() || b.is_hybrid() { 2 } else { 1 }
}

/// Choices Alice makes when starting a handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HandshakeOptions {
    /// Start a post-quantum Triple Ratchet session (flag bit 1).
    pub triple_ratchet: bool,
    /// Sign the transcript with Alice's hybrid identity (flag bit 2,
    /// SPEC §26.4). Gives post-quantum authentication of Alice to Bob, at
    /// the cost of deniability: Bob can prove Alice started a session with
    /// him. Off by default. Needs a hybrid identity.
    pub sign_initiator: bool,
    /// Frame and pad every message of the session (flag bit 3, SPEC §29.2).
    pub padded: bool,
}

/// HKDF hash for the handshake.
pub const HASH: kdf::Hash = kdf::Hash::Sha512;

/// Length of the v1 associated data: Alice's then Bob's Ed25519 identity
/// key. A v2 handshake's AD is `Enc(IK_A) || Enc(IK_B)` instead.
pub const ASSOCIATED_DATA_LEN: usize = 64;

/// The result of a successful handshake, the same on both sides.
#[derive(Debug, PartialEq, Eq)]
pub struct HandshakeOutput {
    /// `SK`: the 32-byte shared secret that seeds the Double Ratchet (M2).
    pub shared_secret: SharedSecret,
    /// `AD = IK_A || IK_B` (v1) or `Enc(IK_A) || Enc(IK_B)` (v2): must be
    /// authenticated with every message of the session so both identities
    /// are bound to it.
    pub associated_data: Vec<u8>,
    /// 1 or 2, see [`protocol_version`].
    pub version: u8,
    /// Whether Bob verified an initiator signature from Alice (always
    /// `false` for Alice's own output unless she signed).
    pub initiator_signed: bool,
}

/// What Alice sends Bob to complete the handshake (besides her first
/// encrypted message, which is added by the session layer in M2/M3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialMessage {
    /// Alice's identity key `IK_A`.
    pub identity: IdentityKey,
    /// Alice's ephemeral key `EK_A`.
    pub ephemeral: dh::PublicKey,
    /// ML-KEM-1024 ciphertext `CT`.
    pub kem_ciphertext: Vec<u8>,
    /// Which signed prekey Alice used.
    pub signed_prekey_id: PreKeyId,
    /// Which ML-KEM prekey Alice used (one-time or last-resort).
    pub kem_prekey_id: PreKeyId,
    /// Which X25519 one-time prekey Alice used, if any.
    pub one_time_prekey_id: Option<PreKeyId>,
    /// Whether this handshake starts a Triple Ratchet session (flag bit 1).
    pub triple_ratchet: bool,
    /// Whether every message of this session is framed and padded (flag
    /// bit 3, SPEC §29.2).
    pub padded: bool,
    /// Alice's signature over the transcript hash (v2 only, SPEC §26.4),
    /// sealed with ChaCha20-Poly1305 under a key derived from the handshake
    /// secrets, so only Bob (not the server or a network observer) can
    /// read and verify it. [`SEALED_INITIATOR_SIGNATURE_LEN`] bytes.
    pub initiator_signature: Option<Vec<u8>>,
}

impl InitialMessage {
    /// The prekey-message flags byte this message encodes to.
    pub fn flags(&self) -> u8 {
        (if self.one_time_prekey_id.is_some() { FLAG_ONE_TIME } else { 0 })
            | (if self.triple_ratchet { FLAG_PQ_RATCHET } else { 0 })
            | (if self.initiator_signature.is_some() { FLAG_INITIATOR_SIG } else { 0 })
            | (if self.padded { FLAG_PADDED } else { 0 })
    }
}

/// The public values a v2 transcript hash covers, in order (SPEC §26.3).
struct Transcript<'a> {
    flags: u8,
    alice: &'a IdentityKey,
    bob: &'a IdentityKey,
    ephemeral: &'a dh::PublicKey,
    signed_prekey: &'a dh::PublicKey,
    one_time_prekey: Option<&'a dh::PublicKey>,
    kem_prekey: &'a mlkem1024::EncapsulationKey,
    kem_ciphertext: &'a [u8],
}

impl Transcript<'_> {
    fn hash(&self) -> [u8; 64] {
        let a = self.alice.to_bytes();
        let b = self.bob.to_bytes();
        let ek = self.ephemeral.to_bytes();
        let spk = self.signed_prekey.to_bytes();
        let opk = self.one_time_prekey.map(|k| k.to_bytes());
        let kem = bundle::encode_kem(self.kem_prekey);
        let opk: &[u8] = match &opk {
            Some(k) => k,
            None => &[],
        };
        hash::sha512(&[TRANSCRIPT_LABEL, &[self.flags], &a, &b, &ek, &spk, opk, &kem, self.kem_ciphertext])
    }
}

/// `KDF(KM)` from the spec: HKDF with salt = 64 zero bytes, input
/// `F || KM` where `F` = 32 bytes of 0xFF, info = [`INFO`], 32-byte output.
fn kdf(dhs: &[&SharedSecret], ss: &SharedSecret, info: &[u8]) -> Result<SharedSecret> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * (dhs.len() + 2)));
    ikm.extend_from_slice(&[0xFF; 32]);
    for d in dhs {
        ikm.extend_from_slice(d.as_bytes());
    }
    ikm.extend_from_slice(ss.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    kdf::hkdf(HASH, Some(&[0u8; 64]), &ikm, info, out.as_mut())?;
    Ok(SharedSecret::from_bytes(*out))
}

/// The one-use key that seals the initiator signature: the same input as
/// the session key, with info `INITIATOR_SIG_KEY_LABEL || TH`. Used once,
/// so the AEAD nonce is all zeros; the AD is `TH` again.
fn initiator_sig_key(dhs: &[&SharedSecret], ss: &SharedSecret, th: &[u8; 64]) -> Result<SharedSecret> {
    let mut info = Vec::with_capacity(INITIATOR_SIG_KEY_LABEL.len() + 64);
    info.extend_from_slice(INITIATOR_SIG_KEY_LABEL);
    info.extend_from_slice(th);
    kdf(dhs, ss, &info)
}

/// `INFO` (v1) or `INFO_V2 || TH` (v2).
fn kdf_info(version: u8, transcript: &Transcript<'_>) -> Vec<u8> {
    let mut info = Vec::with_capacity(INFO_V2.len() + 64);
    if version == 1 {
        info.extend_from_slice(INFO);
    } else {
        info.extend_from_slice(INFO_V2);
        info.extend_from_slice(&transcript.hash());
    }
    info
}

fn associated_data(alice: &IdentityKey, bob: &IdentityKey) -> Vec<u8> {
    let mut ad = Vec::with_capacity(alice.encoded_len() + bob.encoded_len());
    if protocol_version(alice, bob) == 1 {
        ad.extend_from_slice(&alice.ed25519_bytes());
        ad.extend_from_slice(&bob.ed25519_bytes());
    } else {
        alice.write_to(&mut ad);
        bob.write_to(&mut ad);
    }
    ad
}

/// Alice's side: check Bob's bundle and derive the shared secret.
///
/// Fails with [`Error::InvalidSignature`] if either prekey signature is bad,
/// and [`Error::NonContributoryDh`] if Bob's bundle contains a low-order key.
/// The ephemeral private key and all intermediate values are wiped before
/// returning.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if either prekey signature is bad, [`Error::NonContributoryDh`] if
/// the bundle contains a low-order X25519 key, and [`Error::InvalidKey`] if its ML-KEM key does not
/// encapsulate.
pub fn initiate<R: CryptoRng + ?Sized>(
    alice: &IdentityKeyPair,
    bundle: &PreKeyBundle,
    rng: &mut R,
) -> Result<(HandshakeOutput, InitialMessage)> {
    initiate_with(alice, bundle, HandshakeOptions::default(), rng)
}

/// [`initiate`] with [`HandshakeOptions`].
///
/// # Errors
///
/// As [`initiate`], plus [`Error::InvalidKey`] if `sign_initiator` is set
/// and Alice's identity is classic.
pub fn initiate_with<R: CryptoRng + ?Sized>(
    alice: &IdentityKeyPair,
    bundle: &PreKeyBundle,
    options: HandshakeOptions,
    rng: &mut R,
) -> Result<(HandshakeOutput, InitialMessage)> {
    if options.sign_initiator && !alice.is_hybrid() {
        return Err(Error::InvalidKey);
    }
    bundle.verify()?;
    let version = protocol_version(alice.public(), &bundle.identity);

    let ik_a = alice.x25519_private();
    let ek_a = dh::PrivateKey::generate(rng);
    let spk_b = &bundle.signed_prekey.public;

    let dh1 = ik_a.diffie_hellman(spk_b)?;
    let dh2 = ek_a.diffie_hellman(bundle.identity.x25519())?;
    let dh3 = ek_a.diffie_hellman(spk_b)?;
    let dh4 = match &bundle.one_time_prekey {
        Some(opk) => Some(ek_a.diffie_hellman(&opk.public)?),
        None => None,
    };
    let (kem_ciphertext, ss) = bundle.kem_prekey.public.encapsulate(rng);

    let mut message = InitialMessage {
        identity: alice.public().clone(),
        ephemeral: ek_a.public_key(),
        kem_ciphertext,
        signed_prekey_id: bundle.signed_prekey.id,
        kem_prekey_id: bundle.kem_prekey.id,
        one_time_prekey_id: bundle.one_time_prekey.as_ref().map(|k| k.id),
        triple_ratchet: options.triple_ratchet,
        padded: options.padded,
        initiator_signature: None,
    };
    // The flags (and so `TH`) say whether a signature follows; the
    // signature itself is over `TH` and so is not part of it.
    let flags = message.flags() | if options.sign_initiator { FLAG_INITIATOR_SIG } else { 0 };
    let transcript = Transcript {
        flags,
        alice: alice.public(),
        bob: &bundle.identity,
        ephemeral: &message.ephemeral,
        signed_prekey: spk_b,
        one_time_prekey: bundle.one_time_prekey.as_ref().map(|k| &k.public),
        kem_prekey: &bundle.kem_prekey.public,
        kem_ciphertext: &message.kem_ciphertext,
    };
    let info = kdf_info(version, &transcript);
    let dhs: Vec<&SharedSecret> = [Some(&dh1), Some(&dh2), Some(&dh3), dh4.as_ref()].into_iter().flatten().collect();
    if options.sign_initiator {
        let th = transcript.hash();
        let sig = alice.sign_for(Purpose::Initiator, &th, rng)?;
        let key = initiator_sig_key(&dhs, &ss, &th)?;
        let sealed = ChaCha20Poly1305::seal(key.as_bytes(), &[0u8; aead::NONCE_LEN], &th, &sig.to_bytes())?;
        message.initiator_signature = Some(sealed);
    }

    let shared_secret = kdf(&dhs, &ss, &info)?;

    let output = HandshakeOutput {
        shared_secret,
        associated_data: associated_data(alice.public(), &bundle.identity),
        version,
        initiator_signed: options.sign_initiator,
    };
    Ok((output, message))
}

/// Bob's side: derive the shared secret from Alice's initial message and
/// delete the one-time prekeys it used.
///
/// A one-time prekey can only be used once: a second message naming the same
/// one-time prekey fails with [`Error::UnknownPreKey`].
///
/// This is the bare handshake. It returns the same session key for an Ed25519
/// identity `A` and for `-A` (both map to the same X25519 key); only the
/// associated data in the output tells them apart. Use [`crate::Session`],
/// which binds that data into every message, unless you do the same.
///
/// Prefer [`accept_with`] once there is a first message to decrypt, so that
/// nothing is deleted unless that decryption succeeds (as the spec requires).
///
/// # Errors
///
/// [`Error::UnknownPreKey`] if a named prekey is not held (or was used before),
/// [`Error::InvalidCiphertext`] for a wrong-length ML-KEM ciphertext,
/// [`Error::InvalidKey`] for a non-canonical ephemeral key, and
/// [`Error::NonContributoryDh`] for a low-order key. `prekeys` is unchanged on error.
pub fn accept(bob: &IdentityKeyPair, prekeys: &mut PreKeySecrets, message: &InitialMessage) -> Result<HandshakeOutput> {
    accept_with(bob, prekeys, message, |_| Ok(())).map(|(out, ())| out)
}

/// Like [`accept`], but runs `confirm` (typically: decrypt Alice's first
/// message using the derived secret) **before** deleting any one-time
/// prekey. If `confirm` fails, its error is returned, the secret is wiped and
/// the prekeys are left untouched.
///
/// # Errors
///
/// As [`accept`], plus whatever `confirm` returns. `prekeys` is unchanged on any error.
pub fn accept_with<T>(
    bob: &IdentityKeyPair,
    prekeys: &mut PreKeySecrets,
    message: &InitialMessage,
    confirm: impl FnOnce(&HandshakeOutput) -> Result<T>,
) -> Result<(HandshakeOutput, T)> {
    if message.kem_ciphertext.len() != mlkem1024::CIPHERTEXT_LEN {
        return Err(Error::InvalidCiphertext);
    }
    // Same check as the wire parser, for callers that build an
    // `InitialMessage` themselves: one handshake, one encoding.
    if !message.ephemeral.is_canonical() {
        return Err(Error::InvalidKey);
    }
    let version = protocol_version(&message.identity, bob.public());
    // An initiator signature needs a hybrid Alice (and so a v2 handshake).
    if message.initiator_signature.is_some() && !message.identity.is_hybrid() {
        return Err(Error::Malformed);
    }
    let spk_b = prekeys.signed(message.signed_prekey_id)?;
    let (pqpk_b, kem_slot) = prekeys.kem(message.kem_prekey_id)?;
    let opk_b = match message.one_time_prekey_id {
        Some(id) => Some(prekeys.one_time(id)?),
        None => None,
    };

    if message.initiator_signature.as_ref().is_some_and(|s| s.len() != SEALED_INITIATOR_SIGNATURE_LEN) {
        return Err(Error::Malformed);
    }

    let ik_b = bob.x25519_private();
    let dh1 = spk_b.diffie_hellman(message.identity.x25519())?;
    let dh2 = ik_b.diffie_hellman(&message.ephemeral)?;
    let dh3 = spk_b.diffie_hellman(&message.ephemeral)?;
    let dh4 = match opk_b {
        Some(opk) => Some(opk.diffie_hellman(&message.ephemeral)?),
        None => None,
    };
    // EK_A must also be in the prime-order subgroup. Adding a small-order point
    // to EK_A gives another canonical encoding with the same DH results (every
    // private key is a multiple of 8), which in v1 (no transcript in the KDF)
    // would be accepted as a new message with a new `handshake_id`. Checked
    // after the DH results so a plainly low-order key keeps its
    // `NonContributoryDh` error; nothing is consumed before this point.
    if !message.ephemeral.is_torsion_free() {
        return Err(Error::InvalidKey);
    }
    let ss = pqpk_b.decapsulate(&message.kem_ciphertext)?;
    let dhs: Vec<&SharedSecret> = [Some(&dh1), Some(&dh2), Some(&dh3), dh4.as_ref()].into_iter().flatten().collect();

    let info = if version == 1 {
        kdf_info_v1()
    } else {
        let spk_pub = spk_b.public_key();
        let opk_pub = opk_b.map(|k| k.public_key());
        let kem_pub = pqpk_b.encapsulation_key();
        let transcript = Transcript {
            flags: message.flags(),
            alice: &message.identity,
            bob: bob.public(),
            ephemeral: &message.ephemeral,
            signed_prekey: &spk_pub,
            one_time_prekey: opk_pub.as_ref(),
            kem_prekey: &kem_pub,
            kem_ciphertext: &message.kem_ciphertext,
        };
        if let Some(sealed) = &message.initiator_signature {
            // Any failure to open or verify is the same error, before any
            // prekey is consumed.
            let th = transcript.hash();
            let key = initiator_sig_key(&dhs, &ss, &th)?;
            let opened = ChaCha20Poly1305::open(key.as_bytes(), &[0u8; aead::NONCE_LEN], &th, sealed)
                .map_err(|_| Error::InvalidSignature)?;
            let sig = message.identity.signature_from_slice(&opened)?;
            message.identity.verify(Purpose::Initiator, &th, &sig)?;
        }
        kdf_info(version, &transcript)
    };

    let shared_secret = kdf(&dhs, &ss, &info)?;
    let output = HandshakeOutput {
        shared_secret,
        associated_data: associated_data(&message.identity, bob.public()),
        version,
        initiator_signed: message.initiator_signature.is_some(),
    };

    let confirmed = confirm(&output)?;
    prekeys.consume(message.one_time_prekey_id, (message.kem_prekey_id, kem_slot));
    Ok((output, confirmed))
}

fn kdf_info_v1() -> Vec<u8> {
    INFO.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: u8) -> SharedSecret {
        SharedSecret::from_bytes([b; 32])
    }

    /// Checks our KDF layout (F prefix, zero salt, info string, ordering)
    /// against an independent Python `hmac`/`hashlib` HKDF-SHA-512.
    #[test]
    fn kdf_matches_independent_computation() {
        let three = kdf(&[&s(1), &s(2), &s(3)], &s(9), INFO).expect("kdf");
        assert_eq!(
            three.as_bytes(),
            &[
                0xb6, 0x27, 0x52, 0x4d, 0x86, 0xfd, 0xd8, 0x9d, 0x12, 0x0c, 0xe0, 0x46, 0x82, 0xfc, 0xf8, 0x87, 0x5e,
                0xca, 0x22, 0x3a, 0xa4, 0x0f, 0x18, 0x18, 0xff, 0xae, 0xe8, 0x97, 0xba, 0x11, 0xfb, 0xbc
            ]
        );
        let four = kdf(&[&s(1), &s(2), &s(3), &s(4)], &s(9), INFO).expect("kdf");
        assert_eq!(
            four.as_bytes(),
            &[
                0x89, 0x1f, 0x7e, 0x7e, 0xf3, 0xe9, 0x49, 0x38, 0x94, 0x7b, 0xf6, 0xa5, 0x9d, 0x7d, 0x82, 0x7b, 0x79,
                0x4c, 0xa1, 0x3d, 0x03, 0xde, 0x45, 0x69, 0xf6, 0x46, 0x39, 0x93, 0x35, 0x27, 0x6e, 0xeb
            ]
        );
    }

    /// The initiator signature on the wire is sealed: the bytes there do
    /// not verify as Alice's signature over `TH`, so the server or an
    /// observer learns nothing transferable. Bob opens and verifies it.
    #[test]
    fn initiator_signature_is_sealed_on_the_wire() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let alice = IdentityKeyPair::generate(&mut rng);
        let bob = IdentityKeyPair::generate(&mut rng);
        let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut rng);
        let bundle = upload.next_bundle();
        let options = HandshakeOptions { sign_initiator: true, ..HandshakeOptions::default() };
        let (out_a, message) = initiate_with(&alice, &bundle, options, &mut rng).expect("initiate");
        let sealed = message.initiator_signature.clone().expect("signed");
        assert_eq!(sealed.len(), SEALED_INITIATOR_SIGNATURE_LEN);

        // What an observer can compute: TH is over public values only.
        let th = Transcript {
            flags: message.flags(),
            alice: alice.public(),
            bob: &bundle.identity,
            ephemeral: &message.ephemeral,
            signed_prekey: &bundle.signed_prekey.public,
            one_time_prekey: bundle.one_time_prekey.as_ref().map(|k| &k.public),
            kem_prekey: &bundle.kem_prekey.public,
            kem_ciphertext: &message.kem_ciphertext,
        }
        .hash();
        let as_sig = alice.public().signature_from_slice(&sealed[..composite::SIGNATURE_LEN]).expect("len");
        assert!(alice.public().verify(Purpose::Initiator, &th, &as_sig).is_err());
        // The Ed25519 half alone does not verify either.
        let ed = crate::primitives::sign::Signature::from_slice(
            &sealed[crate::primitives::mldsa::SIGNATURE_LEN..composite::SIGNATURE_LEN],
        )
        .expect("64");
        let m = composite::message_representative(
            Purpose::Initiator.context(),
            &[&alice.public().to_bytes(), &th[..]].concat(),
        )
        .expect("ctx");
        assert!(alice.public().ed25519().verify(&m, &ed).is_err());
        // Control: the same check accepts the Ed25519 half of a real
        // initiator signature over this TH.
        let real = alice.sign_for(Purpose::Initiator, &th, &mut rng).expect("sign").to_bytes();
        let real_ed = crate::primitives::sign::Signature::from_slice(&real[crate::primitives::mldsa::SIGNATURE_LEN..])
            .expect("64");
        assert!(alice.public().ed25519().verify(&m, &real_ed).is_ok());

        let (out_b, ()) = accept_with(&bob, &mut prekeys, &message, |_| Ok(())).expect("accept");
        assert!(out_b.initiator_signed);
        assert_eq!(out_a.shared_secret.as_bytes(), out_b.shared_secret.as_bytes());
    }
}
