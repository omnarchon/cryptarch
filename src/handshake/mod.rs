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
    OneTimePreKey, PreKeyBundle, PreKeyId, PreKeyOptions, PreKeySecrets, PreKeyUpload, SignedKemPreKey, SignedPreKey,
};

use alloc::vec::Vec;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{IdentityKey, IdentityKeyPair};
use crate::primitives::kem::mlkem1024;
use crate::primitives::{SharedSecret, dh, kdf};

/// HKDF info string: `<name>_CURVE25519_<hash>_<kem>` as the spec prescribes.
pub const INFO: &[u8] = b"pqratchet_CURVE25519_SHA-512_ML-KEM-1024";

/// HKDF hash for the handshake.
pub const HASH: kdf::Hash = kdf::Hash::Sha512;

/// Length of the associated data: Alice's then Bob's Ed25519 identity key.
pub const ASSOCIATED_DATA_LEN: usize = 64;

/// The result of a successful handshake, the same on both sides.
#[derive(Debug, PartialEq, Eq)]
pub struct HandshakeOutput {
    /// `SK`: the 32-byte shared secret that seeds the Double Ratchet (M2).
    pub shared_secret: SharedSecret,
    /// `AD = IK_A || IK_B`: must be authenticated with every message of the
    /// session so both identities are bound to it.
    pub associated_data: Vec<u8>,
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
}

/// `KDF(KM)` from the spec: HKDF with salt = 64 zero bytes, input
/// `F || KM` where `F` = 32 bytes of 0xFF, info = [`INFO`], 32-byte output.
fn kdf(dhs: &[&SharedSecret], ss: &SharedSecret) -> Result<SharedSecret> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * (dhs.len() + 2)));
    ikm.extend_from_slice(&[0xFF; 32]);
    for d in dhs {
        ikm.extend_from_slice(d.as_bytes());
    }
    ikm.extend_from_slice(ss.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    kdf::hkdf(HASH, Some(&[0u8; 64]), &ikm, INFO, out.as_mut())?;
    Ok(SharedSecret::from_bytes(*out))
}

fn associated_data(alice: &IdentityKey, bob: &IdentityKey) -> Vec<u8> {
    let mut ad = Vec::with_capacity(ASSOCIATED_DATA_LEN);
    ad.extend_from_slice(&alice.to_bytes());
    ad.extend_from_slice(&bob.to_bytes());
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
    bundle.verify()?;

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

    let shared_secret = match &dh4 {
        Some(dh4) => kdf(&[&dh1, &dh2, &dh3, dh4], &ss)?,
        None => kdf(&[&dh1, &dh2, &dh3], &ss)?,
    };

    let message = InitialMessage {
        identity: *alice.public(),
        ephemeral: ek_a.public_key(),
        kem_ciphertext,
        signed_prekey_id: bundle.signed_prekey.id,
        kem_prekey_id: bundle.kem_prekey.id,
        one_time_prekey_id: bundle.one_time_prekey.as_ref().map(|k| k.id),
    };
    let output = HandshakeOutput { shared_secret, associated_data: associated_data(alice.public(), &bundle.identity) };
    Ok((output, message))
}

/// Bob's side: derive the shared secret from Alice's initial message and
/// delete the one-time prekeys it used.
///
/// A one-time prekey can only be used once: a second message naming the same
/// one-time prekey fails with [`Error::UnknownPreKey`].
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
    let spk_b = prekeys.signed(message.signed_prekey_id)?;
    let (pqpk_b, kem_slot) = prekeys.kem(message.kem_prekey_id)?;
    let opk_b = match message.one_time_prekey_id {
        Some(id) => Some(prekeys.one_time(id)?),
        None => None,
    };

    let ik_b = bob.x25519_private();
    let dh1 = spk_b.diffie_hellman(message.identity.x25519())?;
    let dh2 = ik_b.diffie_hellman(&message.ephemeral)?;
    let dh3 = spk_b.diffie_hellman(&message.ephemeral)?;
    let dh4 = match opk_b {
        Some(opk) => Some(opk.diffie_hellman(&message.ephemeral)?),
        None => None,
    };
    let ss = pqpk_b.decapsulate(&message.kem_ciphertext)?;

    let shared_secret = match &dh4 {
        Some(dh4) => kdf(&[&dh1, &dh2, &dh3, dh4], &ss)?,
        None => kdf(&[&dh1, &dh2, &dh3], &ss)?,
    };
    let output = HandshakeOutput { shared_secret, associated_data: associated_data(&message.identity, bob.public()) };

    let confirmed = confirm(&output)?;
    prekeys.consume(message.one_time_prekey_id, (message.kem_prekey_id, kem_slot));
    Ok((output, confirmed))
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
        let three = kdf(&[&s(1), &s(2), &s(3)], &s(9)).expect("kdf");
        assert_eq!(
            three.as_bytes(),
            &[
                0xb6, 0x27, 0x52, 0x4d, 0x86, 0xfd, 0xd8, 0x9d, 0x12, 0x0c, 0xe0, 0x46, 0x82, 0xfc, 0xf8, 0x87, 0x5e,
                0xca, 0x22, 0x3a, 0xa4, 0x0f, 0x18, 0x18, 0xff, 0xae, 0xe8, 0x97, 0xba, 0x11, 0xfb, 0xbc
            ]
        );
        let four = kdf(&[&s(1), &s(2), &s(3), &s(4)], &s(9)).expect("kdf");
        assert_eq!(
            four.as_bytes(),
            &[
                0x89, 0x1f, 0x7e, 0x7e, 0xf3, 0xe9, 0x49, 0x38, 0x94, 0x7b, 0xf6, 0xa5, 0x9d, 0x7d, 0x82, 0x7b, 0x79,
                0x4c, 0xa1, 0x3d, 0x03, 0xde, 0x45, 0x69, 0xf6, 0x46, 0x39, 0x93, 0x35, 0x27, 0x6e, 0xeb
            ]
        );
    }
}
