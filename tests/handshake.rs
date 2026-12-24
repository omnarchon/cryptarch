//! PQXDH handshake tests (milestone M1).

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{self, InitialMessage, PreKeyBundle, PreKeyOptions, PreKeySecrets, PreKeyUpload};
use cryptarch::primitives::dh;
use cryptarch::{Error, IdentityKeyPair};
use rand_core::SeedableRng;

/// A classic (v1, Ed25519-only) identity: the v1 wire layout and
/// regression vectors must stay byte-for-byte unchanged (SPEC §26.3).
#[allow(deprecated)]
fn classic<R: rand_core::CryptoRng + ?Sized>(r: &mut R) -> IdentityKeyPair {
    IdentityKeyPair::generate_classic(r)
}

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

struct Bob {
    id: IdentityKeyPair,
    upload: PreKeyUpload,
    secrets: PreKeySecrets,
}

fn bob(opts: PreKeyOptions) -> Bob {
    let mut r = rng();
    let id = IdentityKeyPair::generate(&mut r);
    let (upload, secrets) = PreKeySecrets::generate(&id, opts, &mut r);
    Bob { id, upload, secrets }
}

fn both_match(alice: &IdentityKeyPair, b: &mut Bob, bundle: &PreKeyBundle) -> InitialMessage {
    let (a_out, msg) = handshake::initiate(alice, bundle, &mut rng()).expect("initiate");
    let b_out = handshake::accept(&b.id, &mut b.secrets, &msg).expect("accept");
    assert_eq!(a_out.shared_secret, b_out.shared_secret);
    assert_eq!(a_out.associated_data, b_out.associated_data);
    let mut ad = alice.public().to_bytes().to_vec();
    ad.extend(b.id.public().to_bytes());
    assert_eq!(a_out.associated_data, ad);
    msg
}

// ---------- both sides derive the same secret ----------

#[test]
fn secrets_match_with_all_one_time_prekeys() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions::default());
    let bundle = b.upload.next_bundle();
    assert!(bundle.one_time_prekey.is_some());
    let msg = both_match(&alice, &mut b, &bundle);
    assert!(msg.one_time_prekey_id.is_some());
    assert_eq!(b.secrets.one_time_prekey_count(), 9);
    assert_eq!(b.secrets.kem_one_time_prekey_count(), 9);
}

#[test]
fn secrets_match_without_one_time_prekeys() {
    // No X25519 one-time prekey (three DHs) and the last-resort KEM prekey.
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 });
    let bundle = b.upload.next_bundle();
    assert!(bundle.one_time_prekey.is_none());
    assert_eq!(bundle.kem_prekey, b.upload.last_resort_kem_prekey);
    both_match(&alice, &mut b, &bundle);
}

#[test]
fn last_resort_kem_prekey_is_used_when_one_time_ones_run_out() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 2, kem_one_time_prekeys: 1 });
    let first = b.upload.next_bundle();
    let second = b.upload.next_bundle();
    let third = b.upload.next_bundle();
    assert_ne!(first.kem_prekey.id, b.upload.last_resort_kem_prekey.id);
    assert_eq!(second.kem_prekey.id, b.upload.last_resort_kem_prekey.id);
    assert!(third.one_time_prekey.is_none());
    for bundle in [&first, &second, &third] {
        both_match(&alice, &mut b, bundle);
    }
    // The last-resort key survives repeated use.
    both_match(&alice, &mut b, &third);
}

#[test]
fn each_handshake_gives_a_different_secret() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 });
    let bundle = b.upload.next_bundle();
    let (one, _) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    let (two, _) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    assert_ne!(one.shared_secret, two.shared_secret);
}

#[test]
fn identity_keys_round_trip_through_bytes() {
    let id = IdentityKeyPair::generate(&mut rng());
    let restored = IdentityKeyPair::from_secret_bytes(&id.to_secret_bytes()).expect("secret");
    assert_eq!(restored.public(), id.public());
    let mut b = bob(PreKeyOptions::default());
    let bundle = b.upload.next_bundle();
    both_match(&restored, &mut b, &bundle);
}

// ---------- bad signatures are rejected ----------

fn assert_rejected(bundle: &PreKeyBundle) {
    let alice = IdentityKeyPair::generate(&mut rng());
    assert_eq!(handshake::initiate(&alice, bundle, &mut rng()).err(), Some(Error::InvalidSignature));
}

#[test]
fn tampered_signed_prekey_signature_is_rejected() {
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    let mut sig = bundle.signed_prekey.signature.to_bytes();
    sig[10] ^= 0x01;
    bundle.signed_prekey.signature = bundle.identity.signature_from_slice(&sig).expect("length");
    assert_rejected(&bundle);
}

#[test]
fn swapped_signed_prekey_is_rejected() {
    // A malicious server replaces Bob's signed prekey with its own.
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    bundle.signed_prekey.public = dh::PrivateKey::generate(&mut rng()).public_key();
    assert_rejected(&bundle);
}

#[test]
fn swapped_kem_prekey_is_rejected() {
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    let other = bob(PreKeyOptions::default()).upload.next_bundle();
    bundle.kem_prekey.public = other.kem_prekey.public;
    assert_rejected(&bundle);
}

#[test]
fn tampered_kem_prekey_signature_is_rejected() {
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    let mut sig = bundle.kem_prekey.signature.to_bytes();
    sig[40] ^= 0x80;
    bundle.kem_prekey.signature = bundle.identity.signature_from_slice(&sig).expect("length");
    assert_rejected(&bundle);
}

#[test]
fn bundle_with_someone_elses_identity_is_rejected() {
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    bundle.identity = IdentityKeyPair::generate(&mut rng()).public().clone();
    assert_rejected(&bundle);
}

#[test]
fn signature_for_x25519_prekey_does_not_verify_kem_prekey() {
    // Signatures over different key types cannot be swapped (type-byte prefix).
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    bundle.kem_prekey.signature = bundle.signed_prekey.signature.clone();
    assert_rejected(&bundle);
}

// ---------- one-time prekeys cannot be reused ----------

#[test]
fn reused_one_time_prekey_is_rejected() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mallory = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 0 });
    // A broken or malicious server gives the same bundle to two people.
    let bundle = b.upload.next_bundle();
    both_match(&alice, &mut b, &bundle);
    let (_, msg) = handshake::initiate(&mallory, &bundle, &mut rng()).expect("initiate");
    assert_eq!(handshake::accept(&b.id, &mut b.secrets, &msg).err(), Some(Error::UnknownPreKey));
}

#[test]
fn replayed_initial_message_with_one_time_prekey_is_rejected() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions::default());
    let bundle = b.upload.next_bundle();
    let msg = both_match(&alice, &mut b, &bundle);
    assert_eq!(handshake::accept(&b.id, &mut b.secrets, &msg).err(), Some(Error::UnknownPreKey));
}

#[test]
fn reused_one_time_kem_prekey_is_rejected() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 1 });
    let bundle = b.upload.next_bundle();
    assert!(bundle.one_time_prekey.is_none());
    both_match(&alice, &mut b, &bundle);
    let (_, msg) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    assert_eq!(handshake::accept(&b.id, &mut b.secrets, &msg).err(), Some(Error::UnknownPreKey));
}

#[test]
fn failed_confirmation_keeps_one_time_prekeys() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 });
    let bundle = b.upload.next_bundle();
    let (a_out, msg) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    let r = handshake::accept_with(&b.id, &mut b.secrets, &msg, |_| Err::<(), _>(Error::Decrypt));
    assert_eq!(r.err(), Some(Error::Decrypt));
    assert_eq!(b.secrets.one_time_prekey_count(), 1);
    assert_eq!(b.secrets.kem_one_time_prekey_count(), 1);
    // The genuine message still works afterwards, exactly once.
    let (b_out, ()) = handshake::accept_with(&b.id, &mut b.secrets, &msg, |_| Ok(())).expect("accept");
    assert_eq!(a_out.shared_secret, b_out.shared_secret);
    assert_eq!(b.secrets.one_time_prekey_count(), 0);
    assert_eq!(b.secrets.kem_one_time_prekey_count(), 0);
}

// ---------- tampering and bad keys ----------

#[test]
fn tampered_initial_message_gives_different_secret() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 });
    let bundle = b.upload.next_bundle();
    let (a_out, msg) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");

    let mut bad_ct = msg.clone();
    bad_ct.kem_ciphertext[5] ^= 1; // ML-KEM implicit rejection: no error, wrong secret
    let out = handshake::accept(&b.id, &mut b.secrets, &bad_ct).expect("accept");
    assert_ne!(out.shared_secret, a_out.shared_secret);

    let mut bad_ek = msg.clone();
    bad_ek.ephemeral = dh::PrivateKey::generate(&mut rng()).public_key();
    let out = handshake::accept(&b.id, &mut b.secrets, &bad_ek).expect("accept");
    assert_ne!(out.shared_secret, a_out.shared_secret);

    let mut bad_id = msg.clone();
    bad_id.identity = IdentityKeyPair::generate(&mut rng()).public().clone();
    let out = handshake::accept(&b.id, &mut b.secrets, &bad_id).expect("accept");
    assert_ne!(out.shared_secret, a_out.shared_secret);
    assert_ne!(out.associated_data, a_out.associated_data);
}

#[test]
fn wrong_length_ciphertext_is_rejected() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions::default());
    let bundle = b.upload.next_bundle();
    let (_, mut msg) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    msg.kem_ciphertext.pop();
    assert_eq!(handshake::accept(&b.id, &mut b.secrets, &msg).err(), Some(Error::InvalidCiphertext));
    assert_eq!(b.secrets.one_time_prekey_count(), 10);
}

#[test]
fn low_order_ephemeral_key_is_rejected() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions::default());
    let bundle = b.upload.next_bundle();
    let (_, mut msg) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    msg.ephemeral = dh::PublicKey::from_bytes([0u8; 32]);
    assert_eq!(handshake::accept(&b.id, &mut b.secrets, &msg).err(), Some(Error::NonContributoryDh));
    assert_eq!(b.secrets.one_time_prekey_count(), 10);
}

#[test]
fn low_order_one_time_prekey_in_bundle_is_rejected() {
    // One-time prekeys are unsigned, so a server could insert a bad one.
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut bundle = bob(PreKeyOptions::default()).upload.next_bundle();
    if let Some(opk) = bundle.one_time_prekey.as_mut() {
        opk.public = dh::PublicKey::from_bytes([0u8; 32]);
    }
    assert_eq!(handshake::initiate(&alice, &bundle, &mut rng()).err(), Some(Error::NonContributoryDh));
}

#[test]
fn unknown_signed_prekey_is_rejected() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob(PreKeyOptions::default());
    let bundle = b.upload.next_bundle();
    let (_, msg) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    assert!(b.secrets.remove_signed_prekey(msg.signed_prekey_id));
    assert_eq!(handshake::accept(&b.id, &mut b.secrets, &msg).err(), Some(Error::UnknownPreKey));
}

#[test]
fn weak_identity_key_bytes_are_rejected() {
    // The identity (neutral) point encodes as 1 followed by zeros: small order.
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    assert_eq!(cryptarch::IdentityKey::from_classic_bytes(&bytes).err(), Some(Error::InvalidKey));
}

#[test]
fn secrets_are_redacted_in_debug_output() {
    let mut b = bob(PreKeyOptions::default());
    let alice = IdentityKeyPair::generate(&mut rng());
    let bundle = b.upload.next_bundle();
    let (out, _) = handshake::initiate(&alice, &bundle, &mut rng()).expect("initiate");
    assert!(format!("{out:?}").contains("SharedSecret(<redacted>)"));
    assert!(!format!("{:?}", b.secrets).contains("0x"));
    let _ = &mut b;
}

// ---------- our own regression vector ----------

/// Fixed seeds must always give the same secret. If this changes, the
/// handshake's output changed: that is a compatibility break and must be
/// explained in CHANGELOG.md.
#[test]
fn deterministic_regression_vector() {
    let mut r = ChaCha20Rng::from_seed([42u8; 32]);
    let alice = classic(&mut r);
    let bob_id = classic(&mut r);
    let (mut upload, mut secrets) =
        PreKeySecrets::generate(&bob_id, PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 }, &mut r);
    let bundle = upload.next_bundle();
    let (a_out, msg) = handshake::initiate(&alice, &bundle, &mut r).expect("initiate");
    let b_out = handshake::accept(&bob_id, &mut secrets, &msg).expect("accept");
    assert_eq!(a_out.shared_secret, b_out.shared_secret);
    assert_eq!(hex::encode(a_out.shared_secret.as_bytes()), include_str!("vectors/pqxdh_regression.txt").trim());
}

/// A small-order alias of Alice's ephemeral key is another canonical encoding
/// of a key with the same X25519 results (every private key is a multiple of
/// 8), and the v1 KDF has no transcript, so without a subgroup check one
/// prekey message could be replayed under up to eight different
/// `handshake_id`s. All seven aliases must be refused, in v1 and v2, before
/// anything is consumed.
#[test]
fn small_order_aliases_of_the_ephemeral_key_are_refused() {
    use cryptarch::wire;
    use curve25519_dalek::constants::EIGHT_TORSION;
    use curve25519_dalek::montgomery::MontgomeryPoint;

    fn alias(ek: &[u8; 32], t: usize) -> [u8; 32] {
        let p = MontgomeryPoint(*ek).to_edwards(0).expect("an honest key is on the curve");
        (p + EIGHT_TORSION[t]).to_montgomery().to_bytes()
    }

    let mut r = rng();
    for (label, alice, bob) in [
        ("v1 classic/classic", classic(&mut r), classic(&mut r)),
        ("v2 hybrid/hybrid", IdentityKeyPair::generate(&mut r), IdentityKeyPair::generate(&mut r)),
    ] {
        // No one-time prekey: the case where replay protection is the application's cache.
        let (mut upload, mut prekeys) =
            PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 }, &mut r);
        let (_, original) =
            cryptarch::Session::initiate(&alice, &upload.next_bundle(), b"pay", &mut r).expect("initiate");
        let ek = wire::decode_incoming(&original).expect("decode").initial().expect("prekey").ephemeral.to_bytes();
        let at = original.windows(32).position(|w| w == ek).expect("EK on the wire");
        let (kem, spk) = (prekeys.kem_one_time_prekey_count(), prekeys.one_time_prekey_count());
        for t in 1..8 {
            let a = alias(&ek, t);
            assert_ne!(a, ek, "{label}: alias {t} is a different encoding");
            let mut m = original.clone();
            m[at..at + 32].copy_from_slice(&a);
            assert!(
                cryptarch::Session::accept(&bob, &mut prekeys, &m, &mut r).is_err(),
                "{label}: alias {t} of EK_A must be refused"
            );
        }
        assert_eq!(
            (prekeys.kem_one_time_prekey_count(), prekeys.one_time_prekey_count()),
            (kem, spk),
            "{label}: nothing consumed"
        );
        // The genuine message is still accepted afterwards.
        assert!(
            cryptarch::Session::accept(&bob, &mut prekeys, &original, &mut r).is_ok(),
            "{label}: the original still works"
        );
    }
}
