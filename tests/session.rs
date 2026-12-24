//! Session tests (milestone M3): the public `Session` API over wire bytes,
//! prekey-message resending, encrypted save / restore, and safety numbers.

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets, PreKeyUpload};
use cryptarch::session::SessionOptions;
use cryptarch::wire::{self, Kind};
use cryptarch::{Error, IdentityKey, IdentityKeyPair, Padding, SafetyNumber, Session, StorageKey};
use rand_core::{Rng, SeedableRng};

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
    prekeys: PreKeySecrets,
}

fn bob() -> Bob {
    let id = IdentityKeyPair::generate(&mut rng());
    let (upload, prekeys) = PreKeySecrets::generate(&id, PreKeyOptions::default(), &mut rng());
    Bob { id, upload, prekeys }
}

/// Alice starts, Bob accepts, Bob replies, Alice reads the reply.
fn established() -> (Session, Session, Bob) {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let bundle = wire::decode_bundle(&wire::encode_bundle(&b.upload.next_bundle())).expect("bundle");
    let (mut alice, first) = Session::initiate(&alice_id, &bundle, b"hello", &mut rng()).expect("initiate");
    let (mut bob_s, text) = Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("accept");
    assert_eq!(text, b"hello");
    let reply = bob_s.encrypt(b"hi").expect("enc");
    assert_eq!(alice.decrypt(&reply, &mut rng()).expect("dec"), b"hi");
    (alice, bob_s, b)
}

#[test]
fn conversation_over_wire_bytes() {
    let (mut a, mut b, _) = established();
    for i in 0..30u32 {
        let t = format!("a{i}");
        let m = a.encrypt(t.as_bytes()).expect("enc");
        assert_eq!(wire::kind(&m), Ok(Kind::Message));
        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), t.as_bytes());
        if i % 3 == 0 {
            let m = b.encrypt(b"ack").expect("enc");
            assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), b"ack");
        }
    }
    assert!(a.is_initiator() && !b.is_initiator());
    assert_eq!(a.remote_identity(), b.local_identity());
    assert_eq!(b.remote_identity(), a.local_identity());
    assert_eq!(a.handshake_id(), b.handshake_id());
}

#[test]
fn bob_cannot_send_before_accepting_and_alice_resends_prekey_messages() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let bundle = b.upload.next_bundle();
    let (mut alice, m0) = Session::initiate(&alice_id, &bundle, b"m0", &mut rng()).expect("init");
    assert!(alice.awaiting_reply());
    let m1 = alice.encrypt(b"m1").expect("enc");
    let m2 = alice.encrypt(b"m2").expect("enc");
    for m in [&m0, &m1, &m2] {
        assert_eq!(wire::kind(m), Ok(Kind::PreKeyMessage));
    }

    // m0 is lost; Bob sets up the session from m2, then m1 arrives late.
    let (mut bob_s, t) = Session::accept(&b.id, &mut b.prekeys, &m2, &mut rng()).expect("accept m2");
    assert_eq!(t, b"m2");
    assert_eq!(bob_s.decrypt(&m1, &mut rng()).expect("m1"), b"m1");
    // Replaying an already-used prekey message to accept: one-time keys are gone.
    assert_eq!(Session::accept(&b.id, &mut b.prekeys, &m1, &mut rng()).err(), Some(Error::UnknownPreKey));
    // A duplicate inside the session is refused.
    assert_eq!(bob_s.decrypt(&m1, &mut rng()), Err(Error::DuplicateMessage));

    let reply = bob_s.encrypt(b"r").expect("enc");
    assert_eq!(wire::kind(&reply), Ok(Kind::Message));
    assert_eq!(alice.decrypt(&reply, &mut rng()).expect("dec"), b"r");
    assert!(!alice.awaiting_reply());
    let m3 = alice.encrypt(b"m3").expect("enc");
    assert_eq!(wire::kind(&m3), Ok(Kind::Message));
    assert_eq!(bob_s.decrypt(&m3, &mut rng()).expect("m3"), b"m3");
    // The lost m0 can still be read if it turns up.
    assert_eq!(bob_s.decrypt(&m0, &mut rng()).expect("m0"), b"m0");
}

#[test]
fn prekey_message_from_another_handshake_is_wrong_session() {
    let (mut a, mut b, mut bob_parts) = established();
    // Alice "reinstalls" and starts again with a new bundle.
    let alice2 = IdentityKeyPair::generate(&mut rng());
    let (_, other) = Session::initiate(&alice2, &bob_parts.upload.next_bundle(), b"x", &mut rng()).expect("init");
    assert_eq!(b.decrypt(&other, &mut rng()), Err(Error::WrongSession));
    // Alice never accepts prekey messages.
    assert_eq!(a.decrypt(&other, &mut rng()), Err(Error::WrongSession));
    // The new handshake is fine as a new session.
    let (_, t) = Session::accept(&bob_parts.id, &mut bob_parts.prekeys, &other, &mut rng()).expect("accept");
    assert_eq!(t, b"x");
}

#[test]
fn failed_accept_changes_nothing() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let (_, mut m0) = Session::initiate(&alice_id, &b.upload.next_bundle(), b"m0", &mut rng()).expect("init");
    let (otpk, kem) = (b.prekeys.one_time_prekey_count(), b.prekeys.kem_one_time_prekey_count());
    let last = m0.len() - 1;
    m0[last] ^= 1;
    assert_eq!(Session::accept(&b.id, &mut b.prekeys, &m0, &mut rng()).err(), Some(Error::Decrypt));
    assert_eq!((b.prekeys.one_time_prekey_count(), b.prekeys.kem_one_time_prekey_count()), (otpk, kem));
    m0[last] ^= 1;
    Session::accept(&b.id, &mut b.prekeys, &m0, &mut rng()).expect("accept");
    assert_eq!(b.prekeys.one_time_prekey_count(), otpk - 1);
    assert_eq!(b.prekeys.kem_one_time_prekey_count(), kem - 1);
}

#[test]
fn accept_rejects_non_prekey_bytes() {
    let (mut a, _, mut b) = established();
    let m = a.encrypt(b"x").expect("enc");
    assert_eq!(Session::accept(&b.id, &mut b.prekeys, &m, &mut rng()).err(), Some(Error::Malformed));
    assert_eq!(Session::accept(&b.id, &mut b.prekeys, &[], &mut rng()).err(), Some(Error::Malformed));
}

#[test]
fn oversized_plaintext_is_refused() {
    let (mut a, _, _) = established();
    let big = vec![0u8; wire::MAX_PLAINTEXT_LEN + 1];
    assert_eq!(a.encrypt(&big), Err(Error::MessageTooLarge));
    let ok = vec![0u8; wire::MAX_PLAINTEXT_LEN];
    assert!(a.encrypt(&ok).is_ok());
}

// ---------- every single-byte change is rejected ----------

#[test]
fn every_bit_flip_in_a_message_is_rejected_without_changing_state() {
    let (mut a, mut b, _) = established();
    let m = a.encrypt(b"flip me").expect("enc");
    for i in 0..m.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = m.clone();
            bad[i] ^= bit;
            assert!(b.decrypt(&bad, &mut rng()).is_err(), "byte {i} bit {bit:#x} accepted");
        }
    }
    // Truncations and extensions too.
    for n in 0..m.len() {
        assert!(b.decrypt(&m[..n], &mut rng()).is_err(), "truncated to {n} accepted");
    }
    let mut longer = m.clone();
    longer.push(0);
    assert_eq!(b.decrypt(&longer, &mut rng()), Err(Error::Malformed));
    // State untouched: the genuine message still decrypts.
    assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), b"flip me");
}

#[test]
fn bit_flips_in_a_prekey_message_are_rejected_by_accept() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let (_, m0) = Session::initiate(&alice_id, &b.upload.next_bundle(), b"m0", &mut rng()).expect("init");
    let mut r = ChaCha20Rng::from_seed([3; 32]);
    // Every byte of the small fields, and a sample of the KEM ciphertext.
    let positions: Vec<usize> = (0..120).chain((120..m0.len()).filter(|_| r.next_u32() % 8 == 0)).collect();
    for i in positions {
        let mut bad = m0.clone();
        bad[i] ^= 0x04;
        assert!(Session::accept(&b.id, &mut b.prekeys, &bad, &mut rng()).is_err(), "byte {i} accepted");
    }
    Session::accept(&b.id, &mut b.prekeys, &m0, &mut rng()).expect("genuine still works");
}

// ---------- save and restore ----------

#[test]
fn export_import_mid_conversation_with_skipped_keys() {
    let (mut a, mut b, _) = established();
    let key = StorageKey::generate(&mut rng());
    let late: Vec<Vec<u8>> = (0..3).map(|i| a.encrypt(format!("late{i}").as_bytes()).expect("enc")).collect();
    let now = a.encrypt(b"now").expect("enc");
    assert_eq!(b.decrypt(&now, &mut rng()).expect("dec"), b"now");
    assert_eq!(b.skipped_key_count(), 3);

    let saved_a = a.export_encrypted(&key, &mut rng()).expect("export");
    let saved_b = b.export_encrypted(&key, &mut rng()).expect("export");
    let safety = b.safety_number();
    drop((a, b));
    let mut a = Session::import_encrypted(&key, &saved_a, &mut rng()).expect("import a");
    let mut b = Session::import_encrypted(&key, &saved_b, &mut rng()).expect("import b");
    assert_eq!(b.skipped_key_count(), 3);
    assert_eq!(b.safety_number(), safety);

    assert_eq!(b.decrypt(&late[1], &mut rng()).expect("late1"), b"late1");
    let r = b.encrypt(b"reply").expect("enc");
    assert_eq!(a.decrypt(&r, &mut rng()).expect("dec"), b"reply");
    assert_eq!(b.decrypt(&late[0], &mut rng()).expect("late0"), b"late0");
    let m = a.encrypt(b"after").expect("enc");
    assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), b"after");
}

#[test]
fn export_import_keeps_awaiting_reply_state() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let (alice, m0) = Session::initiate(&alice_id, &b.upload.next_bundle(), b"m0", &mut rng()).expect("init");
    let key = StorageKey::generate(&mut rng());
    let mut alice =
        Session::import_encrypted(&key, &alice.export_encrypted(&key, &mut rng()).expect("exp"), &mut rng())
            .expect("imp");
    assert!(alice.awaiting_reply());
    let m1 = alice.encrypt(b"m1").expect("enc");
    assert_eq!(wire::kind(&m1), Ok(Kind::PreKeyMessage));
    let (mut bob_s, _) = Session::accept(&b.id, &mut b.prekeys, &m0, &mut rng()).expect("accept");
    assert_eq!(bob_s.decrypt(&m1, &mut rng()).expect("dec"), b"m1");
}

#[test]
fn import_rejects_wrong_key_tampering_truncation_and_wrong_kind() {
    let (a, _, _) = established();
    let key = StorageKey::generate(&mut rng());
    let blob = a.export_encrypted(&key, &mut rng()).expect("export");
    assert_eq!(&blob[..4], b"pqrs");

    let other = StorageKey::generate(&mut rng());
    assert_eq!(Session::import_encrypted(&other, &blob, &mut rng()).err(), Some(Error::Decrypt));
    for i in [6, 20, 40, blob.len() / 2, blob.len() - 1] {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        assert_eq!(Session::import_encrypted(&key, &bad, &mut rng()).err(), Some(Error::Decrypt), "byte {i}");
    }
    let mut bad = blob.clone();
    bad[4] = 2;
    assert_eq!(Session::import_encrypted(&key, &bad, &mut rng()).err(), Some(Error::UnsupportedVersion));
    let mut bad = blob.clone();
    bad[0] = b'x';
    assert_eq!(Session::import_encrypted(&key, &bad, &mut rng()).err(), Some(Error::Malformed));
    assert_eq!(Session::import_encrypted(&key, &blob[..40], &mut rng()).err(), Some(Error::Malformed));

    // A saved identity is not a session (the kind byte is authenticated too).
    let id_blob = IdentityKeyPair::generate(&mut rng()).export_encrypted(&key, &mut rng()).expect("exp");
    assert_eq!(Session::import_encrypted(&key, &id_blob, &mut rng()).err(), Some(Error::Malformed));
    let mut relabelled = id_blob.clone();
    relabelled[5] = blob[5];
    assert_eq!(Session::import_encrypted(&key, &relabelled, &mut rng()).err(), Some(Error::Decrypt));
}

#[test]
fn every_export_uses_a_fresh_salt() {
    let (a, _, _) = established();
    let key = StorageKey::generate(&mut rng());
    let x = a.export_encrypted(&key, &mut rng()).expect("x");
    let y = a.export_encrypted(&key, &mut rng()).expect("y");
    assert_ne!(x[6..38], y[6..38]);
    assert_ne!(x[38..], y[38..]);
}

#[test]
fn identity_and_prekeys_survive_export_import() {
    let mut b = bob();
    let key = StorageKey::from_bytes([0x5A; 32]);
    assert_eq!(*key.to_bytes(), [0x5A; 32]);
    let id_blob = b.id.export_encrypted(&key, &mut rng()).expect("id");
    let pk_blob = b.prekeys.export_encrypted(&key, &mut rng()).expect("prekeys");
    let id = IdentityKeyPair::import_encrypted(&key, &id_blob).expect("id");
    assert_eq!(id.public(), b.id.public());
    let mut prekeys = PreKeySecrets::import_encrypted(&key, &pk_blob).expect("prekeys");
    assert_eq!(prekeys.one_time_prekey_count(), b.prekeys.one_time_prekey_count());
    assert_eq!(prekeys.kem_one_time_prekey_count(), b.prekeys.kem_one_time_prekey_count());
    assert_eq!(PreKeySecrets::import_encrypted(&key, &id_blob).err(), Some(Error::Malformed));

    // Restored Bob can accept with one-time keys and with the last-resort key.
    let alice_id = IdentityKeyPair::generate(&mut rng());
    for _ in 0..12 {
        let (mut a, m0) = Session::initiate(&alice_id, &b.upload.next_bundle(), b"hey", &mut rng()).expect("init");
        let (mut s, t) = Session::accept(&id, &mut prekeys, &m0, &mut rng()).expect("accept");
        assert_eq!(t, b"hey");
        let r = s.encrypt(b"yo").expect("enc");
        assert_eq!(a.decrypt(&r, &mut rng()).expect("dec"), b"yo");
    }
    // New prekeys made after restore keep fresh ids.
    let more = prekeys.add_one_time_prekeys(1, &mut rng());
    assert!(b.upload.one_time_prekeys.iter().all(|k| k.id != more[0].id));
    let _ = &mut b.prekeys;
}

// ---------- safety numbers ----------

#[test]
fn safety_numbers_match_and_detect_a_different_key() {
    let (a, b, _) = established();
    let sn = a.safety_number();
    assert_eq!(sn, b.safety_number());
    assert_eq!(sn.as_str().len(), 60);
    assert!(sn.as_str().bytes().all(|c| c.is_ascii_digit()));
    let shown = sn.to_string();
    assert_eq!(shown.split(' ').count(), 12);
    assert!(shown.split(' ').all(|g| g.len() == 5));
    assert_eq!(
        SafetyNumber::new(a.local_identity(), a.remote_identity()),
        SafetyNumber::new(a.remote_identity(), a.local_identity())
    );

    let mallory = IdentityKeyPair::generate(&mut rng());
    assert_ne!(SafetyNumber::new(a.local_identity(), mallory.public()), sn);
}

/// Known-answer test computed independently with Python's `hashlib`
/// (see `tests/vectors/gen_safety_number.py`).
#[test]
fn safety_number_known_answer() {
    let a = IdentityKeyPair::from_secret_bytes(&[1; 32]).expect("classic secret");
    let b = IdentityKeyPair::from_secret_bytes(&[2; 32]).expect("classic secret");
    let want: Vec<&str> = include_str!("vectors/safety_number.txt").lines().map(str::trim).collect();
    assert_eq!(hex::encode(a.public().ed25519_bytes()), want[0]);
    assert_eq!(hex::encode(b.public().ed25519_bytes()), want[1]);
    assert_eq!(SafetyNumber::new(a.public(), b.public()).as_str(), want[2]);
    assert_eq!(core::str::from_utf8(&SafetyNumber::digits_for(a.public())).expect("ascii"), want[3]);
    let _: &IdentityKey = a.public();
}

// ---------- our own regression vector ----------

/// Fixed seeds must always give the same wire bytes. A change here is a
/// wire-format or protocol break and must be explained in CHANGELOG.md.
/// The file holds SHA-256 digests of the bytes (the prekey message is
/// ~1.7 KB) followed by their lengths.
#[test]
fn session_wire_regression_vector() {
    let mut r = ChaCha20Rng::from_seed([9u8; 32]);
    let alice = classic(&mut r);
    let bob = classic(&mut r);
    let (mut upload, mut secrets) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 }, &mut r);
    let bundle_bytes = wire::encode_bundle(&upload.next_bundle());
    let bundle = wire::decode_bundle(&bundle_bytes).expect("bundle");
    // `Padding::Off`: the 0.1 format, so the vector is unchanged since M3.
    let unpadded = SessionOptions { padding: Some(Padding::Off), ..SessionOptions::default() };
    let (mut a, m0) = Session::initiate_with_options(&alice, &bundle, b"m0", &unpadded, &mut r).expect("initiate");
    let (mut b, _) = Session::accept(&bob, &mut secrets, &m0, &mut r).expect("accept");
    let m1 = b.encrypt(b"m1").expect("enc");
    a.decrypt(&m1, &mut r).expect("dec");
    let m2 = a.encrypt(b"m2").expect("enc");
    b.decrypt(&m2, &mut r).expect("dec");
    let digest = |x: &[u8]| {
        use sha2_digest::digest;
        digest(x)
    };
    let got = [&bundle_bytes, &m0, &m1, &m2]
        .iter()
        .map(|x| format!("{} {}", digest(x), x.len()))
        .chain(core::iter::once(a.safety_number().as_str().to_string()))
        .collect::<Vec<_>>()
        .join("\n");
    let want = include_str!("vectors/session_regression.txt").trim();
    if want.is_empty() {
        panic!("regression vector missing; computed:\n{got}");
    }
    assert_eq!(got, want);
}

mod sha2_digest {
    pub(super) fn digest(x: &[u8]) -> String {
        hex::encode(cryptarch::primitives::hash::sha256(&[x]))
    }
}

/// `Received` must not print its plaintext: a stray `{:?}` in a log would
/// otherwise leak the message.
#[test]
fn received_debug_does_not_show_the_plaintext() {
    use cryptarch::session::Received;
    let shown = format!("{:?}", Received::Message(b"a very secret message".to_vec()));
    assert!(!shown.contains("secret"), "plaintext leaked into Debug output: {shown}");
    assert!(shown.contains("21 bytes"), "{shown}");
    assert_eq!(format!("{:?}", Received::Cover), "Received::Cover");
}
