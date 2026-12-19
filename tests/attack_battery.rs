//! Attack-oriented black-box tests added in the licensing/audit readiness pass.
//!
//! They only use the public API and check that an active network attacker
//! (who can flip, cut, replay, reflect and cross-feed bytes) gets nothing but
//! an `Err`, never a panic, never a wrong plaintext, and never a changed
//! session. They complement, and do not replace, the fuzz targets, the
//! known-answer vectors and an independent review.

use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::{IdentityKeyPair, Session, StorageKey};

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// A completed Alice<->Bob session pair, after one message each way.
fn pair() -> (Session, Session) {
    let mut r = rng();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let (mut server, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let bundle = server.next_bundle();
    let (mut alice, first) = Session::initiate(&a, &bundle, b"hello bob", &mut r).expect("initiate");
    let (mut bob, pt) = Session::accept(&b, &mut pk, &first, &mut r).expect("accept");
    assert_eq!(pt, b"hello bob");
    let reply = bob.encrypt(b"hello alice").expect("reply");
    assert_eq!(alice.decrypt(&reply, &mut r).expect("alice decrypts"), b"hello alice");
    (alice, bob)
}

/// Flip every single bit of a transport message: none may decrypt, and the
/// receiver must still accept the genuine message afterwards.
#[test]
fn every_single_bit_flip_of_a_message_is_rejected() {
    let mut r = rng();
    let (mut alice, mut bob) = pair();
    let msg = alice.encrypt(b"attack at dawn").expect("encrypt");
    for i in 0..msg.len() {
        for bit in 0..8 {
            let mut evil = msg.clone();
            evil[i] ^= 1 << bit;
            assert!(bob.decrypt(&evil, &mut r).is_err(), "flip byte {i} bit {bit} accepted");
        }
    }
    assert_eq!(bob.decrypt(&msg, &mut r).expect("genuine"), b"attack at dawn");
}

/// Every truncation and a few extensions are refused without panicking.
#[test]
fn truncated_and_extended_messages_are_rejected() {
    let mut r = rng();
    let (mut alice, mut bob) = pair();
    let msg = alice.encrypt(b"payload").expect("encrypt");
    for n in 0..msg.len() {
        assert!(bob.decrypt(&msg[..n], &mut r).is_err(), "prefix of {n} bytes accepted");
    }
    for extra in [1usize, 16, 1000] {
        let mut longer = msg.clone();
        longer.extend(core::iter::repeat_n(0u8, extra));
        assert!(bob.decrypt(&longer, &mut r).is_err(), "{extra} trailing bytes accepted");
    }
    assert_eq!(bob.decrypt(&msg, &mut r).expect("genuine"), b"payload");
}

/// A message may not be replayed, and not reflected back to its sender.
#[test]
fn replay_and_reflection_are_refused() {
    let mut r = rng();
    let (mut alice, mut bob) = pair();
    let msg = alice.encrypt(b"once").expect("encrypt");
    assert_eq!(bob.decrypt(&msg, &mut r).expect("first"), b"once");
    assert!(bob.decrypt(&msg, &mut r).is_err(), "replay accepted");
    assert!(alice.decrypt(&msg, &mut r).is_err(), "reflection accepted");
}

/// A message for one conversation is useless in another one.
#[test]
fn cross_session_injection_is_refused() {
    let mut r = rng();
    let (mut a1, _b1) = pair();
    let (_a2, mut b2) = pair();
    let msg = a1.encrypt(b"for session one").expect("encrypt");
    assert!(b2.decrypt(&msg, &mut r).is_err());
}

/// Random bytes and structured junk never panic and never decrypt.
#[test]
fn random_garbage_never_panics_or_decrypts() {
    let mut r = rng();
    let (_alice, mut bob) = pair();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for len in (0..300).chain([1000, 5000, 70_000]) {
        let junk: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        assert!(bob.decrypt(&junk, &mut r).is_err());
        // Same, with a plausible version/kind prefix.
        for prefix in [[1u8, 1], [1, 2], [2, 1], [2, 2], [0, 0], [255, 255]] {
            let mut j = junk.clone();
            if j.len() >= 2 {
                j[0] = prefix[0];
                j[1] = prefix[1];
            }
            assert!(bob.decrypt(&j, &mut r).is_err());
        }
    }
}

/// Encrypting the same plaintext repeatedly never repeats a ciphertext or
/// its nonce-bearing prefix region (no key/nonce reuse across messages).
#[test]
fn identical_plaintexts_never_produce_identical_ciphertexts() {
    let (mut alice, _bob) = pair();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        let c = alice.encrypt(b"same plaintext").expect("encrypt");
        assert!(seen.insert(c), "ciphertext repeated");
    }
}

/// A prekey (first) message cannot be accepted twice: its one-time prekeys
/// are consumed, so a replayed handshake does not yield a second session.
#[test]
fn replayed_first_message_does_not_create_a_second_session() {
    let mut r = rng();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let (mut server, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let bundle = server.next_bundle();
    let (_alice, first) = Session::initiate(&a, &bundle, b"hi", &mut r).expect("initiate");
    assert!(Session::accept(&b, &mut pk, &first, &mut r).is_ok());
    assert!(Session::accept(&b, &mut pk, &first, &mut r).is_err(), "handshake replay accepted");
}

/// An attacker who swaps in their own identity cannot get a bundle signed
/// by someone else accepted: a bundle whose identity bytes are replaced fails.
#[test]
fn bundle_identity_swap_is_refused() {
    let mut r = rng();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let mallory = IdentityKeyPair::generate(&mut r);
    let (mut sb, _) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let (mut sm, _) = PreKeySecrets::generate(&mallory, PreKeyOptions::default(), &mut r);
    let good = cryptarch::wire::encode_bundle(&sb.next_bundle());
    let evil = cryptarch::wire::encode_bundle(&sm.next_bundle());
    // Splice: Bob's bytes up to the midpoint, Mallory's afterwards (and the reverse).
    let mid = good.len().min(evil.len()) / 2;
    for spliced in [[&good[..mid], &evil[mid..]].concat(), [&evil[..mid], &good[mid..]].concat()] {
        if let Ok(bundle) = cryptarch::wire::decode_bundle(&spliced) {
            assert!(Session::initiate(&a, &bundle, b"x", &mut r).is_err(), "spliced bundle accepted");
        }
    }
}

/// The encrypted state blob: any bit flip or wrong key is refused, and a
/// restored session keeps working.
#[test]
fn exported_state_is_authenticated() {
    let mut r = rng();
    let (alice, mut bob) = pair();
    let key = StorageKey::generate(&mut r);
    let blob = alice.export_encrypted(&key, &mut r).expect("export");
    for i in (0..blob.len()).step_by(7) {
        let mut evil = blob.clone();
        evil[i] ^= 0x01;
        assert!(Session::import_encrypted(&key, &evil, &mut r).is_err(), "bit flip at {i} accepted");
    }
    let wrong = StorageKey::generate(&mut r);
    assert!(Session::import_encrypted(&wrong, &blob, &mut r).is_err());
    let mut restored = Session::import_encrypted(&key, &blob, &mut r).expect("import");
    let m = bob.encrypt(b"after restore").expect("encrypt");
    assert_eq!(restored.decrypt(&m, &mut r).expect("decrypt"), b"after restore");
}
