//! Post-quantum ratchet tests (milestone M4, feature `experimental-spqr`):
//! the Triple Ratchet through the public `Session` API and wire bytes,
//! including lost, reordered, replayed and tampered messages, long gaps,
//! lost chunks, and save / restore in the middle of a key exchange.

#![cfg(feature = "experimental-spqr")]

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets, PreKeyUpload};
use cryptarch::pq_ratchet::{PQ_HEADER_MAX_LEN, PQ_HEADER_MIN_LEN, SckaKind};
use cryptarch::ratchet::{HEADER_LEN, RatchetConfig};
use cryptarch::session::SessionOptions;
use cryptarch::wire::{self, Incoming, Kind};
use cryptarch::{Error, IdentityKeyPair, Padding, Session, StorageKey};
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

/// Alice starts a post-quantum session, Bob accepts and replies.
fn established() -> (Session, Session) {
    established_with(Padding::default())
}

/// The Triple Ratchet options with a given padding policy.
fn pq_options(padding: Padding) -> SessionOptions {
    SessionOptions { triple_ratchet: true, padding: Some(padding), ..SessionOptions::default() }
}

fn established_with(padding: Padding) -> (Session, Session) {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let bundle = wire::decode_bundle(&wire::encode_bundle(&b.upload.next_bundle())).expect("bundle");
    let (mut alice, first) =
        Session::initiate_with_options(&alice_id, &bundle, b"hello", &pq_options(padding), &mut rng())
            .expect("initiate");
    assert_eq!(wire::kind(&first), Ok(Kind::PreKeyMessage));
    assert!(matches!(wire::decode_incoming(&first), Ok(Incoming::PqPreKey(_))));
    let (mut bob_s, text) = Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("accept");
    assert_eq!(text, b"hello");
    let reply = bob_s.encrypt(b"hi").expect("enc");
    assert_eq!(alice.decrypt(&reply, &mut rng()).expect("dec"), b"hi");
    (alice, bob_s)
}

fn round_trips(a: &mut Session, b: &mut Session, n: usize) {
    for i in 0..n {
        let t = format!("a{i}");
        let m = a.encrypt(t.as_bytes()).expect("enc");
        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), t.as_bytes());
        let t = format!("b{i}");
        let m = b.encrypt(t.as_bytes()).expect("enc");
        assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), t.as_bytes());
    }
}

#[test]
fn pq_session_completes_ml_kem_exchanges_as_it_goes() {
    let (mut a, mut b) = established();
    assert!(a.has_pq_ratchet() && b.has_pq_ratchet());
    assert_eq!(a.pq_epoch(), Some(0));
    assert_eq!(a.handshake_id(), b.handshake_id());
    let mut last = 0;
    for _ in 0..8 {
        round_trips(&mut a, &mut b, 50);
        let (ea, eb) = (a.pq_epoch().expect("pq"), b.pq_epoch().expect("pq"));
        assert!(ea.abs_diff(eb) <= 1, "sides never more than one epoch apart ({ea}, {eb})");
        assert!(ea.max(eb) >= last);
        last = ea.max(eb);
    }
    // 400 round trips: each exchange needs about 37 + 34 chunks.
    assert!(last >= 4, "expected several completed ML-KEM exchanges, got {last}");
    let m = a.encrypt(b"x").expect("enc");
    assert_eq!(wire::kind(&m), Ok(Kind::PqMessage));
}

#[test]
fn classic_sessions_are_unchanged_and_say_so() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let bundle = b.upload.next_bundle();
    let (mut alice, first) = Session::initiate(&alice_id, &bundle, b"hello", &mut rng()).expect("initiate");
    let (mut bob_s, _) = Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("accept");
    assert!(!alice.has_pq_ratchet() && !bob_s.has_pq_ratchet());
    assert_eq!(bob_s.pq_epoch(), None);
    let m = bob_s.encrypt(b"hi").expect("enc");
    assert_eq!(wire::kind(&m), Ok(Kind::Message));
    alice.decrypt(&m, &mut rng()).expect("dec");
}

/// Messages lost in both directions (so chunks of keys and ciphertexts are
/// lost too): every delivered message still decrypts, and the erasure code
/// lets the key exchanges finish anyway.
#[test]
fn lost_messages_and_lost_chunks() {
    let (mut a, mut b) = established();
    let mut coin = ChaCha20Rng::seed_from_u64(7);
    let (mut delivered, mut lost) = (0, 0);
    for i in 0..1200 {
        let (from, to) = if i % 2 == 0 { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let m = from.encrypt(format!("m{i}").as_bytes()).expect("enc");
        if coin.next_u32() % 100 < 30 {
            lost += 1;
            continue;
        }
        assert_eq!(to.decrypt(&m, &mut rng()).expect("dec"), format!("m{i}").as_bytes());
        delivered += 1;
    }
    assert!(lost > 250 && delivered > 700);
    let e = a.pq_epoch().expect("pq").min(b.pq_epoch().expect("pq"));
    assert!(e >= 3, "exchanges still complete with 30% loss, got epoch {e}");
}

/// Batches of messages delivered in random order, in both directions.
#[test]
fn reordered_messages() {
    let (mut a, mut b) = established();
    let mut shuffle = ChaCha20Rng::seed_from_u64(11);
    let mut batch = |from: &mut Session, to: &mut Session, round: usize| {
        let mut batch: Vec<(usize, Vec<u8>)> =
            (0..12).map(|i| (i, from.encrypt(format!("{round}-{i}").as_bytes()).expect("enc"))).collect();
        for i in (1..batch.len()).rev() {
            batch.swap(i, shuffle.next_u32() as usize % (i + 1));
        }
        for (i, m) in batch {
            assert_eq!(to.decrypt(&m, &mut rng()).expect("dec"), format!("{round}-{i}").as_bytes());
        }
    };
    for round in 0..40 {
        batch(&mut a, &mut b, round);
        batch(&mut b, &mut a, round);
    }
    assert!(a.pq_epoch().expect("pq") >= 3);
    assert_eq!(a.skipped_key_count(), 0, "every skipped key was used and deleted");
    assert_eq!(b.skipped_key_count(), 0);
}

/// Long one-sided stretches, and a message held back across a whole
/// key exchange, then delivered late.
#[test]
fn long_gaps_and_late_messages() {
    let (mut a, mut b) = established();
    let late = a.encrypt(b"late").expect("enc");
    // Alice talks for a long time without a reply; Bob reads everything.
    for i in 0..600 {
        let m = a.encrypt(format!("{i}").as_bytes()).expect("enc");
        b.decrypt(&m, &mut rng()).expect("dec");
    }
    // Bob answers once Alice's key has fully arrived; exchange continues.
    round_trips(&mut a, &mut b, 60);
    assert!(b.pq_epoch().expect("pq") >= 1);
    // Bob skips 900 of Alice's messages (under max_skip) and reads the last.
    let mut last = Vec::new();
    for i in 0..900 {
        last = a.encrypt(format!("skip{i}").as_bytes()).expect("enc");
    }
    assert_eq!(b.decrypt(&last, &mut rng()).expect("dec"), b"skip899");
    round_trips(&mut a, &mut b, 100);
    // The held-back message is from a post-quantum epoch that has since
    // been retired (two newer epochs exist), so it is refused cleanly.
    assert!(b.pq_epoch().expect("pq") >= 2);
    assert!(b.decrypt(&late, &mut rng()).is_err());
    round_trips(&mut a, &mut b, 5);
}

/// A message held back while a whole key exchange completes is still
/// readable: the previous epoch's chains are kept. (Bursts keep the number
/// of Double Ratchet steps small, so only the post-quantum side is tested.)
#[test]
fn late_message_from_previous_epoch_still_decrypts() {
    let (mut a, mut b) = established();
    let held = a.encrypt(b"held").expect("enc");
    let burst = |from: &mut Session, to: &mut Session| {
        for _ in 0..40 {
            let m = from.encrypt(b"x").expect("enc");
            to.decrypt(&m, &mut rng()).expect("dec");
        }
    };
    burst(&mut a, &mut b); // Alice's whole key reaches Bob: he encapsulates.
    burst(&mut b, &mut a); // Bob's ciphertext reaches Alice: she decapsulates.
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
    burst(&mut a, &mut b); // Alice now sends with epoch 1 keys.
    assert_eq!(b.decrypt(&held, &mut rng()).expect("late dec"), b"held");
}

/// Replays and tampering anywhere in the message are refused, and leave
/// the session exactly as it was.
#[test]
fn replays_and_tampering_change_nothing() {
    let (mut a, mut b) = established();
    round_trips(&mut a, &mut b, 20);
    let m = a.encrypt(b"real").expect("enc");
    let pq_start = 2 + HEADER_LEN;
    let positions = [2, 10, pq_start, pq_start + 7, pq_start + 11, pq_start + 12, pq_start + 20, m.len() - 1];
    for &pos in &positions {
        let mut bad = m.clone();
        bad[pos] ^= 0x01;
        assert!(b.decrypt(&bad, &mut rng()).is_err(), "flip at {pos} must fail");
    }
    // Truncated or extended messages.
    assert!(b.decrypt(&m[..m.len() - 1], &mut rng()).is_err());
    let mut longer = m.clone();
    longer.push(0);
    assert_eq!(b.decrypt(&longer, &mut rng()), Err(Error::Malformed));
    // Nothing changed: the real message still decrypts, once.
    assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), b"real");
    assert_eq!(b.decrypt(&m, &mut rng()), Err(Error::DuplicateMessage));
    round_trips(&mut a, &mut b, 5);
}

/// Changing the chunk inside a message, or the post-quantum header, is
/// caught by the AEAD before any chunk is stored.
#[test]
fn forged_chunks_are_never_stored() {
    let (mut a, mut b) = established();
    let mut forged = 0;
    for i in 0..300 {
        let m = a.encrypt(b"x").expect("enc");
        if i % 3 == 0 {
            let mut bad = m.clone();
            let chunk_start = 2 + HEADER_LEN + PQ_HEADER_MIN_LEN + 2;
            if bad.len() > chunk_start + 32 && bad[2 + HEADER_LEN + 12] != SckaKind::None as u8 {
                bad[chunk_start] ^= 0xff;
                assert_eq!(b.decrypt(&bad, &mut rng()), Err(Error::Decrypt));
                forged += 1;
            }
        }
        b.decrypt(&m, &mut rng()).expect("dec");
        let m = b.encrypt(b"y").expect("enc");
        a.decrypt(&m, &mut rng()).expect("dec");
    }
    assert!(forged > 50);
    let (ea, eb) = (a.pq_epoch().expect("pq"), b.pq_epoch().expect("pq"));
    assert!(ea >= 2 && ea.abs_diff(eb) <= 1);
    round_trips(&mut a, &mut b, 5);
}

/// Save and restore both sides at many points, including in the middle of
/// sending a key, receiving a ciphertext and so on.
#[test]
fn save_and_restore_mid_exchange() {
    let (mut a, mut b) = established();
    let key = StorageKey::generate(&mut rng());
    for i in 0..300 {
        if i % 7 == 0 {
            a = Session::import_encrypted(&key, &a.export_encrypted(&key, &mut rng()).expect("export"), &mut rng())
                .expect("import");
        }
        if i % 5 == 0 {
            b = Session::import_encrypted(&key, &b.export_encrypted(&key, &mut rng()).expect("export"), &mut rng())
                .expect("import");
        }
        let m = a.encrypt(format!("{i}").as_bytes()).expect("enc");
        b.decrypt(&m, &mut rng()).expect("dec");
        let m = b.encrypt(format!("{i}").as_bytes()).expect("enc");
        a.decrypt(&m, &mut rng()).expect("dec");
    }
    assert!(a.has_pq_ratchet() && a.pq_epoch().expect("pq") >= 3);
}

/// Flipping the post-quantum flag of a prekey message makes Bob derive
/// different keys: accept fails and no one-time prekey is used up.
/// `require_post_quantum_ratchet` makes a responder refuse a classic-ratchet
/// session itself (no `has_pq_ratchet` check needed), before any one-time
/// prekey is touched; a post-quantum session is accepted, and an initiator
/// that asks for it without `triple_ratchet` is refused.
#[test]
fn requiring_the_pq_ratchet_refuses_classic_sessions() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let strict = SessionOptions { require_post_quantum_ratchet: true, ..SessionOptions::default() };

    let (_, classic_first) = Session::initiate(&alice, &b.upload.next_bundle(), b"classic", &mut rng()).expect("init");
    let counts = (b.prekeys.one_time_prekey_count(), b.prekeys.kem_one_time_prekey_count());
    assert_eq!(
        Session::accept_with_options(&b.id, &mut b.prekeys, &classic_first, &strict, &mut rng()).err(),
        Some(Error::Downgrade)
    );
    assert_eq!((b.prekeys.one_time_prekey_count(), b.prekeys.kem_one_time_prekey_count()), counts, "nothing consumed");
    // The same message is fine for a responder that does not require it.
    let (s, _) = Session::accept(&b.id, &mut b.prekeys, &classic_first, &mut rng()).expect("accept");
    assert!(!s.has_pq_ratchet());

    let pq = SessionOptions { triple_ratchet: true, require_post_quantum_ratchet: true, ..SessionOptions::default() };
    let (_, pq_first) =
        Session::initiate_with_options(&alice, &b.upload.next_bundle(), b"pq", &pq, &mut rng()).expect("init");
    let (s, text) =
        Session::accept_with_options(&b.id, &mut b.prekeys, &pq_first, &strict, &mut rng()).expect("accept");
    assert!(s.has_pq_ratchet());
    assert_eq!(text, b"pq");

    let wrong = SessionOptions { require_post_quantum_ratchet: true, ..SessionOptions::default() };
    assert_eq!(
        Session::initiate_with_options(&alice, &b.upload.next_bundle(), b"x", &wrong, &mut rng()).err(),
        Some(Error::Downgrade)
    );
}

/// The post-quantum message counter runs across Diffie-Hellman steps, so it
/// must tolerate the same total gap as the Double Ratchet does (`max_skip` on
/// the old chain plus `max_skip` on the new one). 600 lost messages, a DH
/// step (Bob's first reply carries a new ratchet key), then 600 more lost:
/// the classic ratchet copes, and so must this one.
#[test]
fn lost_messages_across_one_dh_step_do_not_kill_the_pq_ratchet() {
    let alice = IdentityKeyPair::generate(&mut rng());
    let mut bb = bob();
    let bundle = bb.upload.next_bundle();
    let (mut a, first) = Session::initiate_pq(&alice, &bundle, b"first", &mut rng()).expect("initiate");
    let (mut b, _) = Session::accept(&bb.id, &mut bb.prekeys, &first, &mut rng()).expect("accept");
    // Bob has not replied yet. 600 messages at the end of Alice's first chain are lost.
    for _ in 0..600 {
        a.encrypt(b"lost").expect("enc");
    }
    // Bob's reply reaches Alice: she takes a DH step (a new sending chain).
    let reply = b.encrypt(b"reply").expect("enc");
    a.decrypt(&reply, &mut rng()).expect("alice reads the reply");
    // 600 messages at the start of her new chain are lost too.
    for _ in 0..600 {
        a.encrypt(b"lost").expect("enc");
    }
    let next = a.encrypt(b"after the gap").expect("enc");
    assert_eq!(b.decrypt(&next, &mut rng()).expect("readable after the gap"), b"after the gap");
    // And the session keeps working in that direction, post-quantum ratchet included.
    for _ in 0..50 {
        let m = a.encrypt(b"again").expect("enc");
        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), b"again");
        let m = b.encrypt(b"pong").expect("enc");
        assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), b"pong");
    }
}

#[test]
fn mode_flag_cannot_be_flipped() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let bundle = b.upload.next_bundle();
    let (_alice, first) = Session::initiate_pq(&alice_id, &bundle, b"hello", &mut rng()).expect("initiate");
    // Clear bit 1 of the flags byte: now it parses as a classic prekey
    // message only if the body also fits, which it does not.
    let mut bad = first.clone();
    bad[2] &= !0x02;
    assert!(Session::accept(&b.id, &mut b.prekeys, &bad, &mut rng()).is_err());
    // Unknown flag bits are refused outright.
    let mut bad = first.clone();
    bad[2] |= 0x04;
    assert_eq!(Session::accept(&b.id, &mut b.prekeys, &bad, &mut rng()).err(), Some(Error::Malformed));
    // A classic message relabelled as post-quantum: wrong keys.
    let (_a2, classic) = Session::initiate(&alice_id, &bundle, b"hello", &mut rng()).expect("initiate");
    let mut bad = classic.clone();
    bad[2] |= 0x02;
    assert!(Session::accept(&b.id, &mut b.prekeys, &bad, &mut rng()).is_err());
    // The genuine message still works: nothing was consumed.
    let (s, t) = Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("accept");
    assert_eq!(t, b"hello");
    assert!(s.has_pq_ratchet());
}

/// Alice re-sends post-quantum prekey messages until Bob answers; Bob
/// routes them to the existing session.
#[test]
fn alice_resends_pq_prekey_messages_until_answered() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut b = bob();
    let bundle = b.upload.next_bundle();
    let (mut alice, first) = Session::initiate_pq(&alice_id, &bundle, b"one", &mut rng()).expect("initiate");
    let second = alice.encrypt(b"two").expect("enc");
    assert!(matches!(wire::decode_incoming(&second), Ok(Incoming::PqPreKey(_))));
    assert!(alice.awaiting_reply());
    // Bob gets the second one first.
    let (mut bob_s, t) = Session::accept(&b.id, &mut b.prekeys, &second, &mut rng()).expect("accept");
    assert_eq!(t, b"two");
    assert_eq!(bob_s.decrypt(&first, &mut rng()).expect("dec"), b"one");
    let reply = bob_s.encrypt(b"ok").expect("enc");
    alice.decrypt(&reply, &mut rng()).expect("dec");
    assert!(!alice.awaiting_reply());
    let m = alice.encrypt(b"three").expect("enc");
    assert_eq!(wire::kind(&m), Ok(Kind::PqMessage));
    // A classic message can never be given to a post-quantum session.
    let (_c, classic_first) = Session::initiate(&alice_id, &bundle, b"x", &mut rng()).expect("initiate");
    assert_eq!(bob_s.decrypt(&classic_first, &mut rng()), Err(Error::WrongSession));
}

#[test]
fn wire_layout_of_pq_messages() {
    // Unpadded, so the body is exactly the 3-byte plaintext.
    let (mut a, mut b) = established_with(Padding::Off);
    for _ in 0..200 {
        let m = a.encrypt(b"abc").expect("enc");
        let Incoming::PqMessage(tm) = wire::decode_incoming(&m).expect("decode") else { panic!("kind") };
        let pq_len = if tm.pq.scka.chunk.is_some() { PQ_HEADER_MAX_LEN } else { PQ_HEADER_MIN_LEN };
        assert_eq!(m.len(), 2 + HEADER_LEN + pq_len + 4 + 3 + 16);
        assert_eq!(
            wire::encode_pq_message_version(&tm, wire::version(&m).expect("version")).expect("encode"),
            m,
            "byte-identical round trip"
        );
        assert_eq!(&m[2 + HEADER_LEN..2 + HEADER_LEN + 8], &tm.pq.scka.epoch.to_be_bytes());
        b.decrypt(&m, &mut rng()).expect("dec");
        let m = b.encrypt(b"").expect("enc");
        a.decrypt(&m, &mut rng()).expect("dec");
    }
    // Unknown SCKA kinds, a chunk on a None message and counter 0 are refused.
    let m = a.encrypt(b"abc").expect("enc");
    let kind_at = 2 + HEADER_LEN + 12;
    let mut bad = m.clone();
    bad[kind_at] = 3;
    assert_eq!(wire::decode_incoming(&bad), Err(Error::Malformed));
    let mut bad = m.clone();
    bad[2 + HEADER_LEN + 8..2 + HEADER_LEN + 12].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(wire::decode_incoming(&bad), Err(Error::Malformed));
    let mut bad = m.clone();
    bad[2 + HEADER_LEN..2 + HEADER_LEN + 8].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(wire::decode_incoming(&bad), Err(Error::Malformed));
}

/// A random conversation with random sizes, loss, order and restarts
/// always decrypts what is delivered (a small property test).
#[test]
fn random_conversations() {
    for seed in 0..4u64 {
        // Generous Double Ratchet limits: this test is about the PQ side.
        let cfg = RatchetConfig { max_chain_age: 1000, ..RatchetConfig::default() };
        let alice_id = IdentityKeyPair::generate(&mut rng());
        let mut bb = bob();
        let bundle = bb.upload.next_bundle();
        let (mut a, first) = Session::initiate_pq_with_config(&alice_id, &bundle, b"0", cfg, &mut rng()).expect("i");
        let (mut b, _) = Session::accept_with_config(&bb.id, &mut bb.prekeys, &first, cfg, &mut rng()).expect("a");
        let key = StorageKey::generate(&mut rng());
        let mut r = ChaCha20Rng::seed_from_u64(seed);
        // Deliver one of the four oldest queued messages: bounded reordering.
        let pick = |r: &mut ChaCha20Rng, len: usize| r.next_u32() as usize % len.min(4);
        let mut queue_ab: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut queue_ba: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for step in 0..1500 {
            match r.next_u32() % 10 {
                0..=3 => {
                    let mut pt = vec![0u8; (r.next_u32() % 300) as usize];
                    r.fill_bytes(&mut pt);
                    queue_ab.push((pt.clone(), a.encrypt(&pt).expect("enc")));
                }
                4..=6 => {
                    let mut pt = vec![0u8; (r.next_u32() % 300) as usize];
                    r.fill_bytes(&mut pt);
                    queue_ba.push((pt.clone(), b.encrypt(&pt).expect("enc")));
                }
                7 if !queue_ab.is_empty() => {
                    let (pt, m) = queue_ab.remove(pick(&mut r, queue_ab.len()));
                    if r.next_u32() % 10 != 0 {
                        // (one in ten is lost)
                        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), pt, "seed {seed} step {step}");
                    }
                }
                8 if !queue_ba.is_empty() => {
                    let (pt, m) = queue_ba.remove(pick(&mut r, queue_ba.len()));
                    if r.next_u32() % 10 != 0 {
                        assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), pt, "seed {seed} step {step}");
                    }
                }
                _ => {
                    a = Session::import_encrypted(&key, &a.export_encrypted(&key, &mut rng()).expect("e"), &mut rng())
                        .expect("i");
                }
            }
            // Messages still queued at a cap are lost in transit.
            if queue_ab.len() > 30 {
                queue_ab.remove(0);
            }
            if queue_ba.len() > 30 {
                queue_ba.remove(0);
            }
        }
        assert!(a.skipped_key_count() <= 2 * cfg.max_skipped_keys);
        assert!(a.pq_epoch().expect("pq") >= 1, "seed {seed}");
    }
}

/// `max_skipped_keys` applies to each of the two ratchets (SPEC §11, §20),
/// so a post-quantum session holds at most twice the limit, and can really
/// reach more than the limit; `skipped_key_count` and the `RatchetConfig`
/// docs say so. Leapfrogging over runs of lost messages fills both caches.
#[test]
fn skipped_keys_are_capped_per_ratchet_so_twice_in_total() {
    const CAP: usize = 40;
    let cfg = RatchetConfig { max_skip: 100, max_skipped_keys: CAP, max_chain_age: 1000 };
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let mut bb = bob();
    let bundle = bb.upload.next_bundle();
    let (mut a, first) = Session::initiate_pq_with_config(&alice_id, &bundle, b"0", cfg, &mut rng()).expect("i");
    let (mut b, _) = Session::accept_with_config(&bb.id, &mut bb.prekeys, &first, cfg, &mut rng()).expect("a");
    let reply = b.encrypt(b"r").expect("enc");
    a.decrypt(&reply, &mut rng()).expect("dec");
    let msgs: Vec<Vec<u8>> = (0..600).map(|i| a.encrypt(&[i as u8]).expect("enc")).collect();
    let mut most = 0;
    for chunk in msgs.chunks(60) {
        // Deliver only the last of each run of 60: the other 59 are skipped.
        b.decrypt(chunk.last().expect("chunk"), &mut rng()).expect("dec");
        most = most.max(b.skipped_key_count());
    }
    assert!(most <= 2 * CAP, "held {most} skipped keys, more than twice the limit {CAP}");
    assert!(most > CAP, "expected both caches to fill (held {most}); if only one does, update the docs");
}

// ---------- our own regression vector ----------

/// Fixed seeds must always give the same wire bytes. A change here is a
/// wire-format or protocol break and must be explained in CHANGELOG.md.
/// The file holds the SHA-256 of a 300-message conversation (long enough
/// to complete several ML-KEM exchanges), its total length, and the
/// final post-quantum epochs.
#[test]
fn pq_wire_regression_vector() {
    let mut r = ChaCha20Rng::from_seed([4u8; 32]);
    let alice = classic(&mut r);
    let bob = classic(&mut r);
    let (mut upload, mut secrets) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 }, &mut r);
    let bundle = upload.next_bundle();
    // The 0.1 (unpadded) format, so the vector is unchanged since M4.
    let (mut a, m0) =
        Session::initiate_with_options(&alice, &bundle, b"m0", &pq_options(Padding::Off), &mut r).expect("initiate");
    let (mut b, _) = Session::accept(&bob, &mut secrets, &m0, &mut r).expect("accept");
    let mut transcript = m0.clone();
    for i in 0..150u32 {
        let m = b.encrypt(&i.to_be_bytes()).expect("enc");
        a.decrypt(&m, &mut r).expect("dec");
        transcript.extend_from_slice(&m);
        let m = a.encrypt(&i.to_be_bytes()).expect("enc");
        b.decrypt(&m, &mut r).expect("dec");
        transcript.extend_from_slice(&m);
    }
    let got = format!(
        "{} {}\n{} {}",
        hex::encode(cryptarch::primitives::hash::sha256(&[&transcript])),
        transcript.len(),
        a.pq_epoch().expect("pq"),
        b.pq_epoch().expect("pq")
    );
    let want = include_str!("vectors/pq_ratchet_regression.txt").trim();
    if want.is_empty() {
        panic!("regression vector missing; computed:\n{got}");
    }
    assert_eq!(got, want);
}
