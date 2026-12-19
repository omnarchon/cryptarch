//! Tests that close gaps found by mutation testing (cargo-mutants,
//! December 2026). Each test names the code it pins down; without it, the
//! listed change to the library still passed the whole suite.

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets, PreKeyUpload};
use cryptarch::ratchet::RatchetConfig;
use cryptarch::wire::{self, MAX_PLAINTEXT_LEN};
use cryptarch::{Error, IdentityKeyPair, Session};
use rand_core::SeedableRng;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

struct Bob {
    id: IdentityKeyPair,
    upload: PreKeyUpload,
    prekeys: PreKeySecrets,
}

fn bob(r: &mut ChaCha20Rng) -> Bob {
    let id = IdentityKeyPair::generate(r);
    let (upload, prekeys) = PreKeySecrets::generate(&id, PreKeyOptions::default(), r);
    Bob { id, upload, prekeys }
}

fn initiate(
    alice: &IdentityKeyPair,
    b: &mut Bob,
    pq: bool,
    cfg: RatchetConfig,
    r: &mut ChaCha20Rng,
) -> (Session, Vec<u8>) {
    let bundle = b.upload.next_bundle();
    if pq {
        #[cfg(feature = "experimental-spqr")]
        return Session::initiate_pq_with_config(alice, &bundle, b"hello", cfg, r).expect("init");
    }
    Session::initiate_with_config(alice, &bundle, b"hello", cfg, r).expect("init")
}

/// Alice and Bob with a session; Bob has replied once.
fn pair(pq: bool, cfg: RatchetConfig, seed: u8) -> (Session, Session, ChaCha20Rng) {
    let mut r = rng(seed);
    let alice_id = IdentityKeyPair::generate(&mut r);
    let mut b = bob(&mut r);
    let (mut a, m0) = initiate(&alice_id, &mut b, pq, cfg, &mut r);
    let (mut bs, _) = Session::accept_with_config(&b.id, &mut b.prekeys, &m0, cfg, &mut r).expect("accept");
    let reply = bs.encrypt(b"hi").expect("enc");
    a.decrypt(&reply, &mut r).expect("dec");
    (a, bs, r)
}

fn modes() -> Vec<bool> {
    if cfg!(feature = "experimental-spqr") { vec![false, true] } else { vec![false] }
}

/// `Session::decrypt`: `self.initiator || !same_id(..)` (both engines).
/// A prekey message from a *different* handshake, or any prekey message
/// to the initiator, is `WrongSession`, so apps know to call `accept`.
#[test]
fn prekey_message_of_another_handshake_is_wrong_session() {
    for pq in modes() {
        let mut r = rng(1);
        let alice_id = IdentityKeyPair::generate(&mut r);
        let mut b = bob(&mut r);
        let (_a1, m1) = initiate(&alice_id, &mut b, pq, RatchetConfig::default(), &mut r);
        let (mut a2, m2) = initiate(&alice_id, &mut b, pq, RatchetConfig::default(), &mut r);
        let (mut bs, _) = Session::accept(&b.id, &mut b.prekeys, &m1, &mut r).expect("accept");
        // Alice started over (same identity, new handshake).
        assert_eq!(bs.decrypt(&m2, &mut r), Err(Error::WrongSession), "pq={pq}");
        // A prekey message sent to the initiator.
        assert_eq!(a2.decrypt(&m1, &mut r), Err(Error::WrongSession), "pq={pq}");
        // And `Incoming::initial` exposes the handshake for the app.
        let inc = wire::decode_incoming(&m2).expect("decode");
        assert_eq!(inc.initial().expect("initial").identity, *alice_id.public());
        let reply = bs.encrypt(b"r").expect("enc");
        assert!(wire::decode_incoming(&reply).expect("decode").initial().is_none());
    }
}

/// `wire::read_message_body` (`ciphertext.len() < TAG_LEN`) and
/// `Message::from_bytes` (`len < HEADER_LEN + TAG_LEN`): an empty
/// plaintext gives a ciphertext of exactly one tag and must work.
#[test]
fn empty_plaintext_roundtrips() {
    for pq in modes() {
        let (mut a, mut b, mut r) = pair(pq, RatchetConfig::default(), 2);
        let m = a.encrypt(b"").expect("enc");
        assert_eq!(b.decrypt(&m, &mut r).expect("dec"), b"", "pq={pq}");
        let m = b.encrypt(b"").expect("enc");
        assert_eq!(a.decrypt(&m, &mut r).expect("dec"), b"", "pq={pq}");
    }
}

/// `check_len`, `codec::Reader::bytes_u32` (`len > max`) and
/// `put_pq_body` (`len > MAX_CIPHERTEXT_LEN`): the largest plaintext works
/// end to end, one byte more is refused.
#[test]
fn largest_plaintext_works_one_more_is_refused() {
    for pq in modes() {
        let (mut a, mut b, mut r) = pair(pq, RatchetConfig::default(), 3);
        let big = vec![0x5a; MAX_PLAINTEXT_LEN];
        let m = a.encrypt(&big).expect("enc max");
        assert_eq!(b.decrypt(&m, &mut r).expect("dec max"), big, "pq={pq}");
        let too_big = vec![0x5a; MAX_PLAINTEXT_LEN + 1];
        assert_eq!(a.encrypt(&too_big).err(), Some(Error::MessageTooLarge), "pq={pq}");
        // Still usable after the refusal.
        let m = a.encrypt(b"after").expect("enc");
        assert_eq!(b.decrypt(&m, &mut r).expect("dec"), b"after");
    }
    let mut r = rng(4);
    let alice_id = IdentityKeyPair::generate(&mut r);
    let mut b = bob(&mut r);
    let bundle = b.upload.next_bundle();
    let too_big = vec![0; MAX_PLAINTEXT_LEN + 1];
    assert_eq!(Session::initiate(&alice_id, &bundle, &too_big, &mut r).err(), Some(Error::MessageTooLarge));
}

/// Security review F3 fix in `DoubleRatchet::decrypt_with`: the old-chain
/// limit `header.pn - self.nr > max_skip`, checked before authentication.
/// Exactly `max_skip` left-behind keys is allowed, one more is refused.
#[test]
fn old_chain_skip_limit_boundary() {
    const M: u32 = 6;
    let cfg = RatchetConfig { max_skip: M, ..RatchetConfig::default() };
    for (lost, ok) in [(M, true), (M + 1, false)] {
        let (mut a, mut b, mut r) = pair(false, cfg, 5);
        // Bob has read one message of Alice's next chain (nr = 1 there).
        let m = a.encrypt(b"first").expect("enc");
        b.decrypt(&m, &mut r).expect("dec");
        // Alice sends `lost` more on that chain; none arrive.
        for _ in 0..lost {
            a.encrypt(b"lost").expect("enc");
        }
        // Bob writes, Alice ratchets: her next header has pn = 1 + lost.
        let m = b.encrypt(b"b").expect("enc");
        a.decrypt(&m, &mut r).expect("dec");
        let m = a.encrypt(b"new chain").expect("enc");
        let got = b.decrypt(&m, &mut r);
        if ok {
            assert_eq!(got.expect("at the limit"), b"new chain");
            assert_eq!(b.skipped_key_count(), M as usize);
        } else {
            assert_eq!(got, Err(Error::TooManySkippedMessages));
        }
    }
}

/// `Spqr::receive_key`: `gap = n - chain.n - 1` and `gap > max_skip`, and
/// `TripleRatchet::skipped_key_count`. In a PQ session, skipping exactly
/// `max_skip` after a delivered message is allowed, one more is refused,
/// and both ratchets' skipped keys are counted.
#[cfg(feature = "experimental-spqr")]
#[test]
fn pq_skip_limit_boundary_and_count() {
    const M: u32 = 5;
    let cfg = RatchetConfig { max_skip: M, ..RatchetConfig::default() };
    for (lost, ok) in [(M, true), (M + 1, false)] {
        let (mut a, mut b, mut r) = pair(true, cfg, 6);
        let m = a.encrypt(b"first").expect("enc");
        b.decrypt(&m, &mut r).expect("dec");
        for _ in 0..lost {
            a.encrypt(b"lost").expect("enc");
        }
        let m = a.encrypt(b"late").expect("enc");
        let got = b.decrypt(&m, &mut r);
        if ok {
            assert_eq!(got.expect("at the limit"), b"late");
            // M keys in the Double Ratchet and M in SPQR.
            assert_eq!(b.skipped_key_count(), 2 * M as usize);
        } else {
            assert_eq!(got, Err(Error::TooManySkippedMessages));
            assert_eq!(b.skipped_key_count(), 0);
        }
    }
}

/// `Spqr::commit_skipped` and `DoubleRatchet::prune`
/// (`len > max_skipped_keys`): the cache is cut to exactly the limit, and
/// the newest keys are the ones kept.
#[test]
fn skipped_key_cache_is_cut_to_exactly_the_limit() {
    const CAP: usize = 4;
    for pq in modes() {
        let cfg = RatchetConfig { max_skip: 50, max_skipped_keys: CAP, ..RatchetConfig::default() };
        let (mut a, mut b, mut r) = pair(pq, cfg, 7);
        let sent: Vec<Vec<u8>> = (0..10).map(|i| a.encrypt(format!("m{i}").as_bytes()).expect("enc")).collect();
        assert_eq!(b.decrypt(&sent[9], &mut r).expect("dec"), b"m9");
        let per_ratchet = if pq { 2 } else { 1 };
        assert_eq!(b.skipped_key_count(), CAP * per_ratchet, "pq={pq}");
        // The oldest were dropped, the newest four kept.
        assert!(b.decrypt(&sent[4], &mut r).is_err(), "pq={pq}");
        #[allow(clippy::needless_range_loop)]
        for i in 5..9 {
            assert_eq!(b.decrypt(&sent[i], &mut r).expect("kept"), format!("m{i}").as_bytes());
        }
    }
}

/// `Session::can_send` / `TripleRatchet::can_send`.
#[test]
fn can_send_reports_the_truth() {
    for pq in modes() {
        let mut r = rng(8);
        let alice_id = IdentityKeyPair::generate(&mut r);
        let mut b = bob(&mut r);
        let (a, m0) = initiate(&alice_id, &mut b, pq, RatchetConfig::default(), &mut r);
        assert!(a.can_send(), "pq={pq}");
        let (bs, _) = Session::accept(&b.id, &mut b.prekeys, &m0, &mut r).expect("accept");
        assert!(bs.can_send(), "pq={pq}");
    }
}

/// `decode_pq_prekey_message` (`flags & FLAG_PQ_RATCHET == 0`) and its
/// classic counterpart: each decoder refuses the other kind.
#[cfg(feature = "experimental-spqr")]
#[test]
fn prekey_decoders_refuse_the_other_kind() {
    let mut r = rng(9);
    let alice_id = IdentityKeyPair::generate(&mut r);
    let mut b = bob(&mut r);
    let (_, classic) = initiate(&alice_id, &mut b, false, RatchetConfig::default(), &mut r);
    let (_, pq) = initiate(&alice_id, &mut b, true, RatchetConfig::default(), &mut r);
    assert!(wire::decode_pq_prekey_message(&classic).is_err());
    assert!(wire::decode_prekey_message(&pq).is_err());
    assert!(wire::decode_pq_prekey_message(&pq).is_ok());
    assert!(wire::decode_prekey_message(&classic).is_ok());
}

/// `PreKeySecrets::remove_last_resort_kem_prekey` returns whether a key
/// was removed.
#[test]
fn remove_last_resort_kem_prekey_reports_removal() {
    let mut r = rng(10);
    let mut b = bob(&mut r);
    let id = b.prekeys.rotate_last_resort_kem_prekey(&b.id, &mut r).id;
    assert!(b.prekeys.remove_last_resort_kem_prekey(id));
    assert!(!b.prekeys.remove_last_resort_kem_prekey(id));
}
