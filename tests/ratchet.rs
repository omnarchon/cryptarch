//! Double Ratchet tests (milestone M2): conversations, late, lost,
//! reordered, duplicated and tampered messages, limits, and the link to the
//! PQXDH handshake.

use chacha20::ChaCha20Rng;
use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::primitives::{SharedSecret, dh};
use pqratchet::ratchet::{DoubleRatchet, HEADER_LEN, Header, Message, RatchetConfig};
use pqratchet::{Error, IdentityKeyPair};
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

fn pair_with(config: RatchetConfig) -> (DoubleRatchet, DoubleRatchet) {
    let mut r = rng();
    let sk = SharedSecret::from_bytes([9; 32]);
    let bob_key = dh::PrivateKey::generate(&mut r);
    let ad = vec![0xAB; 64];
    let alice = DoubleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), config, &mut r).expect("alice");
    let bob = DoubleRatchet::init_bob(&sk, ad, bob_key, config);
    (alice, bob)
}

fn pair() -> (DoubleRatchet, DoubleRatchet) {
    pair_with(RatchetConfig::default())
}

fn dec(r: &mut DoubleRatchet, m: &Message) -> Result<Vec<u8>, Error> {
    r.decrypt(m, &mut rng())
}

/// Bob and Alice exchange one message so both can send.
fn warm_up(a: &mut DoubleRatchet, b: &mut DoubleRatchet) {
    let m = a.encrypt(b"warm").expect("enc");
    assert_eq!(dec(b, &m).expect("dec"), b"warm");
    let m = b.encrypt(b"up").expect("enc");
    assert_eq!(dec(a, &m).expect("dec"), b"up");
}

// ---------- normal conversations ----------

#[test]
fn ping_pong_and_bursts() {
    let (mut a, mut b) = pair();
    for round in 0..20u32 {
        for i in 0..(round % 4 + 1) {
            let text = format!("a{round}.{i}");
            let m = a.encrypt(text.as_bytes()).expect("enc");
            assert_eq!(dec(&mut b, &m).expect("dec"), text.as_bytes());
        }
        for i in 0..(round % 3 + 1) {
            let text = format!("b{round}.{i}");
            let m = b.encrypt(text.as_bytes()).expect("enc");
            assert_eq!(dec(&mut a, &m).expect("dec"), text.as_bytes());
        }
    }
    assert_eq!(a.skipped_key_count(), 0);
    assert_eq!(b.skipped_key_count(), 0);
}

#[test]
fn ratchet_key_changes_with_each_change_of_direction() {
    let (mut a, mut b) = pair();
    let k0 = *a.ratchet_public_key();
    let m = a.encrypt(b"1").expect("enc");
    let m2 = a.encrypt(b"2").expect("enc");
    assert_eq!(m.header.dh, k0);
    assert_eq!(m2.header.dh, k0, "same key within a chain");
    assert_eq!((m.header.n, m2.header.n), (0, 1));
    dec(&mut b, &m).expect("dec");
    dec(&mut b, &m2).expect("dec");
    let r = b.encrypt(b"3").expect("enc");
    dec(&mut a, &r).expect("dec");
    let m3 = a.encrypt(b"4").expect("enc");
    assert_ne!(m3.header.dh, k0, "new key after the other side replied");
    assert_eq!((m3.header.pn, m3.header.n), (2, 0));
}

#[test]
fn bob_cannot_send_first() {
    let (_, mut b) = pair();
    assert!(!b.can_send());
    assert_eq!(b.encrypt(b"x").map(|_| ()), Err(Error::NoSendingChain));
}

#[test]
fn empty_and_large_messages() {
    let (mut a, mut b) = pair();
    let m = a.encrypt(b"").expect("enc");
    assert_eq!(dec(&mut b, &m).expect("dec"), b"");
    let big = vec![0x5A; 1 << 20];
    let m = a.encrypt(&big).expect("enc");
    assert_eq!(dec(&mut b, &m).expect("dec"), big);
}

// ---------- out of order, late and lost ----------

#[test]
fn reordered_within_one_chain() {
    let (mut a, mut b) = pair();
    let msgs: Vec<_> = (0..6).map(|i| a.encrypt(&[i]).expect("enc")).collect();
    for i in [3usize, 0, 5, 1, 4, 2] {
        assert_eq!(dec(&mut b, &msgs[i]).expect("dec"), [i as u8]);
    }
    assert_eq!(b.skipped_key_count(), 0, "every skipped key used and deleted");
}

#[test]
fn late_message_from_an_earlier_chain() {
    let (mut a, mut b) = pair();
    warm_up(&mut a, &mut b);
    let old0 = a.encrypt(b"old 0").expect("enc");
    let old1 = a.encrypt(b"old 1").expect("enc");
    dec(&mut b, &old0).expect("dec");
    // old1 is delayed. Bob replies, Alice ratchets and sends on a new chain.
    let r = b.encrypt(b"reply").expect("enc");
    dec(&mut a, &r).expect("dec");
    let new0 = a.encrypt(b"new 0").expect("enc");
    assert_eq!(new0.header.pn, 2);
    dec(&mut b, &new0).expect("dec");
    assert_eq!(b.skipped_key_count(), 1, "the key for old1 was kept");
    assert_eq!(dec(&mut b, &old1).expect("dec"), b"old 1");
    assert_eq!(b.skipped_key_count(), 0);
}

#[test]
fn first_message_of_a_new_chain_lost_too() {
    let (mut a, mut b) = pair();
    warm_up(&mut a, &mut b);
    let r = b.encrypt(b"r").expect("enc");
    dec(&mut a, &r).expect("dec");
    let lost = a.encrypt(b"lost").expect("enc");
    let late = a.encrypt(b"late").expect("enc");
    let now = a.encrypt(b"now").expect("enc");
    assert_eq!(dec(&mut b, &now).expect("dec"), b"now");
    assert_eq!(b.skipped_key_count(), 2);
    assert_eq!(dec(&mut b, &late).expect("dec"), b"late");
    let _ = lost; // never delivered
    assert_eq!(b.skipped_key_count(), 1);
}

#[test]
fn lost_messages_do_not_stop_the_conversation() {
    let (mut a, mut b) = pair();
    for round in 0..10 {
        for i in 0..5 {
            let m = a.encrypt(format!("{round}/{i}").as_bytes()).expect("enc");
            if i % 2 == 0 {
                dec(&mut b, &m).expect("dec");
            }
        }
        let r = b.encrypt(b"ok").expect("enc");
        dec(&mut a, &r).expect("dec");
    }
}

/// Randomised conversations with loss, duplication and reordering (fixed
/// seeds so failures can be replayed). Every delivered message must decrypt
/// exactly once, and duplicates must be refused.
#[test]
fn random_conversations_with_an_unreliable_network() {
    for seed in 0..60u8 {
        let mut r = ChaCha20Rng::from_seed([seed; 32]);
        // Limits high enough that no key is ever evicted, so every first
        // delivery must succeed.
        let (mut a, mut b) =
            pair_with(RatchetConfig { max_skip: 100_000, max_skipped_keys: 100_000, max_chain_age: u32::MAX });
        // (to_bob, message, plaintext)
        let mut in_flight: Vec<(bool, Message, Vec<u8>)> = Vec::new();
        let mut delivered = std::collections::HashSet::new();
        let mut bob_can_send = false;
        for step in 0..300u32 {
            let roll = r.next_u32() % 10;
            if roll < 4 || in_flight.is_empty() {
                let to_bob = !bob_can_send || r.next_u32() % 2 == 0;
                let text = format!("{seed}:{step}").into_bytes();
                let m = if to_bob { a.encrypt(&text) } else { b.encrypt(&text) }.expect("enc");
                in_flight.push((to_bob, m, text));
            } else {
                let i = (r.next_u32() as usize) % in_flight.len();
                let lose = r.next_u32() % 10 == 0;
                let duplicate = r.next_u32() % 10 == 0;
                let (to_bob, m, text) = if duplicate { in_flight[i].clone() } else { in_flight.swap_remove(i) };
                if lose {
                    continue;
                }
                let got = if to_bob { b.decrypt(&m, &mut r) } else { a.decrypt(&m, &mut r) };
                if delivered.insert(text.clone()) {
                    assert_eq!(got.expect("first delivery decrypts"), text, "seed {seed} step {step}");
                    if to_bob {
                        bob_can_send = true;
                    }
                } else {
                    assert!(got.is_err(), "duplicate must be refused (seed {seed} step {step})");
                }
            }
        }
    }
}

// ---------- duplicates and replays ----------

#[test]
fn duplicates_are_refused() {
    let (mut a, mut b) = pair();
    let m0 = a.encrypt(b"0").expect("enc");
    let m1 = a.encrypt(b"1").expect("enc");
    dec(&mut b, &m0).expect("dec");
    assert_eq!(dec(&mut b, &m0), Err(Error::DuplicateMessage), "in-order key was used up");
    // m1 is fine afterwards.
    assert_eq!(dec(&mut b, &m1).expect("dec"), b"1");
    assert_eq!(dec(&mut b, &m1), Err(Error::DuplicateMessage));
}

#[test]
fn replayed_skipped_message_is_refused() {
    let (mut a, mut b) = pair();
    let m0 = a.encrypt(b"0").expect("enc");
    let m1 = a.encrypt(b"1").expect("enc");
    dec(&mut b, &m1).expect("dec");
    dec(&mut b, &m0).expect("dec");
    assert_eq!(dec(&mut b, &m0), Err(Error::DuplicateMessage), "skipped key deleted after use");
}

#[test]
fn replay_from_an_old_chain_is_refused() {
    let (mut a, mut b) = pair();
    let old = a.encrypt(b"old").expect("enc");
    dec(&mut b, &old).expect("dec");
    warm_up(&mut a, &mut b);
    warm_up(&mut a, &mut b);
    assert!(dec(&mut b, &old).is_err());
}

// ---------- tampering: errors leave the state untouched ----------

fn assert_still_works(a: &mut DoubleRatchet, b: &mut DoubleRatchet, pending: &Message, text: &[u8]) {
    assert_eq!(dec(b, pending).expect("genuine message still decrypts"), text);
    warm_up(a, b);
}

#[test]
fn tampered_ciphertext_is_rejected_without_changing_state() {
    let (mut a, mut b) = pair();
    let m = a.encrypt(b"secret").expect("enc");
    for i in [0, m.ciphertext.len() / 2, m.ciphertext.len() - 1] {
        let mut bad = m.clone();
        bad.ciphertext[i] ^= 1;
        assert_eq!(dec(&mut b, &bad), Err(Error::Decrypt));
    }
    let mut short = m.clone();
    short.ciphertext.truncate(5);
    assert_eq!(dec(&mut b, &short), Err(Error::Decrypt));
    assert!(!b.can_send(), "a forged first message must not start Bob's chains");
    assert_still_works(&mut a, &mut b, &m, b"secret");
}

#[test]
fn tampered_header_is_rejected_without_changing_state() {
    let (mut a, mut b) = pair();
    warm_up(&mut a, &mut b);
    let m = a.encrypt(b"msg").expect("enc");

    let mut bad_n = m.clone();
    bad_n.header.n += 1;
    assert_eq!(dec(&mut b, &bad_n), Err(Error::Decrypt));
    assert_eq!(b.skipped_key_count(), 0, "keys skipped for a forged message are discarded");

    let mut bad_pn = m.clone();
    bad_pn.header.pn += 3;
    assert_eq!(dec(&mut b, &bad_pn), Err(Error::Decrypt));

    let mut bad_dh = m.clone();
    bad_dh.header.dh = dh::PrivateKey::generate(&mut rng()).public_key();
    let before = *b.ratchet_public_key();
    assert_eq!(dec(&mut b, &bad_dh), Err(Error::Decrypt));
    assert_eq!(*b.ratchet_public_key(), before, "no DH ratchet step on a forged key");

    assert_still_works(&mut a, &mut b, &m, b"msg");
}

#[test]
fn low_order_ratchet_key_is_rejected() {
    let (mut a, mut b) = pair();
    let m = a.encrypt(b"x").expect("enc");
    let mut bad = m.clone();
    bad.header.dh = dh::PublicKey::from_bytes([0u8; 32]);
    assert_eq!(dec(&mut b, &bad), Err(Error::NonContributoryDh));
    assert_still_works(&mut a, &mut b, &m, b"x");
}

#[test]
fn wrong_associated_data_fails() {
    let mut r = rng();
    let sk = SharedSecret::from_bytes([9; 32]);
    let bob_key = dh::PrivateKey::generate(&mut r);
    let mut a = DoubleRatchet::init_alice(&sk, vec![1; 64], &bob_key.public_key(), RatchetConfig::default(), &mut r)
        .expect("alice");
    let mut b = DoubleRatchet::init_bob(&sk, vec![2; 64], bob_key, RatchetConfig::default());
    let m = a.encrypt(b"x").expect("enc");
    assert_eq!(dec(&mut b, &m), Err(Error::Decrypt));
}

#[test]
fn wrong_shared_secret_fails() {
    let mut r = rng();
    let bob_key = dh::PrivateKey::generate(&mut r);
    let mut a = DoubleRatchet::init_alice(
        &SharedSecret::from_bytes([1; 32]),
        vec![0; 64],
        &bob_key.public_key(),
        RatchetConfig::default(),
        &mut r,
    )
    .expect("alice");
    let mut b =
        DoubleRatchet::init_bob(&SharedSecret::from_bytes([2; 32]), vec![0; 64], bob_key, RatchetConfig::default());
    let m = a.encrypt(b"x").expect("enc");
    assert_eq!(dec(&mut b, &m), Err(Error::Decrypt));
}

// ---------- limits on skipped keys ----------

#[test]
fn max_skip_is_enforced_without_changing_state() {
    let cfg = RatchetConfig { max_skip: 10, ..RatchetConfig::default() };
    let (mut a, mut b) = pair_with(cfg);
    let first = a.encrypt(b"0").expect("enc");
    for _ in 0..10 {
        a.encrypt(b"skip").expect("enc");
    }
    let ok = a.encrypt(b"11").expect("enc"); // n = 11: needs 11 skipped keys
    assert_eq!(dec(&mut b, &ok), Err(Error::TooManySkippedMessages));
    assert_eq!(b.skipped_key_count(), 0);
    dec(&mut b, &first).expect("dec"); // now only 10 to skip
    assert_eq!(dec(&mut b, &ok).expect("dec"), b"11");
    assert_eq!(b.skipped_key_count(), 10);
}

#[test]
fn forged_huge_counter_is_rejected_cheaply() {
    let (mut a, mut b) = pair();
    let mut m = a.encrypt(b"x").expect("enc");
    m.header.n = u32::MAX - 1;
    assert_eq!(dec(&mut b, &m), Err(Error::TooManySkippedMessages));
    m.header.n = u32::MAX;
    assert_eq!(dec(&mut b, &m), Err(Error::CounterExhausted));
    m.header.n = 0;
    m.header.pn = u32::MAX;
    // Bob has no previous receiving chain, so pn causes no skipping; it is
    // still authenticated, so the changed header fails decryption.
    assert_eq!(dec(&mut b, &m), Err(Error::Decrypt), "pn is covered by the AEAD");
}

#[test]
fn max_skip_applies_to_the_previous_chain_too() {
    let cfg = RatchetConfig { max_skip: 5, ..RatchetConfig::default() };
    let (mut a, mut b) = pair_with(cfg);
    warm_up(&mut a, &mut b);
    let m = a.encrypt(b"start of chain").expect("enc");
    dec(&mut b, &m).expect("dec");
    for _ in 0..6 {
        a.encrypt(b"never delivered").expect("enc");
    }
    let r = b.encrypt(b"r").expect("enc");
    dec(&mut a, &r).expect("dec");
    let m = a.encrypt(b"new chain").expect("enc");
    assert_eq!((m.header.pn, m.header.n), (7, 0));
    assert_eq!(dec(&mut b, &m), Err(Error::TooManySkippedMessages), "6 keys left on the old chain");
}

#[test]
fn stored_skipped_keys_are_capped_oldest_first() {
    let cfg = RatchetConfig { max_skip: 100, max_skipped_keys: 8, max_chain_age: 100 };
    let (mut a, mut b) = pair_with(cfg);
    let msgs: Vec<_> = (0..12).map(|i| a.encrypt(&[i]).expect("enc")).collect();
    dec(&mut b, &msgs[11]).expect("dec"); // skips 0..=10 (11 keys), keeps newest 8
    assert_eq!(b.skipped_key_count(), 8);
    assert_eq!(dec(&mut b, &msgs[0]), Err(Error::DuplicateMessage), "oldest key evicted");
    assert_eq!(dec(&mut b, &msgs[2]), Err(Error::DuplicateMessage));
    assert_eq!(dec(&mut b, &msgs[3]).expect("dec"), [3]);
    assert_eq!(dec(&mut b, &msgs[10]).expect("dec"), [10]);
}

#[test]
fn skipped_keys_expire_after_max_chain_age() {
    let cfg = RatchetConfig { max_chain_age: 2, ..RatchetConfig::default() };
    let (mut a, mut b) = pair_with(cfg);
    let lost = a.encrypt(b"late").expect("enc");
    let next = a.encrypt(b"next").expect("enc");
    dec(&mut b, &next).expect("dec");
    assert_eq!(b.skipped_key_count(), 1);
    // Each round makes Alice change ratchet key once, so Bob starts one new
    // receiving chain per round.
    let round = |a: &mut DoubleRatchet, b: &mut DoubleRatchet| {
        let r = b.encrypt(b"r").expect("enc");
        dec(a, &r).expect("dec");
        let m = a.encrypt(b"m").expect("enc");
        dec(b, &m).expect("dec");
    };
    round(&mut a, &mut b);
    round(&mut a, &mut b);
    assert_eq!(b.skipped_key_count(), 1, "kept while at most 2 chains old");
    round(&mut a, &mut b);
    assert_eq!(b.skipped_key_count(), 0, "deleted once 3 chains old");
    assert!(dec(&mut b, &lost).is_err());
}

/// Which error a late or repeated message gets (SPEC §10): a repeat on the
/// *current* receiving chain is `DuplicateMessage`; a message from a chain
/// that has since been replaced carries an unknown ratchet key, cannot be told
/// from a forgery, and fails as `Decrypt`, whether its skipped key expired or
/// was already used. The `Error` docs must say the same.
#[test]
fn late_and_repeated_messages_get_the_documented_error() {
    let cfg = RatchetConfig { max_chain_age: 1, ..RatchetConfig::default() };
    let (mut a, mut b) = pair_with(cfg);
    let lost = a.encrypt(b"late").expect("enc");
    let next = a.encrypt(b"next").expect("enc");
    dec(&mut b, &next).expect("dec");
    // Repeat on the current receiving chain.
    assert_eq!(dec(&mut b, &next), Err(Error::DuplicateMessage));
    let round = |a: &mut DoubleRatchet, b: &mut DoubleRatchet| {
        let r = b.encrypt(b"r").expect("enc");
        dec(a, &r).expect("dec");
        let m = a.encrypt(b"m").expect("enc");
        dec(b, &m).expect("dec");
        m
    };
    let last = round(&mut a, &mut b);
    // Repeat of the newest message: still the current chain.
    assert_eq!(dec(&mut b, &last), Err(Error::DuplicateMessage));
    round(&mut a, &mut b);
    round(&mut a, &mut b);
    assert_eq!(b.skipped_key_count(), 0, "the late message's key has expired");
    // Too late: its chain was replaced and its key deleted.
    assert_eq!(dec(&mut b, &lost), Err(Error::Decrypt));
    // The failed attempt changed nothing.
    let m = a.encrypt(b"still works").expect("enc");
    assert_eq!(dec(&mut b, &m).expect("dec"), b"still works");
}

// ---------- encoding ----------

#[test]
fn message_encoding_round_trips_and_is_strict() {
    let (mut a, mut b) = pair();
    let m = a.encrypt(b"wire").expect("enc");
    let bytes = m.to_bytes();
    assert_eq!(bytes.len(), HEADER_LEN + 4 + 16);
    let parsed = Message::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, m);
    assert_eq!(dec(&mut b, &parsed).expect("dec"), b"wire");
    assert_eq!(Message::from_bytes(&bytes[..HEADER_LEN + 15]), Err(Error::InvalidLength));
    assert_eq!(Header::from_bytes(&bytes[..HEADER_LEN - 1]), Err(Error::InvalidLength));
    assert_eq!(Header::from_bytes(&m.header.to_bytes()).expect("header"), m.header);
}

// ---------- with the PQXDH handshake ----------

struct Parties {
    alice: IdentityKeyPair,
    bob: IdentityKeyPair,
    bob_prekeys: PreKeySecrets,
    bundle: pqratchet::handshake::PreKeyBundle,
}

fn parties() -> Parties {
    let mut r = rng();
    let alice = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let (mut upload, bob_prekeys) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
    let bundle = upload.next_bundle();
    Parties { alice, bob, bob_prekeys, bundle }
}

#[test]
fn handshake_then_conversation() {
    let mut p = parties();
    let cfg = RatchetConfig::default();
    let (mut alice, initial, first) =
        DoubleRatchet::initiate(&p.alice, &p.bundle, b"hello Bob", cfg, &mut rng()).expect("initiate");
    let (mut bob, text) =
        DoubleRatchet::accept(&p.bob, &mut p.bob_prekeys, &initial, &first, cfg, &mut rng()).expect("accept");
    assert_eq!(text, b"hello Bob");
    assert_eq!(alice.associated_data(), bob.associated_data());
    assert_eq!(p.bob_prekeys.one_time_prekey_count(), 9);
    assert_eq!(p.bob_prekeys.kem_one_time_prekey_count(), 9);
    for i in 0..5u8 {
        let m = bob.encrypt(&[i]).expect("enc");
        assert_eq!(dec(&mut alice, &m).expect("dec"), [i]);
        let m = alice.encrypt(&[i, i]).expect("enc");
        assert_eq!(dec(&mut bob, &m).expect("dec"), [i, i]);
    }
}

#[test]
fn bad_first_message_keeps_one_time_prekeys() {
    // Resolves deviation D3: nothing is deleted unless the first message decrypts.
    let mut p = parties();
    let cfg = RatchetConfig::default();
    let (_, initial, first) = DoubleRatchet::initiate(&p.alice, &p.bundle, b"hi", cfg, &mut rng()).expect("initiate");
    let mut bad = first.clone();
    bad.ciphertext[0] ^= 0x80;
    assert_eq!(
        DoubleRatchet::accept(&p.bob, &mut p.bob_prekeys, &initial, &bad, cfg, &mut rng()).map(|_| ()),
        Err(Error::Decrypt)
    );
    assert_eq!(p.bob_prekeys.one_time_prekey_count(), 10);
    assert_eq!(p.bob_prekeys.kem_one_time_prekey_count(), 10);
    // The genuine message still works, and then the keys are gone.
    DoubleRatchet::accept(&p.bob, &mut p.bob_prekeys, &initial, &first, cfg, &mut rng()).expect("accept");
    assert_eq!(p.bob_prekeys.one_time_prekey_count(), 9);
    assert_eq!(
        DoubleRatchet::accept(&p.bob, &mut p.bob_prekeys, &initial, &first, cfg, &mut rng()).map(|_| ()),
        Err(Error::UnknownPreKey)
    );
}

#[test]
fn tampered_kem_ciphertext_is_caught_by_the_first_message() {
    let mut p = parties();
    let cfg = RatchetConfig::default();
    let (_, mut initial, first) =
        DoubleRatchet::initiate(&p.alice, &p.bundle, b"hi", cfg, &mut rng()).expect("initiate");
    initial.kem_ciphertext[10] ^= 1; // ML-KEM implicit rejection: a different secret
    assert_eq!(
        DoubleRatchet::accept(&p.bob, &mut p.bob_prekeys, &initial, &first, cfg, &mut rng()).map(|_| ()),
        Err(Error::Decrypt)
    );
    assert_eq!(p.bob_prekeys.kem_one_time_prekey_count(), 10);
}

// ---------- our own regression vector ----------

/// Fixed seeds must always give the same bytes on the wire. If this changes,
/// the ratchet's output changed: a compatibility break that must be explained
/// in CHANGELOG.md.
#[test]
fn deterministic_regression_vector() {
    let mut r = ChaCha20Rng::from_seed([7u8; 32]);
    let alice = classic(&mut r);
    let bob = classic(&mut r);
    let (mut upload, mut secrets) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 }, &mut r);
    let bundle = upload.next_bundle();
    let cfg = RatchetConfig::default();
    let (mut a, initial, m0) = DoubleRatchet::initiate(&alice, &bundle, b"m0", cfg, &mut r).expect("initiate");
    let (mut b, _) = DoubleRatchet::accept(&bob, &mut secrets, &initial, &m0, cfg, &mut r).expect("accept");
    let m1 = b.encrypt(b"m1").expect("enc");
    a.decrypt(&m1, &mut r).expect("dec");
    let m2 = a.encrypt(b"m2").expect("enc");
    b.decrypt(&m2, &mut r).expect("dec");
    let got = [m0, m1, m2].iter().map(|m| hex::encode(m.to_bytes())).collect::<Vec<_>>().join("\n");
    let want = include_str!("vectors/ratchet_regression.txt").trim();
    if want.is_empty() {
        panic!("regression vector missing; computed:\n{got}");
    }
    assert_eq!(got, want);
}

// ---------- independent known-answer test ----------

/// An "RNG" that always returns the same byte, so key generation is fixed.
/// Test only: never do this for real keys.
struct ConstRng(u8);
impl rand_core::TryRng for ConstRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([self.0; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes([self.0; 8]))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(self.0);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for ConstRng {}

/// Checks KDF_RK, KDF_CK, the message-key expansion, the header encoding,
/// CONCAT(AD, header) and the AEAD call against a separate Python
/// implementation (`tests/vectors/gen_ratchet_kat.py`).
#[test]
fn independent_known_answer_test() {
    let sk = SharedSecret::from_bytes([0x33; 32]);
    let ad = vec![0x44; 64];
    let bob_key = dh::PrivateKey::from_bytes([0x22; 32]);
    let cfg = RatchetConfig::default();
    let mut a =
        DoubleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), cfg, &mut ConstRng(0x11)).expect("alice");
    let mut b = DoubleRatchet::init_bob(&sk, ad, bob_key, cfg);
    let m1 = a.encrypt(b"hello Bob").expect("enc");
    assert_eq!(b.decrypt(&m1, &mut ConstRng(0x55)).expect("dec"), b"hello Bob");
    let m2 = b.encrypt(b"hi Alice").expect("enc");
    assert_eq!(a.decrypt(&m2, &mut ConstRng(0x66)).expect("dec"), b"hi Alice");
    let want: Vec<&str> = include_str!("vectors/ratchet_independent_kat.txt").lines().collect();
    assert_eq!(hex::encode(m1.to_bytes()), want[0]);
    assert_eq!(hex::encode(m2.to_bytes()), want[1]);
}
