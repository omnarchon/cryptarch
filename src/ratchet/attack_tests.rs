//! Adversarial tests for the Double Ratchet: a *malicious peer* that holds
//! the session keys, so every message authenticates, but lies in the header
//! (`pn`, jumps in `n`) and replays or tampers with old messages.
//!
//! What must hold whatever the peer does:
//!
//! * no panic;
//! * a failed `decrypt` changes nothing (state bytes identical);
//! * the receiver's saved state always reads back (a hostile peer must not
//!   be able to make a session impossible to restore);
//! * the skipped-key cache never grows past `max_skipped_keys`.
//!
//! `ATTACK_ITERS=<n>` (default 30) runs n seeded conversations.

extern crate std;

use alloc::vec::Vec;
use rand_core::SeedableRng;

use super::*;

type TestRng = chacha20::ChaCha20Rng;

fn pair(config: RatchetConfig, seed: u8) -> (DoubleRatchet, DoubleRatchet, TestRng) {
    let mut r = TestRng::from_seed([seed; 32]);
    let sk = SharedSecret::from_bytes([seed; 32]);
    let bob_key = dh::PrivateKey::generate(&mut r);
    let ad = alloc::vec![seed; 64];
    let a = DoubleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), config, &mut r).expect("alice");
    let b = DoubleRatchet::init_bob(&sk, ad, bob_key, config);
    (a, b, r)
}

/// xorshift: a tiny deterministic chooser, independent of the crypto RNG.
struct Pick(u64);
impl Pick {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The receiver's state must save and read back byte for byte, and respect its cap.
fn check_state(r: &DoubleRatchet) {
    let bytes = r.to_state_bytes().expect("export");
    let mut rd = codec::Reader::new(&bytes);
    let back = DoubleRatchet::from_state(&mut rd).expect("a state we wrote must read back");
    assert_eq!(*back.to_state_bytes().expect("re-export"), *bytes, "state round trip");
    assert!(r.skipped_key_count() <= r.config().max_skipped_keys, "skipped-key cap");
}

/// Deliver `m` to `b`; a failure must leave the state byte-identical.
#[allow(clippy::panic_in_result_fn)] // a test helper: it checks invariants, then passes the result through
fn deliver(b: &mut DoubleRatchet, m: &Message, r: &mut TestRng) -> Result<Vec<u8>> {
    let before = b.to_state_bytes().expect("export");
    let res = b.decrypt(m, r);
    if res.is_err() {
        assert_eq!(*b.to_state_bytes().expect("export"), *before, "failed decrypt changed the state: {res:?}");
    }
    check_state(b);
    res
}

#[test]
fn malicious_peer_with_lying_headers_cannot_corrupt_or_brick() {
    let iters: u64 = std::env::var("ATTACK_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(30);
    let cfg = RatchetConfig { max_skip: 20, max_skipped_keys: 30, max_chain_age: 3 };
    let (mut accepted, mut refused) = (0u64, 0u64);
    for seed in 1..=iters {
        let (mut a, mut b, mut r) = pair(cfg, (seed % 250) as u8 + 1);
        let mut p = Pick(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut log: Vec<Message> = Vec::new();
        for _ in 0..140 {
            let m = match p.below(9) {
                // honest message
                0 | 1 => a.encrypt(b"honest").ok(),
                // authentic message that jumps `ahead` numbers and may lie about `pn`
                2..=4 => {
                    let ahead = p.below(u64::from(cfg.max_skip) + 4) as u32;
                    for _ in 0..ahead {
                        let _ = a.encrypt(b"");
                    }
                    match p.below(6) {
                        0 => a.pn = 0,
                        1 => a.pn = p.below(60) as u32,
                        2 => a.pn = u32::MAX - 1,
                        3 => a.pn = u32::MAX,
                        4 => a.pn = b.nr.saturating_add(cfg.max_skip),
                        _ => {}
                    }
                    a.encrypt(b"lie").ok()
                }
                // the victim answers, the attacker takes a DH step
                5 => {
                    if let Ok(reply) = b.encrypt(b"reply") {
                        let _ = a.decrypt(&reply, &mut r);
                    }
                    None
                }
                // replay an old message
                6 if !log.is_empty() => Some(log[p.below(log.len() as u64) as usize].clone()),
                // tamper with an old message's header counters or key
                7 if !log.is_empty() => {
                    let mut m = log[p.below(log.len() as u64) as usize].clone();
                    match p.below(4) {
                        0 => m.header.n = p.next() as u32,
                        1 => m.header.pn = p.next() as u32,
                        2 => m.header.n = u32::MAX,
                        _ => m.header.dh = dh::PublicKey::from_bytes([p.next() as u8; 32]),
                    }
                    Some(m)
                }
                // save and restore the victim
                8 => {
                    let bytes = b.to_state_bytes().expect("export");
                    b = DoubleRatchet::from_state(&mut codec::Reader::new(&bytes)).expect("restore");
                    b.salt_after_restore(&mut r);
                    None
                }
                _ => None,
            };
            if let Some(m) = m {
                match deliver(&mut b, &m, &mut r) {
                    Ok(_) => {
                        accepted += 1;
                        log.push(m);
                    }
                    Err(_) => refused += 1,
                }
            }
        }
    }
    assert!(accepted > 0 && refused > 0, "the test must exercise both outcomes ({accepted} ok, {refused} refused)");
}

/// An authentic message `max_skip + 1` ahead is refused before any key is
/// derived, and exactly `max_skip` ahead is accepted and stays inside the cap.
#[test]
fn jump_limit_is_exact_for_authentic_messages() {
    let cfg = RatchetConfig { max_skip: 20, max_skipped_keys: 30, max_chain_age: 3 };
    let (mut a, mut b, mut r) = pair(cfg, 9);
    for _ in 0..21 {
        a.encrypt(b"").expect("enc"); // 21 lost messages: numbers 0..=20
    }
    let too_far = a.encrypt(b"x").expect("enc"); // number 21: 21 skipped > 20
    assert_eq!(deliver(&mut b, &too_far, &mut r), Err(Error::TooManySkippedMessages));
    let (mut a, mut b, mut r) = pair(cfg, 10);
    for _ in 0..20 {
        a.encrypt(b"").expect("enc");
    }
    let edge = a.encrypt(b"x").expect("enc"); // number 20: exactly 20 skipped
    assert_eq!(deliver(&mut b, &edge, &mut r).expect("accepted"), b"x");
    assert_eq!(b.skipped_key_count(), 20);
}

#[test]
fn restored_limits_are_capped_not_trusted() {
    // A blob that claims enormous limits (an old build, a backup, a bug) must
    // not let one forged message demand billions of key derivations later.
    let huge = RatchetConfig { max_skip: u32::MAX, max_skipped_keys: usize::MAX >> 1, max_chain_age: 7 };
    let (a, _b, _r) = pair(huge, 9);
    let bytes = a.to_state_bytes().expect("export");
    let back = DoubleRatchet::from_state(&mut codec::Reader::new(&bytes)).expect("import");
    assert_eq!(back.config().max_skip, MAX_RESTORED_SKIP);
    assert_eq!(back.config().max_skipped_keys, MAX_RESTORED_SKIPPED_KEYS);
    assert_eq!(back.config().max_chain_age, 7, "other fields are untouched");
    // Limits at or under the ceiling survive unchanged.
    let ok = RatchetConfig { max_skip: MAX_RESTORED_SKIP, max_skipped_keys: 5, max_chain_age: 1 };
    let (a, _b, _r) = pair(ok, 9);
    let bytes = a.to_state_bytes().expect("export");
    let back = DoubleRatchet::from_state(&mut codec::Reader::new(&bytes)).expect("import");
    assert_eq!(*back.config(), ok);
}
