//! Property tests: random two-party conversations over a hostile network.
//!
//! proptest generates a script of operations (send, deliver in any order,
//! drop, duplicate, tamper, save/restore) and runs it against a classic or a
//! post-quantum session. The properties checked after every step:
//!
//! * a genuine message is decrypted to exactly the text that was sent, or
//!   refused as too late or too far ahead (`DuplicateMessage`,
//!   `TooManySkippedMessages`, or `Decrypt` for an expired key on an old
//!   chain); never the wrong text, and under generous limits never refused;
//! * a replayed or tampered message is always refused;
//! * a refused message leaves the session unchanged (skipped-key count and
//!   PQ epoch are compared, and the session must still work afterwards);
//! * at the end both sides can still talk in both directions.
//!
//! With generous limits (`max_skip` and `max_chain_age` large), *every*
//! genuine message delivered once must decrypt, whatever the order.
//!
//! Every random choice, including the key-generation RNG, comes from
//! proptest, so a failing case shrinks and replays exactly.
//!
//! Run more cases with `PROPTEST_CASES=2000 cargo test --all-features --test proptest_conversation`.

#![allow(clippy::panic_in_result_fn)] // proptest bodies return Result and use assert!

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::ratchet::RatchetConfig;
use cryptarch::{Error, IdentityKeyPair, Session, StorageKey};
use proptest::prelude::*;
use rand_core::SeedableRng;

#[derive(Clone, Debug)]
enum Op {
    /// Side 0 = Alice, 1 = Bob.
    Send(usize),
    /// Deliver the in-flight message picked by the selector (to the other side).
    Deliver(usize, prop::sample::Index),
    Drop(usize, prop::sample::Index),
    /// Deliver a copy of an already delivered message again.
    Replay(usize, prop::sample::Index),
    /// Deliver a copy with one bit flipped (the original stays in flight).
    Tamper(usize, prop::sample::Index, prop::sample::Index, u8),
    /// Deliver a truncated copy.
    Truncate(usize, prop::sample::Index, prop::sample::Index),
    SaveRestore(usize),
}

fn op() -> impl Strategy<Value = Op> {
    let side = 0usize..2;
    prop_oneof![
        6 => side.clone().prop_map(Op::Send),
        6 => (side.clone(), any::<prop::sample::Index>()).prop_map(|(s, i)| Op::Deliver(s, i)),
        2 => (side.clone(), any::<prop::sample::Index>()).prop_map(|(s, i)| Op::Drop(s, i)),
        1 => (side.clone(), any::<prop::sample::Index>()).prop_map(|(s, i)| Op::Replay(s, i)),
        1 => (side.clone(), any::<prop::sample::Index>(), any::<prop::sample::Index>(), 0u8..8)
            .prop_map(|(s, i, b, bit)| Op::Tamper(s, i, b, bit)),
        1 => (side.clone(), any::<prop::sample::Index>(), any::<prop::sample::Index>())
            .prop_map(|(s, i, l)| Op::Truncate(s, i, l)),
        1 => side.prop_map(Op::SaveRestore),
    ]
}

/// Operations without loss or attacks: only sends and out-of-order deliveries.
fn benign_op() -> impl Strategy<Value = Op> {
    let side = 0usize..2;
    prop_oneof![
        1 => side.clone().prop_map(Op::Send),
        1 => (side, any::<prop::sample::Index>()).prop_map(|(s, i)| Op::Deliver(s, i)),
    ]
}

struct World {
    s: [Session; 2],
    /// In flight from side i to side 1 - i: (wire bytes, plaintext).
    flight: [Vec<(Vec<u8>, Vec<u8>)>; 2],
    /// Already delivered from side i (for replays).
    delivered: [Vec<Vec<u8>>; 2],
    rng: ChaCha20Rng,
    counter: u64,
    storage: StorageKey,
    strict: bool,
    /// Generous limits in a PQ session: only epoch expiry may refuse.
    dup_only: bool,
}

fn fingerprint(s: &Session) -> (usize, Option<u64>, bool) {
    (s.skipped_key_count(), s.pq_epoch(), s.awaiting_reply())
}

impl World {
    fn new(seed: [u8; 32], pq: bool, config: RatchetConfig, strict: bool) -> Self {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let alice_id = IdentityKeyPair::generate(&mut rng);
        let bob_id = IdentityKeyPair::generate(&mut rng);
        let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
        let bundle = upload.next_bundle();
        let (mut a, first) = if pq {
            #[cfg(feature = "experimental-spqr")]
            {
                Session::initiate_pq_with_config(&alice_id, &bundle, b"hello", config, &mut rng).expect("initiate")
            }
            #[cfg(not(feature = "experimental-spqr"))]
            unreachable!()
        } else {
            Session::initiate_with_config(&alice_id, &bundle, b"hello", config, &mut rng).expect("initiate")
        };
        let (mut b, t) = Session::accept_with_config(&bob_id, &mut prekeys, &first, config, &mut rng).expect("accept");
        assert_eq!(t, b"hello");
        let r = b.encrypt(b"hi").expect("enc");
        assert_eq!(a.decrypt(&r, &mut rng).expect("dec"), b"hi");
        let storage = StorageKey::generate(&mut rng);
        World {
            s: [a, b],
            flight: [vec![], vec![]],
            delivered: [vec![], vec![]],
            rng,
            counter: 0,
            storage,
            strict,
            dup_only: false,
        }
    }

    /// Deliver `bytes` from `from` to the other side; returns the result.
    /// Checks that a refusal leaves the receiver unchanged.
    fn receive(&mut self, from: usize, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let to = 1 - from;
        let before = fingerprint(&self.s[to]);
        let r = self.s[to].decrypt(bytes, &mut self.rng);
        if r.is_err() {
            assert_eq!(fingerprint(&self.s[to]), before, "a refused message changed the session");
        }
        r
    }

    fn step(&mut self, op: &Op) {
        match op {
            Op::Send(from) => {
                self.counter += 1;
                let text = format!("{from}:{}", self.counter).into_bytes();
                let bytes = self.s[*from].encrypt(&text).expect("encrypt on an established session");
                self.flight[*from].push((bytes, text));
            }
            Op::Deliver(from, i) => {
                if self.flight[*from].is_empty() {
                    return;
                }
                let (bytes, text) = self.flight[*from].remove(i.index(self.flight[*from].len()));
                match self.receive(*from, &bytes) {
                    Ok(p) => {
                        assert_eq!(p, text, "decrypted to the wrong text");
                        // Only messages that were read count as delivered: a
                        // refused one (e.g. over max_skip) may be read later.
                        self.delivered[*from].push(bytes);
                    }
                    Err(e) if self.strict => panic!("genuine message refused with {e:?} under generous limits"),
                    Err(e) if self.dup_only && e != Error::DuplicateMessage => {
                        panic!("genuine message refused with {e:?} (only DuplicateMessage expected)")
                    }
                    // Too late (key expired) or too far ahead. An expired key
                    // on an *old* chain shows up as `Decrypt`, see
                    // `expired_key_on_an_old_chain_reports_decrypt_not_duplicate`.
                    Err(Error::DuplicateMessage | Error::TooManySkippedMessages | Error::Decrypt) => {}
                    Err(e) => panic!("genuine message refused with unexpected error {e:?}"),
                }
            }
            Op::Drop(from, i) => {
                if !self.flight[*from].is_empty() {
                    let n = self.flight[*from].len();
                    self.flight[*from].remove(i.index(n));
                }
            }
            Op::Replay(from, i) => {
                if self.delivered[*from].is_empty() {
                    return;
                }
                let bytes = self.delivered[*from][i.index(self.delivered[*from].len())].clone();
                assert!(self.receive(*from, &bytes).is_err(), "replayed message accepted");
            }
            Op::Tamper(from, i, b, bit) => {
                if self.flight[*from].is_empty() {
                    return;
                }
                let mut bytes = self.flight[*from][i.index(self.flight[*from].len())].0.clone();
                let at = b.index(bytes.len());
                bytes[at] ^= 1 << bit;
                assert!(self.receive(*from, &bytes).is_err(), "tampered message accepted (byte {at}, bit {bit})");
            }
            Op::Truncate(from, i, l) => {
                if self.flight[*from].is_empty() {
                    return;
                }
                let bytes = &self.flight[*from][i.index(self.flight[*from].len())].0;
                let cut = bytes[..l.index(bytes.len())].to_vec();
                assert!(self.receive(*from, &cut).is_err(), "truncated message accepted");
            }
            Op::SaveRestore(side) => {
                let before = fingerprint(&self.s[*side]);
                let blob = self.s[*side].export_encrypted(&self.storage, &mut self.rng).expect("export");
                self.s[*side] = Session::import_encrypted(&self.storage, &blob, &mut self.rng).expect("import");
                assert_eq!(fingerprint(&self.s[*side]), before, "save/restore changed the session");
            }
        }
    }

    /// Like `check_alive`, for limits small enough that a side may have lost
    /// more than `max_skip` messages in a row on its current sending chain.
    /// Every later message from that side is then refused with
    /// `TooManySkippedMessages` (and nothing else), and nothing the other
    /// side sends can repair it: the sender only starts a new chain after
    /// receiving a *new* ratchet key, which the receiver only makes after
    /// reading a message from the sender. That is the Double Ratchet's known
    /// `MAX_SKIP` liveness limit (see the report). The other direction must
    /// keep working. Returns which directions are stuck.
    fn check_alive_or_skip_limited(&mut self) -> [bool; 2] {
        let mut stuck = [false; 2];
        for round in 0..3 {
            for from in [0usize, 1] {
                let text = format!("probe {round} {from}").into_bytes();
                let bytes = self.s[from].encrypt(&text).expect("encrypt");
                match self.receive(from, &bytes) {
                    Ok(got) => {
                        assert_eq!(got, text);
                        assert!(!stuck[from], "a stuck direction recovered on its own");
                    }
                    Err(Error::TooManySkippedMessages) => {
                        assert!(round == 0 || stuck[from], "a working direction broke");
                        stuck[from] = true;
                    }
                    Err(e) => panic!("unexpected error after the script: {e:?}"),
                }
            }
        }
        stuck
    }

    /// Both sides must still be able to talk, in both directions.
    fn check_alive(&mut self) {
        for round in 0..3 {
            for from in [0usize, 1] {
                let text = format!("final {round} {from}").into_bytes();
                let bytes = self.s[from].encrypt(&text).expect("encrypt");
                let got = self.receive(from, &bytes).expect("session no longer works");
                assert_eq!(got, text);
            }
        }
    }
}

fn generous() -> RatchetConfig {
    RatchetConfig { max_skip: 100_000, max_skipped_keys: 100_000, max_chain_age: 100_000 }
}

fn pq_choices() -> impl Strategy<Value = bool> {
    if cfg!(feature = "experimental-spqr") { any::<bool>().boxed() } else { Just(false).boxed() }
}

/// Cases per property: `PROPTEST_CASES` if set, else `default`. Defaults
/// are sized for a debug-build CI run; use e.g. `PROPTEST_CASES=10000
/// cargo test --release` for a deep run.
fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(64), max_shrink_iters: 2000, ..ProptestConfig::default() })]

    /// Hostile network, default limits: safety and liveness.
    #[test]
    fn hostile_network_default_limits(seed in any::<[u8; 32]>(), pq in pq_choices(), ops in prop::collection::vec(op(), 1..120)) {
        let mut w = World::new(seed, pq, RatchetConfig::default(), false);
        for o in &ops {
            w.step(o);
        }
        w.check_alive();
    }

    /// Tight limits, so evictions and the skip limit are actually hit.
    #[test]
    fn hostile_network_tight_limits(seed in any::<[u8; 32]>(), pq in pq_choices(), ops in prop::collection::vec(op(), 1..150)) {
        let cfg = RatchetConfig { max_skip: 4, max_skipped_keys: 6, max_chain_age: 1 };
        let mut w = World::new(seed, pq, cfg, false);
        for o in &ops {
            w.step(o);
        }
        // Tight limits can strand messages, and a side that lost more than
        // max_skip messages in a row can no longer reach the other (only
        // with TooManySkippedMessages). Anything else must keep working.
        let _ = w.check_alive_or_skip_limited();
    }

    /// Reordering and delay only, generous limits: every message must decrypt.
    #[test]
    fn reorder_and_delay_everything_decrypts(seed in any::<[u8; 32]>(), pq in pq_choices(), ops in prop::collection::vec(benign_op(), 1..150)) {
        let mut w = World::new(seed, pq, generous(), true);
        for o in &ops {
            w.step(o);
        }
        // Deliver whatever is still in flight, newest first (worst order).
        for from in [0usize, 1] {
            while let Some((bytes, text)) = w.flight[from].pop() {
                prop_assert_eq!(w.receive(from, &bytes).expect("late message refused"), text);
            }
        }
        w.check_alive();
    }

    /// The prekey phase: Alice sends several messages before Bob replies;
    /// any non-empty subset arrives, in any order, possibly duplicated.
    #[test]
    fn prekey_phase_any_order(seed in any::<[u8; 32]>(), pq in pq_choices(), k in 1usize..8,
                              order in prop::collection::vec(any::<prop::sample::Index>(), 1..12)) {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let alice_id = IdentityKeyPair::generate(&mut rng);
        let bob_id = IdentityKeyPair::generate(&mut rng);
        let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
        let bundle = upload.next_bundle();
        let (mut a, m0) = if pq {
            #[cfg(feature = "experimental-spqr")]
            { Session::initiate_pq(&alice_id, &bundle, b"p0", &mut rng).expect("init") }
            #[cfg(not(feature = "experimental-spqr"))]
            unreachable!()
        } else {
            Session::initiate(&alice_id, &bundle, b"p0", &mut rng).expect("init")
        };
        let mut msgs = vec![(m0, b"p0".to_vec())];
        for i in 1..k {
            let t = format!("p{i}").into_bytes();
            msgs.push((a.encrypt(&t).expect("enc"), t));
        }
        let mut bob: Option<Session> = None;
        let mut seen = std::collections::HashSet::new();
        for ix in &order {
            let j = ix.index(msgs.len());
            let (bytes, text) = &msgs[j];
            let fresh = seen.insert(j);
            match bob.as_mut() {
                None => {
                    let (s, t) = Session::accept(&bob_id, &mut prekeys, bytes, &mut rng).expect("accept");
                    prop_assert_eq!(&t, text);
                    bob = Some(s);
                }
                Some(s) => {
                    let r = s.decrypt(bytes, &mut rng);
                    if fresh {
                        prop_assert_eq!(&r.expect("prekey-phase message refused"), text);
                    } else {
                        prop_assert_eq!(r, Err(Error::DuplicateMessage));
                    }
                }
            }
        }
        let mut b = bob.expect("at least one delivery");
        let r = b.encrypt(b"reply").expect("enc");
        prop_assert_eq!(a.decrypt(&r, &mut rng).expect("dec"), b"reply".to_vec());
        prop_assert!(!a.awaiting_reply());
        // Prekey messages still in flight after Alice has the reply.
        for (j, (bytes, text)) in msgs.iter().enumerate() {
            if !seen.contains(&j) {
                prop_assert_eq!(&b.decrypt(bytes, &mut rng).expect("late prekey message"), text);
            }
        }
    }

    /// A tampered prekey message is refused by `Session::accept`, and the
    /// refusal must not use up Bob's prekeys: the genuine message is still
    /// accepted afterwards (the bad-network chat run sends corrupted copies
    /// ahead of real ones).
    #[test]
    fn tampered_prekey_message_does_not_consume_prekeys(seed in any::<[u8; 32]>(), pq in pq_choices(),
                                                         flips in prop::collection::vec((any::<prop::sample::Index>(), 0u8..8), 1..6)) {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let alice_id = IdentityKeyPair::generate(&mut rng);
        let bob_id = IdentityKeyPair::generate(&mut rng);
        let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
        let bundle = upload.next_bundle();
        let (_a, m0) = if pq {
            #[cfg(feature = "experimental-spqr")]
            { Session::initiate_pq(&alice_id, &bundle, b"p0", &mut rng).expect("init") }
            #[cfg(not(feature = "experimental-spqr"))]
            unreachable!()
        } else {
            Session::initiate(&alice_id, &bundle, b"p0", &mut rng).expect("init")
        };
        for (at, bit) in &flips {
            let mut bad = m0.clone();
            let i = at.index(bad.len());
            bad[i] ^= 1 << bit;
            prop_assert!(Session::accept(&bob_id, &mut prekeys, &bad, &mut rng).is_err(), "flip at {} bit {} accepted", i, bit);
        }
        let (_b, t) = Session::accept(&bob_id, &mut prekeys, &m0, &mut rng).expect("genuine accept after refusals");
        prop_assert_eq!(t, b"p0".to_vec());
    }

}

#[cfg(feature = "experimental-spqr")]
proptest! {
    // Each case is 600 to 1,500 steps with ML-KEM, so far fewer cases.
    #![proptest_config(ProptestConfig { cases: cases(64) / 8, max_shrink_iters: 200, ..ProptestConfig::default() })]

    /// Long post-quantum conversations with reordering, so that delayed
    /// messages cross several SCKA epochs (ML-KEM keys and ciphertexts are
    /// sent in chunks over many messages). Everything must still decrypt
    /// and the session must keep working.
    #[test]
    #[cfg(feature = "experimental-spqr")]
    fn pq_long_reordered_conversation(seed in any::<[u8; 32]>(), ops in prop::collection::vec(benign_op(), 600..1500)) {
        // Not strict: SPQR keeps the chains of the two newest PQ epochs only
        // (SPEC, KEPT_EPOCHS), so a message delayed across two epochs is
        // refused with DuplicateMessage whatever the RatchetConfig (see
        // `pq_delay_horizon`). Any other refusal still fails the test.
        let mut w = World::new(seed, true, generous(), false);
        w.dup_only = true;
        for o in &ops {
            w.step(o);
        }
        for from in [0usize, 1] {
            while let Some((bytes, text)) = w.flight[from].pop() {
                match w.receive(from, &bytes) {
                    Ok(got) => prop_assert_eq!(got, text),
                    Err(Error::DuplicateMessage) => {}
                    Err(e) => prop_assert!(false, "late message refused with {:?}", e),
                }
            }
        }
        w.check_alive();
    }
}

/// Documents the `MAX_SKIP` liveness limit found by the property tests: if
/// more than `max_skip` of Alice's messages in a row are lost, every later
/// message from Alice is refused, and Bob's replies do not repair it.
/// Only a new session does. (Deterministic regression for the report.)
#[test]
fn more_than_max_skip_lost_blocks_that_direction_for_good() {
    let cfg = RatchetConfig { max_skip: 4, ..RatchetConfig::default() };
    let mut w = World::new([7; 32], false, cfg, false);
    for _ in 0..5 {
        w.step(&Op::Send(0));
    }
    w.flight[0].clear(); // all five lost
    for _ in 0..3 {
        let m = w.s[0].encrypt(b"from alice").expect("enc");
        assert_eq!(w.receive(0, &m), Err(Error::TooManySkippedMessages));
        let r = w.s[1].encrypt(b"from bob").expect("enc");
        assert_eq!(w.receive(1, &r).expect("bob -> alice still works"), b"from bob");
    }
}

/// Found by the property tests: a genuine message whose skipped key has
/// expired is refused with `DuplicateMessage` if it belongs to the current
/// receiving chain, but with `Decrypt` (the forgery error) if its chain is
/// older, because the receiver no longer remembers that chain's ratchet
/// key and tries it as a new one. The docs promise `DuplicateMessage` for
/// expired keys. (Regression test for the report; it pins today's
/// behaviour so a fix shows up as a deliberate change.)
#[test]
fn expired_key_on_an_old_chain_reports_decrypt_not_duplicate() {
    let cfg = RatchetConfig { max_chain_age: 1, ..RatchetConfig::default() };
    let mut w = World::new([9; 32], false, cfg, false);
    w.step(&Op::Send(1));
    w.step(&Op::Send(1)); // Bob's message 2 will be late
    let late = w.flight[1].pop().expect("late").0;
    deliver_oldest(&mut w, 1);
    // Two changes of direction: Bob's old chain ages out of Alice's cache.
    for _ in 0..2 {
        w.step(&Op::Send(0));
        deliver_oldest(&mut w, 0);
        w.step(&Op::Send(1));
        deliver_oldest(&mut w, 1);
    }
    assert_eq!(w.receive(1, &late), Err(Error::Decrypt));
    w.check_alive();
}

fn deliver_oldest(w: &mut World, from: usize) {
    let (bytes, text) = w.flight[from].remove(0);
    assert_eq!(w.receive(from, &bytes).expect("in-order delivery"), text);
}

/// How long can a message be delayed in a post-quantum session before it is
/// lost, with limits that would keep it forever in a classic session?
/// Prints the answer; asserts only that classic keeps it.
#[test]
#[cfg(feature = "experimental-spqr")]
fn pq_delay_horizon() {
    for pq in [false, true] {
        let mut lost_after = None;
        for exchanges in [1usize, 2, 5, 10, 20, 40, 80, 160] {
            let mut w = World::new([3; 32], pq, generous(), false);
            w.step(&Op::Send(0));
            let late = w.flight[0].pop().expect("late").0;
            for _ in 0..exchanges {
                w.step(&Op::Send(1));
                deliver_oldest(&mut w, 1);
                w.step(&Op::Send(0));
                deliver_oldest(&mut w, 0);
            }
            let epoch = w.s[1].pq_epoch();
            if let Err(e) = w.receive(0, &late) {
                lost_after = Some((exchanges, e, epoch));
                break;
            }
        }
        println!("pq={pq}: late message lost after {lost_after:?} (exchanges, error, receiver pq epoch)");
        if !pq {
            assert!(lost_after.is_none());
        }
    }
}
