//! Regression tests for three findings of the pre-audit of the key-transparency
//! verifier. Each test reproduces the auditor's scenario and pairs it with
//! controls that show the property the fix must keep.
//!
//! * An old auditor head must not vouch for a client forked off after it
//!   (`AuditorCoverage`).
//! * One answer accepted under a fast clock must not block honest answers
//!   afterwards (the backdating rule uses the lesser of the stored
//!   observation and the current clock).
//! * A large answer full of unused ladders must be refused without hashing
//!   them (ladder prefix proofs are checked on first use).

#![cfg(feature = "test-util")]

use std::time::Instant;

use chacha20::ChaCha20Rng;
use pqratchet::IdentityKeyPair;
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{
    Auditor, AuditorCoverage, AuditorSigningKey, CombinedProof, Error, Hash, HeadUpdate, Ladder, LadderStep, LogConfig,
    LogSigningKey, PrefixProof, ProvenEntry, SearchResponse, Verifier,
};
use rand_core::SeedableRng;
use sha2::{Digest, Sha256};

const T0: u64 = 1_800_000_000_000;
const MINUTE: u64 = 60 * 1000;
const HOUR: u64 = 60 * MINUTE;
/// The most steps any ladder has (`ladder::MAX_STEPS`, 66: not public).
const MAX_STEPS: usize = 66;

// ---------------------------------------------------------------- G-02

/// Honest and forked logs share their first two entries; thirty hours later
/// both have grown. A client was forked onto the second branch.
struct Fork {
    rng: ChaCha20Rng,
    honest: ReferenceLog,
    forked: ReferenceLog,
    config: LogConfig,
    hours: u64,
}

fn forked_world() -> Fork {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let mut honest = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let config = LogConfig::new(honest.public_key().clone());
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    honest.publish(b"alice", &alice, &mut rng).expect("publish");
    honest.seal(T0, &mut rng).expect("seal");
    honest.seal(T0 + HOUR, &mut rng).expect("seal"); // size 2: the last common entry
    let mut forked = honest.fork();
    let mallory = IdentityKeyPair::generate(&mut rng).public().clone();
    forked.set(b"alice", 0, &mallory, &mut rng).expect("set");
    let hours = 30;
    for i in 2..hours {
        honest.seal(T0 + i * HOUR, &mut rng).expect("seal");
        forked.seal(T0 + i * HOUR, &mut rng).expect("seal");
    }
    Fork { rng, honest, forked, config, hours }
}

#[test]
fn an_old_auditor_head_does_not_vouch_for_a_client_forked_off_after_it() {
    let mut f = forked_world();
    let now = T0 + (f.hours - 1) * HOUR;
    let key = AuditorSigningKey::generate(&mut f.rng);
    let mut a = Auditor::new(f.config.clone());
    while a.size() < f.honest.size() {
        a.update(&f.honest.audit(a.size(), 1000).expect("audit"), now).expect("update");
    }
    let mut bob = Verifier::new(f.config.clone());
    bob.update_head(&HeadUpdate { head: f.forked.head().expect("head").clone(), consistency: vec![] }).expect("head");
    assert_eq!(bob.known_size(), f.hours);

    // Controls: asked about Bob's own head, or shown the auditor's newest
    // head, the auditor exposes the fork (evidence, whoever is right).
    assert_eq!(a.vouch_signed(bob.head().expect("h"), &[], &key, &mut f.rng), Err(Error::Fork));
    let newest = a.sign_head(&key, &mut f.rng).expect("sign").expect("head");
    assert_eq!(bob.check_auditor_head(&newest, key.public(), &[], now), Err(Error::Fork));

    // The attack: the auditor signs the OLD shared head (size 2) with its
    // CURRENT timestamp, and the log supplies a genuine consistency proof
    // from that head to Bob's forked head.
    let old = f.honest.head_at(2).expect("old head").clone();
    let ath = a.vouch_signed(&old, &[], &key, &mut f.rng).expect("vouch").expect("covered");
    assert_eq!(ath.checked_through_ms, now, "the answer carries the auditor's current time");
    let proof = f.forked.consistency(2, bob.known_size());
    assert_eq!(bob.check_auditor_head(&ath, key.public(), &proof, now), Ok(false), "no longer vouched");
    assert_eq!(
        bob.check_auditor_coverage(&ath, key.public(), &proof, now),
        Ok(AuditorCoverage::NotYetCovered),
        "and it says why"
    );
}

#[test]
fn an_auditor_head_that_covers_the_client_still_vouches() {
    let mut f = forked_world();
    let now = T0 + (f.hours - 1) * HOUR;
    let key = AuditorSigningKey::generate(&mut f.rng);
    let mut a = Auditor::new(f.config.clone());
    while a.size() < f.honest.size() {
        a.update(&f.honest.audit(a.size(), 1000).expect("audit"), now).expect("update");
    }
    // A client on the honest branch: at the auditor's size (equal) ...
    let mut same = Verifier::new(f.config.clone());
    same.update_head(&HeadUpdate { head: f.honest.head().expect("head").clone(), consistency: vec![] }).expect("head");
    let newest = a.sign_head(&key, &mut f.rng).expect("sign").expect("head");
    assert_eq!(same.check_auditor_coverage(&newest, key.public(), &[], now), Ok(AuditorCoverage::Covered));
    assert_eq!(same.check_auditor_head(&newest, key.public(), &[], now), Ok(true));
    // ... and behind it (the auditor's head is larger).
    let mut behind = Verifier::new(f.config.clone());
    behind
        .update_head(&HeadUpdate { head: f.honest.head_at(2).expect("old").clone(), consistency: vec![] })
        .expect("head");
    let proof = f.honest.consistency(2, a.size());
    assert_eq!(behind.check_auditor_coverage(&newest, key.public(), &proof, now), Ok(AuditorCoverage::Covered));
    // A client with no head compares nothing.
    let fresh = Verifier::new(f.config.clone());
    assert_eq!(fresh.check_auditor_coverage(&newest, key.public(), &[], now), Ok(AuditorCoverage::NoLocalHead));
    assert_eq!(fresh.check_auditor_head(&newest, key.public(), &[], now), Ok(false));
}

// ---------------------------------------------------------------- G-06

struct Clock {
    rng: ChaCha20Rng,
    log: ReferenceLog,
    config: LogConfig,
}

fn clock_world() -> Clock {
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let config = LogConfig::new(log.public_key().clone());
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    log.publish(b"alice", &alice, &mut rng).expect("publish");
    log.seal(T0, &mut rng).expect("seal");
    Clock { rng, log, config }
}

fn ask(c: &Clock, v: &mut Verifier, now: u64) -> Result<(), Error> {
    let r = c.log.search(b"alice", v.known_size()).expect("search");
    v.search(b"alice", &r, now).map(|_| ())
}

#[test]
fn an_answer_accepted_under_a_fast_clock_does_not_block_honest_answers() {
    let mut c = clock_world();
    let mut bob = Verifier::new(c.config.clone());
    // Bob's clock is 20 hours fast for one request (20 h < max_age_ms, so the
    // answer is acceptable).
    ask(&c, &mut bob, T0 + 20 * HOUR).expect("accepted under a fast clock");
    assert_eq!(bob.observed_ms(), Some(T0 + 20 * HOUR));
    // The clock is fixed. The honest log seals an entry stamped with the true
    // time every hour; Bob asks a minute after each. None may be refused.
    for h in 1..=24u64 {
        let real = T0 + h * HOUR;
        c.log.seal(real, &mut c.rng).expect("seal");
        ask(&c, &mut bob, real + MINUTE).unwrap_or_else(|e| panic!("honest answer at +{h} h refused: {e:?}"));
    }
}

#[test]
fn a_backdating_log_is_still_refused_under_a_correct_clock() {
    // The security argument is unchanged: with a correct clock, an entry
    // stamped before Bob's last look (less the slack) is refused.
    let mut c = clock_world();
    let mut bob = Verifier::new(c.config.clone());
    ask(&c, &mut bob, T0 + 10 * HOUR).expect("first look at +10 h");
    // The log adds an entry but stamps it +1 h, nine hours before Bob's look.
    c.log.seal(T0 + HOUR, &mut c.rng).expect("seal");
    assert_eq!(ask(&c, &mut bob, T0 + 10 * HOUR + MINUTE), Err(Error::BadTimestamp));
    assert_eq!(bob.known_size(), 1, "a refused answer changes nothing");
}

#[test]
fn a_client_whose_clock_went_backwards_is_not_locked_out() {
    // Same property from the other side: the stored observation is never
    // later than the clock that is checking it.
    let mut c = clock_world();
    let mut bob = Verifier::new(c.config.clone());
    ask(&c, &mut bob, T0 + 12 * HOUR).expect("look at +12 h");
    c.log.seal(T0 + 2 * HOUR, &mut c.rng).expect("seal");
    // Bob's clock now reads +3 h (it was set back); an entry stamped +2 h is
    // within the slack of the current clock and must be accepted.
    ask(&c, &mut bob, T0 + 3 * HOUR - 1).expect("accepted by the current clock");
}

// ---------------------------------------------------------------- G-07

fn node(l: &Hash, r: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}
fn split(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}
fn root(l: &[Hash]) -> Hash {
    match l.len() {
        1 => l[0],
        n => node(&root(&l[..split(n)]), &root(&l[split(n)..])),
    }
}
fn inclusion(m: usize, l: &[Hash]) -> Vec<Hash> {
    if l.len() <= 1 {
        return vec![];
    }
    let k = split(l.len());
    if m < k {
        let mut p = inclusion(m, &l[..k]);
        p.push(root(&l[k..]));
        p
    } else {
        let mut p = inclusion(m - k, &l[k..]);
        p.push(root(&l[..k]));
        p
    }
}

/// A log with no labels (every prefix root is the empty tree, so "absent,
/// no siblings" verifies for every version) and an answer that carries
/// `n` entries and four ladders of `steps` steps per entry, none of which
/// the client's search asks for.
fn flood(n: usize, steps: usize) -> (SearchResponse, LogConfig) {
    let mut rng = ChaCha20Rng::from_seed([3; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    for i in 0..n {
        log.seal(T0 + i as u64, &mut rng).expect("seal");
    }
    let entries = log.audit(0, n).expect("audit").entries;
    let leaves: Vec<Hash> = entries.iter().map(|e| e.leaf_hash()).collect();
    let proven: Vec<ProvenEntry> =
        (0..n).map(|i| ProvenEntry { index: i as u64, entry: entries[i], inclusion: inclusion(i, &leaves) }).collect();
    let step_list: Vec<LadderStep> =
        (0..steps as u32).map(|v| LadderStep { version: v, commitment: None, proof: PrefixProof::default() }).collect();
    let mut ladders = Vec::new();
    for i in 0..n {
        for kind in 0..4u8 {
            ladders.push(Ladder { index: i as u64, kind, steps: step_list.clone() });
        }
    }
    let resp = SearchResponse {
        update: HeadUpdate { head: log.head().expect("head").clone(), consistency: vec![] },
        proof: CombinedProof { entries: proven, ladders },
        value: None,
    };
    (resp, LogConfig::new(log.public_key().clone()))
}

#[test]
fn a_flood_of_unused_ladders_is_refused_without_hashing_them() {
    // 256 entries x 4 ladders x 66 steps: checking every step up front took
    // about 17 million hashes (1 s in a release build, 69 million and 4 s at
    // 1,024 entries) before the refusal. Now the first failure ends it.
    let (resp, config) = flood(256, MAX_STEPS);
    let mut v = Verifier::new(config);
    let t = Instant::now();
    let r = v.search(b"alice", &resp, T0 + 256);
    let took = t.elapsed();
    assert!(r.is_err(), "the answer is not what the client asked for: {r:?}");
    assert_eq!(v.known_size(), 0, "a refused answer changes nothing");
    let limit_ms = if cfg!(debug_assertions) { 5_000 } else { 250 };
    assert!(took.as_millis() < limit_ms, "refusing the flood took {took:?} (limit {limit_ms} ms)");
}

#[test]
fn a_ladder_longer_than_any_algorithm_asks_for_is_refused_at_once() {
    let (mut resp, config) = flood(4, MAX_STEPS);
    // One ladder with a step more than any search, monitor or walk uses.
    let long: Vec<LadderStep> = (0..=MAX_STEPS as u32)
        .map(|v| LadderStep { version: v, commitment: None, proof: PrefixProof::default() })
        .collect();
    resp.proof.ladders[0].steps = long;
    let mut v = Verifier::new(config);
    assert_eq!(v.search(b"alice", &resp, T0 + 4), Err(Error::BadPrefixProof));
    assert_eq!(v.known_size(), 0);
}
