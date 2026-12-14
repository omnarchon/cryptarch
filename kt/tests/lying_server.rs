//! Roadmap Phase 4's "done when": a lying server is detected by the client.
//!
//! Each test plays a log that misbehaves in one way and checks which
//! client catches it, and how.

use chacha20::ChaCha20Rng;
use pqratchet::{IdentityKey, IdentityKeyPair};
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{
    Auditor, ContactVerification, Error, LogCheck, LogConfig, Lookup, Monitor, SearchResponse, Verifier, compare_heads,
};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;

struct World {
    rng: ChaCha20Rng,
    log: ReferenceLog,
    alice: IdentityKey,
    bob: IdentityKey,
    mallory: IdentityKey,
}

fn world() -> World {
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let log = ReferenceLog::new(IdentityKeyPair::generate(&mut rng)).expect("log");
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    let bob = IdentityKeyPair::generate(&mut rng).public().clone();
    let mallory = IdentityKeyPair::generate(&mut rng).public().clone();
    World { rng, log, alice, bob, mallory }
}

fn config(log: &ReferenceLog) -> LogConfig {
    LogConfig::new(log.public_key().clone()).expect("config")
}

fn verifier(log: &ReferenceLog) -> Verifier {
    Verifier::new(config(log)).expect("verifier")
}

/// Alice's monitor after she has published her key in the first epoch.
fn alice_setup(w: &mut World) -> (Monitor, Verifier) {
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.log.publish(b"bob", &w.bob, &mut w.rng).expect("publish");
    w.log.seal(T0, &mut w.rng).expect("seal");
    let mut v = verifier(&w.log);
    let r = w.log.monitor(b"alice", 0, 0, 100).expect("monitor");
    let p = m.verify(&mut v, &r, T0).expect("first monitor");
    assert!(p.caught_up);
    (m, v)
}

fn monitor_once(w: &World, m: &mut Monitor, v: &mut Verifier, now: u64) -> Result<(), Error> {
    let r = w.log.monitor(b"alice", m.next_entry(), v.known_size(), 100).expect("monitor");
    m.verify(v, &r, now).map(|_| ())
}

#[test]
fn honest_log_works_end_to_end() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    let mut bv = verifier(&w.log);

    let r = w.log.search(b"alice", bv.known_size()).expect("search");
    let found = bv.search(b"alice", &r, T0 + 1).expect("verify");
    let check = LogCheck::of(&w.alice, Ok(found.clone()));
    assert_eq!(check, LogCheck::Matches { version: 0 });
    assert_eq!(found.map(|f| f.identity), Some(w.alice.clone()));
    let status = ContactVerification { in_person: false, log: check };
    assert!(status.summary().starts_with("Verified by the key directory"));

    // Unknown label: provably absent.
    let r = w.log.search(b"carol", bv.known_size()).expect("search");
    assert_eq!(bv.search(b"carol", &r, T0 + 1), Ok(None));

    // Alice rotates her key; her monitor and Bob both follow.
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let alice2 = IdentityKeyPair::generate(&mut rng).public().clone();
    am.expect(alice2.clone());
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal"); // an epoch before the change lands
    w.log.publish(b"alice", &alice2, &mut w.rng).expect("publish");
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    monitor_once(&w, &mut am, &mut av, T0 + 2 * HOUR).expect("monitor after rotation");
    assert_eq!(am.current(), Some((1, &alice2)));

    let r = w.log.search(b"alice", bv.known_size()).expect("search");
    let found = bv.search(b"alice", &r, T0 + 2 * HOUR).expect("verify").expect("present");
    assert_eq!((found.version, found.identity), (1, alice2));
    assert_eq!(bv.known_size(), 3);

    // An auditor following the log vouches for both clients' heads.
    let mut auditor = Auditor::new(config(&w.log)).expect("auditor");
    auditor.update(&w.log.audit(0).expect("audit"), T0 + 2 * HOUR).expect("audit ok");
    assert_eq!(auditor.vouch(bv.head().expect("head")), Ok(true));
    assert_eq!(auditor.vouch(av.head().expect("head")), Ok(true));
}

/// The server hands Bob a fake key for Alice without logging it.
#[test]
fn unlogged_fake_key_is_rejected_by_the_searcher() {
    let mut w = world();
    alice_setup(&mut w);
    let mut bv = verifier(&w.log);
    let mut r = w.log.search(b"alice", 0).expect("search");
    let Lookup::Present { version, opening, proof, .. } = r.lookup.clone() else { panic!("present") };
    r.lookup = Lookup::Present { version, identity: w.mallory.clone(), opening, proof: proof.clone() };
    assert_eq!(bv.search(b"alice", &r, T0), Err(Error::BadPrefixProof));
    // Nor can it claim Alice has no key.
    r.lookup = Lookup::Absent { proof };
    assert_eq!(bv.search(b"alice", &r, T0), Err(Error::BadPrefixProof));
    // A failed answer leaves the verifier where it was.
    assert_eq!(bv.known_size(), 0);
    // And the app warns.
    let check = LogCheck::of(&w.mallory, bv.search(b"alice", &r, T0));
    assert!(check.is_warning());
}

/// The server logs a fake key for Alice so that Bob's check passes, then
/// quietly restores the real one. Alice's monitor catches it.
#[test]
fn logged_fake_key_is_caught_by_the_owner() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);

    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("swap"); // version 1, not Alice's
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    let mut bv = verifier(&w.log);
    let r = w.log.search(b"alice", 0).expect("search");
    let seen = bv.search(b"alice", &r, T0 + HOUR).expect("Bob's check passes").expect("present");
    assert_eq!(seen.identity, w.mallory);

    // Restore Alice's key at the same version number she had.
    w.log.set(b"alice", 0, &w.alice.clone(), &mut w.rng).expect("restore");
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");

    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 2 * HOUR), Err(Error::UnexpectedValue));
    // The monitor did not move past the bad entry, so it keeps failing.
    assert_eq!(am.next_entry(), 1);
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 3 * HOUR), Err(Error::UnexpectedValue));
}

/// Same-version swap: a different key under Alice's existing version.
#[test]
fn same_version_swap_is_caught_by_the_owner() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.set(b"alice", 0, &w.mallory.clone(), &mut w.rng).expect("swap");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + HOUR), Err(Error::UnexpectedValue));
}

/// Dropping Alice's key, or registering one before she ever did.
#[test]
fn removal_and_squatting_are_caught_by_the_owner() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.remove(b"alice");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + HOUR), Err(Error::UnexpectedValue));

    let mut w = world();
    w.log.publish(b"alice", &w.mallory.clone(), &mut w.rng).expect("squat");
    w.log.seal(T0, &mut w.rng).expect("seal");
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(w.alice.clone());
    let mut v = verifier(&w.log);
    let r = w.log.monitor(b"alice", 0, 0, 10).expect("monitor");
    assert_eq!(m.verify(&mut v, &r, T0), Err(Error::UnexpectedValue));
}

/// Split view: the server shows Bob a forked log with a fake key and
/// Alice the honest one. Each view checks out on its own; gossip, an
/// auditor, or a later attempt to merge Bob back catches it.
#[test]
fn split_view_is_caught_by_gossip_auditors_and_consistency() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    // Bob follows the log from its first head.
    let mut bv = verifier(&w.log);
    let r = w.log.search(b"bob", 0).expect("search");
    bv.search(b"bob", &r, T0).expect("first head");
    let mut evil = w.log.fork();
    let mut rng2 = ChaCha20Rng::from_seed([9; 32]);
    evil.publish(b"alice", &w.mallory, &mut rng2).expect("swap");
    evil.seal(T0 + HOUR, &mut rng2).expect("seal");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");

    // Bob moves onto the fork without noticing.
    let r = evil.search(b"alice", bv.known_size()).expect("search");
    let seen = bv.search(b"alice", &r, T0 + HOUR).expect("fork is self-consistent").expect("present");
    assert_eq!(seen.identity, w.mallory);
    // Alice sees nothing wrong in her own view.
    monitor_once(&w, &mut am, &mut av, T0 + HOUR).expect("honest view");

    let bob_head = bv.head().expect("head").clone();
    let alice_head = av.head().expect("head").clone();
    assert_eq!(bob_head.tree_size, alice_head.tree_size);

    // 1. Gossip: two signed heads, same size, different roots.
    assert_eq!(compare_heads(w.log.public_key(), &bob_head, &alice_head, &[]), Err(Error::Fork));
    assert_eq!(bv.check_peer_head(&alice_head, &[]), Err(Error::Fork));

    // 2. An auditor following the honest log refutes Bob's head.
    let mut auditor = Auditor::new(config(&w.log)).expect("auditor");
    auditor.update(&w.log.audit(0).expect("audit"), T0 + HOUR).expect("audit ok");
    assert_eq!(auditor.vouch(&bob_head), Err(Error::Fork));

    // 3. The server cannot later move Bob back to the honest log.
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    let r = w.log.search(b"alice", bv.known_size()).expect("search");
    assert_eq!(bv.search(b"alice", &r, T0 + 2 * HOUR), Err(Error::Inconsistent));
    // Nor with a head of a different size from the fork's history.
    let honest_head = w.log.head().expect("head").clone();
    assert_eq!(bv.check_peer_head(&honest_head, &w.log.consistency(2, 3)), Err(Error::Fork));
}

/// Showing an old key: rolling back the head, or serving an old answer.
#[test]
fn stale_and_rolled_back_answers_are_rejected() {
    let mut w = world();
    alice_setup(&mut w);
    let old = w.log.search(b"alice", 0).expect("old answer");
    let mut rng = ChaCha20Rng::from_seed([3; 32]);
    let alice2 = IdentityKeyPair::generate(&mut rng).public().clone();
    w.log.publish(b"alice", &alice2, &mut w.rng).expect("rotate");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");

    // A client that saw the new head refuses the old one.
    let mut bv = verifier(&w.log);
    bv.search(b"alice", &w.log.search(b"alice", 0).expect("new"), T0 + HOUR).expect("new ok");
    assert_eq!(bv.search(b"alice", &old, T0 + HOUR), Err(Error::Rollback));

    // A fresh client refuses an answer older than max_age.
    let mut fresh = verifier(&w.log);
    assert_eq!(fresh.search(b"alice", &old, T0 + 2 * 24 * HOUR), Err(Error::Stale));
    // And one from the future.
    assert_eq!(fresh.search(b"alice", &old, T0 - HOUR), Err(Error::BadTimestamp));
}

#[test]
fn forged_heads_and_proofs_are_rejected() {
    let mut w = world();
    alice_setup(&mut w);
    w.log.seal(T0 + 1, &mut w.rng).expect("seal");
    w.log.seal(T0 + 2, &mut w.rng).expect("seal");
    let good: SearchResponse = w.log.search(b"alice", 0).expect("search");

    // A head signed by another key.
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let mut imposter = ReferenceLog::new(IdentityKeyPair::generate(&mut rng)).expect("log");
    imposter.publish(b"alice", &w.mallory, &mut rng).expect("p");
    imposter.seal(T0, &mut rng).expect("seal");
    let r = imposter.search(b"alice", 0).expect("search");
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadSignature));

    // A tampered root, entry or inclusion proof.
    let mut r = good.clone();
    r.update.head.root[0] ^= 1;
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadSignature));
    let mut r = good.clone();
    r.entry.prefix_root[0] ^= 1;
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadInclusion));
    let mut r = good.clone();
    r.entry_proof[0][0] ^= 1;
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadInclusion));
    let mut r = good.clone();
    r.entry_proof.pop();
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadInclusion));

    // A classic (non-PQ) log key is refused outright.
    #[allow(deprecated)]
    let classic = IdentityKeyPair::generate_classic(&mut rng);
    assert_eq!(LogConfig::new(classic.public().clone()), Err(Error::ClassicLogKey));
    assert!(ReferenceLog::new(classic).is_err());
}

#[test]
fn monitoring_answers_must_cover_every_entry_in_order() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    for i in 1..4 {
        w.log.seal(T0 + i * HOUR, &mut w.rng).expect("seal");
    }
    // Skipping an entry.
    let mut r = w.log.monitor(b"alice", 1, av.known_size(), 100).expect("monitor");
    r.entries.remove(0);
    assert_eq!(am.verify(&mut av, &r, T0 + 4 * HOUR), Err(Error::BadInclusion));
    r.start = 2;
    assert_eq!(am.verify(&mut av, &r, T0 + 4 * HOUR), Err(Error::BadRange));
    // Reordering entries.
    let mut r = w.log.monitor(b"alice", 1, av.known_size(), 100).expect("monitor");
    r.entries.swap(0, 1);
    assert_eq!(am.verify(&mut av, &r, T0 + 4 * HOUR), Err(Error::BadInclusion));
    // Partial answers are fine and resume where they stopped.
    let r = w.log.monitor(b"alice", 1, av.known_size(), 2).expect("monitor");
    let p = am.verify(&mut av, &r, T0 + 4 * HOUR).expect("partial");
    assert_eq!((p.next_entry, p.caught_up), (3, false));
    let r = w.log.monitor(b"alice", 3, av.known_size(), 2).expect("monitor");
    assert!(am.verify(&mut av, &r, T0 + 4 * HOUR).expect("rest").caught_up);

    // The monitor survives a restart.
    let restored = Monitor::from_bytes(&am.to_bytes()).expect("decode");
    assert_eq!(restored, am);
}

#[test]
fn timestamps_must_not_go_backwards() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.seal(T0 - HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0), Err(Error::BadTimestamp));
    let mut auditor = Auditor::new(config(&w.log)).expect("auditor");
    assert_eq!(auditor.update(&w.log.audit(0).expect("audit"), T0), Err(Error::BadTimestamp));
}

#[test]
fn auditor_rejects_entries_that_do_not_match_the_root() {
    let mut w = world();
    alice_setup(&mut w);
    w.log.seal(T0 + 1, &mut w.rng).expect("seal");
    let mut a = Auditor::new(config(&w.log)).expect("auditor");
    let mut r = w.log.audit(0).expect("audit");
    r.entries[0].prefix_root[3] ^= 1;
    assert_eq!(a.update(&r, T0 + 1), Err(Error::Inconsistent));
    let mut r = w.log.audit(0).expect("audit");
    r.entries.pop();
    assert_eq!(a.update(&r, T0 + 1), Err(Error::BadRange));
    a.update(&w.log.audit(0).expect("audit"), T0 + 1).expect("ok");
    // Incremental update.
    w.log.seal(T0 + 2, &mut w.rng).expect("seal");
    a.update(&w.log.audit(a.size()).expect("audit"), T0 + 2).expect("incremental");
    assert_eq!(a.size(), 3);
    // A head from the auditor's future is not judged yet.
    w.log.seal(T0 + 3, &mut w.rng).expect("seal");
    assert_eq!(a.vouch(w.log.head().expect("head")), Ok(false));
}
