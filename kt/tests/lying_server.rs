//! Roadmap Phase 4's "done when": a lying server is detected by the client.
//!
//! Each test plays a log that misbehaves in one way and checks which
//! client catches it, and how.

use chacha20::ChaCha20Rng;
use pqratchet::{IdentityKey, IdentityKeyPair};
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{
    AuditResponse, Auditor, ContactVerification, Error, ErrorKind, GossipHead, HeadUpdate, LogCheck, LogConfig,
    LogEntry, LogPublicKey, LogSigningKey, Monitor, SearchResponse, TreeHead, Verifier, compare_heads,
};
use rand_core::SeedableRng;

/// A gossiped head from a peer of a log that never rotated.
fn gossip(head: &TreeHead) -> GossipHead {
    GossipHead::from_parts(head.clone(), vec![]).expect("no transitions")
}

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;

struct World {
    rng: ChaCha20Rng,
    log: ReferenceLog,
    alice: IdentityKey,
    bob: IdentityKey,
    mallory: IdentityKey,
}

/// Every log here uses a reasonable monitoring window of zero, so every
/// entry is distinguished and the owner checks each one: the scenarios
/// stay small. `tests/monitoring.rs` covers a realistic window.
fn world() -> World {
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    log.set_rmw_ms(0);
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    let bob = IdentityKeyPair::generate(&mut rng).public().clone();
    let mallory = IdentityKeyPair::generate(&mut rng).public().clone();
    World { rng, log, alice, bob, mallory }
}

fn config(log: &ReferenceLog) -> LogConfig {
    let mut c = LogConfig::new(log.public_key().clone());
    c.rmw_ms = 0;
    c
}

fn verifier(log: &ReferenceLog) -> Verifier {
    Verifier::new(config(log))
}

/// Alice's monitor after she has published her key in the first epoch.
fn alice_setup(w: &mut World) -> (Monitor, Verifier) {
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.log.publish(b"bob", &w.bob, &mut w.rng).expect("publish");
    w.log.seal(T0, &mut w.rng).expect("seal");
    let mut v = verifier(&w.log);
    let r = w.log.monitor(&m.request(), 0, 100).expect("monitor");
    let p = m.verify(&mut v, &r, T0).expect("first monitor");
    assert!(p.caught_up);
    (m, v)
}

fn monitor_once(w: &World, m: &mut Monitor, v: &mut Verifier, now: u64) -> Result<(), Error> {
    let r = w.log.monitor(&m.request(), v.known_size(), 100).expect("monitor");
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
    let mut auditor = Auditor::new(config(&w.log));
    auditor.update(&w.log.audit(0, usize::MAX).expect("audit"), T0 + 2 * HOUR).expect("audit ok");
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
    let real = r.value.clone().expect("present");
    r.value.as_mut().expect("present").identity = w.mallory.clone();
    assert_eq!(bv.search(b"alice", &r, T0), Err(Error::BadPrefixProof));
    // Nor can it claim Alice has no key, or an older version.
    r.value = None;
    assert!(bv.search(b"alice", &r, T0).is_err());
    let mut old = real.clone();
    old.version = 1;
    r.value = Some(old);
    assert!(bv.search(b"alice", &r, T0).is_err());
    r.value = Some(real);
    r.value.as_mut().expect("present").identity = w.mallory.clone();
    // A failed answer leaves the verifier where it was.
    assert_eq!(bv.known_size(), 0);
    // And the app warns.
    let check = LogCheck::of(&w.mallory, bv.search(b"alice", &r, T0));
    assert!(check.is_warning());
}

/// The server logs a fake key for Alice so that Bob's check passes, then
/// quietly removes it again. Alice's monitor catches it at the entry
/// that held it.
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

    // Hide the fake version again, so the log never reports it to Alice.
    w.log.remove_version(b"alice", 1);
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");

    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 2 * HOUR), Err(Error::UnexpectedValue));
    let incident = am.incident().expect("incident").clone();
    assert_eq!((incident.entry, incident.version, incident.identity), (1, Some(1), None));
    // The alarm stays until the app acknowledges it.
    assert_eq!(am.checked_through(), Some(0));
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 3 * HOUR), Err(Error::UnexpectedValue));
    // A version the log did not report cannot be tolerated: it is found
    // again after acknowledging.
    am.acknowledge().expect("incident");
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
    let r = w.log.monitor(&m.request(), 0, 10).expect("monitor");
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
    assert_eq!(compare_heads(w.log.keys(), &bob_head, &alice_head, &[]), Err(Error::Fork));
    assert_eq!(bv.check_gossip(&gossip(&alice_head), &[]), Err(Error::Fork));
    assert_eq!(Error::Fork.kind(), ErrorKind::Evidence);

    // 2. An auditor following the honest log refutes Bob's head.
    let mut auditor = Auditor::new(config(&w.log));
    auditor.update(&w.log.audit(0, usize::MAX).expect("audit"), T0 + HOUR).expect("audit ok");
    assert_eq!(auditor.vouch(&bob_head), Err(Error::Fork));

    // 3. The server cannot later move Bob back to the honest log.
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    let r = w.log.search(b"alice", bv.known_size()).expect("search");
    assert_eq!(bv.search(b"alice", &r, T0 + 2 * HOUR), Err(Error::Inconsistent));
    // Nor can anyone produce a consistency proof from Bob's head to the
    // honest one; a wrong proof is "unproven", not yet evidence.
    let honest_head = w.log.head().expect("head").clone();
    assert_eq!(bv.check_gossip(&gossip(&honest_head), &w.log.consistency(2, 3)), Err(Error::Unproven));
    // Directly offering Bob the honest head of his own size is equivocation.
    let honest2 = w.log.head_at(2).expect("head").clone();
    let upd = HeadUpdate { head: honest2, consistency: Vec::new() };
    assert_eq!(bv.update_head(&upd), Err(Error::Fork));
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
    let mut imposter = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    imposter.publish(b"alice", &w.mallory, &mut rng).expect("p");
    imposter.seal(T0, &mut rng).expect("seal");
    let r = imposter.search(b"alice", 0).expect("search");
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::UnknownLogKey));
    // ... also when it claims the real key's id.
    let mut r = r;
    r.update.head.key_id = *w.log.public_key().id();
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadSignature));

    // A tampered root, entry or inclusion proof.
    let mut r = good.clone();
    r.update.head.root[0] ^= 1;
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadSignature));
    let mut r = good.clone();
    r.proof.entries[0].entry.prefix_root[0] ^= 1;
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadInclusion));
    let mut r = good.clone();
    r.proof.entries[0].inclusion[0][0] ^= 1;
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadInclusion));
    let mut r = good.clone();
    r.proof.entries[0].inclusion.pop();
    assert_eq!(verifier(&w.log).search(b"alice", &r, T0), Err(Error::BadInclusion));

    // A classic (non-PQ) log key is refused outright.
    #[allow(deprecated)]
    let classic = IdentityKeyPair::generate_classic(&mut rng);
    assert_eq!(LogPublicKey::new(classic.public().clone()), Err(Error::ClassicLogKey));
}

#[test]
fn monitoring_answers_must_be_complete_and_in_order() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    let k1 = key(11);
    let k2 = key(12);
    am.expect(k1.clone());
    am.expect(k2.clone());
    w.log.publish(b"alice", &k1, &mut w.rng).expect("publish");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    w.log.publish(b"alice", &k2, &mut w.rng).expect("publish");
    for i in 2..5 {
        w.log.seal(T0 + i * HOUR, &mut w.rng).expect("seal");
    }
    let now = T0 + 5 * HOUR;
    // Leaving out an entry the checks need.
    let mut r = w.log.monitor(&am.request(), av.known_size(), 100).expect("monitor");
    r.proof.entries.pop();
    assert!(am.verify(&mut av, &r, now).is_err());
    // Leaving out, reordering or renumbering a version update.
    let good = w.log.monitor(&am.request(), av.known_size(), 100).expect("monitor");
    assert_eq!(good.updates.len(), 2);
    let mut r = good.clone();
    r.updates.remove(0);
    assert!(am.verify(&mut av, &r, now).is_err());
    let mut r = good.clone();
    r.updates.swap(0, 1);
    assert_eq!(am.verify(&mut av, &r, now), Err(Error::BadRange));
    let mut r = good.clone();
    r.updates[1].entry = r.updates[0].entry;
    assert!(am.verify(&mut av, &r, now).is_err());
    // A reported key that does not match the tree.
    let mut r = good.clone();
    r.updates[0].value.identity = k2.clone();
    assert_eq!(am.verify(&mut av, &r, now), Err(Error::BadPrefixProof));
    // An extra, unused proof item.
    let mut r = good.clone();
    let extra = r.proof.entries[0].clone();
    r.proof.entries.push(extra);
    assert!(am.verify(&mut av, &r, now).is_err());
    // None of that moved the monitor or the verifier, or raised an alarm.
    assert!(am.incident().is_none());
    assert_eq!(av.known_size(), 1);
    assert_eq!(am.current(), Some((0, &w.alice)));

    // Partial answers are fine and resume where they stopped.
    let r = w.log.monitor(&am.request(), av.known_size(), 1).expect("monitor");
    let p = am.verify(&mut av, &r, now).expect("partial");
    assert!(!p.caught_up);
    assert_eq!(am.current(), Some((2, &k2)));
    let mut rounds = 1;
    loop {
        let r = w.log.monitor(&am.request(), av.known_size(), 1).expect("monitor");
        rounds += 1;
        if am.verify(&mut av, &r, now).expect("rest").caught_up {
            break;
        }
        assert!(rounds < 10, "never caught up");
    }
    assert!(rounds > 1);
    assert_eq!(am.checked_through(), Some(4));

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
    let mut auditor = Auditor::new(config(&w.log));
    assert_eq!(auditor.update(&w.log.audit(0, usize::MAX).expect("audit"), T0), Err(Error::BadTimestamp));
}

#[test]
fn auditor_rejects_entries_that_do_not_match_the_root() {
    let mut w = world();
    alice_setup(&mut w);
    w.log.seal(T0 + 1, &mut w.rng).expect("seal");
    let mut a = Auditor::new(config(&w.log));
    let mut r = w.log.audit(0, usize::MAX).expect("audit");
    r.entries[0].prefix_root[3] ^= 1;
    assert_eq!(a.update(&r, T0 + 1), Err(Error::Inconsistent));
    let mut r = w.log.audit(0, usize::MAX).expect("audit");
    r.entries.pop();
    assert_eq!(a.update(&r, T0 + 1), Err(Error::BadRange));
    a.update(&w.log.audit(0, usize::MAX).expect("audit"), T0 + 1).expect("ok");
    // Incremental update.
    w.log.seal(T0 + 2, &mut w.rng).expect("seal");
    a.update(&w.log.audit(a.size(), usize::MAX).expect("audit"), T0 + 2).expect("incremental");
    assert_eq!(a.size(), 3);
    // A head from the auditor's future is not judged yet.
    w.log.seal(T0 + 3, &mut w.rng).expect("seal");
    assert_eq!(a.vouch(w.log.head().expect("head")), Ok(false));
}

// ---------------------------------------------------------------------------
// Regression tests for the PR 5 review (probes p1 to p9).

const DAY: u64 = 24 * HOUR;

fn key(seed: u8) -> IdentityKey {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    IdentityKeyPair::generate(&mut rng).public().clone()
}

/// p1: a log that freezes the owner's monitor on an old head is caught by
/// the freshness check once `max_age` passes.
#[test]
fn review_p1_frozen_monitor_reports_stale() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    let frozen_log = w.log.fork();
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("swap");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    let frozen = frozen_log.monitor(&am.request(), av.known_size(), 100).expect("frozen");
    // Within max_age this is indistinguishable from a quiet log...
    assert!(am.verify(&mut av, &frozen, T0 + HOUR).expect("fresh enough").caught_up);
    // ...but not a month later.
    assert_eq!(am.verify(&mut av, &frozen, T0 + 30 * DAY), Err(Error::Stale));
    assert_eq!(am.checked_through_ms(), T0);
}

/// p2: an answer with no entries although the head has more is refused.
#[test]
fn review_p2_stalled_monitor_is_refused() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("swap");
    let fake_pos = w.log.size();
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    av.search(b"bob", &w.log.search(b"bob", av.known_size()).expect("s"), T0 + HOUR).expect("search ok");
    // Leaving out the new version and the walk that would find it.
    let mut hidden = w.log.monitor(&am.request(), av.known_size(), 0).expect("m");
    assert_eq!(hidden.updates.len(), 1);
    hidden.updates.clear();
    assert_eq!(am.verify(&mut av, &hidden, T0 + DAY), Err(Error::BadRange));
    // A log may answer in parts, but an answer that checks no
    // distinguished entry although one is left is refused.
    for _ in 0..3 {
        // The log answers as if Alice already knew the new version, so
        // the answer carries no update (and no unused proof items).
        let mut req = am.request();
        req.positions.push(fake_pos);
        let stalled = w.log.monitor(&req, av.known_size(), 0).expect("m");
        assert!(stalled.updates.is_empty());
        assert_eq!(am.verify(&mut av, &stalled, T0 + DAY), Err(Error::BadRange));
    }
    assert_eq!(am.checked_through_ms(), T0);
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + DAY), Err(Error::UnexpectedValue));
}

/// p3: a registration retry with a second key does not raise an alarm,
/// whichever of the two lands last.
#[test]
fn review_p3_retry_with_another_key_is_accepted() {
    let mut w = world();
    let retry = key(3);
    let mut am = Monitor::new(b"alice").expect("m");
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("p");
    am.expect(retry.clone());
    w.log.publish(b"alice", &retry, &mut w.rng).expect("p");
    w.log.seal(T0, &mut w.rng).expect("seal");
    w.log.seal(T0 + 1, &mut w.rng).expect("seal");
    let mut av = verifier(&w.log);
    let r = w.log.monitor(&am.request(), 0, 100).expect("m");
    assert!(am.verify(&mut av, &r, T0 + 1).expect("no false alarm").caught_up);
    assert_eq!(am.current(), Some((1, &retry)));
    // The superseded first key may not come back later.
    w.log.set(b"alice", 2, &w.alice.clone(), &mut w.rng).expect("set");
    w.log.seal(T0 + 2, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 2), Err(Error::UnexpectedValue));
}

/// p4: a new device starts where the owner confirmed their history.
#[test]
fn review_p4_new_device_starts_at_a_confirmed_entry() {
    let mut w = world();
    let alice2 = key(4);
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("p");
    w.log.seal(T0, &mut w.rng).expect("seal");
    w.log.publish(b"alice", &alice2, &mut w.rng).expect("rotate");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    let mut av = verifier(&w.log);
    let mut am = Monitor::start_at(b"alice", 2, Some((1, alice2.clone()))).expect("m");
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    let r = w.log.monitor(&am.request(), 0, 100).expect("m");
    assert!(am.verify(&mut av, &r, T0 + 2 * HOUR).expect("ok").caught_up);
}

/// p5: a missing or corrupted gossip proof is `Unproven`, not `Fork`.
#[test]
fn review_p5_bad_gossip_proof_is_unproven() {
    let mut w = world();
    alice_setup(&mut w);
    w.log.seal(T0 + 1, &mut w.rng).expect("seal");
    w.log.seal(T0 + 2, &mut w.rng).expect("seal");
    let key = w.log.keys().clone();
    let h1 = w.log.head_at(1).expect("h1").clone();
    let h3 = w.log.head_at(3).expect("h3").clone();
    assert_eq!(compare_heads(&key, &h1, &h3, &w.log.consistency(1, 3)), Ok(()));
    assert_eq!(compare_heads(&key, &h1, &h3, &[]), Err(Error::Unproven));
    let mut bad = w.log.consistency(1, 3);
    bad[0][0] ^= 1;
    assert_eq!(compare_heads(&key, &h1, &h3, &bad), Err(Error::Unproven));
    assert!(!Error::Unproven.is_warning());
    // A client with no head compares nothing.
    assert_eq!(verifier(&w.log).check_gossip(&gossip(&h3), &[]), Ok(false));
}

/// p6: a caller's bad label is a caller error, not a log warning.
#[test]
fn review_p6_bad_label_is_a_caller_error() {
    let mut w = world();
    alice_setup(&mut w);
    let mut bv = verifier(&w.log);
    let r = w.log.search(b"alice", 0).expect("s");
    let out = bv.search(&[b'a'; 256], &r, T0);
    assert_eq!(out, Err(Error::InvalidLabel));
    assert_eq!(Error::InvalidLabel.kind(), ErrorKind::Caller);
    assert_eq!(LogCheck::of(&w.alice, out), LogCheck::Unavailable(Error::InvalidLabel));
    assert_eq!(Monitor::new(&[]).err(), Some(Error::InvalidLabel));
}

/// p7: an auditor far behind catches up in batches against historical heads.
#[test]
fn review_p7_auditor_catches_up_in_batches() {
    let mut w = world();
    alice_setup(&mut w);
    for i in 1..10 {
        w.log.seal(T0 + i, &mut w.rng).expect("seal");
    }
    let mut a = Auditor::new(config(&w.log));
    while a.size() < w.log.size() {
        a.update(&w.log.audit(a.size(), 3).expect("audit"), T0 + 10).expect("batch");
    }
    assert_eq!(a.size(), 10);
    assert_eq!(a.vouch(w.log.head().expect("h")), Ok(true));
    // Oversized batches still do not decode.
    let entry = LogEntry::new(T0, [0; 32]);
    let big = AuditResponse {
        head: w.log.head().expect("h").clone(),
        start: 0,
        entries: vec![entry; 65_537],
        transitions: vec![],
    };
    assert_eq!(AuditResponse::from_bytes(&big.to_bytes(), w.log.keys()), Err(Error::Decode));
}

/// p8: a lagging replica is transient, not a warning.
#[test]
fn review_p8_lagging_replica_is_not_a_warning() {
    let mut w = world();
    alice_setup(&mut w);
    let replica = w.log.fork();
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    let mut bv = verifier(&w.log);
    bv.search(b"alice", &w.log.search(b"alice", 0).expect("s"), T0 + HOUR).expect("primary");
    let out = bv.search(b"alice", &replica.search(b"alice", bv.known_size()).expect("s"), T0 + HOUR);
    assert_eq!(out, Err(Error::Rollback));
    assert!(!LogCheck::of(&w.alice, out).is_warning());
}

/// p9: after acknowledging an incident in which the log reported a
/// foreign key, monitoring continues, keeps reporting the dispute while
/// the foreign key stays, catches a different swap, and clears once the
/// owner's republished key appears.
#[test]
fn review_p9_monitoring_continues_after_acknowledge() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.publish(b"alice", &w.mallory.clone(), &mut w.rng).expect("swap");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    for i in 2..5 {
        w.log.seal(T0 + i * HOUR, &mut w.rng).expect("seal");
    }
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 5 * HOUR), Err(Error::UnexpectedValue));
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 5 * HOUR), Err(Error::UnexpectedValue));
    let incident = am.acknowledge().expect("incident");
    assert_eq!((incident.entry, incident.version), (1, Some(1)));
    assert_eq!(incident.identity, Some(w.mallory.clone()));
    // Entries 1..5 still hold Mallory's key: checked, but disputed.
    let r = w.log.monitor(&am.request(), av.known_size(), 100).expect("m");
    let p = am.verify(&mut av, &r, T0 + 5 * HOUR).expect("checked");
    assert!(p.disputed && p.caught_up);
    // The owner's own key stays the baseline.
    assert_eq!(am.current(), Some((0, &w.alice)));
    // The owner republishes; that is accepted and the dispute clears.
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice.clone(), &mut w.rng).expect("republish");
    w.log.seal(T0 + 6 * HOUR, &mut w.rng).expect("seal");
    let r = w.log.monitor(&am.request(), av.known_size(), 100).expect("m");
    let p = am.verify(&mut av, &r, T0 + 6 * HOUR).expect("republish accepted");
    assert!(!p.disputed);
    assert_eq!(am.current(), Some((2, &w.alice)));
    // A second swap is flagged again.
    w.log.publish(b"alice", &w.mallory.clone(), &mut w.rng).expect("swap again");
    w.log.seal(T0 + 7 * HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 7 * HOUR), Err(Error::UnexpectedValue));
    // The incident survives a restart.
    let restored = Monitor::from_bytes(&am.to_bytes()).expect("decode");
    assert_eq!(restored, am);
}

/// p9, second half: a key changed under one of the owner's versions is
/// never tolerated, even after acknowledging.
#[test]
fn review_p9_a_changed_version_is_found_again_after_acknowledge() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.set(b"alice", 0, &w.mallory.clone(), &mut w.rng).expect("swap");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + HOUR), Err(Error::UnexpectedValue));
    let incident = am.acknowledge().expect("incident");
    assert_eq!((incident.version, incident.identity), (Some(0), None));
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + HOUR), Err(Error::UnexpectedValue));
}

/// Re-review: if the log ignores the owner's republish after an
/// acknowledged incident, monitoring never reports all clear.
#[test]
fn rereview_ignored_republish_stays_disputed() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    w.log.publish(b"alice", &w.mallory.clone(), &mut w.rng).expect("swap");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + HOUR), Err(Error::UnexpectedValue));
    am.acknowledge().expect("incident");
    am.expect(w.alice.clone()); // the log never publishes it
    for i in 2..50 {
        w.log.seal(T0 + i * HOUR, &mut w.rng).expect("seal");
        let r = w.log.monitor(&am.request(), av.known_size(), 100).expect("m");
        let p = am.verify(&mut av, &r, T0 + i * HOUR).expect("checked");
        assert!(p.disputed, "entry {i} reported all clear");
        assert!(am.is_disputed());
    }
    let restored = Monitor::from_bytes(&am.to_bytes()).expect("decode");
    assert_eq!(restored, am);
}

/// Re-review follow-up: "that was my other device". After acknowledging,
/// announcing the found key accepts it and clears the dispute.
#[test]
fn rereview_other_device_key_is_accepted_after_acknowledge() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    let other_device = key(7);
    w.log.publish(b"alice", &other_device, &mut w.rng).expect("publish");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + 2 * HOUR), Err(Error::UnexpectedValue));
    let incident = am.acknowledge().expect("incident");
    let found = incident.identity.expect("a key");
    am.expect(found);
    let r = w.log.monitor(&am.request(), av.known_size(), 100).expect("m");
    let p = am.verify(&mut av, &r, T0 + 2 * HOUR).expect("accepted");
    assert!(!p.disputed && p.caught_up);
    assert_eq!(am.current(), Some((1, &other_device)));
}

/// Re-review: a cancelled registration can be withdrawn; if the key turns
/// up anyway, that is an incident.
#[test]
fn rereview_withdrawn_key_is_an_incident() {
    let mut w = world();
    let (mut am, mut av) = alice_setup(&mut w);
    let cancelled = key(6);
    am.expect(cancelled.clone());
    assert!(am.withdraw(&cancelled));
    assert!(!am.withdraw(&cancelled));
    w.log.publish(b"alice", &cancelled, &mut w.rng).expect("publish");
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    assert_eq!(monitor_once(&w, &mut am, &mut av, T0 + HOUR), Err(Error::UnexpectedValue));
}

#[test]
fn verifier_resumes_from_a_saved_head() {
    let mut w = world();
    alice_setup(&mut w);
    let mut bv = verifier(&w.log);
    bv.search(b"alice", &w.log.search(b"alice", 0).expect("s"), T0).expect("ok");
    let saved = bv.head().expect("head").to_bytes();
    w.log.seal(T0 + HOUR, &mut w.rng).expect("seal");
    let head = pqratchet_kt::TreeHead::from_bytes(&saved, w.log.keys()).expect("decode");
    let mut resumed = Verifier::resume(config(&w.log), head).expect("resume");
    let upd = HeadUpdate { head: w.log.head().expect("h").clone(), consistency: w.log.consistency(1, 2) };
    resumed.update_head(&upd).expect("extends");
    assert_eq!(resumed.known_size(), 2);
    // Resuming from a head signed by someone else fails.
    let mut rng = ChaCha20Rng::from_seed([8; 32]);
    let mut other = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let h = other.seal(T0, &mut rng).expect("seal");
    assert_eq!(Verifier::resume(config(&w.log), h).err(), Some(Error::UnknownLogKey));
}
