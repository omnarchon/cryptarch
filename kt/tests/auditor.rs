//! Signed auditor answers, fast vouching and auditor persistence (SPEC
//! §27.13, issue #23).

use chacha20::ChaCha20Rng;
use pqratchet::IdentityKeyPair;
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{
    Auditor, AuditorCoverage, AuditorPublicKey, AuditorSigningKey, AuditorTreeHead, DEFAULT_MAX_AUDITOR_LAG_MS, Error,
    ErrorKind, HeadUpdate, LogConfig, LogKeys, LogSigningKey, Verifier,
};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;

struct World {
    rng: ChaCha20Rng,
    log: ReferenceLog,
    config: LogConfig,
    key: AuditorSigningKey,
}

/// A log with `n` hourly entries, and an auditor key.
fn world(n: u64) -> World {
    let mut rng = ChaCha20Rng::from_seed([23; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let config = LogConfig::new(log.public_key().clone());
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    log.publish(b"alice", &alice, &mut rng).expect("publish");
    for i in 0..n {
        log.seal(T0 + i * HOUR, &mut rng).expect("seal");
    }
    let key = AuditorSigningKey::generate(&mut rng);
    World { rng, log, config, key }
}

/// An auditor that has replayed the whole log, in batches of `batch`.
fn caught_up(w: &World, batch: usize, now: u64) -> Auditor {
    let mut a = Auditor::new(w.config.clone());
    while a.size() < w.log.size() {
        a.update(&w.log.audit(a.size(), batch).expect("audit"), now).expect("update");
    }
    a
}

/// A client whose head is the log's head of `size` entries.
fn client_at(w: &World, size: u64) -> Verifier {
    let mut v = Verifier::new(w.config.clone());
    let head = w.log.head_at(size).expect("head").clone();
    v.update_head(&HeadUpdate { head, consistency: vec![] }).expect("head");
    v
}

#[test]
fn a_client_checks_a_signed_vouch_for_its_own_head() {
    let mut w = world(5);
    let now = T0 + 4 * HOUR;
    let a = caught_up(&w, 2, now);
    assert_eq!(a.checked_through_ms(), T0 + 4 * HOUR);
    let bob = client_at(&w, 3);
    let gossip = bob.gossip().expect("head");
    let ath = a
        .vouch_signed(gossip.head(), gossip.transitions(), &w.key, &mut w.rng)
        .expect("vouch")
        .expect("auditor has it");
    assert_eq!(&ath.head, bob.head().expect("head"));
    assert_eq!(ath.checked_through_ms, T0 + 4 * HOUR);
    assert_eq!(bob.check_auditor_head(&ath, w.key.public(), &[], now), Ok(true));

    // The answer survives the wire.
    let bytes = ath.to_bytes();
    let back = AuditorTreeHead::from_bytes(&bytes, &w.config.keys, w.key.public()).expect("decode");
    assert_eq!(back, ath);
    for cut in 0..bytes.len() {
        assert_eq!(AuditorTreeHead::from_bytes(&bytes[..cut], &w.config.keys, w.key.public()), Err(Error::Decode));
    }
    let mut v1 = bytes.clone();
    v1[0] = 1;
    assert_eq!(AuditorTreeHead::from_bytes(&v1, &w.config.keys, w.key.public()), Err(Error::Decode));

    // A client with no head yet learns only that the log's head is signed.
    let fresh = Verifier::new(w.config.clone());
    assert_eq!(fresh.check_auditor_head(&ath, w.key.public(), &[], now), Ok(false));

    // A head newer than the auditor's is not vouched for yet.
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let mut log = w.log;
    log.seal(T0 + 5 * HOUR, &mut rng).expect("seal");
    assert_eq!(a.vouch_signed(log.head().expect("h"), &[], &w.key, &mut w.rng), Ok(None));
    assert_eq!(a.vouch(log.head().expect("h")), Ok(false));
}

#[test]
fn the_auditors_own_head_with_a_consistency_proof() {
    let mut w = world(6);
    let now = T0 + 5 * HOUR;
    // The auditor is two entries behind the log.
    let mut a = Auditor::new(w.config.clone());
    assert_eq!(a.sign_head(&w.key, &mut w.rng), Ok(None));
    a.update(&w.log.audit(0, 4).expect("audit"), now).expect("update");
    let ath = a.sign_head(&w.key, &mut w.rng).expect("sign").expect("has a head");
    assert_eq!(ath.head.tree_size, 4);

    // A client ahead of the auditor needs a proof from the log...
    let bob = client_at(&w, 6);
    assert_eq!(bob.check_auditor_head(&ath, w.key.public(), &[], now), Err(Error::Unproven));
    // The auditor is behind Bob (4 < 6): consistent, but it saw only the first
    // four entries, so it does not vouch for Bob's log yet.
    assert_eq!(bob.check_auditor_head(&ath, w.key.public(), &w.log.consistency(4, 6), now), Ok(false));
    assert_eq!(
        bob.check_auditor_coverage(&ath, w.key.public(), &w.log.consistency(4, 6), now),
        Ok(AuditorCoverage::NotYetCovered)
    );
    // ... a client behind it is covered.
    let carol = client_at(&w, 2);
    assert_eq!(carol.check_auditor_head(&ath, w.key.public(), &w.log.consistency(2, 4), now), Ok(true));
}

#[test]
fn bad_signatures_and_other_auditors_are_refused() {
    let mut w = world(3);
    let now = T0 + 2 * HOUR;
    let a = caught_up(&w, 100, now);
    let bob = client_at(&w, 3);
    let ath = a.vouch_signed(bob.head().expect("h"), &[], &w.key, &mut w.rng).expect("v").expect("some");

    // Another auditor's key.
    let other = AuditorSigningKey::generate(&mut w.rng);
    assert_eq!(bob.check_auditor_head(&ath, other.public(), &[], now), Err(Error::BadSignature));
    // A changed lag, head or id.
    let mut t = ath.clone();
    t.checked_through_ms += 1;
    assert_eq!(bob.check_auditor_head(&t, w.key.public(), &[], now), Err(Error::BadSignature));
    let mut t = ath.clone();
    t.head = w.log.head_at(2).expect("h2").clone();
    assert_eq!(bob.check_auditor_head(&t, w.key.public(), &[], now), Err(Error::BadSignature));
    let mut t = ath.clone();
    t.auditor_id = *other.public().id();
    assert_eq!(bob.check_auditor_head(&t, w.key.public(), &[], now), Err(Error::BadSignature));
    // The log key cannot sign as an auditor: the bodies are separated,
    // and the key types are too.
    let log_as_auditor = AuditorPublicKey::new(w.log.public_key().as_identity_key().clone()).expect("hybrid");
    assert_eq!(bob.check_auditor_head(&ath, &log_as_auditor, &[], now), Err(Error::BadSignature));
    assert_eq!(Error::BadSignature.kind(), ErrorKind::Misbehaviour);
}

#[test]
fn a_lagging_auditor_is_refused() {
    let mut w = world(2);
    let a = caught_up(&w, 100, T0 + HOUR);
    let bob = client_at(&w, 2);
    let ath = a.vouch_signed(bob.head().expect("h"), &[], &w.key, &mut w.rng).expect("v").expect("some");
    let edge = T0 + HOUR + DEFAULT_MAX_AUDITOR_LAG_MS;
    assert_eq!(bob.check_auditor_head(&ath, w.key.public(), &[], edge), Ok(true));
    assert_eq!(bob.check_auditor_head(&ath, w.key.public(), &[], edge + 1), Err(Error::Stale));
    assert_eq!(Error::Stale.kind(), ErrorKind::Clock);

    // The app can tighten the bound.
    let mut config = w.config.clone();
    config.max_auditor_lag_ms = HOUR;
    let mut strict = Verifier::new(config);
    strict.update_head(&HeadUpdate { head: bob.head().expect("h").clone(), consistency: vec![] }).expect("head");
    assert_eq!(strict.check_auditor_head(&ath, w.key.public(), &[], T0 + 2 * HOUR), Ok(true));
    assert_eq!(strict.check_auditor_head(&ath, w.key.public(), &[], T0 + 2 * HOUR + 1), Err(Error::Stale));

    // An auditor claiming to have checked entries from the future.
    let skewed = a.vouch_signed(bob.head().expect("h"), &[], &w.key, &mut w.rng).expect("v").expect("some");
    let early = skewed.checked_through_ms - pqratchet_kt::DEFAULT_MAX_AHEAD_MS - 1;
    assert_eq!(bob.check_auditor_head(&skewed, w.key.public(), &[], early), Err(Error::BadTimestamp));
}

/// The log shows Bob a forked history. The auditor follows the honest log
/// and refuses to vouch for Bob's head. Its own signed head carries the
/// log's signed head, so Bob, who holds the other branch, gets a `Fork`
/// that does not depend on trusting the auditor.
#[test]
fn a_split_view_is_evidence_against_the_log_not_the_auditor() {
    let mut w = world(2);
    let mut forked = w.log.fork();
    let mallory = IdentityKeyPair::generate(&mut w.rng).public().clone();
    forked.set(b"alice", 0, &mallory, &mut w.rng).expect("fake key");
    forked.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    let now = T0 + 2 * HOUR;

    // The auditor follows the honest log.
    let a = caught_up(&w, 100, now);
    let bob_head = forked.head().expect("h").clone();
    assert_eq!(a.vouch_signed(&bob_head, &[], &w.key, &mut w.rng), Err(Error::Fork));

    // Its signed head, given to Bob, is evidence of the fork.
    let mut bob = Verifier::new(w.config.clone());
    bob.update_head(&HeadUpdate { head: bob_head, consistency: vec![] }).expect("head");
    let ath = a.sign_head(&w.key, &mut w.rng).expect("sign").expect("head");
    assert_eq!(bob.check_auditor_head(&ath, w.key.public(), &[], now), Err(Error::Fork));
    assert_eq!(Error::Fork.kind(), ErrorKind::Evidence);
}

#[test]
fn vouching_on_a_longer_log_matches_the_plain_root() {
    let mut w = world(0);
    for i in 0..300 {
        w.log.seal(T0 + i, &mut w.rng).expect("seal");
    }
    let a = caught_up(&w, 37, T0 + 300);
    for size in [1, 2, 3, 127, 128, 129, 255, 256, 257, 299, 300] {
        assert_eq!(a.vouch(w.log.head_at(size).expect("head")), Ok(true), "size {size}");
    }
}

#[test]
fn a_failed_batch_leaves_the_auditor_unchanged() {
    let w = world(4);
    let mut a = Auditor::new(w.config.clone());
    a.update(&w.log.audit(0, 2).expect("audit"), T0 + 3 * HOUR).expect("update");
    let before = a.to_bytes();
    let mut bad = w.log.audit(2, 2).expect("audit");
    bad.entries[1].prefix_root[0] ^= 1;
    assert_eq!(a.update(&bad, T0 + 3 * HOUR), Err(Error::Inconsistent));
    assert_eq!(a.to_bytes(), before);
    // The honest batch still applies, and vouching still works for every
    // size, so the cache was rolled back fully.
    a.update(&w.log.audit(2, 2).expect("audit"), T0 + 3 * HOUR).expect("update");
    for size in 1..=4 {
        assert_eq!(a.vouch(w.log.head_at(size).expect("head")), Ok(true));
    }
}

#[test]
fn an_auditor_persists_and_resumes() {
    let mut w = world(5);
    let mut a = Auditor::new(w.config.clone());

    // Empty state round trip.
    let empty = Auditor::from_bytes(&a.to_bytes(), w.config.clone()).expect("empty");
    assert_eq!(empty.size(), 0);
    assert!(empty.head().is_none());

    a.update(&w.log.audit(0, 3).expect("audit"), T0 + 4 * HOUR).expect("update");
    let bytes = a.to_bytes();
    let mut b = Auditor::from_bytes(&bytes, w.config.clone()).expect("resume");
    assert_eq!(b.size(), 3);
    assert_eq!(b.head(), a.head());
    assert_eq!(b.checked_through_ms(), a.checked_through_ms());
    assert_eq!(b.to_bytes(), bytes);
    // It continues where it stopped.
    b.update(&w.log.audit(3, 100).expect("audit"), T0 + 4 * HOUR).expect("continue");
    assert_eq!(b.vouch(w.log.head_at(2).expect("h")), Ok(true));
    assert_eq!(b.vouch(w.log.head().expect("h")), Ok(true));
    assert!(b.sign_head(&w.key, &mut w.rng).expect("sign").is_some());

    // Every truncation, a wrong version, a tampered leaf, a leaf too many
    // and trailing bytes are refused.
    for cut in 0..bytes.len() {
        assert!(Auditor::from_bytes(&bytes[..cut], w.config.clone()).is_err(), "cut {cut}");
    }
    let mut t = bytes.clone();
    t[0] = 2;
    assert_eq!(Auditor::from_bytes(&t, w.config.clone()).err(), Some(Error::Decode));
    let mut t = bytes.clone();
    let last = t.len() - 1;
    t[last] ^= 1;
    assert_eq!(Auditor::from_bytes(&t, w.config.clone()).err(), Some(Error::Decode));
    let mut t = bytes.clone();
    t.push(0);
    assert_eq!(Auditor::from_bytes(&t, w.config.clone()).err(), Some(Error::Decode));
    // A count that claims more leaves than there are bytes, without
    // allocating for it.
    let n_at = bytes.len() - 3 * 32 - 8;
    let mut t = bytes.clone();
    t[n_at..n_at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(Auditor::from_bytes(&t, w.config.clone()).err(), Some(Error::Decode));

    // A blob for another log's key does not resume.
    let other = LogConfig::new(LogSigningKey::generate(&mut w.rng).public().clone());
    assert!(Auditor::from_bytes(&bytes, other).is_err());
}

#[test]
fn an_auditor_resumes_across_a_log_key_rotation() {
    let mut w = world(2);
    let t = w.log.rotate_key(LogSigningKey::generate(&mut w.rng), &mut w.rng).expect("rotate");
    w.log.seal(T0 + 2 * HOUR, &mut w.rng).expect("seal");
    let mut a = Auditor::new(w.config.clone());
    a.add_transition(&t).expect("transition");
    a.update(&w.log.audit(0, 100).expect("audit"), T0 + 2 * HOUR).expect("update");
    let bytes = a.to_bytes();
    let stored: Vec<_> = a.keys().transitions().cloned().collect();

    // Without the stored transitions the head's key is unknown.
    assert_eq!(Auditor::from_bytes(&bytes, w.config.clone()).err(), Some(Error::UnknownLogKey));
    // With them, it resumes.
    let keys = LogKeys::restore(w.config.keys.current().clone(), &[], &[], &stored).expect("restore");
    let b = Auditor::from_bytes(&bytes, LogConfig::with_keys(keys)).expect("resume");
    assert_eq!(b.vouch(w.log.head().expect("h")), Ok(true));
    assert_eq!(b.keys(), w.log.keys());
}
