//! Tests for the fixes from the PR 36 re-review (REREVIEW-pr36.md).

use chacha20::ChaCha20Rng;
use pqratchet::{IdentityKey, IdentityKeyPair};
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{
    Auditor, Error, ErrorKind, GossipHead, HeadUpdate, KeyTransition, LogConfig, LogKeys, LogSigningKey,
    MAX_GOSSIP_TRANSITIONS, Verifier,
};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn user(rng: &mut ChaCha20Rng) -> IdentityKey {
    IdentityKeyPair::generate(rng).public().clone()
}

fn catch_up(v: &mut Verifier, log: &ReferenceLog) {
    for t in log.transitions(v.config().keys.current().id()).expect("known key") {
        v.add_transition(&t).expect("transition");
    }
}

/// R1: a log that rotates for only some clients, keeps signing the others'
/// heads with the old key and shows the two groups different trees is
/// caught by gossip as evidence, in both directions.
#[test]
fn fix_r1_one_sided_rotation_fork_is_evidence() {
    let mut r = rng(11);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut r));
    let shipped = LogConfig::new(log.public_key().clone());
    let (alice, mallory) = (user(&mut r), user(&mut r));
    log.publish(b"alice", &alice, &mut r).expect("publish");
    log.seal(T0, &mut r).expect("seal");
    let mut evil = log.fork();
    let tb = evil.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate b only");
    evil.publish(b"alice", &mallory, &mut r).expect("swap");
    log.seal(T0 + 1, &mut r).expect("seal a, still K0");
    evil.seal(T0 + 1, &mut r).expect("seal b, Kb");

    let mut a = Verifier::new(shipped.clone());
    a.search(b"alice", &log.search(b"alice", 0).expect("s"), T0 + 1).expect("a");
    let mut b = Verifier::new(shipped.clone());
    catch_up(&mut b, &evil);
    b.search(b"alice", &evil.search(b"alice", 0).expect("s"), T0 + 1).expect("b");

    let (ga, gb) = (a.gossip().expect("g"), b.gossip().expect("g"));
    assert_eq!(a.check_gossip(&gb, &[]), Err(Error::RetiredKeyStillSigning));
    assert_eq!(b.check_gossip(&ga, &[]), Err(Error::RetiredKeyStillSigning));
    assert_eq!(Error::RetiredKeyStillSigning.kind(), ErrorKind::Evidence);

    // The evidence: A's own head plus B's transition, both signed by K0.
    let merged = a.config().keys.with_peer_transitions(gb.transitions()).expect("merge");
    assert_eq!(merged.evidence_for(a.head().expect("h")), Some(&tb));
    // A's own history is untouched, and A adopting the transition is refused.
    assert_eq!(a.config().keys, shipped.keys);
    assert_eq!(a.add_transition(&tb), Err(Error::RetiredKeyStillSigning));
    assert_eq!(a.config().keys, shipped.keys, "unchanged on error");
}

/// R2: once a pin is applied, `restore` still reports a stored transition
/// that is missing from the middle of the chain.
#[test]
fn fix_r2_restore_reports_a_gap_after_a_pin() {
    let mut r = rng(12);
    let k0 = LogSigningKey::generate(&mut r);
    let kp = LogSigningKey::generate(&mut r);
    let k1 = LogSigningKey::generate(&mut r);
    let k2 = LogSigningKey::generate(&mut r);
    let t1 = kp.transition_to(&k1, 200, &mut r).expect("t1");
    let t2 = k1.transition_to(&k2, 300, &mut r).expect("t2");
    let pins = [(100u64, kp.public().clone())];

    let full = LogKeys::restore(k0.public().clone(), &pins, &[], &[t1, t2.clone()]).expect("full");
    assert_eq!(full.current(), k2.public());
    assert_eq!(
        LogKeys::restore(k0.public().clone(), &pins, &[], core::slice::from_ref(&t2)),
        Err(Error::StoredHistoryGap)
    );
    assert_eq!(LogKeys::restore(k0.public().clone(), &[], &[], &[t2]), Err(Error::StoredHistoryGap));
}

/// R2: a stored transition a pin replaced is skipped only once its
/// signatures check out.
#[test]
fn fix_r2_restore_checks_skipped_transitions() {
    let mut r = rng(18);
    let k0 = LogSigningKey::generate(&mut r);
    let thief = LogSigningKey::generate(&mut r);
    let rescue = LogSigningKey::generate(&mut r);
    let stolen = k0.transition_to(&thief, 50, &mut r).expect("t");
    let pins = [(50u64, rescue.public().clone())];
    let keys = LogKeys::restore(k0.public().clone(), &pins, &[], core::slice::from_ref(&stolen)).expect("ok");
    assert_eq!(keys.current(), rescue.public());
    let mut bad = stolen;
    bad.start_size += 1;
    assert_eq!(LogKeys::restore(k0.public().clone(), &pins, &[], &[bad]), Err(Error::BadSignature));
}

/// R3: after a pin replaces a thief's window, a saved head the thief
/// signed is `RetiredLogKey` (drop it), not the transient `UnknownLogKey`,
/// also after a restart. Transitions from or to the thief key are refused.
#[test]
fn fix_r3_pin_replaced_key_is_retired() {
    let mut r = rng(13);
    let k0 = LogSigningKey::generate(&mut r);
    let thief = LogSigningKey::generate(&mut r);
    let rescue = LogSigningKey::generate(&mut r);
    let stolen = k0.transition_to(&thief, 50, &mut r).expect("t");
    let mut keys = LogKeys::new(k0.public().clone());
    keys.apply(&stolen).expect("taken");
    let thief_head = thief.sign_head(60, &[7; 32], &mut r).expect("head");
    let saved: Vec<KeyTransition> = keys.transitions().cloned().collect();

    keys.pin(50, rescue.public().clone()).expect("pin");
    let err = Verifier::resume(LogConfig::with_keys(keys.clone()), thief_head.clone()).expect_err("refused");
    assert_eq!(err, Error::RetiredLogKey);
    assert_eq!(err.kind(), ErrorKind::Misbehaviour);
    assert_eq!(keys.evidence_for(&thief_head), None, "a pin is not signed: no evidence");

    let restored =
        LogKeys::restore(k0.public().clone(), &[(50, rescue.public().clone())], &[], &saved).expect("restore");
    assert_eq!(thief_head.verify(&restored), Err(Error::RetiredLogKey));

    let onward = LogSigningKey::generate(&mut r);
    assert_eq!(keys.apply(&thief.transition_to(&onward, 70, &mut r).expect("t")), Err(Error::BadTransition));
    assert_eq!(keys.apply(&rescue.transition_to(&thief, 70, &mut r).expect("t")), Err(Error::BadTransition));
    assert_eq!(keys.pin(70, thief.public().clone()), Err(Error::BadTransition));
}

/// R5: an auditor that holds a head signed by a key the client's
/// transitions retire below that head's size reports it as evidence, even
/// when the trees agree.
#[test]
fn fix_r5_vouch_gossip_checks_the_auditor_own_head() {
    let mut r = rng(15);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut r));
    let shipped = LogConfig::new(log.public_key().clone());
    log.publish(b"alice", &user(&mut r), &mut r).expect("p");
    log.seal(T0, &mut r).expect("s");
    let mut evil = log.fork();
    evil.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate b only");
    log.seal(T0 + 1, &mut r).expect("same tree, K0");
    evil.seal(T0 + 1, &mut r).expect("same tree, Kb");

    let mut aud = Auditor::new(shipped.clone());
    aud.update(&log.audit(0, 100).expect("a"), T0 + 1).expect("audit");
    let mut b = Verifier::new(shipped.clone());
    catch_up(&mut b, &evil);
    b.update_head(&HeadUpdate { head: evil.head_at(2).expect("h").clone(), consistency: vec![] }).expect("b");
    let gb = b.gossip().expect("g");
    assert_eq!(aud.vouch_gossip(gb.head(), gb.transitions()), Err(Error::RetiredKeyStillSigning));

    // An honest rotation the auditor already followed still vouches.
    let mut honest = ReferenceLog::new(LogSigningKey::generate(&mut r));
    let shipped = LogConfig::new(honest.public_key().clone());
    honest.seal(T0, &mut r).expect("s");
    let t = honest.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate");
    honest.seal(T0 + 1, &mut r).expect("s");
    let mut aud = Auditor::new(shipped.clone());
    aud.update(&honest.audit(0, 1).expect("a"), T0 + 1).expect("first");
    aud.add_transition(&t).expect("t");
    aud.update(&honest.audit(1, 100).expect("a"), T0 + 1).expect("rest");
    let head = honest.head().expect("h").clone();
    assert_eq!(aud.vouch_gossip(&head, core::slice::from_ref(&t)), Ok(true));
}

/// N1: a gossip bundle cannot hold more transitions than a key history.
#[test]
fn fix_n1_gossip_head_refuses_too_many_transitions() {
    let mut r = rng(16);
    let k0 = LogSigningKey::generate(&mut r);
    let k1 = LogSigningKey::generate(&mut r);
    let t = k0.transition_to(&k1, 2, &mut r).expect("t");
    let head = k1.sign_head(2, &[1; 32], &mut r).expect("h");
    assert_eq!(
        GossipHead::from_parts(head.clone(), vec![t.clone(); MAX_GOSSIP_TRANSITIONS + 1]),
        Err(Error::BadTransition)
    );
    let full = GossipHead::from_parts(head, vec![t; MAX_GOSSIP_TRANSITIONS]).expect("63 fit");
    let back = GossipHead::from_bytes(&full.to_bytes(), &LogKeys::new(k0.public().clone())).expect("decodes");
    assert_eq!(back, full);
}
