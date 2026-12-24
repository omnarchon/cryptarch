//! Tests for the fixes proposed in the PR 36 review (REVIEW-pr36.md).

use chacha20::ChaCha20Rng;
use cryptarch::{IdentityKey, IdentityKeyPair};
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{
    Auditor, Error, ErrorKind, KeyTransition, LogConfig, LogKeys, LogSigningKey, MAX_LOG_KEYS, Verifier,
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

/// H1: gossip with transitions turns the hidden fork into evidence.
#[test]
fn fix_h1_gossip_with_transitions_catches_forked_key_history() {
    let mut r = rng(2);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut r));
    let shipped = LogConfig::new(log.public_key().clone());
    let (alice, mallory) = (user(&mut r), user(&mut r));
    log.publish(b"alice", &alice, &mut r).expect("publish");
    log.seal(T0, &mut r).expect("seal");
    let mut evil = log.fork();
    let ta = log.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate a");
    evil.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate b");
    evil.publish(b"alice", &mallory, &mut r).expect("swap");
    log.seal(T0 + 1, &mut r).expect("seal");
    evil.seal(T0 + 1, &mut r).expect("seal");

    let mut a = Verifier::new(shipped.clone());
    catch_up(&mut a, &log);
    a.search(b"alice", &log.search(b"alice", 0).expect("s"), T0 + 1).expect("honest");
    let mut b = Verifier::new(shipped.clone());
    catch_up(&mut b, &evil);
    b.search(b"alice", &evil.search(b"alice", 0).expect("s"), T0 + 1).expect("fork");

    let bt: Vec<KeyTransition> = b.config().keys.transitions().cloned().collect();
    let at: Vec<KeyTransition> = a.config().keys.transitions().cloned().collect();
    let (ha, hb) = (a.head().expect("h").clone(), b.head().expect("h").clone());
    assert_eq!(a.check_peer_gossip(&hb, &bt, &[]), Err(Error::ConflictingTransition));
    assert_eq!(b.check_peer_gossip(&ha, &at, &[]), Err(Error::ConflictingTransition));
    assert_eq!(Error::ConflictingTransition.kind(), ErrorKind::Evidence);

    let mut aud = Auditor::new(shipped.clone());
    aud.update(&log.audit(0, 1).expect("audit"), T0 + 1).expect("first");
    aud.add_transition(&ta).expect("t");
    aud.update(&log.audit(1, 100).expect("audit"), T0 + 1).expect("rest");
    assert_eq!(aud.vouch_gossip(&hb, &bt), Err(Error::ConflictingTransition));

    // Honest gossip across a rotation still works, and leaves the
    // receiver's history unchanged.
    let mut early = Verifier::new(shipped.clone());
    early
        .update_head(&cryptarch_kt::HeadUpdate { head: log.head_at(1).expect("h1").clone(), consistency: vec![] })
        .expect("h1");
    #[allow(deprecated)]
    let old_api = early.check_peer_head(&ha, &log.consistency(1, 2));
    assert_eq!(old_api, Err(Error::UnknownLogKey));
    assert_eq!(early.check_peer_gossip(&ha, &at, &log.consistency(1, 2)), Ok(true));
    assert_eq!(early.config().keys, shipped.keys);
    assert_eq!(aud.vouch_gossip(&ha, &at), Ok(true));
}

/// M1: a pin replaces whatever transitions said about its sizes.
#[test]
fn fix_m1_pin_overrides_thief_transitions() {
    let mut r = rng(5);
    let k0 = LogSigningKey::generate(&mut r);
    let thief = LogSigningKey::generate(&mut r);
    let rescue = LogSigningKey::generate(&mut r);

    // start = u64::MAX
    let mut keys = LogKeys::new(k0.public().clone());
    let stolen = k0.transition_to(&thief, u64::MAX, &mut r).expect("t");
    keys.apply(&stolen).expect("applied");
    keys.pin(41, rescue.public().clone()).expect("pin replaces the thief");
    assert_eq!(keys.key_for(41), rescue.public());
    assert_eq!(keys.transitions().count(), 0);
    assert_eq!(keys.apply(&stolen), Err(Error::BadTransition), "cannot come back");

    // Thief window below the pin's start.
    let mut keys = LogKeys::new(k0.public().clone());
    keys.apply(&k0.transition_to(&thief, 50, &mut r).expect("t")).expect("applied");
    keys.pin(41, rescue.public().clone()).expect("pin");
    assert_eq!(keys.key_for(60), rescue.public());
    assert_eq!(thief.sign_head(60, &[1; 32], &mut r).expect("s").verify(&keys), Err(Error::RetiredLogKey));

    // Full history.
    let mut cur = LogSigningKey::generate(&mut r);
    let mut keys = LogKeys::new(cur.public().clone());
    for i in 0..(MAX_LOG_KEYS - 1) as u64 {
        let next = LogSigningKey::generate(&mut r);
        keys.apply(&cur.transition_to(&next, 2 + i, &mut r).expect("t")).expect("apply");
        cur = next;
    }
    keys.pin(10, rescue.public().clone()).expect("pin drops the tail");
    assert_eq!(keys.transitions().count(), 8);

    // A pin never removes another pin or the shipped key.
    let other = LogSigningKey::generate(&mut r);
    assert_eq!(keys.pin(10, other.public().clone()), Err(Error::BadTransition));
    assert_eq!(keys.pin(1, other.public().clone()), Err(Error::BadTransition));
    let before = keys.clone();
    assert_eq!(keys.pin(5, other.public().clone()), Err(Error::BadTransition));
    assert_eq!(keys, before, "unchanged on error");
}

/// L1: restore puts pins back in their place.
#[test]
fn fix_l1_restore_with_pins() {
    let mut r = rng(8);
    let k: Vec<LogSigningKey> = (0..4).map(|_| LogSigningKey::generate(&mut r)).collect();
    let mut keys = LogKeys::new(k[0].public().clone());
    keys.apply(&k[0].transition_to(&k[1], 50, &mut r).expect("t")).expect("t01");
    keys.pin(200, k[2].public().clone()).expect("pin");
    keys.apply(&k[2].transition_to(&k[3], 300, &mut r).expect("t")).expect("t23");
    let saved: Vec<KeyTransition> = keys.transitions().cloned().collect();
    let pins = [(200, k[2].public().clone())];
    let restored = LogKeys::restore(k[0].public().clone(), &pins, &[], &saved).expect("restore");
    assert_eq!(restored, keys);

    // A pin shipped after transitions were stored replaces them. The
    // release dropped its earlier pin of k[2], so it lists it as retired.
    let rescue = LogSigningKey::generate(&mut r);
    let pins = [(40, rescue.public().clone())];
    let restored = LogKeys::restore(k[0].public().clone(), &pins, &[k[2].public().clone()], &saved).expect("restore");
    assert_eq!(restored.current(), rescue.public());
    // Without it, the orphaned k[2] -> k[3] looks like a lost record.
    assert_eq!(LogKeys::restore(k[0].public().clone(), &pins, &[], &saved), Err(Error::StoredHistoryGap));
    // A corrupted transition with no pin before it still fails.
    let mut bad = saved[0].clone();
    bad.start_size += 1;
    assert_eq!(LogKeys::restore(k[0].public().clone(), &[], &[], &[bad]).err(), Some(Error::BadSignature));
}

/// H1 follow-up: the gossip bundle round-trips and carries the evidence.
#[test]
fn fix_h1_gossip_head_encoding() {
    use cryptarch_kt::{GossipHead, MAX_GOSSIP_TRANSITIONS};
    let mut r = rng(20);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut r));
    let shipped = LogConfig::new(log.public_key().clone());
    log.seal(T0, &mut r).expect("seal");
    let mut evil = log.fork();
    log.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate");
    evil.rotate_key(LogSigningKey::generate(&mut r), &mut r).expect("rotate");
    log.seal(T0 + 1, &mut r).expect("seal");
    evil.publish(b"x", &user(&mut r), &mut r).expect("p");
    evil.seal(T0 + 1, &mut r).expect("seal");

    let mut a = Verifier::new(shipped.clone());
    assert!(a.gossip().is_none());
    catch_up(&mut a, &log);
    a.update_head(&cryptarch_kt::HeadUpdate { head: log.head().expect("h").clone(), consistency: vec![] }).expect("a");
    let mut b = Verifier::new(shipped.clone());
    catch_up(&mut b, &evil);
    b.update_head(&cryptarch_kt::HeadUpdate { head: evil.head().expect("h").clone(), consistency: vec![] }).expect("b");

    // Over the wire: Bob's bundle reaches Alice, who decodes it with her own keys.
    let bytes = b.gossip().expect("g").to_bytes();
    let g = GossipHead::from_bytes(&bytes, &a.config().keys).expect("decode");
    assert_eq!(g.to_bytes(), bytes);
    assert_eq!(g.transitions().len(), 1);
    assert_eq!(a.check_gossip(&g, &[]), Err(Error::ConflictingTransition));
    // An honest peer's bundle checks fine, even for a client that has not rotated.
    let fresh = Verifier::new(shipped.clone());
    let ga = GossipHead::from_bytes(&a.gossip().expect("g").to_bytes(), &shipped.keys).expect("decode");
    assert_eq!(fresh.check_gossip(&ga, &[]), Ok(false));

    // Strict decoding: truncations, trailing bytes, too many transitions.
    for cut in 0..bytes.len() {
        assert_eq!(GossipHead::from_bytes(&bytes[..cut], &shipped.keys), Err(Error::Decode));
    }
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(GossipHead::from_bytes(&long, &shipped.keys), Err(Error::Decode));
    let mut no_t = GossipHead::from_parts(g.head().clone(), vec![]).expect("empty").to_bytes();
    *no_t.last_mut().expect("n") = (MAX_GOSSIP_TRANSITIONS + 1) as u8;
    assert_eq!(GossipHead::from_bytes(&no_t, &shipped.keys), Err(Error::Decode));
}
