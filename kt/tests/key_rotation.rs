//! Log signing keys and their rotation (SPEC §27.12, issue #24).

use chacha20::ChaCha20Rng;
use cryptarch::{IdentityKey, IdentityKeyPair};
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{
    Auditor, Error, ErrorKind, HeadUpdate, KeyTransition, LogConfig, LogKeys, LogSigningKey, MAX_LOG_KEYS, Monitor,
    TreeHead, Verifier, compare_heads,
};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;

struct World {
    log: ReferenceLog,
    alice: IdentityKey,
    /// The configuration clients shipped with: the log's first key only.
    shipped: LogConfig,
}

/// A log with Alice's key in two entries, then a rotation to a new key,
/// then two more entries signed by the new key.
fn rotated() -> (World, KeyTransition) {
    let mut rng = ChaCha20Rng::from_seed([24; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let shipped = LogConfig::new(log.public_key().clone());
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    log.publish(b"alice", &alice, &mut rng).expect("publish");
    log.seal(T0, &mut rng).expect("seal");
    log.seal(T0 + 1, &mut rng).expect("seal");
    let t = log.rotate_key(LogSigningKey::generate(&mut rng), &mut rng).expect("rotate");
    log.seal(T0 + 2, &mut rng).expect("seal");
    log.seal(T0 + 3, &mut rng).expect("seal");
    (World { log, alice, shipped }, t)
}

/// Follow the log's transitions from the verifier's newest key.
fn catch_up(v: &mut Verifier, log: &ReferenceLog) {
    for t in log.transitions(v.config().keys.current().id()).expect("known key") {
        v.add_transition(&t).expect("transition");
    }
}

#[test]
fn clients_follow_a_rotation() {
    let (w, t) = rotated();
    assert_eq!(t.start_size, 3);
    let head = w.log.head().expect("head");
    assert_eq!(&head.key_id, w.log.public_key().id());
    assert_ne!(w.log.head_at(2).expect("h2").key_id, head.key_id);

    // Bob saw the log before the rotation.
    let mut bob = Verifier::new(w.shipped.clone());
    let r = w.log.search(b"alice", 0).expect("search");
    let early = HeadUpdate { head: w.log.head_at(2).expect("h2").clone(), consistency: vec![] };
    bob.update_head(&early).expect("old head");

    // The new head names a key Bob does not know: a transient error.
    let r2 = w.log.search(b"alice", bob.known_size()).expect("search");
    assert_eq!(bob.search(b"alice", &r2, T0 + 3), Err(Error::UnknownLogKey));
    assert_eq!(Error::UnknownLogKey.kind(), ErrorKind::Transient);
    assert_eq!(bob.known_size(), 2);

    // He fetches the transition, and the same answer verifies, with a
    // consistency proof across the rotation.
    catch_up(&mut bob, &w.log);
    let found = bob.search(b"alice", &r2, T0 + 3).expect("verify").expect("present");
    assert_eq!(found.identity, w.alice);
    assert_eq!(bob.known_size(), 4);
    // Fetching again finds nothing new.
    assert!(w.log.transitions(bob.config().keys.current().id()).expect("t").is_empty());

    // A new client applies the transition up front and verifies from scratch.
    let mut carol = Verifier::new(w.shipped.clone());
    catch_up(&mut carol, &w.log);
    assert!(carol.search(b"alice", &r, T0 + 3).is_ok());

    // Heads signed by different keys compare fine.
    let keys = &bob.config().keys;
    let (h1, h4) = (w.log.head_at(1).expect("h1"), w.log.head_at(4).expect("h4"));
    assert_eq!(compare_heads(keys, h1, h4, &w.log.consistency(1, 4)), Ok(()));
    assert_eq!(compare_heads(&w.shipped.keys, h1, h4, &w.log.consistency(1, 4)), Err(Error::UnknownLogKey));
}

#[test]
fn owners_monitor_across_a_rotation() {
    let (w, _) = rotated();
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(w.alice.clone());
    let mut v = Verifier::new(w.shipped.clone());
    let r = w.log.monitor(&m.request(), 0, 100).expect("monitor");
    assert_eq!(m.verify(&mut v, &r, T0 + 3), Err(Error::UnknownLogKey));
    assert_eq!(m.checked_through(), None, "nothing changes on error");
    catch_up(&mut v, &w.log);
    let p = m.verify(&mut v, &r, T0 + 3).expect("monitor");
    assert!(p.caught_up);
    assert_eq!(m.checked_through(), Some(3));
}

/// Issue #38: the auditor learns the rotation from the log itself, since
/// the transition is recorded in the entry that starts it.
#[test]
fn auditors_replay_history_signed_by_several_keys() {
    let (w, t) = rotated();
    let mut a = Auditor::new(w.shipped.clone());
    a.update(&w.log.audit(0, 2).expect("audit"), T0 + 3).expect("old key part");
    let rest = w.log.audit(2, 100).expect("audit");
    assert_eq!(rest.transitions, vec![t.clone()]);
    assert_eq!(rest.entries[0].transition, Some(t.log_hash()));
    a.update(&rest, T0 + 3).expect("new key part");
    assert_eq!(a.vouch(w.log.head_at(1).expect("h1")), Ok(true));
    assert_eq!(a.vouch(w.log.head().expect("h")), Ok(true));
    assert_eq!(a.keys(), w.log.keys());
    // Supplying the transition by hand first is fine too.
    let mut b = Auditor::new(w.shipped.clone());
    b.add_transition(&t).expect("transition");
    b.update(&w.log.audit(0, 100).expect("audit"), T0 + 3).expect("all");
    assert_eq!(b.keys(), w.log.keys());
}

/// Issue #38: a transition that is not recorded in the log, or recorded
/// in the wrong place, is refused by auditors.
#[test]
fn auditors_refuse_unlogged_transitions() {
    let (w, t) = rotated();
    let good = w.log.audit(0, 100).expect("audit");
    let fresh = || Auditor::new(w.shipped.clone());

    // The entry records a transition, but none is supplied.
    let mut r = good.clone();
    r.transitions.clear();
    assert_eq!(fresh().update(&r, T0 + 3), Err(Error::UnloggedTransition));
    // A transition is supplied but no entry records it.
    let mut r = good.clone();
    r.entries[2].transition = None;
    assert!(fresh().update(&r, T0 + 3).is_err());
    // It is recorded one entry off.
    let mut r = good.clone();
    r.entries[2].transition = None;
    r.entries[1].transition = Some(t.log_hash());
    assert!(fresh().update(&r, T0 + 3).is_err());
    // The entry records some other hash.
    let mut r = good.clone();
    r.entries[2].transition = Some([7; 32]);
    assert_eq!(fresh().update(&r, T0 + 3), Err(Error::UnloggedTransition));
    // A transition the auditor already knows must still be recorded.
    let mut a = fresh();
    a.add_transition(&t).expect("transition");
    let mut r = good.clone();
    r.transitions.clear();
    r.entries[2].transition = None;
    assert!(a.update(&r, T0 + 3).is_err());
    // None of that moved an auditor.
    assert_eq!(a.size(), 0);
    // The honest answer passes, and survives encoding.
    let bytes = good.to_bytes();
    let decoded = cryptarch_kt::AuditResponse::from_bytes(&bytes, w.log.keys()).expect("decode");
    assert_eq!(decoded, good);
    fresh().update(&decoded, T0 + 3).expect("honest");
}

/// Issue #38: a client checks that a transition it applied is recorded in
/// the log it follows.
#[test]
fn clients_check_that_a_transition_is_logged() {
    let (w, t) = rotated();
    let mut bob = Verifier::new(w.shipped.clone());
    catch_up(&mut bob, &w.log);
    // Bob has no head yet: the log cannot prove it at his size, and a
    // proof for another size does not help.
    assert_eq!(w.log.transition_entry(&t, bob.known_size()), Err(Error::Unproven));
    let early = w.log.transition_entry(&t, w.log.size()).expect("logged");
    assert_eq!(early.index, t.start_size - 1);
    assert_eq!(bob.check_transition_logged(&t, &early), Err(Error::Unproven));
    bob.search(b"alice", &w.log.search(b"alice", 0).expect("s"), T0 + 3).expect("ok");
    let proven = w.log.transition_entry(&t, bob.known_size()).expect("logged");
    assert_eq!(bob.check_transition_logged(&t, &proven), Ok(()));
    // Another entry, a changed record or a bad proof is refused.
    let mut other = proven.clone();
    other.index -= 1;
    assert!(bob.check_transition_logged(&t, &other).is_err());
    let mut other = proven.clone();
    other.entry.transition = None;
    assert!(bob.check_transition_logged(&t, &other).is_err());
    let mut other = proven.clone();
    other.inclusion[0][0] ^= 1;
    assert_eq!(bob.check_transition_logged(&t, &other), Err(Error::BadInclusion));
    // A transition the log never recorded.
    let mut rng = ChaCha20Rng::from_seed([99; 32]);
    let mut side = w.log.fork();
    let unlogged = side.rotate_key(LogSigningKey::generate(&mut rng), &mut rng).expect("rotate");
    assert!(w.log.transition_entry(&unlogged, w.log.size()).is_err());
}

#[test]
fn transitions_persist_and_resume() {
    let (w, t) = rotated();
    // Encoding round trip; every truncation and other versions fail.
    let bytes = t.to_bytes();
    assert_eq!(KeyTransition::from_bytes(&bytes), Ok(t.clone()));
    for cut in 0..bytes.len() {
        assert_eq!(KeyTransition::from_bytes(&bytes[..cut]), Err(Error::Decode));
    }
    let mut v1 = bytes.clone();
    v1[0] = 1;
    assert_eq!(KeyTransition::from_bytes(&v1), Err(Error::Decode));

    // A client stores its head and its transitions, and restarts.
    let mut bob = Verifier::new(w.shipped.clone());
    catch_up(&mut bob, &w.log);
    bob.search(b"alice", &w.log.search(b"alice", 0).expect("s"), T0 + 3).expect("ok");
    let saved_head = bob.head().expect("head").to_bytes();
    let saved: Vec<Vec<u8>> = bob.config().keys.transitions().map(KeyTransition::to_bytes).collect();
    assert_eq!(saved.len(), 1);

    let mut keys = w.shipped.keys.clone();
    let head = TreeHead::from_bytes(&saved_head, &keys).expect("decode");
    // Without the transitions the head does not verify.
    assert_eq!(Verifier::resume(LogConfig::with_keys(keys.clone()), head.clone()).err(), Some(Error::UnknownLogKey));
    for b in &saved {
        keys.apply(&KeyTransition::from_bytes(b).expect("decode")).expect("apply");
    }
    // Applying the same transition twice does nothing.
    keys.apply(&t).expect("idempotent");
    assert_eq!(&keys, w.log.keys());
    let resumed = Verifier::resume(LogConfig::with_keys(keys), head).expect("resume");
    assert_eq!(resumed.known_size(), 4);
}

#[test]
fn a_retired_key_cannot_keep_signing() {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let shipped = LogConfig::new(log.public_key().clone());
    log.seal(T0, &mut rng).expect("seal");
    // Someone holding the old key keeps a copy of the log going.
    let mut stale = log.fork();
    let t = log.rotate_key(LogSigningKey::generate(&mut rng), &mut rng).expect("rotate");
    log.seal(T0 + 1, &mut rng).expect("seal");
    let rogue = stale.seal(T0 + 1, &mut rng).expect("seal");

    // A client that knows about the rotation refuses the old key's head
    // at size 2.
    let mut bob = Verifier::new(shipped.clone());
    bob.add_transition(&t).expect("transition");
    let upd = HeadUpdate { head: rogue.clone(), consistency: vec![] };
    // The rogue head and the transition are both signed by the old key:
    // evidence anyone can check.
    assert_eq!(bob.update_head(&upd), Err(Error::RetiredKeyStillSigning));
    assert_eq!(Error::RetiredKeyStillSigning.kind(), ErrorKind::Evidence);
    assert_eq!(bob.config().keys.evidence_for(&rogue), Some(&t));

    // A client that already took the rogue head refuses the transition:
    // together they show the old key signed past its retirement.
    let mut carol = Verifier::new(shipped.clone());
    carol.update_head(&upd).expect("not known to be retired yet");
    assert_eq!(carol.add_transition(&t), Err(Error::RetiredKeyStillSigning));
    assert_eq!(carol.config().keys, shipped.keys, "unchanged on error");

    // The new key may not sign heads before its start either.
    let old = LogSigningKey::generate(&mut rng);
    let new_key = LogSigningKey::generate(&mut rng);
    let mut keys = LogKeys::new(old.public().clone());
    keys.apply(&old.transition_to(&new_key, 5, &mut rng).expect("t")).expect("apply");
    let early = new_key.sign_head(4, &[0; 32], &mut rng).expect("sign");
    assert_eq!(early.verify(&keys), Err(Error::RetiredKeyStillSigning));
    let ok = new_key.sign_head(5, &[0; 32], &mut rng).expect("sign");
    assert_eq!(ok.verify(&keys), Ok(()));
    let old_late = old.sign_head(5, &[0; 32], &mut rng).expect("sign");
    assert_eq!(old_late.verify(&keys), Err(Error::RetiredKeyStillSigning));
    // A head with a bad signature under a known, out-of-range key proves
    // nothing.
    let mut forged = old_late.clone();
    forged.root = [1; 32];
    assert_eq!(forged.verify(&keys), Err(Error::RetiredLogKey));
    assert_eq!(keys.evidence_for(&forged), None);
    let old_early = old.sign_head(4, &[0; 32], &mut rng).expect("sign");
    assert_eq!(old_early.verify(&keys), Ok(()));
}

#[test]
fn two_transitions_from_one_key_are_evidence() {
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let shipped = LogConfig::new(log.public_key().clone());
    log.seal(T0, &mut rng).expect("seal");
    // The old key is stolen; the thief hands over to their own key.
    let mut thief = log.fork();
    let honest = log.rotate_key(LogSigningKey::generate(&mut rng), &mut rng).expect("rotate");
    let stolen = thief.rotate_key(LogSigningKey::generate(&mut rng), &mut rng).expect("rotate");

    let mut keys = shipped.keys.clone();
    keys.apply(&honest).expect("apply");
    assert_eq!(keys.apply(&stolen), Err(Error::ConflictingTransition));
    assert_eq!(Error::ConflictingTransition.kind(), ErrorKind::Evidence);
    // In the other order too.
    let mut keys = shipped.keys.clone();
    keys.apply(&stolen).expect("apply");
    assert_eq!(keys.apply(&honest), Err(Error::ConflictingTransition));
}

#[test]
fn malformed_transitions_are_refused() {
    let mut rng = ChaCha20Rng::from_seed([11; 32]);
    let k1 = LogSigningKey::generate(&mut rng);
    let k2 = LogSigningKey::generate(&mut rng);
    let k3 = LogSigningKey::generate(&mut rng);
    let base = LogKeys::new(k1.public().clone());
    let good = k1.transition_to(&k2, 10, &mut rng).expect("t");

    // Not signed by both keys.
    let mut t = good.clone();
    t.new_signature = t.old_signature.clone();
    assert_eq!(base.clone().apply(&t), Err(Error::BadSignature));
    let mut t = good.clone();
    t.old_signature = t.new_signature.clone();
    assert_eq!(base.clone().apply(&t), Err(Error::BadSignature));
    // Signed fields changed.
    let mut t = good.clone();
    t.start_size = 11;
    assert_eq!(base.clone().apply(&t), Err(Error::BadSignature));
    let mut t = good.clone();
    t.to = k3.public().clone();
    assert_eq!(base.clone().apply(&t), Err(Error::BadSignature));
    // From a key the client does not know.
    let t = k2.transition_to(&k3, 20, &mut rng).expect("t");
    assert_eq!(base.clone().apply(&t), Err(Error::UnknownLogKey));
    // To itself, or at size 0.
    assert_eq!(k1.transition_to(&k1, 10, &mut rng).err(), Some(Error::BadTransition));
    assert_eq!(k1.transition_to(&k2, 0, &mut rng).err(), Some(Error::BadTransition));
    // The start must move forward, and keys cannot come back.
    let mut keys = base.clone();
    keys.apply(&good).expect("apply");
    let back = k2.transition_to(&k3, 10, &mut rng).expect("t");
    assert_eq!(keys.clone().apply(&back), Err(Error::BadTransition));
    let cycle = k2.transition_to(&k1, 20, &mut rng).expect("t");
    assert_eq!(keys.clone().apply(&cycle), Err(Error::BadTransition));
    // A transition from a key that an app update already replaced.
    let mut pinned = base.clone();
    pinned.pin(10, k3.public().clone()).expect("pin");
    assert_eq!(pinned.apply(&good), Err(Error::BadTransition));
}

#[test]
fn app_updates_can_pin_a_replacement_key() {
    // The log lost its key and cannot sign a transition; the next app
    // release ships the new key with the size it starts at.
    let mut rng = ChaCha20Rng::from_seed([13; 32]);
    let k1 = LogSigningKey::generate(&mut rng);
    let k2 = LogSigningKey::generate(&mut rng);
    let mut keys = LogKeys::new(k1.public().clone());
    keys.pin(100, k2.public().clone()).expect("pin");
    assert_eq!(keys.key_for(99), k1.public());
    assert_eq!(keys.key_for(100), k2.public());
    assert_eq!(keys.current(), k2.public());
    assert_eq!(keys.transitions().count(), 0);
    assert_eq!(k2.sign_head(100, &[1; 32], &mut rng).expect("s").verify(&keys), Ok(()));
    assert_eq!(keys.pin(100, LogSigningKey::generate(&mut rng).public().clone()), Err(Error::BadTransition));
    assert_eq!(keys.pin(200, k1.public().clone()), Err(Error::BadTransition));
    // The history is bounded.
    for i in 0..(MAX_LOG_KEYS - 2) as u64 {
        keys.pin(200 + i, LogSigningKey::generate(&mut rng).public().clone()).expect("pin");
    }
    assert_eq!(keys.pin(1_000, LogSigningKey::generate(&mut rng).public().clone()), Err(Error::BadTransition));
}

#[test]
fn a_log_key_is_not_a_user_identity() {
    let mut rng = ChaCha20Rng::from_seed([15; 32]);
    let key = LogSigningKey::generate(&mut rng);
    let secret = key.to_secret_bytes();
    assert_eq!(secret.len(), 72);
    // Its stored secret does not load as an identity, nor the reverse.
    assert!(IdentityKeyPair::from_secret_bytes(&secret).is_err());
    let user = IdentityKeyPair::generate(&mut rng);
    assert_eq!(LogSigningKey::from_secret_bytes(&user.to_secret_bytes()).err(), Some(Error::Decode));
    let back = LogSigningKey::from_secret_bytes(&secret).expect("round trip");
    assert_eq!(back.public(), key.public());
    // Debug output shows only the key id.
    let shown = format!("{key:?}");
    assert!(shown.starts_with("LogSigningKey { public: LogPublicKey { id: "), "{shown}");
    // A signed head checks under its key and names it.
    let head = key.sign_head(1, &[2; 32], &mut rng).expect("sign");
    assert_eq!(&head.key_id, key.public().id());
    assert_eq!(head.verify(&LogKeys::new(key.public().clone())), Ok(()));
}

/// Review of PR #41, L1: a client whose head is behind the log asks for
/// the proof at its own size and gets `Ok`; a proof at the log's newer
/// size is `BadInclusion`.
#[test]
fn a_lagging_client_checks_a_logged_transition() {
    let (w, t) = rotated();
    let mut bob = Verifier::new(w.shipped.clone());
    catch_up(&mut bob, &w.log);
    bob.update_head(&HeadUpdate { head: w.log.head_at(3).expect("h3").clone(), consistency: vec![] }).expect("head 3");
    assert!(w.log.size() > bob.known_size());
    let mine = w.log.transition_entry(&t, bob.known_size()).expect("logged");
    assert_eq!(bob.check_transition_logged(&t, &mine), Ok(()));
    let newer = w.log.transition_entry(&t, w.log.size()).expect("logged");
    assert_eq!(bob.check_transition_logged(&t, &newer), Err(Error::BadInclusion));
    assert_eq!(w.log.transition_entry(&t, w.log.size() + 1), Err(Error::Unproven));
}
