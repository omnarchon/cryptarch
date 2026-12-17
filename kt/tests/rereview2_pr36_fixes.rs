//! Tests for the fixes from the second PR 36 re-review.

use chacha20::ChaCha20Rng;
use pqratchet_kt::{
    Error, ErrorKind, KeyTransition, LogConfig, LogKeys, LogPublicKey, LogSigningKey, MAX_LOG_KEYS, Verifier,
};
use rand_core::SeedableRng;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

/// F1: keys a pin dropped stay refused across any number of restarts when
/// the app saves `replaced()` with its transitions.
#[test]
fn fix_f1_replaced_keys_survive_resave_and_restart() {
    let mut r = rng(51);
    let k0 = LogSigningKey::generate(&mut r);
    let thief = LogSigningKey::generate(&mut r);
    let rescue = LogSigningKey::generate(&mut r);
    let stolen = k0.transition_to(&thief, 50, &mut r).expect("t");
    let thief_head = thief.sign_head(60, &[7; 32], &mut r).expect("head");
    let pins = [(50u64, rescue.public().clone())];

    let mut keys = LogKeys::new(k0.public().clone());
    keys.apply(&stolen).expect("taken");
    keys.pin(50, rescue.public().clone()).expect("pin");
    assert_eq!(keys.replaced().collect::<Vec<_>>(), [thief.public()]);

    // Save, restart, save again, restart again.
    let mut record: (Vec<KeyTransition>, Vec<LogPublicKey>) =
        (keys.transitions().cloned().collect(), keys.replaced().cloned().collect());
    for _ in 0..2 {
        let restored = LogKeys::restore(k0.public().clone(), &pins, &record.1, &record.0).expect("restore");
        assert_eq!(restored, keys);
        let err = Verifier::resume(LogConfig::with_keys(restored.clone()), thief_head.clone()).expect_err("refused");
        assert_eq!(err, Error::RetiredLogKey);
        record = (restored.transitions().cloned().collect(), restored.replaced().cloned().collect());
    }

    // First launch after the update: the thief transition is still stored
    // and nothing is in `replaced` yet. The result is the same.
    let first = LogKeys::restore(k0.public().clone(), &pins, &[], core::slice::from_ref(&stolen)).expect("first");
    assert_eq!(first, keys);
}

/// F2: a stored transition from a key nobody knows is a caller error with
/// its own variant, not the transient `UnknownLogKey`.
#[test]
fn fix_f2_restore_gap_is_a_caller_error() {
    let mut r = rng(52);
    let k0 = LogSigningKey::generate(&mut r);
    let p1 = LogSigningKey::generate(&mut r);
    let p2 = LogSigningKey::generate(&mut r);
    let k2 = LogSigningKey::generate(&mut r);
    let mut n = LogKeys::new(k0.public().clone());
    n.pin(50, p1.public().clone()).expect("pin");
    n.apply(&p1.transition_to(&k2, 70, &mut r).expect("t")).expect("apply");
    let stored: Vec<KeyTransition> = n.transitions().cloned().collect();

    // Release N+1 lowers the pin to P2 at 40 but forgets to retire P1.
    let pins = [(40u64, p2.public().clone())];
    let err = LogKeys::restore(k0.public().clone(), &pins, &[], &stored).expect_err("gap");
    assert_eq!(err, Error::StoredHistoryGap);
    assert_eq!(err.kind(), ErrorKind::Caller);
    assert!(!err.is_warning());
    // The documented recovery: restore from the pins only.
    let fresh = LogKeys::restore(k0.public().clone(), &pins, &[], &[]).expect("fresh");
    assert_eq!(fresh.current(), p2.public());
    // Retiring P1 restores the record, and P1's successor counts as replaced.
    let ok = LogKeys::restore(k0.public().clone(), &pins, &[p1.public().clone()], &stored).expect("ok");
    assert_eq!(ok.current(), p2.public());
    assert!(ok.replaced().any(|k| k == k2.public()));
}

/// N1: the list of replaced keys never forgets one; past the limit a pin
/// or restore fails and nothing changes.
#[test]
fn fix_n1_replaced_list_refuses_instead_of_evicting() {
    let mut r = rng(53);
    let k0 = LogSigningKey::generate(&mut r);
    let retired: Vec<LogPublicKey> =
        (0..MAX_LOG_KEYS).map(|_| LogSigningKey::generate(&mut r).public().clone()).collect();
    let mut keys = LogKeys::restore(k0.public().clone(), &[], &retired, &[]).expect("full list");
    assert_eq!(keys.replaced().count(), MAX_LOG_KEYS);

    let mut too_many = retired.clone();
    too_many.push(LogSigningKey::generate(&mut r).public().clone());
    assert_eq!(LogKeys::restore(k0.public().clone(), &[], &too_many, &[]), Err(Error::BadTransition));

    // A pin that would drop one more key is refused, unchanged.
    let k1 = LogSigningKey::generate(&mut r);
    keys.apply(&k0.transition_to(&k1, 50, &mut r).expect("t")).expect("apply");
    let before = keys.clone();
    assert_eq!(keys.pin(50, LogSigningKey::generate(&mut r).public().clone()), Err(Error::BadTransition));
    assert_eq!(keys, before);
    // A pin that drops nothing still works.
    keys.pin(60, LogSigningKey::generate(&mut r).public().clone()).expect("drops nothing");
}

/// N3: the pair `evidence_for` returns checks on its own, without a key
/// history, in both directions; anything else does not.
#[test]
fn fix_n3_evidence_checks_standalone() {
    let mut r = rng(54);
    let k0 = LogSigningKey::generate(&mut r);
    let k1 = LogSigningKey::generate(&mut r);
    let t = k0.transition_to(&k1, 50, &mut r).expect("t");
    let mut keys = LogKeys::new(k0.public().clone());
    keys.apply(&t).expect("apply");

    let late_old = k0.sign_head(50, &[1; 32], &mut r).expect("h");
    let early_new = k1.sign_head(49, &[2; 32], &mut r).expect("h");
    for h in [&late_old, &early_new] {
        assert_eq!(h.verify(&keys), Err(Error::RetiredKeyStillSigning));
        let ev = keys.evidence_for(h).expect("evidence");
        assert!(ev.proves_out_of_range(k0.public(), h));
    }

    // In-range heads, the wrong retiring key, a forged signature or a
    // tampered transition prove nothing.
    let ok_old = k0.sign_head(49, &[3; 32], &mut r).expect("h");
    let ok_new = k1.sign_head(50, &[4; 32], &mut r).expect("h");
    assert!(!t.proves_out_of_range(k0.public(), &ok_old));
    assert!(!t.proves_out_of_range(k0.public(), &ok_new));
    assert!(!t.proves_out_of_range(k1.public(), &late_old));
    let mut forged = late_old.clone();
    forged.root = [9; 32];
    assert!(!t.proves_out_of_range(k0.public(), &forged));
    // Moving the start to 60 would make a k1 head at 55 "early", but the
    // transition's signatures no longer verify.
    let mid_new = k1.sign_head(55, &[5; 32], &mut r).expect("h");
    let mut tampered = t.clone();
    tampered.start_size = 60;
    assert!(!tampered.proves_out_of_range(k0.public(), &mid_new));
}
