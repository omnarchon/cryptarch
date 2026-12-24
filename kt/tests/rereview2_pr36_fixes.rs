//! Tests for the fixes from the second PR 36 re-review.

use chacha20::ChaCha20Rng;
use cryptarch_kt::{
    Error, ErrorKind, KeyTransition, LogConfig, LogKeys, LogPublicKey, LogSigningKey, MAX_REPLACED_KEYS, Verifier,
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

/// N1 (revised in the third re-review, G1): the replaced-key list never
/// makes a pin or restore fail. Past `MAX_REPLACED_KEYS` the oldest key is
/// forgotten, and it fails safe: its heads are `UnknownLogKey`.
#[test]
fn fix_n1_replaced_list_never_blocks_a_pin() {
    let mut r = rng(53);
    let k0 = LogSigningKey::generate(&mut r);
    let retired: Vec<LogSigningKey> = (0..=MAX_REPLACED_KEYS).map(|_| LogSigningKey::generate(&mut r)).collect();
    let pubs: Vec<LogPublicKey> = retired.iter().map(|k| k.public().clone()).collect();
    let mut keys = LogKeys::restore(k0.public().clone(), &[], &pubs, &[]).expect("over the cap still restores");
    assert_eq!(keys.replaced().count(), MAX_REPLACED_KEYS);
    // The oldest was forgotten, the newest kept.
    let oldest = retired[0].sign_head(10, &[1; 32], &mut r).expect("h");
    let newest = retired[MAX_REPLACED_KEYS].sign_head(10, &[1; 32], &mut r).expect("h");
    assert_eq!(keys.verify_head(&oldest), Err(Error::UnknownLogKey));
    assert_eq!(keys.verify_head(&newest), Err(Error::RetiredLogKey));

    // A pin that drops one more key still works and keeps the list at the cap.
    let k1 = LogSigningKey::generate(&mut r);
    keys.apply(&k0.transition_to(&k1, 50, &mut r).expect("t")).expect("apply");
    keys.pin(50, LogSigningKey::generate(&mut r).public().clone()).expect("pin");
    assert_eq!(keys.replaced().count(), MAX_REPLACED_KEYS);
    let k1_head = k1.sign_head(60, &[2; 32], &mut r).expect("h");
    assert_eq!(keys.verify_head(&k1_head), Err(Error::RetiredLogKey));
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

/// Third re-review N2: `proves_out_of_range` checks that `from` is the key
/// the transition names. A key that signed a body naming another key's id,
/// and a head under that id, proves nothing when passed as `from`.
#[test]
fn fix_proves_out_of_range_checks_from_id() {
    let mut r = rng(55);
    let k0 = LogSigningKey::generate(&mut r);
    let k1 = LogSigningKey::generate(&mut r);
    let other = LogSigningKey::generate(&mut r);
    let other_pair = cryptarch::IdentityKeyPair::from_secret_bytes(&other.to_secret_bytes()[8..]).expect("pair");
    // `other` and k1 sign a transition that names k0 as the retiring key.
    let mut t = k0.transition_to(&k1, 50, &mut r).expect("t");
    let body = KeyTransition::tbs(k0.public().id(), 50, k1.public());
    t.old_signature = other_pair.sign_tree_head(&body, &mut r).expect("sig");
    // ...and a head of size 60 under k0's id.
    let head0 = k0.sign_head(60, &[6; 32], &mut r).expect("h");
    let mut head = head0.clone();
    head.signature =
        other_pair.sign_tree_head(&cryptarch_kt::TreeHead::tbs(60, &head0.root, &head0.key_id), &mut r).expect("sig");
    // Every signature verifies under `other`, but `other` is not k0.
    assert!(!t.proves_out_of_range(other.public(), &head));
}

/// Third re-review G1: a thief who filled the history before the first
/// rescue pin cannot make a second rescue pin, or the restore that applies
/// it, fail.
#[test]
fn fix_second_rescue_pin_after_full_history() {
    fn chain(keys: &mut LogKeys, from: &LogSigningKey, start: u64, n: usize, r: &mut ChaCha20Rng) {
        let mut cur = LogSigningKey::generate(r);
        keys.apply(&from.transition_to(&cur, start, r).expect("t")).expect("apply");
        for i in 1..n {
            let next = LogSigningKey::generate(r);
            keys.apply(&cur.transition_to(&next, start + i as u64, r).expect("t")).expect("apply");
            cur = next;
        }
    }
    let mut r = rng(56);
    let k0 = LogSigningKey::generate(&mut r);
    let mut keys = LogKeys::new(k0.public().clone());
    chain(&mut keys, &k0, 10, cryptarch_kt::MAX_LOG_KEYS - 1, &mut r);
    let rescue1 = LogSigningKey::generate(&mut r);
    keys.pin(10, rescue1.public().clone()).expect("first rescue pin");
    chain(&mut keys, &rescue1, 500, 2, &mut r);
    let stored: Vec<KeyTransition> = keys.transitions().cloned().collect();
    let retired: Vec<LogPublicKey> = keys.replaced().cloned().collect();

    let rescue2 = LogSigningKey::generate(&mut r);
    keys.pin(500, rescue2.public().clone()).expect("second rescue pin");
    assert_eq!(keys.current(), rescue2.public());
    assert_eq!(keys.replaced().count(), cryptarch_kt::MAX_LOG_KEYS + 1);

    let pins = [(10u64, rescue1.public().clone()), (500u64, rescue2.public().clone())];
    let restored = LogKeys::restore(k0.public().clone(), &pins, &retired, &stored).expect("restore");
    assert_eq!(restored, keys);
}
