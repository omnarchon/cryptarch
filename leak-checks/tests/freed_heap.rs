//! No secret may outlive its deletion in freed heap memory (review F2).

mod common;
use common::*;
use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::{IdentityKeyPair, Session, StorageKey};
use std::sync::atomic::Ordering;

#[global_allocator]
static A: Graveyard = Graveyard;

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

const KEY: [u8; 32] = [7; 32];

fn session_pair(pq: bool) -> (Session, Session) {
    let mut r = rng();
    let alice_id = IdentityKeyPair::generate(&mut r);
    let bob_id = IdentityKeyPair::generate(&mut r);
    let (mut server, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut r);
    let bundle = server.next_bundle();
    let (mut alice, first) = if pq {
        Session::initiate_pq(&alice_id, &bundle, b"0", &mut r)
    } else {
        Session::initiate(&alice_id, &bundle, b"0", &mut r)
    }
    .unwrap();
    let (mut bob, _) = Session::accept(&bob_id, &mut prekeys, &first, &mut r).unwrap();
    let reply = bob.encrypt(b"r").unwrap();
    alice.decrypt(&reply, &mut r).unwrap();
    (alice, bob)
}

fn secrets(s: &Session) -> DrSecrets {
    let blob = s.export_encrypted(&StorageKey::from_bytes(KEY), &mut rng()).unwrap();
    parse_session(&open_blob(&KEY, &blob)).0
}

fn skipped_keys_never_left_in_freed_heap(pq: bool) {
    let mut r = rng();
    let (mut alice, mut bob) = session_pair(pq);
    let msgs: Vec<Vec<u8>> = (0..300).map(|i| alice.encrypt(format!("m{i}").as_bytes()).unwrap()).collect();

    CAPTURE.store(true, Ordering::SeqCst);
    bob.decrypt(&msgs[299], &mut r).unwrap(); // 299 skipped keys stored
    CAPTURE.store(false, Ordering::SeqCst);
    let before = secrets(&bob);
    assert_eq!(before.skipped.len(), 299);
    let mk5 = before.skipped.iter().find(|(n, _)| *n == 5).unwrap().1;

    CAPTURE.store(true, Ordering::SeqCst);
    assert_eq!(bob.decrypt(&msgs[5], &mut r).unwrap(), b"m5"); // key #5 deleted
    CAPTURE.store(false, Ordering::SeqCst);
    let after = secrets(&bob);
    assert!(after.skipped.iter().all(|(_, k)| *k != mk5));

    assert!(graveyard_blocks() > 0, "the check must actually capture frees");
    assert!(!graveyard_contains(&mk5), "deleted message key found in freed heap");
    for (n, k) in &after.skipped {
        assert!(!graveyard_contains(k), "stale copy of skipped key {n} in freed heap");
    }
    assert!(!graveyard_contains(&after.rk), "root key in freed heap");
}

#[test]
fn classic_skipped_keys_never_left_in_freed_heap() {
    skipped_keys_never_left_in_freed_heap(false);
}

#[test]
fn pq_skipped_keys_never_left_in_freed_heap() {
    skipped_keys_never_left_in_freed_heap(true);
}

/// The PQ export used to grow its buffer past `ec.len() + 8192`, freeing a
/// copy of the whole Double Ratchet state.
#[test]
fn pq_export_leaves_nothing_in_freed_heap() {
    let mut r = rng();
    let (mut alice, mut bob) = session_pair(true);
    let msgs: Vec<Vec<u8>> = (0..901).map(|_| alice.encrypt(b"x").unwrap()).collect();
    bob.decrypt(&msgs[900], &mut r).unwrap();

    CAPTURE.store(true, Ordering::SeqCst);
    let blob = bob.export_encrypted(&StorageKey::from_bytes(KEY), &mut r).unwrap();
    CAPTURE.store(false, Ordering::SeqCst);
    let s = parse_session(&open_blob(&KEY, &blob)).0;
    assert!(!graveyard_contains(&s.rk), "root key in freed heap after export");
    assert!(!graveyard_contains(&s.dhs), "ratchet private key in freed heap after export");
    for (n, k) in &s.skipped {
        assert!(!graveyard_contains(k), "skipped key {n} in freed heap after export");
    }
}
