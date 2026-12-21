#![no_main]
//! The language-binding facade (`pqratchet-embed`, which the C, Kotlin,
//! Swift and JavaScript bindings wrap) on arbitrary bytes: every function
//! that takes wire bytes or a saved blob. Must never panic, and a refused
//! message must leave a live session unchanged (the genuine one still works).

use libfuzzer_sys::fuzz_target;
use pqratchet_embed as pq;
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

struct Fixture {
    key: pq::SecretBytes,
    alice: Arc<pq::Identity>,
    bob: Arc<pq::Identity>,
    prekeys: Arc<pq::PreKeyStore>,
    alice_session: Arc<pq::Session>,
    bob_session: Arc<pq::Session>,
}

fn secret(b: &[u8]) -> pq::SecretBytes {
    Zeroizing::new(b.to_vec())
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let alice = pq::Identity::generate();
        let bob = pq::Identity::generate();
        let prekeys = pq::PreKeyStore::new(&bob, 2).expect("prekeys");
        let bundle = prekeys.upload(&bob).expect("upload").bundles[0].clone();
        let started =
            pq::initiate_session(&alice, bundle, secret(b"hi"), pq::SessionOptions::default()).expect("initiate");
        let accepted =
            pq::accept_session(&bob, &prekeys, started.message.clone(), pq::SessionOptions::default()).expect("accept");
        Fixture {
            key: pq::generate_storage_key(),
            alice,
            bob,
            prekeys,
            alice_session: started.session,
            bob_session: accepted.session,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let d = data.to_vec();
    let _ = pq::message_kind(d.clone());
    let _ = pq::handshake_id(d.clone());
    let (left, right) = data.split_at(data.len() / 2);
    let _ = pq::safety_number(left.to_vec(), right.to_vec());
    let _ = pq::Identity::import_encrypted(f.key.clone(), d.clone());
    let _ = pq::PreKeyStore::import_encrypted(f.key.clone(), d.clone(), None);
    let _ = pq::Session::import_encrypted(f.key.clone(), d.clone(), None);
    let _ = pq::initiate_session(&f.alice, d.clone(), secret(b"x"), pq::SessionOptions::default());
    let _ = pq::accept_session(&f.bob, &f.prekeys, d.clone(), pq::SessionOptions::default());
    let genuine = f.alice_session.encrypt(secret(b"m")).expect("encrypt");
    if f.bob_session.decrypt(d).is_err() {
        assert!(f.bob_session.decrypt(genuine).expect("the genuine message still works").is_some());
    }
});
