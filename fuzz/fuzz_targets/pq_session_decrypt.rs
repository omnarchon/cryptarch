#![no_main]
//! `Session::decrypt` of a post-quantum session (mid ML-KEM exchange) on
//! arbitrary bytes. Must never panic; a failed decrypt must leave the
//! session unchanged (the genuine message still works).

use libfuzzer_sys::fuzz_target;
use pqratchet::{Session, StorageKey};

mod common;

fuzz_target!(|data: &[u8]| {
    let f = common::fixture();
    let key = StorageKey::from_bytes(common::KEY);
    let mut bob = Session::import_encrypted(&key, &f.pq_bob_session, &mut common::rng()).expect("import");
    let mut r = common::rng();
    if bob.decrypt(data, &mut r).is_err() {
        assert_eq!(bob.decrypt(&f.pq_message, &mut r).expect("genuine"), b"m1");
    }
});
