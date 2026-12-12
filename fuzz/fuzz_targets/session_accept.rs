#![no_main]
//! `Session::accept` on arbitrary bytes. Must never panic, and a failed
//! accept must not consume any one-time prekey.

use libfuzzer_sys::fuzz_target;
use pqratchet::handshake::PreKeySecrets;
use pqratchet::{IdentityKeyPair, Session, StorageKey};

mod common;

fuzz_target!(|data: &[u8]| {
    let f = common::fixture();
    let key = StorageKey::from_bytes(common::KEY);
    let bob = IdentityKeyPair::from_secret_bytes(&f.bob_secret).expect("secret");
    let mut pk = PreKeySecrets::import_encrypted(&key, &f.prekeys).expect("import");
    let before = (pk.one_time_prekey_count(), pk.kem_one_time_prekey_count());
    if Session::accept(&bob, &mut pk, data, &mut common::rng()).is_err() {
        assert_eq!((pk.one_time_prekey_count(), pk.kem_one_time_prekey_count()), before);
    }
});
