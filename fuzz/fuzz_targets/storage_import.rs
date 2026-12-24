#![no_main]
//! Importing arbitrary storage blobs (with the right key) must never panic.
//! Also exercises the state parsers directly by sealing the fuzz input as a
//! valid blob first, so the strict parsers behind the AEAD get coverage.

use cryptarch::handshake::PreKeySecrets;
use cryptarch::{IdentityKeyPair, Session, StorageKey};
use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    let key = StorageKey::from_bytes(common::KEY);
    let _ = Session::import_encrypted(&key, data, &mut common::rng());
    let _ = PreKeySecrets::import_encrypted(&key, data);
    let _ = IdentityKeyPair::import_encrypted(&key, data);
    let _ = cryptarch::storage::fuzz_seal_and_import(&key, data);
});
