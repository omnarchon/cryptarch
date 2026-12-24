#![no_main]
//! Every wire parser on arbitrary bytes: must never panic, and anything
//! that parses must re-encode to exactly the same bytes.

use cryptarch::wire;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = wire::kind(data);
    // Anything that parses has a valid version byte.
    let v = || wire::version(data).expect("version");
    if let Ok(m) = wire::decode_message(data) {
        assert_eq!(wire::encode_message_version(&m, v()).expect("re-encode"), data);
    }
    if let Ok(p) = wire::decode_prekey_message(data) {
        assert_eq!(wire::encode_prekey_message_version(&p, v()).expect("re-encode"), data);
    }
    if let Ok(b) = wire::decode_bundle(data) {
        assert_eq!(wire::encode_bundle(&b), data);
    }
    if let Ok(u) = wire::decode_identity_upgrade(data) {
        assert_eq!(wire::encode_identity_upgrade(&u).expect("re-encode"), data);
    }
    if let Ok(m) = wire::decode_pq_message(data) {
        assert_eq!(wire::encode_pq_message_version(&m, v()).expect("re-encode"), data);
    }
    if let Ok(p) = wire::decode_pq_prekey_message(data) {
        assert_eq!(wire::encode_pq_prekey_message_version(&p, v()).expect("re-encode"), data);
    }
    if let Ok(k) = cryptarch::sealed::RecipientKey::from_bytes(data) {
        assert_eq!(k.to_bytes(), data);
    }
    let _ = cryptarch::sealed::key_id(data);
    let _ = wire::decode_incoming(data);
});
