#![no_main]
//! Every wire parser on arbitrary bytes: must never panic, and anything
//! that parses must re-encode to exactly the same bytes.

use libfuzzer_sys::fuzz_target;
use pqratchet::wire;

fuzz_target!(|data: &[u8]| {
    let _ = wire::kind(data);
    if let Ok(m) = wire::decode_message(data) {
        assert_eq!(wire::encode_message(&m).expect("re-encode"), data);
    }
    if let Ok(p) = wire::decode_prekey_message(data) {
        assert_eq!(wire::encode_prekey_message(&p).expect("re-encode"), data);
    }
    if let Ok(b) = wire::decode_bundle(data) {
        assert_eq!(wire::encode_bundle(&b), data);
    }
    if let Ok(m) = wire::decode_pq_message(data) {
        assert_eq!(wire::encode_pq_message(&m).expect("re-encode"), data);
    }
    if let Ok(p) = wire::decode_pq_prekey_message(data) {
        assert_eq!(wire::encode_pq_prekey_message(&p).expect("re-encode"), data);
    }
    let _ = wire::decode_incoming(data);
});
