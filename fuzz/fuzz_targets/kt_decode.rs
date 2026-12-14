#![no_main]
//! Key-transparency decoders (pqratchet-kt, SPEC §27.6) must never panic
//! on arbitrary bytes, and whatever decodes must re-encode to the same
//! bytes.

use std::sync::OnceLock;

use chacha20::ChaCha20Rng;
use libfuzzer_sys::fuzz_target;
use pqratchet::{IdentityKey, IdentityKeyPair};
use pqratchet_kt::{AuditResponse, Monitor, MonitorResponse, SearchResponse, TreeHead};
use rand_core::SeedableRng;

fn log_key() -> &'static IdentityKey {
    static KEY: OnceLock<IdentityKey> = OnceLock::new();
    KEY.get_or_init(|| IdentityKeyPair::generate(&mut ChaCha20Rng::from_seed([5; 32])).public().clone())
}

fuzz_target!(|data: &[u8]| {
    let key = log_key();
    if let Ok(m) = SearchResponse::from_bytes(data, key) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = MonitorResponse::from_bytes(data, key) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = AuditResponse::from_bytes(data, key) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = TreeHead::from_bytes(data, key) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = Monitor::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
    }
});
