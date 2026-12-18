#![no_main]
//! Key-transparency decoders (pqratchet-kt, SPEC §27.6) must never panic
//! on arbitrary bytes, and whatever decodes must re-encode to the same
//! bytes.

use std::sync::OnceLock;

use chacha20::ChaCha20Rng;
use libfuzzer_sys::fuzz_target;
use pqratchet_kt::{
    AuditResponse, Auditor, AuditorPublicKey, AuditorSigningKey, AuditorTreeHead, ContactMonitor, ContactRequest,
    ContactResponse, GossipHead, KeyTransition, LogConfig, LogKeys, LogSigningKey, Monitor, MonitorRequest,
    MonitorResponse, SearchResponse, TreeHead,
};
use rand_core::SeedableRng;

fn log_keys() -> &'static LogKeys {
    static KEYS: OnceLock<LogKeys> = OnceLock::new();
    KEYS.get_or_init(|| LogKeys::new(LogSigningKey::generate(&mut ChaCha20Rng::from_seed([5; 32])).public().clone()))
}

fn auditor_key() -> &'static AuditorPublicKey {
    static KEY: OnceLock<AuditorPublicKey> = OnceLock::new();
    KEY.get_or_init(|| AuditorSigningKey::generate(&mut ChaCha20Rng::from_seed([6; 32])).public().clone())
}

fuzz_target!(|data: &[u8]| {
    let key = log_keys();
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
    if let Ok(m) = GossipHead::from_bytes(data, key) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = KeyTransition::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = Monitor::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = MonitorRequest::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = ContactRequest::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = ContactResponse::from_bytes(data, key) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = ContactMonitor::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = AuditorTreeHead::from_bytes(data, key, auditor_key()) {
        assert_eq!(m.to_bytes(), data);
    }
    if let Ok(m) = Auditor::from_bytes(data, LogConfig::with_keys(key.clone())) {
        assert_eq!(m.to_bytes(), data);
    }
});
