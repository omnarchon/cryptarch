//! Encodings round-trip, and malformed bytes are refused without panics.

use chacha20::ChaCha20Rng;
use cryptarch::IdentityKeyPair;
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{AuditResponse, Error, LogSigningKey, MonitorResponse, SearchResponse, TreeHead};
use rand_core::{Rng, SeedableRng};

#[test]
fn round_trips_and_mutations() {
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    log.publish(b"alice", &alice, &mut rng).expect("publish");
    log.seal(1, &mut rng).expect("seal");
    log.seal(2, &mut rng).expect("seal");
    let key = log.keys().clone();

    let s = log.search(b"alice", 1).expect("search");
    let monitor = cryptarch_kt::Monitor::new(b"alice").expect("monitor");
    let m = log.monitor(&monitor.request(), 0, 10).expect("monitor");
    let a = log.audit(0, 100).expect("audit");
    let h = log.head().expect("head").clone();
    let sb = s.to_bytes();
    let mb = m.to_bytes();
    let ab = a.to_bytes();
    assert_eq!(SearchResponse::from_bytes(&sb, &key), Ok(s));
    assert_eq!(MonitorResponse::from_bytes(&mb, &key), Ok(m));
    assert_eq!(AuditResponse::from_bytes(&ab, &key), Ok(a));
    assert_eq!(TreeHead::from_bytes(&h.to_bytes(), &key), Ok(h));

    // Every truncation fails cleanly; trailing bytes and unknown versions
    // are refused.
    let hb = log.head().expect("head").to_bytes();
    type Decoder<'a> = dyn Fn(&[u8]) -> Option<Error> + 'a;
    let decoders: [(&Vec<u8>, Box<Decoder<'_>>); 4] = [
        (&sb, Box::new(|b| SearchResponse::from_bytes(b, &key).err())),
        (&mb, Box::new(|b| MonitorResponse::from_bytes(b, &key).err())),
        (&ab, Box::new(|b| AuditResponse::from_bytes(b, &key).err())),
        (&hb, Box::new(|b| TreeHead::from_bytes(b, &key).err())),
    ];
    for (bytes, decode) in &decoders {
        assert_eq!(bytes[0], cryptarch_kt::WIRE_VERSION);
        assert_eq!(decode(bytes), None);
        for cut in 0..bytes.len() {
            assert_eq!(decode(&bytes[..cut]), Some(Error::Decode), "cut at {cut}");
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert_eq!(decode(&extra), Some(Error::Decode));
        // Version 1 (heads without a key id), version 2 (before label
        // versions and logged transitions) and unknown versions.
        for v in [1, 2, 4] {
            let mut other = bytes.to_vec();
            other[0] = v;
            assert_eq!(decode(&other), Some(Error::Decode));
        }
    }

    // Random corruption never panics.
    for _ in 0..2000 {
        let mut b = sb.clone();
        let i = (rng.next_u32() as usize) % b.len();
        b[i] ^= 1 << (rng.next_u32() % 8);
        let _ = SearchResponse::from_bytes(&b, &key);
        let mut b = mb.clone();
        let i = (rng.next_u32() as usize) % b.len();
        b[i] = rng.next_u32() as u8;
        let _ = MonitorResponse::from_bytes(&b, &key);
    }
}

/// Found by the `kt_decode` fuzzer: a stored monitor holding a bare 32-byte
/// (v1, untyped) identity key decoded but re-encoded differently. Only the
/// typed encoding is accepted now.
#[test]
fn untyped_identity_keys_are_refused() {
    let crash = [
        0x02u8, 0x00, 0x01, 0x00, 0xff, 0x00, 0xff, 0x03, 0x01, 0x02, 0x00, 0xff, 0x00, 0x01, 0x00, 0x03, 0x02, 0x01,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x20, 0x03, 0xc2, 0x00, 0x02, 0x00, 0xff, 0xff, 0xff, 0x00, 0x01, 0x00, 0x01,
        0x01, 0x00, 0x03, 0xff, 0xff, 0x00, 0x03, 0x02, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0x03, 0x00, 0x00, 0x54,
        0x41, 0x16, 0x00,
    ];
    assert_eq!(cryptarch_kt::Monitor::from_bytes(&crash), Err(Error::Decode));
}
