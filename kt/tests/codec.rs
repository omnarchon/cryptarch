//! Encodings round-trip, and malformed bytes are refused without panics.

use chacha20::ChaCha20Rng;
use pqratchet::IdentityKeyPair;
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{AuditResponse, Error, MonitorResponse, SearchResponse, TreeHead};
use rand_core::{Rng, SeedableRng};

#[test]
fn round_trips_and_mutations() {
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let mut log = ReferenceLog::new(IdentityKeyPair::generate(&mut rng)).expect("log");
    let alice = IdentityKeyPair::generate(&mut rng).public().clone();
    log.publish(b"alice", &alice, &mut rng).expect("publish");
    log.seal(1, &mut rng).expect("seal");
    log.seal(2, &mut rng).expect("seal");
    let key = log.public_key().clone();

    let s = log.search(b"alice", 1).expect("search");
    let m = log.monitor(b"alice", 0, 0, 10).expect("monitor");
    let a = log.audit(0).expect("audit");
    let h = log.head().expect("head").clone();
    let sb = s.to_bytes();
    let mb = m.to_bytes();
    let ab = a.to_bytes();
    assert_eq!(SearchResponse::from_bytes(&sb, &key), Ok(s));
    assert_eq!(MonitorResponse::from_bytes(&mb, &key), Ok(m));
    assert_eq!(AuditResponse::from_bytes(&ab, &key), Ok(a));
    assert_eq!(TreeHead::from_bytes(&h.to_bytes(), &key), Ok(h));

    // Every truncation fails cleanly; trailing bytes are refused.
    for bytes in [&sb, &mb, &ab] {
        for cut in [0, 1, 8, 40, bytes.len() / 2, bytes.len() - 1] {
            assert_eq!(SearchResponse::from_bytes(&bytes[..cut], &key).err(), Some(Error::Decode));
        }
    }
    let mut extra = sb.clone();
    extra.push(0);
    assert_eq!(SearchResponse::from_bytes(&extra, &key).err(), Some(Error::Decode));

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
