//! Prints message sizes for a log with many users (SPEC §27.9).
//!
//! `cargo run --release --example kt_sizes --features reference-log`

use chacha20::ChaCha20Rng;
use pqratchet::IdentityKeyPair;
use pqratchet_kt::LogSigningKey;
use pqratchet_kt::reference::ReferenceLog;
use rand_core::SeedableRng;

fn main() -> Result<(), pqratchet_kt::Error> {
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let key = IdentityKeyPair::generate(&mut rng).public().clone();
    let users = 10_000u32;
    for i in 0..users {
        log.publish(format!("user{i}").as_bytes(), &key, &mut rng)?;
    }
    let epochs = 100u64;
    for e in 0..epochs {
        log.seal(e, &mut rng)?;
    }
    let s = log.search(b"user1", epochs - 10)?.to_bytes().len();
    let m = log.monitor(b"user1", epochs - 10, epochs - 10, 10)?.to_bytes().len();
    let h = log.head().map(|h| h.to_bytes().len()).unwrap_or(0);
    println!("{users} users, {epochs} entries: tree head {h} B, search {s} B, monitor 10 entries {m} B");
    Ok(())
}
