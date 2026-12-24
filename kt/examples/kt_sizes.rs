//! Prints message sizes for a log with many users (SPEC §27.9).
//!
//! `cargo run --release --example kt_sizes --features reference-log`

use chacha20::ChaCha20Rng;
use cryptarch::IdentityKeyPair;
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{LogConfig, LogSigningKey, Monitor, Verifier};
use rand_core::SeedableRng;

fn main() -> Result<(), cryptarch_kt::Error> {
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let key = IdentityKeyPair::generate(&mut rng).public().clone();
    let users = 10_000u32;
    for i in 0..users {
        log.publish(format!("user{i}").as_bytes(), &key, &mut rng)?;
    }
    // Hourly entries, with the default one-day monitoring window.
    let epochs = 100u64;
    let hour = 3_600_000u64;
    for e in 0..epochs {
        log.seal(e * hour, &mut rng)?;
    }
    let s = log.search(b"user1", epochs - 10)?.to_bytes().len();
    // The owner's first check, then one a day later.
    let config = LogConfig::new(log.public_key().clone());
    let mut owner = Monitor::new(b"user1")?;
    owner.expect(key.clone());
    let mut view = Verifier::new(config);
    let now = epochs * hour;
    let first = log.monitor(&owner.request(), 0, usize::MAX)?;
    let _progress = owner.verify(&mut view, &first, now)?;
    for e in epochs..epochs + 24 {
        log.seal(e * hour, &mut rng)?;
    }
    let daily = log.monitor(&owner.request(), view.known_size(), usize::MAX)?;
    let _progress = owner.verify(&mut view, &daily, now + 24 * hour)?;
    let h = log.head().map(|h| h.to_bytes().len()).unwrap_or(0);
    let (m1, m2) = (first.to_bytes().len(), daily.to_bytes().len());
    println!("{users} users, {epochs} hourly entries: tree head {h} B, search {s} B");
    println!("owner's first monitor {m1} B, a day later {m2} B");
    Ok(())
}
