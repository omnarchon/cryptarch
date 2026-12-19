//! A walk through key transparency with a lying server.
//!
//! `cargo run --example kt_demo --features test-util`

use chacha20::ChaCha20Rng;
use cryptarch::{IdentityKeyPair, SafetyNumber};
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{
    Auditor, AuditorSigningKey, ContactVerification, LogCheck, LogConfig, LogSigningKey, Monitor, Verifier,
    compare_heads,
};
use rand_core::SeedableRng;

fn main() -> Result<(), cryptarch_kt::Error> {
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let now = 1_800_000_000_000u64;
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let config = LogConfig::new(log.public_key().clone());

    let alice = IdentityKeyPair::generate(&mut rng);
    let bob = IdentityKeyPair::generate(&mut rng);
    let mallory = IdentityKeyPair::generate(&mut rng);

    // Alice publishes her key and starts monitoring her label.
    let mut alice_monitor = Monitor::new(b"alice")?;
    alice_monitor.expect(alice.public().clone());
    log.publish(b"alice", alice.public(), &mut rng)?;
    log.seal(now, &mut rng)?;
    let mut alice_view = Verifier::new(config.clone());
    let _checked = alice_monitor.verify(&mut alice_view, &log.monitor(&alice_monitor.request(), 0, 100)?, now)?;
    println!("Alice published her key and checked her label: OK");

    // Bob looks Alice up and compares with the key in her prekey bundle.
    let mut bob_view = Verifier::new(config.clone());
    let found = bob_view.search(b"alice", &log.search(b"alice", 0)?, now);
    let status = ContactVerification { in_person: false, log: LogCheck::of(alice.public(), found) };
    println!("Bob sees Alice as: {}", status.summary());
    println!("Safety number: {}", SafetyNumber::new(alice.public(), bob.public()));

    // The server now shows Bob a forked log where Alice's key is Mallory's.
    let mut evil = log.fork();
    evil.publish(b"alice", mallory.public(), &mut rng)?;
    evil.seal(now + 1000, &mut rng)?;
    log.seal(now + 1000, &mut rng)?;
    let found = bob_view.search(b"alice", &evil.search(b"alice", bob_view.known_size())?, now + 1000);
    let status = ContactVerification { in_person: false, log: LogCheck::of(mallory.public(), found) };
    println!("Bob, shown Mallory's key on a forked log: {}", status.summary());

    // Alice's own view is clean, but gossip and the auditor catch the fork.
    let r = log.monitor(&alice_monitor.request(), alice_view.known_size(), 100)?;
    let _checked = alice_monitor.verify(&mut alice_view, &r, now + 1000)?;
    let (Some(a), Some(b)) = (alice_view.head(), bob_view.head()) else { return Ok(()) };
    println!("Gossip between Alice and Bob: {:?}", compare_heads(log.keys(), a, b, &[]));
    let mut auditor = Auditor::new(config);
    auditor.update(&log.audit(0, usize::MAX)?, now + 1000)?;
    println!("Auditor on Bob's head: {:?}", auditor.vouch(b));
    // A signed answer about Alice's head, which Alice checks herself.
    let auditor_key = AuditorSigningKey::generate(&mut rng);
    if let Some(ath) = auditor.vouch_signed(a, &[], &auditor_key, &mut rng)? {
        println!(
            "Alice checks the auditor's signed answer: {:?}",
            alice_view.check_auditor_head(&ath, auditor_key.public(), &[], now + 1000)
        );
    }

    // If instead the server logs Mallory's key for everyone, Alice's monitor fires.
    log.publish(b"alice", mallory.public(), &mut rng)?;
    log.seal(now + 2000, &mut rng)?;
    let r = log.monitor(&alice_monitor.request(), alice_view.known_size(), 100)?;
    println!("Alice's monitor after a logged swap: {:?}", alice_monitor.verify(&mut alice_view, &r, now + 2000));
    Ok(())
}
