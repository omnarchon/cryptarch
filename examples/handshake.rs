//! Run with `cargo run --example handshake`.
//!
//! Shows the PQXDH handshake end to end and prints a short fingerprint of the
//! shared secret on each side (never print real secrets).

use cryptarch::IdentityKeyPair;
use cryptarch::handshake::{self, PreKeyOptions, PreKeySecrets};

fn main() -> Result<(), cryptarch::Error> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    let alice = IdentityKeyPair::generate(&mut rng);
    let bob = IdentityKeyPair::generate(&mut rng);
    let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut rng);

    let bundle = server.next_bundle();
    let (alice_out, msg) = handshake::initiate(&alice, &bundle, &mut rng)?;
    println!("Alice sent an initial message with a {}-byte ML-KEM ciphertext", msg.kem_ciphertext.len());

    let bob_out = handshake::accept(&bob, &mut bob_prekeys, &msg)?;
    println!("Alice's secret starts {:02x?}..", &alice_out.shared_secret.as_bytes()[..4]);
    println!("Bob's secret starts   {:02x?}..", &bob_out.shared_secret.as_bytes()[..4]);
    println!("Same secret: {}", alice_out.shared_secret == bob_out.shared_secret);
    println!("Bob has {} one-time prekeys left", bob_prekeys.one_time_prekey_count());

    match handshake::accept(&bob, &mut bob_prekeys, &msg) {
        Err(e) => println!("Replaying the same message fails: {e}"),
        Ok(_) => println!("unexpected: replay accepted"),
    }
    Ok(())
}
