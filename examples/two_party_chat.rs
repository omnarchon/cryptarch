//! Run with `cargo run --example two_party_chat`.
//!
//! A scripted conversation using the `Session` API: Alice fetches Bob's
//! bundle (as wire bytes), starts a session, and they chat over a "network"
//! that loses, delays and reorders messages. Bob also saves his session,
//! "restarts", and carries on. Nothing secret is printed.
//! For an interactive two-terminal chat, see `examples/chat.rs`.

use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::{IdentityKeyPair, Session, StorageKey, wire};

fn show(who: &str, text: &[u8]) {
    println!("{who} reads: {}", String::from_utf8_lossy(text));
}

fn main() -> Result<(), pqratchet::Error> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    let alice_id = IdentityKeyPair::generate(&mut rng);
    let bob_id = IdentityKeyPair::generate(&mut rng);
    let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);

    // The server hands Alice a bundle as bytes; Alice parses it strictly.
    let bundle_bytes = wire::encode_bundle(&server.next_bundle());
    println!("Alice downloads Bob's bundle: {} bytes", bundle_bytes.len());
    let bundle = wire::decode_bundle(&bundle_bytes)?;

    let (mut alice, m0) = Session::initiate(&alice_id, &bundle, b"Hi Bob, it's Alice.", &mut rng)?;
    let m1 = alice.encrypt(b"Are you there?")?;
    println!("Alice sends two prekey messages ({} and {} bytes); the first is lost.", m0.len(), m1.len());

    let (mut bob, text) = Session::accept(&bob_id, &mut bob_prekeys, &m1, &mut rng)?;
    show("Bob", &text);
    println!(
        "Safety number (same on both phones):\n  Alice: {}\n  Bob:   {}",
        alice.safety_number(),
        bob.safety_number()
    );

    let reply = bob.encrypt(b"Hi Alice!")?;
    show("Alice", &alice.decrypt(&reply, &mut rng)?);

    // Alice sends three messages; the network delivers them as 3, 1, 2.
    let sent: Vec<Vec<u8>> =
        [&b"one"[..], b"two", b"three"].iter().map(|t| alice.encrypt(t)).collect::<Result<_, _>>()?;
    show("Bob", &bob.decrypt(&sent[2], &mut rng)?);
    println!("  (Bob holds {} key(s) for messages not yet arrived)", bob.skipped_key_count());

    // Bob's phone restarts: he saves the session encrypted, then restores it.
    let storage_key = StorageKey::generate(&mut rng);
    let saved = bob.export_encrypted(&storage_key, &mut rng)?;
    drop(bob);
    println!("Bob saves his session ({} encrypted bytes) and restarts.", saved.len());
    let mut bob = Session::import_encrypted(&storage_key, &saved, &mut rng)?;

    show("Bob", &bob.decrypt(&sent[0], &mut rng)?);
    show("Bob", &bob.decrypt(&sent[1], &mut rng)?);
    show("Bob", &bob.decrypt(&m0, &mut rng)?);
    println!("  (the lost first message turned up late and still decrypts)");

    match bob.decrypt(&sent[0], &mut rng) {
        Err(e) => println!("A replayed message is refused: {e}"),
        Ok(_) => println!("unexpected: replay accepted"),
    }
    let mut forged = alice.encrypt(b"four")?;
    let last = forged.len() - 1;
    forged[last] ^= 1;
    match bob.decrypt(&forged, &mut rng) {
        Err(e) => println!("A tampered message is refused: {e}"),
        Ok(_) => println!("unexpected: forgery accepted"),
    }
    Ok(())
}
