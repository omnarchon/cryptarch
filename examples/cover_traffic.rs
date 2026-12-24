//! Run with `cargo run --example cover_traffic`.
//!
//! A constant-rate sender: every "tick" Alice sends exactly one message,
//! a real one if she has something queued and a cover message otherwise.
//! Every message is sealed to Bob's recipient key, so the server sees one
//! envelope per tick, all the same size, and cannot tell when Alice was
//! actually typing. The timing policy (one message per tick here) is the
//! application's choice; see docs/METADATA.md for others.
//!
//! Bob never answers here, so every message Alice sends is still a prekey
//! message (and so every envelope is the same, larger, size). Ticks are
//! simulated; a real app would use a timer and send at random offsets
//! within each tick.

use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::sealed::{self, Opened, RecipientKeyPair};
use cryptarch::session::SessionOptions;
use cryptarch::{IdentityKeyPair, Padding, Received, Session};

/// Cover messages are as long as a typical short real message, so both
/// land in the same padding bucket.
const COVER_LEN: usize = 40;

fn main() -> Result<(), cryptarch::Error> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());

    let alice_id = IdentityKeyPair::generate(&mut rng);
    let bob_id = IdentityKeyPair::generate(&mut rng);
    let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
    let (bob_keys, bob_published) = RecipientKeyPair::generate(&bob_id, 1, now + 7 * 24 * 3600, now, &mut rng)?;
    let to_bob = bob_published.verify(bob_id.public(), now)?;

    let (mut alice, first) = Session::initiate(&alice_id, &server.next_bundle(), b"Hi Bob", &mut rng)?;
    // Alice's first (prekey) message waits for the first tick.
    let mut first = Some(first);
    let mut typed: Vec<&[u8]> = Vec::new();
    let mut bob: Option<Session> = None;

    for tick in 0..12 {
        // Alice "types" on ticks 3 and 7 only.
        if tick == 3 {
            typed.push(b"Lunch today?");
        }
        if tick == 7 {
            typed.push(b"12:30 at the usual place");
        }
        // One envelope per tick, whatever happens.
        let envelope = if let Some(wire) = first.take() {
            sealed::seal(&to_bob, alice_id.public(), &wire, Padding::default(), now, &mut rng)?
        } else if !typed.is_empty() {
            let wire = alice.encrypt(typed.remove(0))?;
            sealed::seal(&to_bob, alice_id.public(), &wire, Padding::default(), now, &mut rng)?
        } else {
            let wire = alice.encrypt_cover(COVER_LEN)?;
            sealed::seal(&to_bob, alice_id.public(), &wire, Padding::default(), now, &mut rng)?
        };
        println!(
            "tick {tick:2}: server relays a {}-byte envelope for key id {}",
            envelope.len(),
            sealed::key_id(&envelope)?
        );

        // Bob's side.
        let Opened::Message(m) = sealed::open(&bob_keys, &envelope, now)? else { continue };
        let received = match &mut bob {
            Some(s) => s.decrypt_sealed(&m, &mut rng)?,
            None => {
                // `accept_sealed` checks the prekey message is from the sender the envelope names.
                let (s, r) =
                    Session::accept_sealed(&bob_id, &mut bob_prekeys, &m, &SessionOptions::default(), &mut rng)?;
                bob = Some(s);
                r
            }
        };
        match received {
            Received::Message(text) => println!("         Bob reads: {}", String::from_utf8_lossy(&text)),
            Received::Cover => {}
        }
    }
    Ok(())
}
