//! Restoring a session from storage never reuses a message key (issue #32,
//! SPEC §30).
//!
//! An application cannot always tell its newest save from an older one: a
//! phone backup is restored, or the app crashes between sending a message
//! and saving the session. Before the restore salt, the restored session's
//! next message reused the message key and nonce of a message already sent,
//! so `c1 XOR c2 == p1 XOR p2` and an eavesdropper who knew one plaintext
//! could read the other (review of PR #8, finding H1). These tests check
//! the core closes that on its own, with no help from the application.

use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::wire::{self, Kind};
use pqratchet::{Error, IdentityKeyPair, Session, StorageKey};

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

const P1: &[u8] = b"see you at the cafe at 10, ok?";
const P2: &[u8] = b"my new PIN for the vault: 7391";

/// The bytes of the AEAD body (ciphertext without its tag) at the end of a
/// wire message, for a plaintext of `len` bytes.
fn body(wire: &[u8], len: usize) -> &[u8] {
    &wire[wire.len() - 16 - len..wire.len() - 16]
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

type Start = fn(&IdentityKeyPair, &pqratchet::handshake::PreKeyBundle, &[u8]) -> (Session, Vec<u8>);

fn start_classic(id: &IdentityKeyPair, bundle: &pqratchet::handshake::PreKeyBundle, m: &[u8]) -> (Session, Vec<u8>) {
    Session::initiate(id, bundle, m, &mut rng()).expect("initiate")
}

#[cfg(feature = "experimental-spqr")]
fn start_pq(id: &IdentityKeyPair, bundle: &pqratchet::handshake::PreKeyBundle, m: &[u8]) -> (Session, Vec<u8>) {
    Session::initiate_pq(id, bundle, m, &mut rng()).expect("initiate")
}

fn starts() -> Vec<(&'static str, Start)> {
    #[allow(unused_mut)]
    let mut v: Vec<(&'static str, Start)> = vec![("classic", start_classic)];
    #[cfg(feature = "experimental-spqr")]
    v.push(("post-quantum", start_pq));
    v
}

/// Alice starts, Bob accepts and replies, Alice reads the reply.
fn established(start: Start) -> (Session, Session) {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let bob_id = IdentityKeyPair::generate(&mut rng());
    let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng());
    let (mut alice, first) = start(&alice_id, &upload.next_bundle(), b"hello");
    let (mut bob, _) = Session::accept(&bob_id, &mut prekeys, &first, &mut rng()).expect("accept");
    let reply = bob.encrypt(b"hi").expect("enc");
    alice.decrypt(&reply, &mut rng()).expect("dec");
    (alice, bob)
}

fn salted_kind(s: &Session) -> Kind {
    #[cfg(feature = "experimental-spqr")]
    if s.has_pq_ratchet() {
        return Kind::SaltedPqMessage;
    }
    let _ = s;
    Kind::SaltedMessage
}

fn plain_kind(s: &Session) -> Kind {
    #[cfg(feature = "experimental-spqr")]
    if s.has_pq_ratchet() {
        return Kind::PqMessage;
    }
    let _ = s;
    Kind::Message
}

/// Where the salt starts in a salted ratchet message: after the version and
/// kind bytes, the 40-byte header, and (Triple Ratchet) the pq header.
fn salt_offset(m: &[u8]) -> usize {
    #[cfg(feature = "experimental-spqr")]
    if wire::kind(m) == Ok(Kind::SaltedPqMessage) {
        return 2 + 40 + wire::decode_pq_message(m).expect("decode").pq.to_bytes().len();
    }
    let _ = m;
    2 + 40
}

fn save(s: &Session, key: &StorageKey) -> Vec<u8> {
    s.export_encrypted(key, &mut rng()).expect("export")
}

fn restore(blob: &[u8], key: &StorageKey) -> Session {
    Session::import_encrypted(key, blob, &mut rng()).expect("import")
}

/// The H1 probe from the PR #8 review, against the core: restoring last
/// night's backup and sending no longer reuses the keystream.
#[test]
fn restoring_an_older_save_does_not_reuse_the_keystream() {
    for (name, start) in starts() {
        let (mut alice, mut bob) = established(start);
        let key = StorageKey::generate(&mut rng());
        let backup = save(&alice, &key);

        let w1 = alice.encrypt(P1).expect("enc");
        assert_eq!(bob.decrypt(&w1, &mut rng()).expect("dec"), P1, "{name}");

        let mut old = restore(&backup, &key);
        assert!(old.salts_messages(), "{name}");
        let w2 = old.encrypt(P2).expect("enc");
        assert_ne!(xor(body(&w1, P1.len()), body(&w2, P2.len())), xor(P1, P2), "{name}: keystream reused");

        // The rolled-back message takes a number Bob already used, so it is
        // lost (as before), but never readable by anyone else...
        assert_eq!(bob.decrypt(&w2, &mut rng()), Err(Error::DuplicateMessage), "{name}");
        // ...and the conversation carries on from the restored state.
        let w3 = old.encrypt(b"still there?").expect("enc");
        assert_eq!(bob.decrypt(&w3, &mut rng()).expect("dec"), b"still there?", "{name}");
        let r = bob.encrypt(b"yes").expect("enc");
        assert_eq!(old.decrypt(&r, &mut rng()).expect("dec"), b"yes", "{name}");
    }
}

/// A crash between sending and saving can restore the *same* blob again
/// and again: each restore draws a new salt, so even the same message
/// number never gets the same key twice.
#[test]
fn restoring_the_same_save_twice_uses_different_keys() {
    for (name, start) in starts() {
        let (alice, _bob) = established(start);
        let key = StorageKey::generate(&mut rng());
        let blob = save(&alice, &key);
        let mut first = restore(&blob, &key);
        let mut second = restore(&blob, &key);
        let w1 = first.encrypt(P1).expect("enc");
        let w2 = second.encrypt(P2).expect("enc");
        assert_ne!(xor(body(&w1, P1.len()), body(&w2, P2.len())), xor(P1, P2), "{name}: keystream reused");
        let w3 = second.encrypt(P1).expect("enc");
        assert_ne!(body(&w1, P1.len()), body(&w3, P1.len()), "{name}");
    }
}

/// The ordinary case (the app restarts and loads its newest save) loses
/// nothing: the peer reads every salted message, in any order, and salting
/// stops once a reply gives a fresh sending chain.
#[test]
fn a_restored_session_keeps_talking_and_stops_salting_after_a_reply() {
    for (name, start) in starts() {
        let (alice, mut bob) = established(start);
        let key = StorageKey::generate(&mut rng());
        let mut alice = restore(&save(&alice, &key), &key);

        let sent: Vec<Vec<u8>> = (0..5).map(|i| alice.encrypt(format!("m{i}").as_bytes()).expect("enc")).collect();
        let salted = salted_kind(&alice);
        for m in &sent {
            assert_eq!(wire::kind(m), Ok(salted), "{name}");
        }
        for i in [3, 0, 4, 1, 2] {
            assert_eq!(bob.decrypt(&sent[i], &mut rng()).expect("dec"), format!("m{i}").as_bytes(), "{name}");
        }
        // Save and restore again mid-chain: a new salt, still readable.
        let mut alice = restore(&save(&alice, &key), &key);
        let m = alice.encrypt(b"after a second restart").expect("enc");
        assert_eq!(bob.decrypt(&m, &mut rng()).expect("dec"), b"after a second restart", "{name}");

        let reply = bob.encrypt(b"got them").expect("enc");
        assert_eq!(alice.decrypt(&reply, &mut rng()).expect("dec"), b"got them", "{name}");
        assert!(!alice.salts_messages(), "{name}");
        let m = alice.encrypt(b"fresh chain").expect("enc");
        let plain = plain_kind(&alice);
        assert_eq!(wire::kind(&m), Ok(plain), "{name}");
        assert_eq!(bob.decrypt(&m, &mut rng()).expect("dec"), b"fresh chain", "{name}");

        // Bob restores too; Alice reads his salted messages.
        let mut bob = restore(&save(&bob, &key), &key);
        assert!(bob.salts_messages(), "{name}");
        let m = bob.encrypt(b"from a restored bob").expect("enc");
        assert_eq!(alice.decrypt(&m, &mut rng()).expect("dec"), b"from a restored bob", "{name}");
    }
}

/// Alice restored while still waiting for Bob's first reply: her prekey
/// messages carry the salt too, and Bob can start the session from one.
#[test]
fn a_restored_initiator_salts_its_prekey_messages() {
    for (name, start) in starts() {
        let alice_id = IdentityKeyPair::generate(&mut rng());
        let bob_id = IdentityKeyPair::generate(&mut rng());
        let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng());
        let (alice, first) = start(&alice_id, &upload.next_bundle(), P1);
        let key = StorageKey::generate(&mut rng());
        let mut alice = restore(&save(&alice, &key), &key);
        assert!(alice.awaiting_reply(), "{name}");
        let second = alice.encrypt(P2).expect("enc");
        assert_eq!(wire::kind(&second), Ok(Kind::PreKeyMessage), "{name}");
        assert_eq!(second[2], first[2] | 0x10, "{name}: restore-salt flag");
        assert_eq!(wire::handshake_id(wire::decode_incoming(&second).expect("decode").initial().expect("initial")), {
            wire::handshake_id(wire::decode_incoming(&first).expect("decode").initial().expect("initial"))
        });
        assert_ne!(xor(body(&first, P1.len()), body(&second, P2.len())), xor(P1, P2), "{name}");

        // Bob starts from the salted one, then reads the first as a resend.
        let (mut bob, text) = Session::accept(&bob_id, &mut prekeys, &second, &mut rng()).expect("accept");
        assert_eq!(text, P2, "{name}");
        assert_eq!(bob.decrypt(&first, &mut rng()).expect("dec"), P1, "{name}");
        let reply = bob.encrypt(b"hi").expect("enc");
        assert_eq!(alice.decrypt(&reply, &mut rng()).expect("dec"), b"hi", "{name}");
        assert!(!alice.awaiting_reply() && !alice.salts_messages(), "{name}");
    }
}

/// The salt is authenticated: changing it, or removing it, makes the
/// message fail to decrypt, and the receiver's state does not move.
#[test]
fn the_salt_is_authenticated() {
    for (name, start) in starts() {
        let (alice, mut bob) = established(start);
        let key = StorageKey::generate(&mut rng());
        let mut alice = restore(&save(&alice, &key), &key);
        let m = alice.encrypt(b"salted").expect("enc");
        let salt_at = salt_offset(&m);
        let ct_len = u32::from_be_bytes(m[salt_at + 32..salt_at + 36].try_into().expect("len"));
        assert_eq!(salt_at + 36 + ct_len as usize, m.len(), "{name}: layout");

        let mut changed = m.clone();
        changed[salt_at] ^= 1;
        assert_eq!(bob.decrypt(&changed, &mut rng()), Err(Error::Decrypt), "{name}");

        let mut stripped = m.clone();
        stripped.drain(salt_at..salt_at + 32);
        stripped[1] = if alice.has_pq_ratchet() { 0x04 } else { 0x02 };
        assert_eq!(bob.decrypt(&stripped, &mut rng()), Err(Error::Decrypt), "{name}");

        assert_eq!(bob.decrypt(&m, &mut rng()).expect("dec"), b"salted", "{name}");
    }
}
