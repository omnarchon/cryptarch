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

/// Whether `c1 XOR c2` contains `p1 XOR p2` anywhere in the AEAD bodies
/// (tags dropped, ends aligned): the sign of a reused keystream. It looks at
/// the whole body, because sessions between hybrid identities are padded:
/// the plaintext sits at the start of the frame and the padding at the end,
/// so comparing only the last `len(p)` bytes would compare padding and
/// never see a reuse.
fn keystream_reused(w1: &[u8], w2: &[u8], p1: &[u8], p2: &[u8]) -> bool {
    let (c1, c2) = (aead_body(w1), aead_body(w2));
    let x = xor(&c1, &c2);
    let want = xor(p1, p2);
    x.windows(want.len()).any(|w| w == want.as_slice())
}

/// The AEAD ciphertext of a wire message, without its 16-byte tag.
fn aead_body(w: &[u8]) -> Vec<u8> {
    let mut ct = match wire::decode_incoming(w).expect("decode") {
        wire::Incoming::PreKey(p) => p.message.ciphertext,
        wire::Incoming::Message(m) => m.ciphertext,
        #[cfg(feature = "experimental-spqr")]
        wire::Incoming::PqPreKey(p) => p.message.ciphertext,
        #[cfg(feature = "experimental-spqr")]
        wire::Incoming::PqMessage(m) => m.ciphertext,
    };
    ct.truncate(ct.len() - 16);
    ct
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
        assert!(!keystream_reused(&w1, &w2, P1, P2), "{name}: keystream reused");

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
        assert!(!keystream_reused(&w1, &w2, P1, P2), "{name}: keystream reused");
        let w3 = second.encrypt(P1).expect("enc");
        assert!(!keystream_reused(&w1, &w3, P1, P1), "{name}: same plaintext, same keystream");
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
        assert!(!keystream_reused(&first, &second, P1, P2), "{name}: keystream reused");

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

/// The checks above are only worth something if they can fail: with a
/// session padded the default way, a reused keystream is caught. (A seeded
/// RNG gives the same salt on both restores, so the keystream repeats.)
#[test]
fn the_keystream_check_sees_a_reuse() {
    use rand_core::SeedableRng;
    let (alice, _bob) = established(start_classic);
    assert!(alice.padding().is_some(), "hybrid sessions are padded");
    let key = StorageKey::generate(&mut rng());
    let blob = save(&alice, &key);
    let seeded = || chacha20::ChaCha20Rng::from_seed([3; 32]);
    let w1 = Session::import_encrypted(&key, &blob, &mut seeded()).expect("import").encrypt(P1).expect("enc");
    let w2 = Session::import_encrypted(&key, &blob, &mut seeded()).expect("import").encrypt(P2).expect("enc");
    assert!(keystream_reused(&w1, &w2, P1, P2));
}

/// What a restore across a DH ratchet step does (SPEC §30.3): the older
/// state's root key is behind the peer's, so neither side can read the
/// other again, and every message fails with `Decrypt`. The salt keeps
/// this confidential; only the save marker (or a new session) avoids it.
#[test]
fn restoring_across_a_ratchet_step_breaks_the_session() {
    for (name, start) in starts() {
        let (mut alice, mut bob) = established(start);
        let key = StorageKey::generate(&mut rng());
        let backup = save(&alice, &key);
        bob.decrypt(&alice.encrypt(b"one").expect("enc"), &mut rng()).expect("dec");
        alice.decrypt(&bob.encrypt(b"two").expect("enc"), &mut rng()).expect("dec");
        bob.decrypt(&alice.encrypt(b"three").expect("enc"), &mut rng()).expect("dec");

        let mut old = restore(&backup, &key);
        for _ in 0..10 {
            let m = old.encrypt(b"lost").expect("enc");
            assert!(matches!(bob.decrypt(&m, &mut rng()), Err(Error::Decrypt | Error::DuplicateMessage)), "{name}");
            let r = bob.encrypt(b"lost too").expect("enc");
            assert_eq!(old.decrypt(&r, &mut rng()), Err(Error::Decrypt), "{name}");
        }
    }
}

/// SPEC §30.3: a DH step only the peer took is not a break. Alice is saved,
/// sends "one", and Bob replies on a new ratchet key. Restored Alice still
/// holds the key Bob stepped from, so she reads Bob, and Bob reads her. A
/// message she sends before reading Bob's step reuses the number of "one"
/// on her old chain and is lost; in the Triple Ratchet the post-quantum
/// counter of "one" is reused either way. The messages after that are read.
#[test]
fn a_dh_step_only_the_peer_took_is_redone_on_restore() {
    for (name, start) in starts() {
        for sends_first in [false, true] {
            let (mut alice, mut bob) = established(start);
            let key = StorageKey::generate(&mut rng());
            let backup = save(&alice, &key);
            bob.decrypt(&alice.encrypt(b"one").expect("enc"), &mut rng()).expect("dec");
            let r = bob.encrypt(b"two").expect("enc");

            let mut old = restore(&backup, &key);
            if sends_first {
                let lost = old.encrypt(b"lost").expect("enc");
                assert_eq!(bob.decrypt(&lost, &mut rng()), Err(Error::DuplicateMessage), "{name}");
            }
            assert_eq!(old.decrypt(&r, &mut rng()).expect("restored Alice redoes Bob's step"), b"two", "{name}");
            if name == "post-quantum" && !sends_first {
                // The post-quantum counters run across DH chains, so the
                // first message on the new chain reuses the number of "one".
                let lost = old.encrypt(b"lost").expect("enc");
                assert_eq!(bob.decrypt(&lost, &mut rng()), Err(Error::DuplicateMessage), "{name}");
            }
            for i in 0..10 {
                let m = old.encrypt(format!("a{i}").as_bytes()).expect("enc");
                let got = bob.decrypt(&m, &mut rng()).expect("Bob reads restored Alice");
                assert_eq!(got, format!("a{i}").as_bytes(), "{name}");
                let m = bob.encrypt(format!("b{i}").as_bytes()).expect("enc");
                let got = old.decrypt(&m, &mut rng()).expect("restored Alice reads Bob");
                assert_eq!(got, format!("b{i}").as_bytes(), "{name}");
            }
        }
    }
}

/// Review of PR #37, M3 (SPEC §30.6): Bob restores a save from the middle of
/// an ML-KEM exchange (36 of Alice's 37 key chunks; he had since made a
/// ciphertext and sent part of it). Before §30.6 Alice had stopped sending
/// her key, so Bob waited for ever and the post-quantum epoch never moved
/// again while messages kept flowing; and the chunks of Bob's new
/// ciphertext would have mixed with the old one's at Alice.
#[cfg(feature = "experimental-spqr")]
#[test]
fn a_restore_mid_exchange_does_not_stall_the_post_quantum_ratchet() {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let bob_id = IdentityKeyPair::generate(&mut rng());
    let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng());
    let (mut alice, first) = Session::initiate_pq(&alice_id, &upload.next_bundle(), b"m0", &mut rng()).expect("init");
    let (mut bob, _) = Session::accept(&bob_id, &mut prekeys, &first, &mut rng()).expect("accept");
    for i in 1..36 {
        let m = alice.encrypt(format!("m{i}").as_bytes()).expect("enc");
        bob.decrypt(&m, &mut rng()).expect("dec");
    }
    let key = StorageKey::generate(&mut rng());
    let saved = save(&bob, &key);
    bob.decrypt(&alice.encrypt(b"m36").expect("enc"), &mut rng()).expect("dec");
    for i in 0..12 {
        let r = bob.encrypt(format!("r{i}").as_bytes()).expect("enc");
        alice.decrypt(&r, &mut rng()).expect("dec");
    }
    let mut bob = restore(&saved, &key);
    let mut lost = 0;
    for i in 0..300 {
        let m = alice.encrypt(format!("a{i}").as_bytes()).expect("enc");
        assert_eq!(bob.decrypt(&m, &mut rng()).expect("dec"), format!("a{i}").as_bytes());
        let r = bob.encrypt(format!("b{i}").as_bytes()).expect("enc");
        match alice.decrypt(&r, &mut rng()) {
            Ok(p) => assert_eq!(p, format!("b{i}").as_bytes()),
            Err(Error::DuplicateMessage) => lost += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    // Bob's rolled-back post-quantum counters cost the numbers he had used.
    assert_eq!(lost, 12);
    assert!(alice.pq_epoch().expect("pq") >= 3 && bob.pq_epoch().expect("pq") >= 3, "the exchange goes on");
}

#[cfg(feature = "experimental-spqr")]
fn pq_pair() -> (Session, Session) {
    let alice_id = IdentityKeyPair::generate(&mut rng());
    let bob_id = IdentityKeyPair::generate(&mut rng());
    let (mut upload, mut prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng());
    let (alice, first) = Session::initiate_pq(&alice_id, &upload.next_bundle(), b"m0", &mut rng()).expect("init");
    let (bob, _) = Session::accept(&bob_id, &mut prekeys, &first, &mut rng()).expect("accept");
    (alice, bob)
}

/// Sends `rounds` messages each way between `peer` and `restored`, and
/// checks the peer's all fail with `SessionBehind` while the restored
/// side's are read (apart from `lost` numbers it had already used).
#[cfg(feature = "experimental-spqr")]
fn assert_one_way_dead(peer: &mut Session, restored: &mut Session, rounds: usize, lost: usize) {
    let (pe, re) = (peer.pq_epoch(), restored.pq_epoch());
    let mut refused = 0;
    for i in 0..rounds {
        let m = peer.encrypt(b"unreadable").expect("enc");
        assert_eq!(restored.decrypt(&m, &mut rng()), Err(Error::SessionBehind), "message {i}");
        let r = restored.encrypt(format!("r{i}").as_bytes()).expect("enc");
        match peer.decrypt(&r, &mut rng()) {
            Ok(p) => assert_eq!(p, format!("r{i}").as_bytes()),
            Err(Error::DuplicateMessage) => refused += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(refused, lost);
    assert_eq!((peer.pq_epoch(), restored.pq_epoch()), (pe, re), "the post-quantum ratchet stops");
}

/// SPEC §30.3: the encapsulator (Bob) is restored to `WaitingForEk(1)`
/// with 36 of Alice's 37 key chunks, after Alice had read his ciphertext
/// and finished epoch 1. No DH step happened. Alice's messages now use an
/// epoch Bob never reaches: `SessionBehind`, not `DuplicateMessage` (which
/// apps drop as a replay).
#[cfg(feature = "experimental-spqr")]
#[test]
fn a_restored_encapsulator_the_peer_moved_past_reports_session_behind() {
    let (mut alice, mut bob) = pq_pair();
    for i in 1..36 {
        bob.decrypt(&alice.encrypt(format!("m{i}").as_bytes()).expect("enc"), &mut rng()).expect("dec");
    }
    let key = StorageKey::generate(&mut rng());
    let saved = save(&bob, &key);
    bob.decrypt(&alice.encrypt(b"m36").expect("enc"), &mut rng()).expect("dec");
    for i in 0..40 {
        alice.decrypt(&bob.encrypt(format!("ct{i}").as_bytes()).expect("enc"), &mut rng()).expect("dec");
    }
    assert_eq!(alice.pq_epoch(), Some(1), "Alice finished epoch 1");
    let mut bob = restore(&saved, &key);
    assert_one_way_dead(&mut alice, &mut bob, 60, 40);
}

/// SPEC §30.3: the key owner (Alice) is restored to `CtReceiving(1)` after
/// she had finished epoch 1 and Bob had moved on to `EkSending(2)`.
#[cfg(feature = "experimental-spqr")]
#[test]
fn a_restored_key_owner_the_peer_moved_past_reports_session_behind() {
    let (mut alice, mut bob) = pq_pair();
    for i in 1..40 {
        bob.decrypt(&alice.encrypt(format!("m{i}").as_bytes()).expect("enc"), &mut rng()).expect("dec");
    }
    for i in 0..10 {
        alice.decrypt(&bob.encrypt(format!("ct{i}").as_bytes()).expect("enc"), &mut rng()).expect("dec");
    }
    let key = StorageKey::generate(&mut rng());
    let saved = save(&alice, &key);
    for i in 10..40 {
        alice.decrypt(&bob.encrypt(format!("ct{i}").as_bytes()).expect("enc"), &mut rng()).expect("dec");
    }
    bob.decrypt(&alice.encrypt(b"epoch 2").expect("enc"), &mut rng()).expect("dec");
    assert_eq!(bob.pq_epoch(), Some(1));
    let mut alice = restore(&saved, &key);
    assert_one_way_dead(&mut bob, &mut alice, 60, 1);
}

/// SPEC §30.3: a save two exchanges back. Bob is saved while still
/// collecting Alice's first key, and both sides then finish epochs 1 and
/// 2 (with DH steps in between). Restored Bob gets `SessionBehind`; Alice
/// has retired the epoch Bob sends in and cannot tell his messages from
/// late ones, so she refuses every one as `DuplicateMessage`.
#[cfg(feature = "experimental-spqr")]
#[test]
fn a_restore_two_exchanges_back_is_refused_as_duplicates_by_the_peer() {
    let (mut alice, mut bob) = pq_pair();
    for i in 1..20 {
        bob.decrypt(&alice.encrypt(format!("m{i}").as_bytes()).expect("enc"), &mut rng()).expect("dec");
    }
    let key = StorageKey::generate(&mut rng());
    let saved = save(&bob, &key);
    let mut rounds = 0;
    while alice.pq_epoch() < Some(2) || bob.pq_epoch() < Some(2) {
        for _ in 0..40 {
            bob.decrypt(&alice.encrypt(b"a").expect("enc"), &mut rng()).expect("dec");
        }
        for _ in 0..40 {
            alice.decrypt(&bob.encrypt(b"b").expect("enc"), &mut rng()).expect("dec");
        }
        rounds += 1;
        assert!(rounds < 20, "the exchanges finish");
    }
    let mut bob = restore(&saved, &key);
    assert_eq!(bob.pq_epoch(), Some(0));
    for i in 0..40 {
        let m = alice.encrypt(b"unreadable").expect("enc");
        assert_eq!(bob.decrypt(&m, &mut rng()), Err(Error::SessionBehind), "message {i} to Bob");
        let r = bob.encrypt(b"refused").expect("enc");
        assert_eq!(alice.decrypt(&r, &mut rng()), Err(Error::DuplicateMessage), "message {i} from Bob");
    }
}
