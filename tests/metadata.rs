//! Phase 6 (less metadata): padding, cover messages and sealed sender
//! (SPEC §29, §29; docs/METADATA.md).

use cryptarch::handshake::{PreKeyOptions, PreKeySecrets, PreKeyUpload};
use cryptarch::padding::FRAME_OVERHEAD;
use cryptarch::ratchet::HEADER_LEN;
use cryptarch::sealed::{self, Opened, RecipientKey, RecipientKeyPair, SealingKey, SenderId};
use cryptarch::session::SessionOptions;
use cryptarch::wire::{self, Kind};
use cryptarch::{Error, IdentityKeyPair, Padding, Received, Session, StorageKey};

/// Unix times used for recipient key expiry.
const NOW: u64 = 1_800_000_000;
const NOT_AFTER: u64 = NOW + 7 * 24 * 3600;

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

#[allow(deprecated)]
fn classic() -> IdentityKeyPair {
    IdentityKeyPair::generate_classic(&mut rng())
}

fn hybrid() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rng())
}

struct Bob {
    id: IdentityKeyPair,
    upload: PreKeyUpload,
    prekeys: PreKeySecrets,
}

fn bob_with(id: IdentityKeyPair) -> Bob {
    let (upload, prekeys) = PreKeySecrets::generate(&id, PreKeyOptions::default(), &mut rng());
    Bob { id, upload, prekeys }
}

/// Every kind of session this build can make: classic / hybrid identities,
/// and the Triple Ratchet with `experimental-spqr`.
fn kinds() -> Vec<(bool, bool)> {
    let mut v = vec![(false, false), (true, false)];
    if cfg!(feature = "experimental-spqr") {
        v.extend([(false, true), (true, true)]);
    }
    v
}

fn ids(hybrid_ids: bool) -> (IdentityKeyPair, Bob) {
    if hybrid_ids { (hybrid(), bob_with(hybrid())) } else { (classic(), bob_with(classic())) }
}

/// Alice (with `alice_opts`) starts, Bob (with `bob_opts`) accepts and
/// replies, Alice reads the reply.
fn pair(hybrid_ids: bool, pq: bool, alice_padding: Padding, bob_padding: Padding) -> (Session, Session) {
    let (alice_id, mut b) = ids(hybrid_ids);
    let a_opts = SessionOptions { triple_ratchet: pq, padding: Some(alice_padding), ..SessionOptions::default() };
    let b_opts = SessionOptions { padding: Some(bob_padding), ..SessionOptions::default() };
    let (mut a, first) =
        Session::initiate_with_options(&alice_id, &b.upload.next_bundle(), b"hello", &a_opts, &mut rng())
            .expect("init");
    let (mut s, t) = Session::accept_with_options(&b.id, &mut b.prekeys, &first, &b_opts, &mut rng()).expect("accept");
    assert_eq!(t, b"hello");
    let reply = s.encrypt(b"hi").expect("enc");
    assert_eq!(a.decrypt(&reply, &mut rng()).expect("dec"), b"hi");
    (a, s)
}

// =====================================================================
// Padding (SPEC §29)
// =====================================================================

#[test]
fn padded_messages_of_one_bucket_have_one_size() {
    for (h, pq) in kinds() {
        let (mut a, mut b) = pair(h, pq, Padding::default(), Padding::default());
        assert_eq!(a.padding(), Some(Padding::default()));
        assert_eq!(b.padding(), Some(Padding::default()));
        // Classic sessions have fixed-size headers; compare those directly.
        // (Triple Ratchet headers vary with the ML-KEM chunk they carry.)
        let mut sizes = Vec::new();
        for len in [0usize, 1, 17, 100, 200, 254] {
            let text = vec![0x41; len];
            let m = a.encrypt(&text).expect("enc");
            sizes.push(m.len());
            assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), text, "h={h} pq={pq} len={len}");
        }
        if !pq {
            assert!(sizes.iter().all(|&s| s == sizes[0]), "one bucket: {sizes:?}");
            assert_eq!(sizes[0], 2 + HEADER_LEN + 4 + 256 + 16);
            let m = a.encrypt(&[0x41; 255]).expect("enc");
            assert!(m.len() > sizes[0], "255 bytes is the next bucket");
            assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), vec![0x41; 255]);
        }
        // And back the other way, with larger messages.
        for len in [1000usize, 4096, 70_000] {
            let text: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let m = b.encrypt(&text).expect("enc");
            assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), text);
        }
    }
}

#[test]
fn padding_off_is_the_unpadded_01_format() {
    for (h, pq) in kinds() {
        let (mut a, mut b) = pair(h, pq, Padding::Off, Padding::default());
        assert_eq!(a.padding(), None);
        assert_eq!(b.padding(), None, "the responder follows the initiator");
        let m = a.encrypt(b"abc").expect("enc");
        if !pq {
            assert_eq!(m.len(), 2 + HEADER_LEN + 4 + 3 + 16);
        }
        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), b"abc");
        assert_eq!(a.encrypt_cover(10).err(), Some(Error::NotPadded));
        assert_eq!(b.encrypt_cover(10).err(), Some(Error::NotPadded));
    }
}

#[test]
fn each_side_pads_with_its_own_policy() {
    let (mut a, mut b) = pair(false, false, Padding::default(), Padding::Block(1000));
    assert_eq!(b.padding(), Some(Padding::Block(1000)));
    for len in [0usize, 5, 997, 998, 1500] {
        let m = b.encrypt(&vec![1; len]).expect("enc");
        let body = m.len() - (2 + HEADER_LEN + 4 + 16);
        assert_eq!(body % 1000, 0, "len {len}");
        assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), vec![1; len]);
    }
    // A responder that wants no padding still frames (the session is
    // padded), with no extra bytes.
    let (mut a, mut b) = pair(false, false, Padding::default(), Padding::Off);
    assert_eq!(b.padding(), Some(Padding::Off));
    let m = b.encrypt(b"abc").expect("enc");
    assert_eq!(m.len(), 2 + HEADER_LEN + 4 + 3 + FRAME_OVERHEAD + 16);
    assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), b"abc");
}

#[test]
fn largest_plaintext_fits_padded() {
    let (mut a, mut b) = pair(true, false, Padding::Padme { min_len: 0 }, Padding::Block(u32::MAX));
    let big = vec![7u8; wire::MAX_PLAINTEXT_LEN];
    let m = a.encrypt(&big).expect("enc");
    assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), big);
    let m = b.encrypt(&big).expect("enc");
    assert_eq!(m.len(), 2 + HEADER_LEN + 4 + wire::MAX_CIPHERTEXT_LEN, "the cap, not u32::MAX");
    assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), big);
    assert_eq!(a.encrypt(&vec![0; wire::MAX_PLAINTEXT_LEN + 1]).err(), Some(Error::MessageTooLarge));
    assert_eq!(a.encrypt_cover(wire::MAX_PLAINTEXT_LEN + 1).err(), Some(Error::MessageTooLarge));
}

/// Flag bit 3 is bound to the session (AD suffix; in v2 also the
/// transcript hash), so flipping it in transit makes `accept` fail without
/// using up any prekey.
#[test]
fn the_padding_flag_cannot_be_flipped() {
    for (h, pq) in kinds() {
        for padding in [Padding::default(), Padding::Off] {
            let (alice_id, mut b) = ids(h);
            let opts = SessionOptions { triple_ratchet: pq, padding: Some(padding), ..SessionOptions::default() };
            let (_, first) =
                Session::initiate_with_options(&alice_id, &b.upload.next_bundle(), b"x", &opts, &mut rng())
                    .expect("init");
            assert_eq!(first[2] & 0x08 != 0, !padding.is_off());
            let mut flipped = first.clone();
            flipped[2] ^= 0x08;
            assert_eq!(
                Session::accept(&b.id, &mut b.prekeys, &flipped, &mut rng()).err(),
                Some(Error::Decrypt),
                "h={h} pq={pq} padding={padding:?}"
            );
            Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("genuine still works");
        }
    }
}

#[test]
fn padded_sessions_save_and_restore() {
    let key = StorageKey::generate(&mut rng());
    for (h, pq) in kinds() {
        let (alice_id, mut b) = ids(h);
        let opts =
            SessionOptions { triple_ratchet: pq, padding: Some(Padding::Block(64)), ..SessionOptions::default() };
        let (a, first) =
            Session::initiate_with_options(&alice_id, &b.upload.next_bundle(), b"one", &opts, &mut rng()).expect("i");
        // Alice saved while still awaiting a reply (pending prekey message).
        let mut a =
            Session::import_encrypted(&key, &a.export_encrypted(&key, &mut rng()).expect("e"), &mut rng()).expect("i");
        assert!(a.awaiting_reply());
        assert_eq!(a.padding(), Some(Padding::Block(64)));
        let second = a.encrypt(b"two").expect("enc");
        let (s, t) = Session::accept(&b.id, &mut b.prekeys, &second, &mut rng()).expect("accept");
        assert_eq!(t, b"two");
        let mut s =
            Session::import_encrypted(&key, &s.export_encrypted(&key, &mut rng()).expect("e"), &mut rng()).expect("i");
        assert_eq!(s.padding(), Some(Padding::default()));
        assert_eq!(s.decrypt(&first, &mut rng()).expect("dec"), b"one");
        let reply = s.encrypt(b"three").expect("enc");
        assert_eq!(a.decrypt(&reply, &mut rng()).expect("dec"), b"three");
        let c = a.encrypt_cover(3).expect("cover");
        assert_eq!(s.decrypt_received(&c, &mut rng()), Ok(Received::Cover));
    }
}

// =====================================================================
// Cover messages
// =====================================================================

#[test]
fn cover_messages_look_like_real_ones() {
    for (h, pq) in kinds() {
        let (mut a, mut b) = pair(h, pq, Padding::default(), Padding::default());
        for len in [0usize, 10, 300, 5000] {
            let real = a.encrypt(&vec![9; len]).expect("enc");
            let cover = a.encrypt_cover(len).expect("cover");
            assert_eq!(wire::kind(&real), wire::kind(&cover));
            if !pq {
                assert_eq!(real.len(), cover.len(), "len {len}");
            }
            assert_eq!(b.decrypt_received(&real, &mut rng()), Ok(Received::Message(vec![9; len])));
            assert_eq!(b.decrypt_received(&cover, &mut rng()), Ok(Received::Cover));
        }
        // `decrypt` maps cover to an empty plaintext; replays are still caught.
        let cover = b.encrypt_cover(1).expect("cover");
        assert_eq!(a.decrypt(&cover, &mut rng()).expect("dec"), Vec::<u8>::new());
        assert!(a.decrypt(&cover, &mut rng()).is_err(), "a cover message is used up like any other");
        // Cover messages move the ratchet on like real ones.
        for _ in 0..5 {
            let c = a.encrypt_cover(0).expect("cover");
            assert!(b.decrypt_received(&c, &mut rng()).expect("dec").is_cover());
            let c = b.encrypt_cover(0).expect("cover");
            assert!(a.decrypt_received(&c, &mut rng()).expect("dec").is_cover());
        }
        let m = a.encrypt(b"still fine").expect("enc");
        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), b"still fine");
    }
}

#[test]
fn a_cover_prekey_message_can_start_the_session() {
    let (alice_id, mut b) = ids(true);
    let (mut a, first) = Session::initiate(&alice_id, &b.upload.next_bundle(), b"real", &mut rng()).expect("init");
    let cover = a.encrypt_cover(4).expect("cover");
    assert_eq!(wire::kind(&cover), Ok(Kind::PreKeyMessage));
    assert_eq!(cover.len(), first.len(), "same size as the real first message");
    let (mut s, r) =
        Session::accept_received(&b.id, &mut b.prekeys, &cover, &SessionOptions::default(), &mut rng()).expect("acc");
    assert_eq!(r, Received::Cover);
    assert_eq!(s.decrypt(&first, &mut rng()).expect("dec"), b"real");
}

// =====================================================================
// Sealed sender (SPEC §29)
// =====================================================================

struct Recipient {
    bob: Bob,
    keys: RecipientKeyPair,
    published: Vec<u8>,
}

fn recipient(id: u32) -> Recipient {
    let bob = bob_with(hybrid());
    let (keys, public) = RecipientKeyPair::generate(&bob.id, id, NOT_AFTER, NOW, &mut rng()).expect("generate");
    Recipient { published: public.to_bytes(), bob, keys }
}

fn sealing_key(r: &Recipient) -> SealingKey {
    RecipientKey::from_bytes(&r.published).expect("parse").verify(r.bob.id.public(), NOW).expect("verify")
}

fn open_message(keys: &RecipientKeyPair, env: &[u8]) -> sealed::SealedMessage {
    match sealed::open(keys, env, NOW).expect("open") {
        Opened::Message(m) => m,
        Opened::Cover => panic!("expected a message"),
    }
}

#[test]
fn a_whole_conversation_through_sealed_envelopes() {
    let alice_id = hybrid();
    let mut r = recipient(7);
    let to_bob = sealing_key(&r);
    assert_eq!(to_bob.id(), 7);
    // Bob seals his replies to Alice's recipient key.
    let (alice_keys, alice_pub) = RecipientKeyPair::generate(&alice_id, 1, NOT_AFTER, NOW, &mut rng()).expect("gen");
    let to_alice = alice_pub.verify(alice_id.public(), NOW).expect("verify");

    let (mut a, first) = Session::initiate(&alice_id, &r.bob.upload.next_bundle(), b"hi", &mut rng()).expect("init");
    let env = sealed::seal(&to_bob, alice_id.public(), &first, Padding::default(), NOW, &mut rng()).expect("seal");
    assert_eq!(wire::kind(&env), Ok(Kind::SealedEnvelope));
    assert_eq!(sealed::key_id(&env), Ok(7));
    assert!(wire::decode_incoming(&env).is_err(), "not a session message");

    let m = open_message(&r.keys, &env);
    assert_eq!(m.sender(), SenderId::of(alice_id.public()));
    assert!(m.sender().matches(alice_id.public()));
    let (mut b, t) =
        Session::accept_sealed(&r.bob.id, &mut r.bob.prekeys, &m, &SessionOptions::default(), &mut rng()).expect("acc");
    assert_eq!(t, Received::Message(b"hi".to_vec()));

    for i in 0..10u8 {
        let reply = b.encrypt(&[i; 3]).expect("enc");
        let env =
            sealed::seal(&to_alice, r.bob.id.public(), &reply, Padding::default(), NOW, &mut rng()).expect("seal");
        let m = open_message(&alice_keys, &env);
        assert_eq!(a.decrypt_sealed(&m, &mut rng()), Ok(Received::Message(vec![i; 3])));
        let msg = a.encrypt(&[i]).expect("enc");
        let env = sealed::seal(&to_bob, alice_id.public(), &msg, Padding::default(), NOW, &mut rng()).expect("seal");
        let m = open_message(&r.keys, &env);
        assert_eq!(b.decrypt_sealed(&m, &mut rng()), Ok(Received::Message(vec![i])));
    }
}

#[test]
fn a_false_sender_claim_is_refused() {
    let alice_id = hybrid();
    let mallory_id = hybrid();
    let mut r = recipient(1);
    let to_bob = sealing_key(&r);
    let (mut a, first) = Session::initiate(&alice_id, &r.bob.upload.next_bundle(), b"hi", &mut rng()).expect("init");

    // Mallory's prekey message, sealed claiming to be from Alice.
    let (_, evil) = Session::initiate(&mallory_id, &r.bob.upload.next_bundle(), b"I am Alice", &mut rng()).expect("i");
    let env = sealed::seal(&to_bob, alice_id.public(), &evil, Padding::default(), NOW, &mut rng()).expect("seal");
    let m = open_message(&r.keys, &env);
    assert_eq!(
        Session::accept_sealed(&r.bob.id, &mut r.bob.prekeys, &m, &SessionOptions::default(), &mut rng()).err(),
        Some(Error::SenderMismatch)
    );
    // `accept_sealed` checks even if the options name someone else.
    let lying =
        SessionOptions { expected_sender: Some(SenderId::of(mallory_id.public())), ..SessionOptions::default() };
    assert_eq!(
        Session::accept_sealed(&r.bob.id, &mut r.bob.prekeys, &m, &lying, &mut rng()).err(),
        Some(Error::SenderMismatch)
    );
    // The lower-level option does the same check.
    let opts = SessionOptions { expected_sender: Some(m.sender()), ..SessionOptions::default() };
    assert_eq!(
        Session::accept_with_options(&r.bob.id, &mut r.bob.prekeys, m.unverified_message(), &opts, &mut rng()).err(),
        Some(Error::SenderMismatch)
    );

    // The real one goes through.
    let env = sealed::seal(&to_bob, alice_id.public(), &first, Padding::default(), NOW, &mut rng()).expect("seal");
    let m = open_message(&r.keys, &env);
    let (mut b, _) =
        Session::accept_sealed(&r.bob.id, &mut r.bob.prekeys, &m, &SessionOptions::default(), &mut rng()).expect("acc");

    // A genuine message of Alice's, sealed naming Mallory: refused, and the
    // session is untouched, so the correctly labelled copy still decrypts.
    let msg = a.encrypt(b"two").expect("enc");
    let env = sealed::seal(&to_bob, mallory_id.public(), &msg, Padding::default(), NOW, &mut rng()).expect("seal");
    let m = open_message(&r.keys, &env);
    assert_eq!(b.decrypt_sealed(&m, &mut rng()), Err(Error::SenderMismatch));
    let env = sealed::seal(&to_bob, alice_id.public(), &msg, Padding::default(), NOW, &mut rng()).expect("seal");
    assert_eq!(b.decrypt_sealed(&open_message(&r.keys, &env), &mut rng()), Ok(Received::Message(b"two".to_vec())));
}

#[test]
fn envelopes_hide_message_size_and_kind() {
    let alice_id = hybrid();
    let r = recipient(3);
    let to_bob = sealing_key(&r);
    let mut lens = Vec::new();
    for len in [0usize, 50, 150, 200] {
        let env =
            sealed::seal(&to_bob, alice_id.public(), &vec![1; len], Padding::default(), NOW, &mut rng()).expect("seal");
        lens.push(env.len());
        assert_eq!(
            env.len(),
            sealed::ENVELOPE_OVERHEAD - FRAME_OVERHEAD - SenderId::LEN
                + Padding::default().padded_len(SenderId::LEN + len, usize::MAX)
        );
    }
    assert!(lens.iter().all(|&l| l == lens[0]), "{lens:?}");
    assert_eq!(lens[0], sealed::ENVELOPE_OVERHEAD - FRAME_OVERHEAD - SenderId::LEN + 256);

    // A cover envelope is the same size as a message of that length.
    for len in [0usize, 300, 3000] {
        let real =
            sealed::seal(&to_bob, alice_id.public(), &vec![1; len], Padding::default(), NOW, &mut rng()).expect("seal");
        let cover = sealed::seal_cover(&to_bob, len, Padding::default(), NOW, &mut rng()).expect("cover");
        assert_eq!(real.len(), cover.len());
        assert_eq!(&real[..6], &cover[..6], "same version, kind and key id");
        assert_eq!(sealed::open(&r.keys, &cover, NOW), Ok(Opened::Cover));
    }
}

#[test]
fn envelopes_open_only_for_their_recipient_and_unmodified() {
    let alice_id = hybrid();
    let r = recipient(5);
    let other = recipient(5);
    let to_bob = sealing_key(&r);
    let env = sealed::seal(&to_bob, alice_id.public(), b"secret", Padding::default(), NOW, &mut rng()).expect("seal");
    assert_eq!(open_message(&r.keys, &env).unverified_message(), b"secret");

    // Same key id, different recipient.
    assert_eq!(sealed::open(&other.keys, &env, NOW), Err(Error::Decrypt));
    // A rotated-away key id.
    let rotated = recipient(6);
    assert_eq!(sealed::open(&rotated.keys, &env, NOW), Err(Error::UnknownPreKey));

    // Every byte is covered: header bytes by the AEAD's associated data and
    // the key derivation, the rest by the tag.
    for i in (0..env.len()).step_by(13).chain([env.len() - 1]) {
        let mut t = env.clone();
        t[i] ^= 0x01;
        assert!(sealed::open(&r.keys, &t, NOW).is_err(), "byte {i}");
    }
    let mut t = env.clone();
    t.push(0);
    assert_eq!(sealed::open(&r.keys, &t, NOW), Err(Error::Malformed));
    for n in [0, 1, 2, 6, 38, 1126, 1130, env.len() - 1] {
        assert!(sealed::open(&r.keys, &env[..n], NOW).is_err(), "truncated to {n}");
    }
    let mut v1 = env.clone();
    v1[0] = 1;
    assert!(sealed::open(&r.keys, &v1, NOW).is_err());
}

#[test]
fn recipient_keys_are_signed_by_a_hybrid_identity() {
    let r = recipient(9);
    let key = RecipientKey::from_bytes(&r.published).expect("parse");
    assert_eq!(r.published.len(), sealed::RECIPIENT_KEY_LEN);
    assert_eq!(key.to_bytes(), r.published);
    assert_eq!(wire::kind(&r.published), Ok(Kind::RecipientKey));
    // Someone else's identity: refused.
    assert_eq!(key.verify(hybrid().public(), NOW).err(), Some(Error::InvalidSignature));
    assert_eq!(key.verify(classic().public(), NOW).err(), Some(Error::InvalidSignature));
    // The id, either key, or the signature changed: refused.
    for pos in [2usize, 5, 6, 37, 38, 1000, 1221, 1222, sealed::RECIPIENT_KEY_LEN - 1] {
        let mut t = r.published.clone();
        t[pos] ^= 0x01;
        if let Ok(k) = RecipientKey::from_bytes(&t) {
            assert_eq!(k.verify(r.bob.id.public(), NOW).err(), Some(Error::InvalidSignature), "byte {pos}");
        }
    }
    let mut t = r.published.clone();
    t.push(0);
    assert_eq!(RecipientKey::from_bytes(&t), Err(Error::Malformed));
    assert!(RecipientKey::from_bytes(&r.published[..100]).is_err());
    // Classic identities cannot make one.
    assert_eq!(RecipientKeyPair::generate(&classic(), 1, NOT_AFTER, NOW, &mut rng()).err(), Some(Error::InvalidKey));
}

#[test]
fn recipient_keys_save_and_restore() {
    let key = StorageKey::generate(&mut rng());
    let r = recipient(11);
    let blob = r.keys.export_encrypted(&key, &mut rng()).expect("export");
    let restored = RecipientKeyPair::import_encrypted(&key, &blob).expect("import");
    assert_eq!(restored.id(), 11);
    assert_eq!(restored.not_after(), NOT_AFTER);
    let env =
        sealed::seal(&sealing_key(&r), hybrid().public(), b"x", Padding::default(), NOW, &mut rng()).expect("seal");
    assert_eq!(open_message(&restored, &env).unverified_message(), b"x");
    assert_eq!(
        RecipientKeyPair::import_encrypted(&StorageKey::generate(&mut rng()), &blob).err(),
        Some(Error::Decrypt)
    );
    // Not interchangeable with other kinds of blob.
    let session_blob = pair(false, false, Padding::default(), Padding::default())
        .0
        .export_encrypted(&key, &mut rng())
        .expect("export");
    assert_eq!(RecipientKeyPair::import_encrypted(&key, &session_blob).err(), Some(Error::Malformed));
    assert_eq!(Session::import_encrypted(&key, &blob, &mut rng()).err(), Some(Error::Malformed));
    assert!(!format!("{restored:?}").contains(&format!("{:?}", key.to_bytes())));
}

/// Sizes recorded in SPEC §29 and docs/METADATA.md.
#[test]
fn sizes() {
    assert_eq!(sealed::ENVELOPE_OVERHEAD, 1180);
    assert_eq!(sealed::RECIPIENT_KEY_LEN, 4603);
    let alice_id = hybrid();
    let mut r = recipient(1);
    let to_bob = sealing_key(&r);
    let (mut a, first) = Session::initiate(&alice_id, &r.bob.upload.next_bundle(), b"hi", &mut rng()).expect("init");
    let env_first =
        sealed::seal(&to_bob, alice_id.public(), &first, Padding::default(), NOW, &mut rng()).expect("seal");
    let (mut b, _) = Session::accept(&r.bob.id, &mut r.bob.prekeys, &first, &mut rng()).expect("accept");
    let reply = b.encrypt(b"ok").expect("enc");
    a.decrypt(&reply, &mut rng()).expect("dec");
    let m = a.encrypt(b"ok").expect("enc");
    let env = sealed::seal(&to_bob, alice_id.public(), &m, Padding::default(), NOW, &mut rng()).expect("seal");
    println!(
        "short message: {} bytes, sealed {}; v2 prekey message: {}, sealed {}",
        m.len(),
        env.len(),
        first.len(),
        env_first.len()
    );
    assert_eq!((m.len(), env.len()), (318, 1498));
    assert_eq!(first.len(), 3660 + 256, "SPEC §26.5 size with a 256-byte padded body");
}

// =====================================================================
// Review follow-ups (PR 7)
// =====================================================================

/// H2: by default only version-2 sessions are padded, so a classic
/// initiator still reaches a 0.1.0-alpha (classic) responder.
#[test]
fn default_pads_only_v2_sessions() {
    let (a_id, mut b) = ids(false);
    let (a, first) = Session::initiate(&a_id, &b.upload.next_bundle(), b"x", &mut rng()).expect("init");
    assert_eq!(a.padding(), None, "classic to classic: 0.1 format");
    assert_eq!(first[2] & 0x08, 0);
    let (s, _) = Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("accept");
    assert_eq!(s.padding(), None);
    // Any hybrid identity on either side: padded.
    for (alice, mut bob) in [(hybrid(), bob_with(classic())), (classic(), bob_with(hybrid())), ids(true)] {
        let (a, _) = Session::initiate(&alice, &bob.upload.next_bundle(), b"x", &mut rng()).expect("init");
        assert_eq!(a.padding(), Some(Padding::default()));
    }
    // An explicit policy pads classic sessions too.
    let opts = SessionOptions { padding: Some(Padding::default()), ..SessionOptions::default() };
    let (a, _) = Session::initiate_with_options(&a_id, &b.upload.next_bundle(), b"x", &opts, &mut rng()).expect("i");
    assert_eq!(a.padding(), Some(Padding::default()));
}

/// M1: `require_padding` on either side refuses an unpadded session.
#[test]
fn require_padding_refuses_unpadded_sessions() {
    let require = SessionOptions { require_padding: true, ..SessionOptions::default() };
    // Initiator: classic default would be unpadded.
    let (a_id, mut b) = ids(false);
    assert_eq!(
        Session::initiate_with_options(&a_id, &b.upload.next_bundle(), b"x", &require, &mut rng()).err(),
        Some(Error::NotPadded)
    );
    // Responder: refuses Alice's `Padding::Off` before using any prekey.
    let (a_id, mut b) = ids(true);
    let off = SessionOptions { padding: Some(Padding::Off), ..SessionOptions::default() };
    let (_, first) = Session::initiate_with_options(&a_id, &b.upload.next_bundle(), b"x", &off, &mut rng()).expect("i");
    assert_eq!(
        Session::accept_with_options(&b.id, &mut b.prekeys, &first, &require, &mut rng()).err(),
        Some(Error::NotPadded)
    );
    Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("prekeys unchanged");
    // A padded session passes.
    let (_, first) = Session::initiate(&a_id, &b.upload.next_bundle(), b"x", &mut rng()).expect("init");
    Session::accept_with_options(&b.id, &mut b.prekeys, &first, &require, &mut rng()).expect("accept");
}

/// M2: recipient keys carry a signed expiry.
#[test]
fn recipient_keys_expire() {
    let r = recipient(2);
    let key = RecipientKey::from_bytes(&r.published).expect("parse");
    assert_eq!(key.not_after, NOT_AFTER);
    assert_eq!(key.verify(r.bob.id.public(), NOT_AFTER).expect("last second").not_after(), NOT_AFTER);
    assert_eq!(key.verify(r.bob.id.public(), NOT_AFTER + 1).err(), Some(Error::KeyExpired));
    // The time is signed: extending it breaks the signature.
    let mut later = key.clone();
    later.not_after = u64::MAX;
    assert_eq!(later.verify(r.bob.id.public(), NOW).err(), Some(Error::InvalidSignature));
    let mut bytes = r.published.clone();
    bytes[6] ^= 0x01; // high byte of not_after
    let k = RecipientKey::from_bytes(&bytes).expect("parse");
    assert_eq!(k.verify(r.bob.id.public(), NOW).err(), Some(Error::InvalidSignature));
}

// =====================================================================
// Pre-release fixes
// =====================================================================

/// Issue #30: expiry is enforced past the first `verify`. A sender that
/// cached a `SealingKey` cannot keep sealing to it, and the recipient's
/// `open` refuses envelopes once the grace period after `not_after` ends,
/// also for a key restored from storage.
#[test]
fn sealed_sender_enforces_expiry_when_sealing_and_opening() {
    let r = recipient(30);
    let to_bob = sealing_key(&r);
    let alice = hybrid();
    // Sealing: allowed up to the last second, refused after.
    let env = sealed::seal(&to_bob, alice.public(), b"x", Padding::default(), NOT_AFTER, &mut rng()).expect("seal");
    assert_eq!(
        sealed::seal(&to_bob, alice.public(), b"x", Padding::default(), NOT_AFTER + 1, &mut rng()).err(),
        Some(Error::KeyExpired)
    );
    assert_eq!(
        sealed::seal_cover(&to_bob, 10, Padding::default(), NOT_AFTER + 1, &mut rng()).err(),
        Some(Error::KeyExpired)
    );
    // Opening: envelopes in flight still open during the grace period.
    assert_eq!(r.keys.not_after(), NOT_AFTER);
    let last = NOT_AFTER + sealed::OPEN_GRACE;
    assert!(matches!(sealed::open(&r.keys, &env, last), Ok(Opened::Message(_))));
    assert_eq!(sealed::open(&r.keys, &env, last + 1), Err(Error::KeyExpired));
    // The expiry survives export and import.
    let key = StorageKey::generate(&mut rng());
    let blob = r.keys.export_encrypted(&key, &mut rng()).expect("export");
    let restored = RecipientKeyPair::import_encrypted(&key, &blob).expect("import");
    assert_eq!(restored.not_after(), NOT_AFTER);
    assert!(matches!(sealed::open(&restored, &env, last), Ok(Opened::Message(_))));
    assert_eq!(sealed::open(&restored, &env, last + 1), Err(Error::KeyExpired));
    // `not_after + OPEN_GRACE` saturates instead of wrapping around: a
    // same-id key with `not_after = u64::MAX` gets past the expiry check
    // (and fails only because the envelope is not for it).
    let (forever, _) = RecipientKeyPair::generate_unchecked(&hybrid(), 30, u64::MAX, &mut rng()).expect("generate");
    assert_eq!(sealed::open(&forever, &env, u64::MAX), Err(Error::Decrypt));
}

/// Issue #30: a "never expires" key, or one valid for longer than
/// `MAX_KEY_LIFETIME`, is refused when a sender verifies it.
#[test]
fn recipient_keys_have_a_maximum_lifetime() {
    let bob = hybrid();
    for (not_after, ok) in
        [(NOW + sealed::MAX_KEY_LIFETIME, true), (NOW + sealed::MAX_KEY_LIFETIME + 1, false), (u64::MAX, false)]
    {
        let (_, public) = RecipientKeyPair::generate_unchecked(&bob, 1, not_after, &mut rng()).expect("generate");
        let r = public.verify(bob.public(), NOW);
        if ok {
            r.expect("within the cap");
        } else {
            assert_eq!(r.err(), Some(Error::InvalidKey), "not_after {not_after}");
        }
    }
}

/// Issue #29: `require_padding` also refuses this side's own policy when it
/// never adds a byte, so a responder cannot insist on padding and then send
/// exact-length replies.
#[test]
fn require_padding_refuses_an_exact_own_policy() {
    for exact in [Padding::Off, Padding::Block(0), Padding::Block(1)] {
        assert!(exact.is_exact());
        let own = SessionOptions { require_padding: true, padding: Some(exact), ..SessionOptions::default() };
        // Responder: Alice's prekey message is padded, but Bob's own policy
        // would not pad his replies. Refused before any prekey is used.
        let (a_id, mut b) = ids(true);
        let (_, first) = Session::initiate(&a_id, &b.upload.next_bundle(), b"x", &mut rng()).expect("init");
        assert_eq!(
            Session::accept_with_options(&b.id, &mut b.prekeys, &first, &own, &mut rng()).err(),
            Some(Error::NotPadded),
            "responder {exact:?}"
        );
        Session::accept(&b.id, &mut b.prekeys, &first, &mut rng()).expect("prekeys unchanged");
        // Initiator: the same policy is refused too.
        let (a_id, mut b) = ids(true);
        assert_eq!(
            Session::initiate_with_options(&a_id, &b.upload.next_bundle(), b"x", &own, &mut rng()).err(),
            Some(Error::NotPadded),
            "initiator {exact:?}"
        );
    }
    // Policies that pad still pass on both sides.
    assert!(!Padding::Block(2).is_exact() && !Padding::default().is_exact());
    for p in [Padding::Block(160), Padding::default()] {
        let opts = SessionOptions { require_padding: true, padding: Some(p), ..SessionOptions::default() };
        let (a_id, mut b) = ids(true);
        let (_, first) =
            Session::initiate_with_options(&a_id, &b.upload.next_bundle(), b"x", &opts, &mut rng()).expect("init");
        Session::accept_with_options(&b.id, &mut b.prekeys, &first, &opts, &mut rng()).expect("accept");
    }
}

/// Review of PR 40 (L-5): the recipient gets the same lifetime checks as
/// its senders when it makes a key, instead of publishing one that every
/// sender refuses.
#[test]
fn generate_checks_the_lifetime() {
    let bob = hybrid();
    let make = |not_after| RecipientKeyPair::generate(&bob, 1, not_after, NOW, &mut rng()).err();
    assert_eq!(make(NOW + sealed::MAX_KEY_LIFETIME), None);
    assert_eq!(make(NOW), None);
    assert_eq!(make(NOW - 1), Some(Error::KeyExpired));
    assert_eq!(make(NOW + sealed::MAX_KEY_LIFETIME + 1), Some(Error::InvalidKey));
    assert_eq!(make(u64::MAX), Some(Error::InvalidKey));
}
