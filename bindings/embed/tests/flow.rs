//! End-to-end flow through the facade, as every binding uses it.

use std::sync::Arc;

use cryptarch_embed::*;
use zeroize::Zeroizing;

fn s(b: &[u8]) -> SecretBytes {
    Zeroizing::new(b.to_vec())
}

fn setup() -> (Arc<Identity>, Arc<Identity>, Arc<PreKeyStore>, PreKeyUpload) {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let store = PreKeyStore::new(&bob, 3).expect("store");
    let upload = store.upload(&bob).expect("upload");
    (alice, bob, store, upload)
}

/// The plaintext of a real (not cover) message.
fn text(m: Option<SecretBytes>) -> Vec<u8> {
    m.expect("a real message, not cover").to_vec()
}

fn opts() -> SessionOptions {
    SessionOptions::default()
}

#[test]
fn conversation_and_storage() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    assert!(alice.is_hybrid());
    assert_eq!(upload.bundles.len(), 3);
    assert_eq!(upload.identity, bob.public_key());
    assert_eq!(message_kind(upload.bundles[0].clone())?, MessageKind::PreKeyBundle);

    let started = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi Bob"), opts())?;
    assert_eq!(message_kind(started.message.clone())?, MessageKind::PreKeyMessage);
    // The replay-cache id: 32 bytes, the same every time, only for prekey messages.
    let id = handshake_id(started.message.clone())?;
    assert_eq!(id.len(), HANDSHAKE_ID_LEN);
    assert_eq!(handshake_id(started.message.clone())?, id);
    assert!(handshake_id(upload.bundles[0].clone()).is_err());
    assert!(handshake_id(vec![0xff]).is_err());
    let accepted = accept_session(&bob, &store, started.message, opts())?;
    assert_eq!(text(accepted.plaintext), b"hi Bob");
    assert_eq!(store.one_time_prekeys_remaining()?, 2);

    let (a, b) = (started.session, accepted.session);
    assert_eq!(a.safety_number()?, b.safety_number()?);
    assert_eq!(a.safety_number()?, safety_number(alice.public_key(), bob.public_key())?);
    assert_eq!(b.remote_identity()?, alice.public_key());
    assert_eq!(a.protocol_version()?, 2);

    let reply = b.encrypt(s(b"hi Alice"))?;
    assert_eq!(message_kind(reply.clone())?, MessageKind::Message);
    assert_eq!(text(a.decrypt(reply.clone())?), b"hi Alice");
    assert_eq!(a.decrypt(reply), Err(PqError::DuplicateMessage));

    // Save and restore everything.
    let key = generate_storage_key();
    assert_eq!(key.len(), STORAGE_KEY_LEN);
    let a2 = Session::import_encrypted(key.clone(), a.export_encrypted(key.clone())?, Some(a.save_marker()?))?;
    assert_eq!(a2.save_marker()?, a.save_marker()?);
    assert_eq!(a.save_marker()?.len(), SAVE_MARKER_LEN);
    let bob2 = Identity::import_encrypted(key.clone(), bob.export_encrypted(key.clone())?)?;
    assert_eq!(bob2.public_key(), bob.public_key());
    let store2 =
        PreKeyStore::import_encrypted(key.clone(), store.export_encrypted(key.clone())?, Some(store.save_marker()?))?;
    assert_eq!(store2.one_time_prekeys_remaining()?, 2);
    let m = a2.encrypt(s(b"after restore"))?;
    assert_eq!(text(b.decrypt(m)?), b"after restore");

    // Wrong keys and bad input.
    assert_eq!(Session::import_encrypted(s(&[0; 31]), vec![], None).err(), Some(PqError::InvalidStorageKey));
    assert_eq!(
        Session::import_encrypted(generate_storage_key(), a.export_encrypted(key.clone())?, None).err(),
        Some(PqError::Decrypt)
    );
    let mut forged = a2.encrypt(s(b"x"))?;
    *forged.last_mut().expect("nonempty") ^= 1;
    assert_eq!(b.decrypt(forged), Err(PqError::Decrypt));
    // A session blob is not a prekey blob.
    assert_eq!(
        PreKeyStore::import_encrypted(key.clone(), a.export_encrypted(key.clone())?, None).err(),
        Some(PqError::Malformed)
    );
    // A save marker has a fixed length.
    assert_eq!(
        Session::import_encrypted(key.clone(), a.export_encrypted(key)?, Some(vec![0; SAVE_MARKER_LEN - 1])).err(),
        Some(PqError::InvalidArgument)
    );
    Ok(())
}

/// Security review of PR 8, H1: an older blob would reuse message keys and
/// nonces (c1 XOR c2 = p1 XOR p2). It is refused once the app passes the
/// save marker of the newest blob it saved.
#[test]
fn restoring_an_older_session_blob_is_refused() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    let b = accept_session(&bob, &store, st.message, opts())?.session;
    let a = st.session;
    a.decrypt(b.encrypt(s(b"reply"))?)?;

    let key = generate_storage_key();
    let old = a.export_encrypted(key.clone())?;
    let old_marker = a.save_marker()?;
    let _c1 = a.encrypt(s(b"first secret"))?;
    let newest = a.save_marker()?;
    assert_ne!(newest, old_marker);
    assert_eq!(newest[..16], old_marker[..16], "same session, same id");
    let saved = a.export_encrypted(key.clone())?;

    assert_eq!(
        Session::import_encrypted(key.clone(), old.clone(), Some(newest.clone())).err(),
        Some(PqError::StaleState)
    );
    assert!(Session::import_encrypted(key.clone(), saved, Some(newest.clone())).is_ok());

    // The id and counter are authenticated: changing either in the blob
    // breaks the MAC. (The counter's last byte is at 5 + 16 + 7.)
    for at in [5, 28] {
        let mut bumped = old.clone();
        bumped[at] ^= 0x80;
        assert_eq!(Session::import_encrypted(key.clone(), bumped, Some(newest.clone())).err(), Some(PqError::Decrypt));
    }
    Ok(())
}

/// Re-review of PR 8, N1: after a new session with the same contact, a
/// backup of the earlier session must still be refused, even though the
/// new session's counter is small.
#[test]
fn a_backup_of_an_earlier_session_is_refused() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let key = generate_storage_key();
    let first = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    for _ in 0..5 {
        first.session.encrypt(s(b"more"))?;
    }
    let backup = first.session.export_encrypted(key.clone())?;

    // A new session replaces it, and the app stores the new marker.
    let second = initiate_session(&alice, upload.bundles[1].clone(), s(b"hi again"), opts())?;
    let marker = second.session.save_marker()?;
    assert_eq!(Session::import_encrypted(key.clone(), backup, Some(marker.clone())).err(), Some(PqError::StaleState));

    // Re-review N2: a blob saved for another contact does not load under
    // this contact's marker either.
    let carol_upload = PreKeyStore::new(&bob, 1)?.upload(&bob)?;
    let other = initiate_session(&alice, carol_upload.bundles[0].clone(), s(b"x"), opts())?;
    for _ in 0..10 {
        other.session.encrypt(s(b"more"))?;
    }
    let other_blob = other.session.export_encrypted(key.clone())?;
    assert_eq!(Session::import_encrypted(key.clone(), other_blob, Some(marker)).err(), Some(PqError::StaleState));

    // And a new prekey store's marker refuses an earlier store's blob.
    let old_store = store.export_encrypted(key.clone())?;
    let new_store = PreKeyStore::new(&bob, 1)?;
    assert_eq!(
        PreKeyStore::import_encrypted(key, old_store, Some(new_store.save_marker()?)).err(),
        Some(PqError::StaleState)
    );
    Ok(())
}

#[test]
fn restoring_an_older_prekey_store_is_refused() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let key = generate_storage_key();
    let old = store.export_encrypted(key.clone())?;
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    accept_session(&bob, &store, st.message, opts())?;
    let newest = store.save_marker()?;
    assert_eq!(PreKeyStore::import_encrypted(key, old, Some(newest)).err(), Some(PqError::StaleState));
    Ok(())
}

#[test]
fn one_time_bundles_are_single_use_and_last_resort_works() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let s1 = initiate_session(&alice, upload.bundles[1].clone(), s(b"1"), opts())?;
    let s2 = initiate_session(&alice, upload.bundles[1].clone(), s(b"2"), opts())?;
    accept_session(&bob, &store, s1.message, opts())?;
    assert_eq!(accept_session(&bob, &store, s2.message, opts()).err(), Some(PqError::UnknownPreKey));

    for _ in 0..3 {
        let st = initiate_session(&alice, upload.last_resort_bundle.clone(), s(b"lr"), opts())?;
        assert_eq!(text(accept_session(&bob, &store, st.message, opts())?.plaintext), b"lr");
    }
    Ok(())
}

#[test]
fn top_up_rotate_and_reupload() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    store.add_one_time_prekeys(&bob, 2)?;
    store.rotate_signed_prekeys(&bob)?;
    let up2 = store.upload(&bob)?;
    assert_eq!(up2.bundles.len(), 5);
    assert_eq!(store.one_time_prekeys_remaining()?, 5);
    // Bundles from one rotation ago still work (previous signed prekey kept).
    for bundle in [upload.bundles[0].clone(), up2.bundles[4].clone(), up2.last_resort_bundle] {
        let st = initiate_session(&alice, bundle, s(b"m"), opts())?;
        accept_session(&bob, &store, st.message, opts())?;
    }
    assert_eq!(store.add_one_time_prekeys(&bob, MAX_ONE_TIME_PREKEYS_PER_CALL + 1), Err(PqError::InvalidArgument));
    Ok(())
}

/// Security review of PR 8, M4: signed and last-resort prekeys older than
/// SIGNED_PREKEY_GENERATIONS_KEPT rotations are deleted, also across a save.
#[test]
fn rotation_deletes_old_signed_and_last_resort_prekeys() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let key = generate_storage_key();
    let first_lr = upload.last_resort_bundle.clone();
    store.rotate_signed_prekeys(&bob)?;
    let second_lr = store.upload(&bob)?.last_resort_bundle;

    // Save and restore between rotations: the history survives.
    let store =
        PreKeyStore::import_encrypted(key.clone(), store.export_encrypted(key.clone())?, Some(store.save_marker()?))?;
    let size_before = store.export_encrypted(key.clone())?.len();
    store.rotate_signed_prekeys(&bob)?;

    let st = initiate_session(&alice, first_lr, s(b"old"), opts())?;
    assert_eq!(accept_session(&bob, &store, st.message, opts()).err(), Some(PqError::UnknownPreKey));
    let st = initiate_session(&alice, second_lr, s(b"previous"), opts())?;
    accept_session(&bob, &store, st.message, opts())?;

    for _ in 0..20 {
        store.rotate_signed_prekeys(&bob)?;
    }
    let size_after = store.export_encrypted(key)?.len();
    assert!(size_after <= size_before + 64, "store grew from {size_before} to {size_after} bytes");
    Ok(())
}

#[test]
fn options_pinning_signatures_and_pq_ratchet() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let mallory = Identity::generate();

    let pin_wrong = SessionOptions { pinned_peer: Some(mallory.public_key()), ..Default::default() };
    assert_eq!(
        initiate_session(&alice, upload.bundles[0].clone(), s(b"x"), pin_wrong).err(),
        Some(PqError::IdentityChanged)
    );

    let strict = SessionOptions { require_initiator_signature: true, ..Default::default() };
    let unsigned = initiate_session(&alice, upload.bundles[0].clone(), s(b"x"), opts())?;
    assert_eq!(accept_session(&bob, &store, unsigned.message, strict.clone()).err(), Some(PqError::InvalidSignature));

    let pq = SessionOptions {
        post_quantum_ratchet: true,
        sign_initiator: true,
        pinned_peer: Some(bob.public_key()),
        ..Default::default()
    };
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"pq"), pq)?;
    let r = accept_session(&bob, &store, st.message, strict)?;
    assert!(r.session.initiator_signed()?);
    assert!(st.session.has_post_quantum_ratchet()? && r.session.has_post_quantum_ratchet()?);
    for i in 0..20u8 {
        let (from, to) = if i % 3 == 0 { (&r.session, &st.session) } else { (&st.session, &r.session) };
        assert_eq!(text(to.decrypt(from.encrypt(s(&[i; 100]))?)?), &[i; 100]);
    }
    Ok(())
}

/// Security review of PR 8, L6.
#[test]
fn accepted_session_debug_hides_the_plaintext() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"TOP-SECRET-TEXT"), opts())?;
    let r = accept_session(&bob, &store, st.message, opts())?;
    let shown = format!("{r:?}");
    assert!(!shown.contains("84, 79, 80") && !shown.contains("TOP-SECRET"), "{shown}");
    Ok(())
}

#[test]
fn objects_are_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<Identity>();
    check::<PreKeyStore>();
    check::<Session>();
}

#[test]
fn error_codes_are_stable() {
    assert_eq!(PqError::InvalidKey.code(), 1);
    assert_eq!(PqError::IdentityChanged.code(), 18);
    assert_eq!(PqError::InvalidStorageKey.code(), 19);
    assert_eq!(PqError::StaleState.code(), 21);
    assert_eq!(PqError::Internal.code(), 99);
    assert!(message_kind(vec![0xff]).is_err());
}

/// Phase 6: cover messages look like real ones but are reported as cover.
#[test]
fn cover_messages_and_padding() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let o = SessionOptions { require_padding: true, ..Default::default() };
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), o.clone())?;
    let r = accept_session(&bob, &store, st.message, o)?;
    assert!(st.session.is_padded()? && r.session.is_padded()?);
    let cover = st.session.encrypt_cover(5)?;
    let real = st.session.encrypt(s(b"hello"))?;
    assert_eq!(cover.len(), real.len());
    assert_eq!(r.session.decrypt(cover)?, None);
    assert_eq!(text(r.session.decrypt(real)?), b"hello");
    Ok(())
}

/// Re-review of PR 8, N6: the marker returned with a blob describes that
/// blob, whatever other threads do between saves.
#[test]
fn export_with_marker_matches_its_blob() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let key = generate_storage_key();
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    let r = accept_session(&bob, &store, st.message, opts())?;
    let saved = r.session.export_with_marker(key.clone())?;
    // Another thread decrypts after the save.
    r.session.decrypt(st.session.encrypt(s(b"later"))?)?;
    assert_ne!(saved.save_marker, r.session.save_marker()?);
    let back = Session::import_encrypted(key.clone(), saved.blob, Some(saved.save_marker))?;
    assert_eq!(back.remote_identity()?, alice.public_key());
    let p = store.export_with_marker(key.clone())?;
    assert!(PreKeyStore::import_encrypted(key, p.blob, Some(p.save_marker)).is_ok());
    Ok(())
}

/// Re-review of PR 8, N5: a cover message sent before the contact replies
/// is a prekey message, and may be the first one the contact receives.
#[test]
fn a_cover_prekey_message_starts_a_session_with_no_plaintext() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"lost in transit"), opts())?;
    let cover = st.session.encrypt_cover(15)?;
    assert_eq!(message_kind(cover.clone())?, MessageKind::PreKeyMessage);
    let r = accept_session(&bob, &store, cover, opts())?;
    assert_eq!(r.plaintext, None);
    assert_eq!(text(r.session.decrypt(st.session.encrypt(s(b"real"))?)?), b"real");
    Ok(())
}

/// Length of the AEAD body (without its tag) of a session message: the
/// `ct_len` field holds body and tag together.
fn framed(w: &[u8]) -> usize {
    (2..w.len() - 4)
        .find(|&i| u32::from_be_bytes(w[i..i + 4].try_into().expect("4 bytes")) as usize == w.len() - i - 4)
        .map(|i| w.len() - i - 4 - 16)
        .expect("ct_len")
}

/// Review H1 (PR #8), issue #32: even when the app skips the save-marker
/// check (no marker kept, so `None`), restoring an older blob and sending
/// no longer reuses a keystream. The core salts a restored session's
/// message keys (SPEC §30).
#[test]
fn restoring_an_old_blob_without_a_marker_does_not_reuse_the_keystream() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    let b = accept_session(&bob, &store, st.message, opts())?.session;
    let a = st.session;
    a.decrypt(b.encrypt(s(b"hello"))?)?;

    let key = generate_storage_key();
    let backup = a.export_encrypted(key.clone())?;
    let p1: &[u8] = b"see you at the cafe at 10, ok?";
    let p2: &[u8] = b"my new PIN for the vault: 7391";
    let w1 = a.encrypt(s(p1))?;
    let old = Session::import_encrypted(key, backup, None)?;
    let w2 = old.encrypt(s(p2))?;

    // Padded messages put the plaintext at the start of the frame, so look
    // for p1 XOR p2 anywhere in c1 XOR c2, not just before the tag.
    let (c1, c2) = (&w1[w1.len() - 16 - framed(&w1)..w1.len() - 16], &w2[w2.len() - 16 - framed(&w2)..w2.len() - 16]);
    let xc: Vec<u8> = c1.iter().zip(c2).map(|(x, y)| x ^ y).collect();
    let xp: Vec<u8> = p1.iter().zip(p2).map(|(x, y)| x ^ y).collect();
    assert!(!xc.windows(xp.len()).any(|w| w == xp.as_slice()), "keystream reused");

    assert_eq!(text(b.decrypt(w1)?), p1);
    assert_eq!(b.decrypt(w2).err(), Some(PqError::DuplicateMessage));
    let w3 = old.encrypt(s(b"again"))?;
    assert_eq!(text(b.decrypt(w3)?), b"again");
    Ok(())
}
