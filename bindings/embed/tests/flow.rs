//! End-to-end flow through the facade, as every binding uses it.

use std::sync::Arc;

use pqratchet_embed::*;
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
    let accepted = accept_session(&bob, &store, started.message, opts())?;
    assert_eq!(accepted.plaintext.as_slice(), b"hi Bob");
    assert_eq!(store.one_time_prekeys_remaining()?, 2);

    let (a, b) = (started.session, accepted.session);
    assert_eq!(a.safety_number()?, b.safety_number()?);
    assert_eq!(a.safety_number()?, safety_number(alice.public_key(), bob.public_key())?);
    assert_eq!(b.remote_identity()?, alice.public_key());
    assert_eq!(a.protocol_version()?, 2);

    let reply = b.encrypt(s(b"hi Alice"))?;
    assert_eq!(message_kind(reply.clone())?, MessageKind::Message);
    assert_eq!(a.decrypt(reply.clone())?.as_slice(), b"hi Alice");
    assert_eq!(a.decrypt(reply), Err(PqError::DuplicateMessage));

    // Save and restore everything.
    let key = generate_storage_key();
    assert_eq!(key.len(), STORAGE_KEY_LEN);
    let a2 = Session::import_encrypted(key.clone(), a.export_encrypted(key.clone())?, a.generation()?)?;
    assert_eq!(a2.generation()?, a.generation()?);
    let bob2 = Identity::import_encrypted(key.clone(), bob.export_encrypted(key.clone())?)?;
    assert_eq!(bob2.public_key(), bob.public_key());
    let store2 = PreKeyStore::import_encrypted(key.clone(), store.export_encrypted(key.clone())?, store.generation()?)?;
    assert_eq!(store2.one_time_prekeys_remaining()?, 2);
    let m = a2.encrypt(s(b"after restore"))?;
    assert_eq!(b.decrypt(m)?.as_slice(), b"after restore");

    // Wrong keys and bad input.
    assert_eq!(Session::import_encrypted(s(&[0; 31]), vec![], 0).err(), Some(PqError::InvalidStorageKey));
    assert_eq!(
        Session::import_encrypted(generate_storage_key(), a.export_encrypted(key.clone())?, 0).err(),
        Some(PqError::Decrypt)
    );
    let mut forged = a2.encrypt(s(b"x"))?;
    *forged.last_mut().expect("nonempty") ^= 1;
    assert_eq!(b.decrypt(forged), Err(PqError::Decrypt));
    // A session blob is not a prekey blob.
    assert_eq!(PreKeyStore::import_encrypted(key.clone(), a.export_encrypted(key)?, 0).err(), Some(PqError::Malformed));
    Ok(())
}

/// Security review of PR 8, H1: an older blob would reuse message keys and
/// nonces (c1 XOR c2 = p1 XOR p2). It is refused once the app passes the
/// newest generation it saved.
#[test]
fn restoring_an_older_session_blob_is_refused() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    let b = accept_session(&bob, &store, st.message, opts())?.session;
    let a = st.session;
    a.decrypt(b.encrypt(s(b"reply"))?)?;

    let key = generate_storage_key();
    let old = a.export_encrypted(key.clone())?;
    let old_generation = a.generation()?;
    let _c1 = a.encrypt(s(b"first secret"))?;
    let newest = a.generation()?;
    assert!(newest > old_generation);
    let saved = a.export_encrypted(key.clone())?;

    assert_eq!(Session::import_encrypted(key.clone(), old.clone(), newest).err(), Some(PqError::StaleState));
    assert!(Session::import_encrypted(key.clone(), saved, newest).is_ok());

    // The counter is authenticated: raising it in the blob breaks the MAC.
    let mut bumped = old;
    bumped[12] ^= 0x80;
    assert_eq!(Session::import_encrypted(key, bumped, newest).err(), Some(PqError::Decrypt));
    Ok(())
}

#[test]
fn restoring_an_older_prekey_store_is_refused() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let key = generate_storage_key();
    let old = store.export_encrypted(key.clone())?;
    let st = initiate_session(&alice, upload.bundles[0].clone(), s(b"hi"), opts())?;
    accept_session(&bob, &store, st.message, opts())?;
    let newest = store.generation()?;
    assert_eq!(PreKeyStore::import_encrypted(key, old, newest).err(), Some(PqError::StaleState));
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
        assert_eq!(accept_session(&bob, &store, st.message, opts())?.plaintext.as_slice(), b"lr");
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
    let store = PreKeyStore::import_encrypted(key.clone(), store.export_encrypted(key.clone())?, store.generation()?)?;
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
        assert_eq!(to.decrypt(from.encrypt(s(&[i; 100]))?)?.as_slice(), &[i; 100]);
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
    assert_eq!(r.session.decrypt_received(cover)?, None);
    assert_eq!(r.session.decrypt_received(real)?.as_deref().map(Vec::as_slice), Some(&b"hello"[..]));
    Ok(())
}
