//! End-to-end flow through the facade, as every binding uses it.

use pqratchet_embed::*;

fn setup() -> (std::sync::Arc<Identity>, std::sync::Arc<Identity>, std::sync::Arc<PreKeyStore>, PreKeyUpload) {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let store = PreKeyStore::new(&bob, 3).expect("store");
    let upload = store.upload(&bob).expect("upload");
    (alice, bob, store, upload)
}

#[test]
fn conversation_and_storage() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    assert!(alice.is_hybrid());
    assert_eq!(upload.bundles.len(), 3);
    assert_eq!(upload.identity, bob.public_key());
    assert_eq!(message_kind(upload.bundles[0].clone())?, MessageKind::PreKeyBundle);

    let started = initiate_session(&alice, upload.bundles[0].clone(), b"hi Bob".to_vec(), SessionOptions::default())?;
    assert_eq!(message_kind(started.message.clone())?, MessageKind::PreKeyMessage);
    let accepted = accept_session(&bob, &store, started.message, SessionOptions::default())?;
    assert_eq!(accepted.plaintext, b"hi Bob");
    assert_eq!(store.one_time_prekeys_remaining()?, 2);

    let (a, b) = (started.session, accepted.session);
    assert_eq!(a.safety_number()?, b.safety_number()?);
    assert_eq!(a.safety_number()?, safety_number(alice.public_key(), bob.public_key())?);
    assert_eq!(b.remote_identity()?, alice.public_key());
    assert_eq!(a.protocol_version()?, 2);

    let reply = b.encrypt(b"hi Alice".to_vec())?;
    assert_eq!(message_kind(reply.clone())?, MessageKind::Message);
    assert_eq!(a.decrypt(reply.clone())?, b"hi Alice");
    assert_eq!(a.decrypt(reply), Err(PqError::DuplicateMessage));

    // Save and restore everything.
    let key = generate_storage_key();
    assert_eq!(key.len(), STORAGE_KEY_LEN);
    let a2 = Session::import_encrypted(key.clone(), a.export_encrypted(key.clone())?)?;
    let bob2 = Identity::import_encrypted(key.clone(), bob.export_encrypted(key.clone())?)?;
    assert_eq!(bob2.public_key(), bob.public_key());
    let store2 = PreKeyStore::import_encrypted(key.clone(), store.export_encrypted(key.clone())?)?;
    assert_eq!(store2.one_time_prekeys_remaining()?, 2);
    let m = a2.encrypt(b"after restore".to_vec())?;
    assert_eq!(b.decrypt(m)?, b"after restore");

    // Wrong keys and bad input.
    assert_eq!(Session::import_encrypted(vec![0; 31], vec![]).err(), Some(PqError::InvalidStorageKey));
    assert_eq!(
        Session::import_encrypted(generate_storage_key(), a.export_encrypted(key)?).err(),
        Some(PqError::Decrypt)
    );
    let mut forged = a2.encrypt(b"x".to_vec())?;
    *forged.last_mut().expect("nonempty") ^= 1;
    assert_eq!(b.decrypt(forged), Err(PqError::Decrypt));
    Ok(())
}

#[test]
fn one_time_bundles_are_single_use_and_last_resort_works() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let s1 = initiate_session(&alice, upload.bundles[1].clone(), b"1".to_vec(), SessionOptions::default())?;
    let s2 = initiate_session(&alice, upload.bundles[1].clone(), b"2".to_vec(), SessionOptions::default())?;
    accept_session(&bob, &store, s1.message, SessionOptions::default())?;
    assert_eq!(accept_session(&bob, &store, s2.message, SessionOptions::default()).err(), Some(PqError::UnknownPreKey));

    for _ in 0..3 {
        let s = initiate_session(&alice, upload.last_resort_bundle.clone(), b"lr".to_vec(), SessionOptions::default())?;
        assert_eq!(accept_session(&bob, &store, s.message, SessionOptions::default())?.plaintext, b"lr");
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
    // Bundles from before the rotation still work (old signed prekey kept).
    for bundle in [upload.bundles[0].clone(), up2.bundles[4].clone(), up2.last_resort_bundle] {
        let s = initiate_session(&alice, bundle, b"m".to_vec(), SessionOptions::default())?;
        accept_session(&bob, &store, s.message, SessionOptions::default())?;
    }
    assert_eq!(store.add_one_time_prekeys(&bob, MAX_ONE_TIME_PREKEYS_PER_CALL + 1), Err(PqError::InvalidArgument));
    Ok(())
}

#[test]
fn options_pinning_signatures_and_pq_ratchet() -> Result<()> {
    let (alice, bob, store, upload) = setup();
    let mallory = Identity::generate();

    // Pinned to Mallory, Bob's bundle is refused.
    let pin_wrong = SessionOptions { pinned_peer: Some(mallory.public_key()), ..Default::default() };
    assert_eq!(
        initiate_session(&alice, upload.bundles[0].clone(), b"x".to_vec(), pin_wrong).err(),
        Some(PqError::IdentityChanged)
    );

    // Responder requires an initiator signature.
    let strict = SessionOptions { require_initiator_signature: true, ..Default::default() };
    let unsigned = initiate_session(&alice, upload.bundles[0].clone(), b"x".to_vec(), SessionOptions::default())?;
    assert_eq!(accept_session(&bob, &store, unsigned.message, strict.clone()).err(), Some(PqError::InvalidSignature));

    let opts = SessionOptions {
        post_quantum_ratchet: true,
        sign_initiator: true,
        pinned_peer: Some(bob.public_key()),
        ..Default::default()
    };
    let s = initiate_session(&alice, upload.bundles[0].clone(), b"pq".to_vec(), opts)?;
    let r = accept_session(&bob, &store, s.message, strict)?;
    assert!(r.session.initiator_signed()?);
    assert!(s.session.has_post_quantum_ratchet()? && r.session.has_post_quantum_ratchet()?);
    for i in 0..20u8 {
        let (from, to) = if i % 3 == 0 { (&r.session, &s.session) } else { (&s.session, &r.session) };
        assert_eq!(to.decrypt(from.encrypt(vec![i; 100])?)?, vec![i; 100]);
    }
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
    assert_eq!(PqError::Internal.code(), 99);
    assert!(message_kind(vec![0xff]).is_err());
}
