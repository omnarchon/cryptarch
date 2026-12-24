#![allow(missing_docs, clippy::unwrap_used)]

mod common;

use common::*;
use cryptarch::IdentityKeyPair;
use cryptarch_groups::*;

const SUITES: [GroupSuite; 2] = [GroupSuite::XWingMlDsa44, GroupSuite::MlKem768MlDsa65];

#[test]
fn classic_identity_is_refused() {
    #[allow(deprecated)]
    let classic = IdentityKeyPair::generate_classic(&mut rng());
    assert_eq!(GroupClient::new(classic, GroupSuite::default()).unwrap_err(), GroupError::ClassicIdentity);
}

/// A refused Welcome must not use up the joiner's key package. OpenMLS
/// deletes the key package as soon as it finds the Welcome's `new_member`
/// reference (a plaintext field), before anything else is checked, so a
/// corrupted or hostile Welcome would otherwise burn the invitation and the
/// genuine Welcome would fail with `NoMatchingKeyPackage`.
#[test]
fn refused_welcome_does_not_burn_the_key_package() {
    for suite in SUITES {
        let mut ds = MemoryDeliveryService::new();
        let mut alice = Member::new(suite);
        let bob = Member::new(suite);
        bob.publish(&mut ds);
        alice.create(&ds);
        let kp = ds.fetch_key_package(bob.client.identity()).unwrap();
        let out = alice.op(|g, c| g.add_unchecked(c, std::slice::from_ref(&kp))).unwrap();
        let welcome = out.welcome.expect("welcome");
        let step = (welcome.len() / 150).max(1);
        let mut refused = 0;
        for i in (0..welcome.len()).step_by(step) {
            let mut bad = welcome.clone();
            bad[i] ^= 0x01;
            assert!(Group::join(&bob.client, &bad).is_err(), "a corrupted Welcome (byte {i}) was accepted");
            refused += 1;
        }
        for cut in [0, 1, welcome.len() / 2, welcome.len() - 1] {
            assert!(Group::join(&bob.client, &welcome[..cut]).is_err());
            refused += 1;
        }
        assert!(refused > 100);
        let joined = Group::join(&bob.client, &welcome).expect("the genuine Welcome still joins after refused ones");
        assert_eq!(joined.group_id(), alice.g().group_id());
        // ... and it is used up once it really joined.
        assert!(Group::join(&bob.client, &welcome).is_err());
    }
}

#[test]
fn three_members_chat_in_both_suites() {
    for suite in SUITES {
        let mut ds = MemoryDeliveryService::new();
        let mut ms = group_of(3, suite, &mut ds);
        assert_converged(&[&ms[0], &ms[1], &ms[2]]);
        assert_eq!(ms[0].g().epoch(), 1);

        ms[1].send(&mut ds, b"from bob");
        ms[2].send(&mut ds, b"from carol");
        let a = ms[0].sync(&ds);
        assert_eq!(texts(a), vec![b"from bob".to_vec(), b"from carol".to_vec()]);
        let mut ids = ms[0].g().members().unwrap();
        ids.sort_by_key(|k| k.to_bytes());
        let mut want: Vec<_> = ms.iter().map(|m| m.client.identity().clone()).collect();
        want.sort_by_key(|k| k.to_bytes());
        assert_eq!(ids, want);
    }
}

#[test]
fn sender_identity_is_the_hybrid_identity() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    ms[0].send(&mut ds, b"hi");
    match ms[1].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Message { sender, .. } => {
            assert_eq!(&sender, ms[0].client.identity());
            assert!(sender.is_hybrid());
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn removed_member_cannot_read_new_messages() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, GroupSuite::default(), &mut ds);
    let carol = ms[2].client.identity().clone();
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&carol))).unwrap();
    {
        let (a, _) = ms.split_at_mut(1);
        a[0].commit(&mut ds, &out);
    }
    match ms[1].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => {
            assert_eq!(s.removed, vec![carol.clone()]);
            assert!(!s.self_removed);
        }
        e => panic!("{e:?}"),
    }
    match ms[2].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => assert!(s.self_removed),
        e => panic!("{e:?}"),
    }
    assert!(!ms[2].g().is_active());
    assert_eq!(ms[2].op(|g, c| g.encrypt(c, b"x")).unwrap_err(), GroupError::NotAMember);

    ms[0].send(&mut ds, b"after carol left");
    assert_eq!(texts(ms[1].sync(&ds)), vec![b"after carol left".to_vec()]);
    let r = ms[2].sync(&ds);
    assert!(r[0].is_err(), "removed member decrypted a new message");
    assert_eq!(ms[0].g().members().unwrap().len(), 2);
}

#[test]
fn update_changes_epoch_secrets() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, GroupSuite::default(), &mut ds);
    let before = ms[0].g().epoch_authenticator();
    let out = ms[1].op(|g, c| g.update(c)).unwrap();
    ms[1].commit(&mut ds, &out);
    for i in [0, 2] {
        match ms[i].sync(&ds).pop().unwrap().unwrap() {
            GroupEvent::Commit(s) => assert_eq!(&s.committer, ms[1].client.identity()),
            e => panic!("{e:?}"),
        }
    }
    assert_converged(&[&ms[0], &ms[1], &ms[2]]);
    assert_ne!(ms[0].g().epoch_authenticator(), before);
}

#[test]
fn concurrent_commits_one_wins_and_all_converge() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(4, GroupSuite::default(), &mut ds);
    // Bob and Carol both commit in epoch 1.
    let ob = ms[1].op(|g, c| g.update(c)).unwrap();
    let oc = ms[2].op(|g, c| g.update(c)).unwrap();
    assert_eq!(ms[1].commit(&mut ds, &ob), CommitDecision::Accepted);
    assert_eq!(ms[2].commit(&mut ds, &oc), CommitDecision::Rejected);
    for i in [0, 2, 3] {
        for e in ms[i].sync(&ds) {
            assert!(matches!(e.unwrap(), GroupEvent::Commit(_)));
        }
    }
    assert_converged(&[&ms[0], &ms[1], &ms[2], &ms[3]]);
    // Carol retries in the new epoch.
    let oc = ms[2].op(|g, c| g.update(c)).unwrap();
    assert_eq!(ms[2].commit(&mut ds, &oc), CommitDecision::Accepted);
    for i in [0, 1, 3] {
        ms[i].sync(&ds).into_iter().for_each(|e| {
            e.unwrap();
        });
    }
    assert_converged(&[&ms[0], &ms[1], &ms[2], &ms[3]]);
    assert_eq!(ms[0].g().epoch(), 3);
}

#[test]
fn pending_commit_blocks_new_operations() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let _ = ms[0].op(|g, c| g.update(c)).unwrap();
    assert_eq!(ms[0].op(|g, c| g.encrypt(c, b"x")).unwrap_err(), GroupError::PendingCommit);
    assert_eq!(ms[0].op(|g, c| g.update(c)).unwrap_err(), GroupError::PendingCommit);
    ms[0].op(|g, c| g.discard_pending_commit(c)).unwrap();
    ms[0].op(|g, c| g.encrypt(c, b"x")).unwrap();
}

#[test]
fn out_of_order_messages_within_and_across_epochs() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let (a, b) = ms.split_at_mut(1);
    let (a, b) = (&mut a[0], &mut b[0]);
    let m: Vec<Vec<u8>> = (0..4).map(|i| a.op(|g, c| g.encrypt(c, &[i])).unwrap()).collect();
    // Within an epoch: 3, 0, 2, 1.
    for i in [3usize, 0, 2] {
        match b.op(|g, c| g.process(c, &m[i])).unwrap() {
            GroupEvent::Message { plaintext, .. } => assert_eq!(plaintext, vec![i as u8]),
            e => panic!("{e:?}"),
        }
    }
    // Across an epoch: Bob commits before reading message 1.
    let out = b.op(|g, c| g.update(c)).unwrap();
    b.commit(&mut ds, &out);
    a.sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    match b.op(|g, c| g.process(c, &m[1])).unwrap() {
        GroupEvent::Message { plaintext, .. } => assert_eq!(plaintext, vec![1]),
        e => panic!("{e:?}"),
    }
    // Replays are refused.
    assert!(b.op(|g, c| g.process(c, &m[1])).is_err());
}

#[test]
fn tampered_message_is_refused() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let mut ct = ms[0].op(|g, c| g.encrypt(c, b"hello")).unwrap();
    let n = ct.len();
    ct[n - 5] ^= 1;
    assert!(ms[1].op(|g, c| g.process(c, &ct)).is_err());
}

#[test]
fn message_for_another_group_is_refused() {
    let mut ds = MemoryDeliveryService::new();
    let mut g1 = group_of(2, GroupSuite::default(), &mut ds);
    let mut ds2 = MemoryDeliveryService::new();
    let mut g2 = group_of(2, GroupSuite::default(), &mut ds2);
    let ct = g1[0].op(|g, c| g.encrypt(c, b"x")).unwrap();
    assert_eq!(g2[1].op(|g, c| g.process(c, &ct)).unwrap_err(), GroupError::WrongGroup);
    assert_eq!(g2[1].op(|g, c| g.process(c, b"garbage")).unwrap_err(), GroupError::Malformed);
}

#[test]
fn key_package_of_other_suite_is_refused() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(1, GroupSuite::XWingMlDsa44, &mut ds);
    let other = Member::new(GroupSuite::MlKem768MlDsa65);
    let kp = other.client.key_package().unwrap();
    assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::WrongCipherSuite);
}

#[test]
fn moderate_group_of_fifty() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(50, GroupSuite::default(), &mut ds);
    ms[17].send(&mut ds, b"hello all");
    for (i, m) in ms.iter_mut().enumerate() {
        if i != 17 {
            assert_eq!(texts(m.sync(&ds)), vec![b"hello all".to_vec()]);
        }
    }
    // Remove ten members, then a member far down the tree updates.
    let gone: Vec<_> = ms[40..].iter().map(|m| m.client.identity().clone()).collect();
    let out = ms[0].op(|g, c| g.remove(c, &gone)).unwrap();
    ms[0].commit(&mut ds, &out);
    for m in ms.iter_mut().skip(1) {
        m.sync(&ds).into_iter().for_each(|e| {
            e.unwrap();
        });
    }
    let out = ms[33].op(|g, c| g.update(c)).unwrap();
    ms[33].commit(&mut ds, &out);
    for (i, m) in ms[..40].iter_mut().enumerate() {
        if i != 33 {
            m.sync(&ds).into_iter().for_each(|e| {
                e.unwrap();
            });
        }
    }
    let refs: Vec<&Member> = ms[..40].iter().collect();
    assert_converged(&refs);
    assert_eq!(ms[0].g().members().unwrap().len(), 40);
}

#[test]
fn late_message_is_attributed_to_its_real_sender_after_leaf_reuse() {
    // Carol sends in epoch 1, is removed, and Dave takes her leaf. Bob reads
    // Carol's message only after both commits: it must say Carol, not Dave.
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, GroupSuite::default(), &mut ds);
    let carol = ms[2].client.identity().clone();
    let late = ms[2].op(|g, c| g.encrypt(c, b"from carol")).unwrap();
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&carol))).unwrap();
    ms[0].commit(&mut ds, &out);
    let dave = Member::new(GroupSuite::default());
    dave.publish(&mut ds);
    let kp = ds.fetch_key_package(dave.client.identity()).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    assert_eq!(ms[1].g().epoch(), 3);
    match ms[1].op(|g, c| g.process(c, &late)) {
        Ok(GroupEvent::Message { sender, plaintext, sender_removed, .. }) => {
            assert!(sender_removed);
            assert_eq!(plaintext, b"from carol");
            assert_eq!(sender, carol);
            assert_ne!(&sender, dave.client.identity());
        }
        // Also acceptable: the old epoch's keys are gone.
        Err(e) => assert_eq!(e, GroupError::CannotDecrypt),
        Ok(e) => panic!("{e:?}"),
    }
}

#[test]
fn group_ids_are_random() {
    let mut ds = MemoryDeliveryService::new();
    let mut a = group_of(1, GroupSuite::default(), &mut ds);
    let mut b = group_of(1, GroupSuite::default(), &mut ds);
    assert_eq!(a[0].g().group_id().len(), 32);
    assert_ne!(a[0].g().group_id(), b[0].g().group_id());
}

#[test]
fn removed_member_who_keeps_sending_is_flagged() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, GroupSuite::default(), &mut ds);
    let carol = ms[2].client.identity().clone();
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&carol))).unwrap();
    assert_eq!(out.removed, vec![carol.clone()]);
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    // Carol ignores the removal commit and keeps posting in epoch 1.
    let ct = ms[2].op(|g, c| g.encrypt(c, b"still here")).unwrap();
    match ms[1].op(|g, c| g.process(c, &ct)).unwrap() {
        GroupEvent::Message { sender, epoch, sender_removed, .. } => {
            assert_eq!(sender, carol);
            assert_eq!(epoch, 1);
            assert!(sender_removed);
        }
        e => panic!("{e:?}"),
    }
    // A current member's message is not flagged.
    ms[0].send(&mut ds, b"hi");
    match ms[1].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Message { epoch, sender_removed, .. } => {
            assert_eq!(epoch, 2);
            assert!(!sender_removed);
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn signer_rotation_moves_the_leaf_and_keeps_the_identity() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let before = ms[1].client.credential_not_after();
    ms[1].client.rotate_signer().unwrap();
    assert!(ms[1].client.credential_not_after() >= before);
    // Still able to send under the old leaf key until the update.
    ms[1].send(&mut ds, b"old key");
    assert_eq!(texts(ms[0].sync(&ds)), vec![b"old key".to_vec()]);
    let out = ms[1].op(|g, c| g.update(c)).unwrap();
    ms[1].commit(&mut ds, &out);
    match ms[0].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => assert_eq!(&s.committer, ms[1].client.identity()),
        e => panic!("{e:?}"),
    }
    ms[1].send(&mut ds, b"new key");
    match ms[0].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Message { sender, sender_removed, .. } => {
            assert_eq!(&sender, ms[1].client.identity());
            assert!(!sender_removed);
        }
        e => panic!("{e:?}"),
    }
    assert_converged(&[&ms[0], &ms[1]]);
    // New key packages use the new key.
    ms[1].client.key_package().unwrap();
}

fn short_lived(secs: u64) -> Member {
    let client =
        GroupClient::with_validity(IdentityKeyPair::generate(&mut rng()), GroupSuite::default(), secs).unwrap();
    Member::with_client(client)
}

fn wait_past_expiry() {
    std::thread::sleep(std::time::Duration::from_millis(2100));
}

#[test]
fn expired_member_must_rotate_before_committing() {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = short_lived(1);
    let mut bob = Member::new(GroupSuite::default());
    bob.publish(&mut ds);
    alice.create(&ds);
    let kp = ds.fetch_key_package(bob.client.identity()).unwrap();
    let out = alice.op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    alice.commit(&mut ds, &out);
    bob.join(&mut ds);

    wait_past_expiry();
    // Refused locally, so the group is never split and nobody is blamed.
    assert_eq!(alice.op(|g, c| g.update(c)).unwrap_err(), GroupError::CredentialExpired);
    assert_eq!(
        alice.op(|g, c| g.remove(c, &[bob.client.identity().clone()])).unwrap_err(),
        GroupError::CredentialExpired
    );
    // Sending still works, and receivers accept it (no clock check on them).
    alice.send(&mut ds, b"still talking");
    assert_eq!(texts(bob.sync(&ds)), vec![b"still talking".to_vec()]);
    // After rotating, the update goes through and Bob accepts it.
    alice.client.rotate_signer().unwrap();
    let out = alice.op(|g, c| g.update(c)).unwrap();
    assert_eq!(alice.commit(&mut ds, &out), CommitDecision::Accepted);
    match bob.sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => assert_eq!(&s.committer, alice.client.identity()),
        e => panic!("{e:?}"),
    }
    assert_converged(&[&alice, &bob]);
}

#[test]
fn late_member_accepts_an_add_made_while_the_credential_was_valid() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let carol = short_lived(1);
    // The service only delivers a Welcome for key packages it published.
    carol.publish(&mut ds);
    let kp = ds.fetch_key_package(carol.client.identity()).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    wait_past_expiry(); // Bob was offline (or his clock runs ahead).
    match ms[1].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => assert_eq!(s.added, vec![carol.client.identity().clone()]),
        e => panic!("{e:?}"),
    }
    assert_converged(&[&ms[0], &ms[1]]);
}

#[test]
fn replayed_commit_with_rewritten_epoch() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    let out = ms[0].op(|g, c| g.update(c)).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    let epoch = ms[0].g().epoch();
    // version(2) wire_format(2) group_id(1 + 32) epoch(8)
    let mut forged = out.commit.clone();
    forged[37..45].copy_from_slice(&epoch.to_be_bytes());
    assert!(delivery::is_commit_for(&forged, &gid, epoch));
    // An outsider is refused by the server's membership check.
    let outsider = Member::new(GroupSuite::default());
    assert!(matches!(outsider.conn(&mut ds).submit_commit(&gid, epoch, &forged, None), Err(GroupError::Delivery(_))));
    // If it does get in (say, via a member's device), members say so plainly,
    // and the server knows which device submitted it.
    assert_eq!(ms[0].conn(&mut ds).submit_commit(&gid, epoch, &forged, None).unwrap(), CommitDecision::Accepted);
    assert_eq!(ms[1].sync(&ds).pop().unwrap().unwrap_err(), GroupError::UnreadableCommit);
    assert_eq!(ds.submitter(&gid, ds.log_len(&gid) - 1), Some(ms[0].client.device_id()));
}

/// Issue #27: the in-memory delivery service takes the sender from the
/// device's authenticated connection, not from the request. Knowing a
/// member's device id (which is not secret) is not enough to commit or
/// send as them.
#[test]
fn delivery_service_authenticates_the_sender() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    let alice_device = ms[0].client.device_id().to_vec();

    // Mallory knows Alice's device id. She cannot register it again...
    let forged = DeviceLogin::new(&alice_device, ms[0].client.identity()).unwrap();
    assert!(matches!(ds.register_device(&forged), Err(GroupError::Delivery(_))));
    // ...nor log in as Alice without Alice's secret.
    assert!(matches!(ds.connect(&forged), Err(GroupError::Delivery(_))));
    // An unregistered device cannot log in at all.
    let mallory = Member::new(GroupSuite::default());
    assert!(matches!(ds.connect(&mallory.login), Err(GroupError::Delivery(_))));

    // With her own login she is herself, and not a member, so her commit
    // (a real one, made by Bob) is refused.
    let out = ms[1].op(|g, c| g.update(c)).unwrap();
    let epoch = out.epoch;
    let mut conn = mallory.conn(&mut ds);
    assert_eq!(conn.device(), mallory.client.device_id());
    assert!(matches!(conn.submit_commit(&gid, epoch, &out.commit, None), Err(GroupError::Delivery(_))));

    // What a member sends is recorded under the device it logged in as.
    ms[1].commit(&mut ds, &out);
    assert_eq!(ds.submitter(&gid, ds.log_len(&gid) - 1), Some(ms[1].client.device_id()));
    ms[0].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    ms[0].send(&mut ds, b"hi");
    assert_eq!(ds.submitter(&gid, ds.log_len(&gid) - 1), Some(alice_device.as_slice()));
}

/// Review of #27 (M-1): a member's device id is public, so the server must
/// not let anyone register it after the fact. `add_member` refuses a device
/// that has no login, so an added member always already owns its id.
#[test]
fn unregistered_device_cannot_be_added_or_squatted() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    // Every member was registered before it was added.
    for m in &ms {
        assert!(ds.is_registered(m.client.device_id()));
    }
    // Mallory cannot take over a member's id...
    let forged = DeviceLogin::new(ms[1].client.device_id(), ms[1].client.identity()).unwrap();
    assert!(matches!(ds.register_device(&forged), Err(GroupError::Delivery(_))));
    // ...and an id nobody has registered cannot be added.
    let carol = Member::new(GroupSuite::default());
    assert!(matches!(ds.add_member(&gid, carol.client.device_id()), Err(GroupError::Delivery(_))));
    // Nor can anyone be added to a group that was never founded.
    let _ = carol.conn(&mut ds);
    assert!(matches!(ds.add_member(b"no such group", carol.client.device_id()), Err(GroupError::Delivery(_))));
    // Nor log in with it.
    assert!(ds.connect(&forged).is_err());
}

/// Review of #27 (L-1): only the first commit to an unknown group founds
/// it. A group whose member list is emptied later is not handed to the
/// next device that commits.
#[test]
fn emptied_group_cannot_be_claimed() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    for m in &ms {
        ds.remove_member(&gid, m.client.device_id());
    }
    let out = ms[0].op(|g, c| g.update(c)).unwrap();
    let stranger = Member::new(GroupSuite::default());
    let r = stranger.conn(&mut ds).submit_commit(&gid, out.epoch, &out.commit, None);
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
    // The removed members are refused too.
    let r = ms[0].conn(&mut ds).submit_commit(&gid, out.epoch, &out.commit, None);
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
}

/// Review of #27 (L-2): only members append messages to a group's log,
/// and a message never creates a group.
#[test]
fn send_requires_membership() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, GroupSuite::default(), &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    let before = ds.log_len(&gid);
    let stranger = Member::new(GroupSuite::default());
    assert!(matches!(stranger.conn(&mut ds).send(&gid, b"junk"), Err(GroupError::Delivery(_))));
    assert_eq!(ds.log_len(&gid), before);
    // Sending to an unknown group id creates nothing that a later commit
    // could find empty.
    assert!(matches!(stranger.conn(&mut ds).send(b"unknown", b"junk"), Err(GroupError::Delivery(_))));
    assert_eq!(ds.log_len(b"unknown"), 0);
    // Members still send.
    ms[1].send(&mut ds, b"hi");
    assert_eq!(texts(ms[0].sync(&ds)), vec![b"hi".to_vec()]);
}

/// Re-review of #27 (R-1): a device signs up when it is created, so its id
/// cannot be squatted between being added and joining. If someone did
/// register it first, the helper refuses to adopt that login instead of
/// adding the id to the group for the squatter.
#[test]
#[should_panic(expected = "registered by someone else")]
fn squatted_device_id_is_never_adopted() {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(GroupSuite::default());
    let mut bob = Member::new(GroupSuite::default());
    // Mallory registers Bob's (non-secret) id before Bob signs up.
    let mallory = DeviceLogin::new(bob.client.device_id(), alice.client.identity()).unwrap();
    ds.register_device(&mallory).unwrap();
    // Bob's first contact with the server (publishing a key package)
    // notices, before anyone could add the id to a group.
    bob.publish(&mut ds);
    alice.create(&ds);
    bob.join(&mut ds);
}

/// Re-review of #27 (R-1): in the normal flow every device is registered,
/// under its own login, before anyone adds it.
#[test]
fn devices_sign_up_before_they_are_added() {
    let mut ds = MemoryDeliveryService::new();
    let bob = Member::new(GroupSuite::default());
    bob.publish(&mut ds);
    assert!(ds.is_registered(bob.client.device_id()));
    let forged = DeviceLogin::new(bob.client.device_id(), bob.client.identity()).unwrap();
    assert!(matches!(ds.register_device(&forged), Err(GroupError::Delivery(_))));
}

/// Review of #27 (L-3): a device publishes key packages only for its own
/// identity, and only ones whose credential names that identity, so a
/// member cannot put back someone else's one-time key package.
#[test]
fn key_packages_are_tied_to_the_connection() {
    let mut ds = MemoryDeliveryService::new();
    let bob = Member::new(GroupSuite::default());
    let mallory = Member::new(GroupSuite::default());
    let bob_kp = bob.client.key_package().unwrap();
    // Mallory cannot publish Bob's key package under Bob's identity...
    let r = mallory.conn(&mut ds).publish_key_package(bob.client.identity(), bob_kp.clone());
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
    // ...nor under her own.
    let r = mallory.conn(&mut ds).publish_key_package(mallory.client.identity(), bob_kp.clone());
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
    // Junk is refused too.
    let r = mallory.conn(&mut ds).publish_key_package(mallory.client.identity(), b"junk".to_vec());
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
    assert!(ds.fetch_key_package(bob.client.identity()).is_err());
    assert!(ds.fetch_key_package(mallory.client.identity()).is_err());
    // Bob publishes his own.
    bob.conn(&mut ds).publish_key_package(bob.client.identity(), bob_kp.clone()).unwrap();
    assert_eq!(ds.fetch_key_package(bob.client.identity()).unwrap(), bob_kp);
    assert_eq!(cryptarch_groups::delivery::key_package_identity(&bob_kp).as_ref(), Some(bob.client.identity()));
}

/// Re-review of PR 40 (L-3 bypass): the identity a login names is what the
/// device said at sign-up, so Mallory can sign up a device "for" Bob. She
/// still cannot put back Bob's one-time key package: the service refuses
/// any init key it has accepted before, whoever publishes it.
#[test]
fn a_fetched_key_package_cannot_be_published_again() {
    let mut ds = MemoryDeliveryService::new();
    let bob = Member::new(GroupSuite::default());
    bob.publish(&mut ds);
    let kp = ds.fetch_key_package(bob.client.identity()).unwrap();
    let mallory = DeviceLogin::new(b"mallory-device-1", bob.client.identity()).unwrap();
    ds.register_device(&mallory).unwrap();
    let r = ds.connect(&mallory).unwrap().publish_key_package(bob.client.identity(), kp.clone());
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
    // Not even Bob can publish the same one twice.
    let r = bob.conn(&mut ds).publish_key_package(bob.client.identity(), kp);
    assert!(matches!(r, Err(GroupError::Delivery(_))), "{r:?}");
    assert!(ds.fetch_key_package(bob.client.identity()).is_err());
    // A fresh one is fine.
    bob.publish(&mut ds);
    assert!(ds.fetch_key_package(bob.client.identity()).is_ok());
}
