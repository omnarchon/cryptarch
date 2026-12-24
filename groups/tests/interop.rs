//! Interop with plain OpenMLS, and attacks by members that use plain
//! OpenMLS to skip pqratchet-groups' credential checks.

#![allow(missing_docs, clippy::unwrap_used)]

mod common;

use common::Member;
use common::*;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use pqratchet::IdentityKeyPair;
use pqratchet_groups::*;

const SUITE: GroupSuite = GroupSuite::XWingMlDsa44;

/// A client written against plain OpenMLS, with no pqratchet-groups code
/// except (optionally) `credential::issue`.
struct Plain {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
    group: Option<MlsGroup>,
}

fn cs() -> Ciphersuite {
    SUITE.ciphersuite()
}

fn caps() -> Capabilities {
    Capabilities::new(None, Some(&[cs()]), None, None, Some(&[credential::credential_type()]))
}

impl Plain {
    fn with_credential(make: impl FnOnce(&SignatureKeyPair) -> Credential) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(cs().signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let cred = CredentialWithKey { credential: make(&signer), signature_key: signer.public().into() };
        Self { provider, signer, cred, group: None }
    }

    /// A plain client with a genuine pqratchet group credential.
    fn honest(id: &IdentityKeyPair) -> Self {
        Self::issued(id, credential::now() + 3600)
    }

    /// A plain client with a genuine credential valid until `not_after`.
    fn issued(id: &IdentityKeyPair, not_after: u64) -> Self {
        Self::with_credential(|s| {
            credential::issue(id, cs().signature_algorithm(), s.public(), not_after, &mut rng()).unwrap()
        })
    }

    fn key_package(&self, caps: Capabilities) -> Vec<u8> {
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(cs(), &self.provider, &self.signer, self.cred.clone())
            .unwrap();
        MlsMessageOut::from(kp.key_package().clone()).tls_serialize_detached().unwrap()
    }

    fn join(&mut self, welcome: &[u8]) {
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(welcome).unwrap().extract() else {
            panic!()
        };
        let cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let g =
            StagedWelcome::new_from_welcome(&self.provider, &cfg, w, None).unwrap().into_group(&self.provider).unwrap();
        self.group = Some(g);
    }

    fn create(&mut self, id: &[u8]) {
        let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[],
            &[],
            &[credential::credential_type()],
        ));
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(cs())
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .capabilities(caps())
            .with_group_context_extensions(Extensions::single(required).unwrap())
            .build();
        let g =
            MlsGroup::new_with_group_id(&self.provider, &self.signer, &cfg, GroupId::from_slice(id), self.cred.clone())
                .unwrap();
        self.group = Some(g);
    }

    fn add(&mut self, kps: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let kps: Vec<KeyPackage> = kps
            .iter()
            .map(|b| {
                let MlsMessageBodyIn::KeyPackage(k) =
                    MlsMessageIn::tls_deserialize_exact(b.as_slice()).unwrap().extract()
                else {
                    panic!()
                };
                k.validate(self.provider.crypto(), ProtocolVersion::Mls10).unwrap()
            })
            .collect();
        let g = self.group.as_mut().unwrap();
        let (c, w, _) = g.add_members(&self.provider, &self.signer, &kps).unwrap();
        g.merge_pending_commit(&self.provider).unwrap();
        (c.tls_serialize_detached().unwrap(), w.tls_serialize_detached().unwrap())
    }

    fn encrypt(&mut self, m: &[u8]) -> Vec<u8> {
        let g = self.group.as_mut().unwrap();
        g.create_message(&self.provider, &self.signer, m).unwrap().tls_serialize_detached().unwrap()
    }

    fn propose_remove(&mut self, leaf: LeafNodeIndex) -> Vec<u8> {
        let g = self.group.as_mut().unwrap();
        let (msg, _) = g.propose_remove_member(&self.provider, &self.signer, leaf).unwrap();
        msg.tls_serialize_detached().unwrap()
    }

    fn propose_add(&mut self, kp: &[u8]) -> Vec<u8> {
        let MlsMessageBodyIn::KeyPackage(k) = MlsMessageIn::tls_deserialize_exact(kp).unwrap().extract() else {
            panic!()
        };
        let kp = k.validate(self.provider.crypto(), ProtocolVersion::Mls10).unwrap();
        let g = self.group.as_mut().unwrap();
        let (msg, _) = g.propose_add_member(&self.provider, &self.signer, &kp).unwrap();
        msg.tls_serialize_detached().unwrap()
    }

    fn decrypt(&mut self, m: &[u8]) -> Vec<u8> {
        let pm = MlsMessageIn::tls_deserialize_exact(m).unwrap().try_into_protocol_message().unwrap();
        let g = self.group.as_mut().unwrap();
        match g.process_message(&self.provider, pm).unwrap().into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => a.into_bytes(),
            ProcessedMessageContent::StagedCommitMessage(sc) => {
                g.merge_staged_commit(&self.provider, *sc).unwrap();
                Vec::new()
            }
            _ => panic!(),
        }
    }
}

#[test]
fn plain_openmls_member_joins_our_group() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    let pid = IdentityKeyPair::generate(&mut rng());
    let mut plain = Plain::honest(&pid);
    let kp = foreign(&mut ds, pid.public(), plain.key_package(caps()));
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(out.added, vec![pid.public().clone()]);
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    plain.join(out.welcome.as_ref().unwrap());

    let ct = ms[0].op(|g, c| g.encrypt(c, b"to plain")).unwrap();
    assert_eq!(plain.decrypt(&ct), b"to plain");
    let reply = plain.encrypt(b"from plain");
    match ms[1].op(|g, c| g.process(c, &reply)).unwrap() {
        GroupEvent::Message { sender, plaintext, .. } => {
            assert_eq!(&sender, pid.public());
            assert_eq!(plaintext, b"from plain");
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn we_join_a_plain_openmls_group() {
    let pid = IdentityKeyPair::generate(&mut rng());
    let mut plain = Plain::honest(&pid);
    plain.create(b"plain-group");
    let me = Member::new(SUITE);
    let (_commit, welcome) = plain.add(&[me.client.key_package().unwrap()]);
    let mut g = Group::join(&me.client, &welcome).unwrap();
    let ct = plain.encrypt(b"hi from plain");
    match g.process(&me.client, &ct).unwrap() {
        GroupEvent::Message { sender, plaintext, .. } => {
            assert_eq!(&sender, pid.public());
            assert_eq!(plaintext, b"hi from plain");
        }
        e => panic!("{e:?}"),
    }
    let back = g.encrypt(&me.client, b"hi back").unwrap();
    assert_eq!(plain.decrypt(&back), b"hi back");
}

#[test]
fn basic_credential_key_package_is_refused() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(1, SUITE, &mut ds);
    let basic = Plain::with_credential(|_| BasicCredential::new(b"bob".to_vec()).into());
    let kp = basic.key_package(Capabilities::new(
        None,
        Some(&[cs()]),
        None,
        None,
        Some(&[CredentialType::Basic, credential::credential_type()]),
    ));
    assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::InvalidCredential);
}

/// Mallory reuses Bob's real credential with her own leaf key.
fn impostor_of(bob_kp: &[u8]) -> Plain {
    let MlsMessageBodyIn::KeyPackage(k) = MlsMessageIn::tls_deserialize_exact(bob_kp).unwrap().extract() else {
        panic!()
    };
    let bob_cred = k.unverified_credential().credential.clone();
    Plain::with_credential(|_| bob_cred)
}

#[test]
fn impostor_key_package_is_refused_on_add() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(1, SUITE, &mut ds);
    let bob = Member::new(SUITE);
    let fake = impostor_of(&bob.client.key_package().unwrap()).key_package(caps());
    assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[fake])).unwrap_err(), GroupError::InvalidCredential);
}

#[test]
fn malicious_member_cannot_add_an_impostor() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    // Mallory is a genuine member using plain OpenMLS.
    let mid = IdentityKeyPair::generate(&mut rng());
    let mut mallory = Plain::honest(&mid);
    let kp = foreign(&mut ds, mid.public(), mallory.key_package(caps()));
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    mallory.join(out.welcome.as_ref().unwrap());

    // She adds "Bob": Bob's credential, her leaf key.
    let bob = Member::new(SUITE);
    let fake = impostor_of(&bob.client.key_package().unwrap()).key_package(caps());
    let (commit, _w) = mallory.add(&[fake]);
    for m in ms.iter_mut() {
        let epoch = m.g().epoch();
        match m.op(|g, c| g.process(c, &commit)).unwrap_err() {
            GroupError::CommitRefused { committer, reason } => {
                assert_eq!(&*committer, mid.public(), "the refusal names the committer");
                assert_eq!(*reason, GroupError::InvalidCredential);
            }
            e => panic!("{e:?}"),
        }
        assert_eq!(m.g().epoch(), epoch, "refused commit must not be merged");
    }

    // Recovery (SPEC §28.4): Alice re-creates the group without Mallory.
    let mut ds2 = MemoryDeliveryService::new();
    ms[1].publish(&mut ds2);
    ms[0].create(&ds2);
    let kp = ds2.fetch_key_package(ms[1].client.identity()).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds2, &out);
    ms[1].join(&mut ds2);
    let mut ids = ms[0].g().members().unwrap();
    assert!(!ids.contains(mid.public()));
    ids.sort_by_key(|k| k.to_bytes());
    assert_eq!(ids.len(), 2);
    ms[0].send(&mut ds2, b"fresh group");
    assert_eq!(texts(ms[1].sync(&ds2)), vec![b"fresh group".to_vec()]);
}

#[test]
fn welcome_with_an_impostor_in_the_tree_is_refused() {
    // Mallory creates a group in which she poses as Bob, and invites Carol.
    let bob = Member::new(SUITE);
    let mut mallory = impostor_of(&bob.client.key_package().unwrap());
    mallory.create(b"trap");
    let carol = Member::new(SUITE);
    let (_c, welcome) = mallory.add(&[carol.client.key_package().unwrap()]);
    assert_eq!(Group::join(&carol.client, &welcome).unwrap_err(), GroupError::InvalidCredential);
}

#[test]
fn credential_checks() {
    let id = IdentityKeyPair::generate(&mut rng());
    let scheme = cs().signature_algorithm();
    let leaf = vec![7u8; 1312];
    let cred = credential::issue(&id, scheme, &leaf, 1_900_000_000, &mut rng()).unwrap();
    assert_eq!(cred.serialized_content().len(), credential::CREDENTIAL_LEN);
    let v = credential::verify(&cred, scheme, &leaf).unwrap();
    assert_eq!(&v.identity, id.public());
    assert_eq!(v.not_after, 1_900_000_000);

    // Another leaf key, or the same key for another scheme.
    let mut other = leaf.clone();
    other[0] ^= 1;
    assert!(credential::verify(&cred, scheme, &other).is_err());
    assert!(credential::verify(&cred, SignatureScheme::MLDSA65, &leaf).is_err());

    // Any flipped byte: version, identity (either half), signature (either half).
    let bytes = cred.serialized_content().to_vec();
    // Byte 8 is the low byte of not_after, which the signature covers.
    for i in [0, 8, 9, 100, 1993, 1994, 3000, credential::CREDENTIAL_LEN - 1] {
        let mut b = bytes.clone();
        b[i] ^= 1;
        let c = Credential::new(credential::credential_type(), b);
        assert!(credential::verify(&c, scheme, &leaf).is_err(), "byte {i}");
    }
    // Truncated or extended, or under another credential type.
    assert!(
        credential::verify(
            &Credential::new(credential::credential_type(), bytes[..bytes.len() - 1].to_vec()),
            scheme,
            &leaf
        )
        .is_err()
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(credential::verify(&Credential::new(credential::credential_type(), longer), scheme, &leaf).is_err());
    assert!(credential::verify(&Credential::new(CredentialType::Basic, bytes), scheme, &leaf).is_err());
}

#[test]
fn own_commits_leave_others_proposals_alone() {
    // Alice, Bob; plain member Pat proposes "remove Bob" and "add Eve".
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    let pid = IdentityKeyPair::generate(&mut rng());
    let mut pat = Plain::honest(&pid);
    let kp = foreign(&mut ds, pid.public(), pat.key_package(caps()));
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    pat.join(out.welcome.as_ref().unwrap());
    let bob = ms[1].client.identity().clone();
    let eve = Member::new(SUITE);
    let p_remove = pat.propose_remove(LeafNodeIndex::new(1));
    let p_add = pat.propose_add(&eve.client.key_package().unwrap());
    assert_eq!(
        ms[0].op(|g, c| g.process(c, &p_remove)).unwrap(),
        GroupEvent::Proposal { sender: pid.public().clone(), kind: ProposalKind::Remove(bob.clone()) }
    );
    assert_eq!(
        ms[0].op(|g, c| g.process(c, &p_add)).unwrap(),
        GroupEvent::Proposal { sender: pid.public().clone(), kind: ProposalKind::Add(eve.client.identity().clone()) }
    );

    // Alice adds Carol: Bob stays, Eve is not added.
    let carol = Member::new(SUITE);
    carol.publish(&mut ds);
    let kp = ds.fetch_key_package(carol.client.identity()).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(out.added, vec![carol.client.identity().clone()]);
    assert!(out.removed.is_empty());
    ms[0].commit(&mut ds, &out);
    pat.decrypt(&out.commit);
    assert!(ms[0].g().members().unwrap().contains(&bob));

    // Committing the pending proposals is explicit, and reported in full.
    let p_remove = pat.propose_remove(LeafNodeIndex::new(1));
    ms[0].op(|g, c| g.process(c, &p_remove)).unwrap();
    let out = ms[0].op(|g, c| g.commit_pending_proposals(c)).unwrap();
    assert_eq!(out.removed, vec![bob.clone()]);
    ms[0].commit(&mut ds, &out);
    assert!(!ms[0].g().members().unwrap().contains(&bob));
}

#[test]
fn expired_credential_cannot_bring_a_new_leaf() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(1, SUITE, &mut ds);
    let id = IdentityKeyPair::generate(&mut rng());
    let stale = Plain::issued(&id, credential::now() - 10);
    assert_eq!(
        ms[0].op(|g, c| g.add_unchecked(c, &[stale.key_package(caps())])).unwrap_err(),
        GroupError::CredentialExpired
    );
}

#[test]
fn junk_commit_is_refused_by_the_delivery_service() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    let epoch = ms[0].g().epoch();
    // Garbage, an application message, and a commit for the wrong epoch.
    let app = ms[0].op(|g, c| g.encrypt(c, b"not a commit")).unwrap();
    let real = ms[1].op(|g, c| g.update(c)).unwrap();
    for (i, (bytes, e)) in
        [(b"junk".to_vec(), epoch), (app, epoch), (real.commit.clone(), epoch + 1)].into_iter().enumerate()
    {
        let r = ms[0].conn(&mut ds).submit_commit(&gid, e, &bytes, None);
        assert!(matches!(r, Err(GroupError::Delivery(_))), "case {i}: {r:?}");
    }
    assert_eq!(ms[1].commit(&mut ds, &real), CommitDecision::Accepted);
}

#[test]
fn failed_commit_leaves_nothing_pending() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(1, SUITE, &mut ds);
    let pid = IdentityKeyPair::generate(&mut rng());
    let mut pat = Plain::honest(&pid);
    let kp = foreign(&mut ds, pid.public(), pat.key_package(caps()));
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds, &out);
    pat.join(out.welcome.as_ref().unwrap());
    // Pat proposes adding Carol, whose credential expires in a second.
    let carol = GroupClient::with_validity(IdentityKeyPair::generate(&mut rng()), SUITE, 1).unwrap();
    let p = pat.propose_add(&carol.key_package().unwrap());
    ms[0].op(|g, c| g.process(c, &p)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(ms[0].op(|g, c| g.commit_pending_proposals(c)).unwrap_err(), GroupError::CredentialExpired);
    // Nothing was left pending: Alice can still send.
    ms[0].op(|g, c| g.encrypt(c, b"hi")).unwrap();
}

/// Alice (pqratchet) and Pat (plain OpenMLS, so free to break the rules)
/// in one group.
fn alice_and_plain_pat() -> (MemoryDeliveryService, Vec<Member>, IdentityKeyPair, Plain) {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(1, SUITE, &mut ds);
    let pid = IdentityKeyPair::generate(&mut rng());
    let mut pat = Plain::honest(&pid);
    let kp = foreign(&mut ds, pid.public(), pat.key_package(caps()));
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds, &out);
    pat.join(out.welcome.as_ref().unwrap());
    (ds, ms, pid, pat)
}

/// Issue #28: a malicious member running plain OpenMLS cannot add a key
/// package whose credential expired long ago. Receivers refuse credentials
/// expired by more than `RECEIVER_EXPIRY_GRACE`, in a commit and in a
/// proposal; one that lapsed recently (late delivery, clock skew) is still
/// accepted, so honest members do not split the group.
#[test]
fn receivers_refuse_long_expired_credentials() {
    let day = 24 * 3600;
    let recently = credential::now() - day;
    let long_ago = credential::now() - credential::RECEIVER_EXPIRY_GRACE - day;

    // A commit adding a credential that lapsed a day ago: accepted.
    let (_ds, mut ms, pid, mut pat) = alice_and_plain_pat();
    let late = Plain::issued(&IdentityKeyPair::generate(&mut rng()), recently);
    let (commit, _) = pat.add(&[late.key_package(caps())]);
    assert!(matches!(ms[0].op(|g, c| g.process(c, &commit)).unwrap(), GroupEvent::Commit(_)));

    // A commit adding one that expired over a week ago: refused, naming
    // Pat, and Alice stays in her epoch.
    let stale = Plain::issued(&IdentityKeyPair::generate(&mut rng()), long_ago);
    let epoch = ms[0].g().epoch();
    let (commit, _) = pat.add(&[stale.key_package(caps())]);
    match ms[0].op(|g, c| g.process(c, &commit)).unwrap_err() {
        GroupError::CommitRefused { committer, reason } => {
            assert_eq!(&*committer, pid.public());
            assert_eq!(*reason, GroupError::CredentialExpired);
        }
        e => panic!("{e:?}"),
    }
    assert_eq!(ms[0].g().epoch(), epoch, "refused commit must not be merged");

    // A proposal to add it: refused too.
    let (_ds, mut ms, _pid, mut pat) = alice_and_plain_pat();
    let stale = Plain::issued(&IdentityKeyPair::generate(&mut rng()), long_ago);
    let p = pat.propose_add(&stale.key_package(caps()));
    assert_eq!(ms[0].op(|g, c| g.process(c, &p)).unwrap_err(), GroupError::CredentialExpired);
    let late = Plain::issued(&IdentityKeyPair::generate(&mut rng()), recently);
    let p = pat.propose_add(&late.key_package(caps()));
    assert!(matches!(ms[0].op(|g, c| g.process(c, &p)).unwrap(), GroupEvent::Proposal { .. }));
}
