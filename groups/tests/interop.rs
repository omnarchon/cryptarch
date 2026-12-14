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
        Self::with_credential(|s| credential::issue(id, cs().signature_algorithm(), s.public(), &mut rng()).unwrap())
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
    let mut ms = group_of(2, SUITE, &mut ds, b"g");
    let pid = IdentityKeyPair::generate(&mut rng());
    let mut plain = Plain::honest(&pid);
    let kp = plain.key_package(caps());
    let out = ms[0].op(|g, c| g.add(c, &[kp])).unwrap();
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
        GroupEvent::Message { sender, plaintext } => {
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
        GroupEvent::Message { sender, plaintext } => {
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
    let mut ms = group_of(1, SUITE, &mut ds, b"g");
    let basic = Plain::with_credential(|_| BasicCredential::new(b"bob".to_vec()).into());
    let kp = basic.key_package(Capabilities::new(
        None,
        Some(&[cs()]),
        None,
        None,
        Some(&[CredentialType::Basic, credential::credential_type()]),
    ));
    assert_eq!(ms[0].op(|g, c| g.add(c, &[kp])).unwrap_err(), GroupError::InvalidCredential);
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
    let mut ms = group_of(1, SUITE, &mut ds, b"g");
    let bob = Member::new(SUITE);
    let fake = impostor_of(&bob.client.key_package().unwrap()).key_package(caps());
    assert_eq!(ms[0].op(|g, c| g.add(c, &[fake])).unwrap_err(), GroupError::InvalidCredential);
}

#[test]
fn malicious_member_cannot_add_an_impostor() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds, b"g");
    // Mallory is a genuine member using plain OpenMLS.
    let mid = IdentityKeyPair::generate(&mut rng());
    let mut mallory = Plain::honest(&mid);
    let out = ms[0].op(|g, c| g.add(c, &[mallory.key_package(caps())])).unwrap();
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
        assert_eq!(m.op(|g, c| g.process(c, &commit)).unwrap_err(), GroupError::InvalidCredential);
        assert_eq!(m.g().epoch(), epoch, "refused commit must not be merged");
    }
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
    let cred = credential::issue(&id, scheme, &leaf, &mut rng()).unwrap();
    assert_eq!(cred.serialized_content().len(), credential::CREDENTIAL_LEN);
    assert_eq!(&credential::verify(&cred, scheme, &leaf).unwrap(), id.public());

    // Another leaf key, or the same key for another scheme.
    let mut other = leaf.clone();
    other[0] ^= 1;
    assert!(credential::verify(&cred, scheme, &other).is_err());
    assert!(credential::verify(&cred, SignatureScheme::MLDSA65, &leaf).is_err());

    // Any flipped byte: version, identity (either half), signature (either half).
    let bytes = cred.serialized_content().to_vec();
    for i in [0, 1, 100, 1985, 1986, 3000, credential::CREDENTIAL_LEN - 1] {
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
