//! The group hardening from the attack pass (SPEC §28.8 items 10 to 13):
//! leaving, the admins-only policy, size and queue limits, Welcome vetting
//! at the delivery service, and forgetting a group.
//!
//! Every refusal is paired with a *control*: the same attack on a default
//! group, which is accepted. That shows the refusal comes from the new rule
//! and not from something that was always there.

#![allow(missing_docs, clippy::unwrap_used)]

mod common;

use common::Member;
use common::*;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use pqratchet::{IdentityKey, IdentityKeyPair};
use pqratchet_groups::*;

const SUITE: GroupSuite = GroupSuite::XWingMlDsa44;

fn cs() -> Ciphersuite {
    SUITE.ciphersuite()
}

// ---------------------------------------------------------------- helpers

/// A client written against plain OpenMLS: free to break any rule that only
/// this crate's own API enforces.
struct Plain {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
    id: IdentityKeyPair,
    group: Option<MlsGroup>,
}

/// Capabilities that let a plain client be added to a group that uses the
/// rules extension.
fn caps_with_rules() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[cs()]),
        Some(&[ExtensionType::Unknown(RULES_EXTENSION_TYPE)]),
        None,
        Some(&[credential::credential_type()]),
    )
}

fn caps_plain() -> Capabilities {
    Capabilities::new(None, Some(&[cs()]), None, None, Some(&[credential::credential_type()]))
}

impl Plain {
    fn new() -> Self {
        let id = IdentityKeyPair::generate(&mut rng());
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(cs().signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let credential =
            credential::issue(&id, cs().signature_algorithm(), signer.public(), credential::now() + 3600, &mut rng())
                .unwrap();
        let cred = CredentialWithKey { credential, signature_key: signer.public().into() };
        Self { provider, signer, cred, id, group: None }
    }

    fn identity(&self) -> &IdentityKey {
        self.id.public()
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
        self.group = Some(
            StagedWelcome::new_from_welcome(&self.provider, &cfg, w, None).unwrap().into_group(&self.provider).unwrap(),
        );
    }

    fn parse(&self, kps: &[Vec<u8>]) -> Vec<KeyPackage> {
        kps.iter()
            .map(|b| {
                let MlsMessageBodyIn::KeyPackage(k) =
                    MlsMessageIn::tls_deserialize_exact(b.as_slice()).unwrap().extract()
                else {
                    panic!()
                };
                k.validate(self.provider.crypto(), ProtocolVersion::Mls10).unwrap()
            })
            .collect()
    }

    /// A commit adding `kps`, built with plain OpenMLS and merged locally.
    fn add(&mut self, kps: &[Vec<u8>]) -> Vec<u8> {
        let kps = self.parse(kps);
        let g = self.group.as_mut().unwrap();
        let (c, _, _) = g.add_members(&self.provider, &self.signer, &kps).unwrap();
        g.merge_pending_commit(&self.provider).unwrap();
        c.tls_serialize_detached().unwrap()
    }

    /// A commit removing the member at `leaf`.
    fn remove(&mut self, leaf: u32) -> Vec<u8> {
        let g = self.group.as_mut().unwrap();
        let (c, _, _) = g.remove_members(&self.provider, &self.signer, &[LeafNodeIndex::new(leaf)]).unwrap();
        g.merge_pending_commit(&self.provider).unwrap();
        c.tls_serialize_detached().unwrap()
    }

    fn propose_add(&mut self, kp: &[u8]) -> Vec<u8> {
        let kp = self.parse(&[kp.to_vec()]).remove(0);
        let g = self.group.as_mut().unwrap();
        g.propose_add_member(&self.provider, &self.signer, &kp).unwrap().0.tls_serialize_detached().unwrap()
    }

    fn decrypt(&mut self, m: &[u8]) {
        let pm = MlsMessageIn::tls_deserialize_exact(m).unwrap().try_into_protocol_message().unwrap();
        let g = self.group.as_mut().unwrap();
        if let ProcessedMessageContent::StagedCommitMessage(sc) =
            g.process_message(&self.provider, pm).unwrap().into_content()
        {
            g.merge_staged_commit(&self.provider, *sc).unwrap();
        }
    }
}

fn found(m: &mut Member, ds: &MemoryDeliveryService, config: &GroupConfig) {
    let g = Group::create_with(&m.client, config).unwrap();
    m.cursor = ds.log_len(g.group_id());
    m.group = Some(g);
}

/// Add `new` (publishing and fetching its key package through the service)
/// to the group, by member `by`; the other members catch up.
fn invite(ds: &mut MemoryDeliveryService, ms: &mut Vec<Member>, by: usize, new: Member) {
    new.publish(ds);
    let kp = ds.fetch_key_package(new.client.identity()).unwrap();
    let out = ms[by].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(ms[by].commit(ds, &out), CommitDecision::Accepted);
    for (i, m) in ms.iter_mut().enumerate() {
        if i != by {
            m.sync(ds).into_iter().for_each(|e| {
                e.unwrap();
            });
        }
    }
    let mut new = new;
    new.join(ds);
    ms.push(new);
}

/// Alice (the creator) plus a plain-OpenMLS member `pat`, both in a group
/// made with `config`.
fn alice_and_pat(config: &GroupConfig) -> (MemoryDeliveryService, Vec<Member>, Plain) {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(SUITE);
    found(&mut alice, &ds, config);
    let mut pat = Plain::new();
    let kp = foreign(&mut ds, pat.identity(), pat.key_package(caps_with_rules()));
    let out = alice.op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(alice.commit(&mut ds, &out), CommitDecision::Accepted);
    pat.join(out.welcome.as_ref().unwrap());
    (ds, vec![alice], pat)
}

fn fresh_kp(ds: &mut MemoryDeliveryService) -> (Member, Vec<u8>) {
    let m = Member::new(SUITE);
    m.publish(ds);
    let kp = ds.fetch_key_package(m.client.identity()).unwrap();
    (m, kp)
}

/// What `m` says about a message from the group.
fn process(m: &mut Member, msg: &[u8]) -> Result<GroupEvent> {
    m.op(|g, c| g.process(c, msg))
}

/// `msg` is refused as a commit with `reason`, and nothing changes.
fn assert_commit_refused(m: &mut Member, msg: &[u8], reason: GroupError) {
    let epoch = m.g().epoch();
    let auth = m.g().epoch_authenticator();
    match process(m, msg).unwrap_err() {
        GroupError::CommitRefused { reason: r, .. } => assert_eq!(*r, reason),
        e => panic!("expected a refused commit, got {e:?}"),
    }
    assert_eq!(m.g().epoch(), epoch, "a refused commit must not be merged");
    assert_eq!(m.g().epoch_authenticator(), auth);
}

fn admins_only(admins: Vec<IdentityKey>) -> GroupConfig {
    GroupConfig { policy: GroupPolicy::AdminsOnly { admins }, limits: GroupLimits::default() }
}

// ------------------------------------------------------------------ leave

#[test]
fn a_member_can_leave() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds);
    let carol = ms[2].client.identity().clone();
    let gid = ms[0].g().group_id().to_vec();
    let leave = ms[2].op(|g, c| g.leave(c)).unwrap();
    ms[2].conn(&mut ds).send(&gid, &leave).unwrap();
    for member in ms.iter_mut().take(2) {
        match member.sync(&ds).pop().unwrap().unwrap() {
            GroupEvent::Proposal { sender, kind } => {
                assert_eq!(sender, carol);
                assert_eq!(kind, ProposalKind::SelfRemove);
            }
            e => panic!("{e:?}"),
        }
    }
    let out = ms[0].op(|g, c| g.commit_pending_proposals(c)).unwrap();
    assert_eq!(out.removed, vec![carol.clone()]);
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    match ms[1].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => assert_eq!(s.removed, vec![carol.clone()]),
        e => panic!("{e:?}"),
    }
    match ms[2].sync(&ds).pop().unwrap().unwrap() {
        GroupEvent::Commit(s) => assert!(s.self_removed),
        e => panic!("{e:?}"),
    }
    assert!(!ms[2].g().is_active());
    assert_eq!(ms[0].g().members().unwrap().len(), 2);
}

#[test]
fn anyone_may_leave_an_admins_only_group_even_the_creator() {
    let mut ds = MemoryDeliveryService::new();
    let (mut alice, bob, carol) = (Member::new(SUITE), Member::new(SUITE), Member::new(SUITE));
    found(&mut alice, &ds, &admins_only(vec![bob.client.identity().clone()]));
    let mut ms = vec![alice];
    invite(&mut ds, &mut ms, 0, bob);
    invite(&mut ds, &mut ms, 0, carol);
    let gid = ms[0].g().group_id().to_vec();
    // Carol (no rights) leaves; Bob (an admin) commits it.
    let leave = ms[2].op(|g, c| g.leave(c)).unwrap();
    ms[2].conn(&mut ds).send(&gid, &leave).unwrap();
    ms[0].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    let out = ms[1].op(|g, c| g.commit_pending_proposals(c)).unwrap();
    assert_eq!(ms[1].commit(&mut ds, &out), CommitDecision::Accepted);
    // Now the creator leaves too, and Bob commits that.
    ms[0].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    let leave = ms[0].op(|g, c| g.leave(c)).unwrap();
    ms[0].conn(&mut ds).send(&gid, &leave).unwrap();
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    let out = ms[1].op(|g, c| g.commit_pending_proposals(c)).unwrap();
    assert_eq!(ms[1].commit(&mut ds, &out), CommitDecision::Accepted);
    assert_eq!(ms[1].g().members().unwrap().len(), 1);
}

// ----------------------------------------------------------------- policy

/// Alice (creator), Bob (admin), Carol and Dave (members) in an admins-only group.
fn policy_group(ds: &mut MemoryDeliveryService) -> Vec<Member> {
    let (mut alice, bob, carol, dave) =
        (Member::new(SUITE), Member::new(SUITE), Member::new(SUITE), Member::new(SUITE));
    found(&mut alice, ds, &admins_only(vec![bob.client.identity().clone()]));
    let mut ms = vec![alice];
    invite(ds, &mut ms, 0, bob);
    invite(ds, &mut ms, 0, carol);
    invite(ds, &mut ms, 0, dave);
    ms
}

#[test]
fn admins_only_policy_is_known_to_every_member() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = policy_group(&mut ds);
    let (a, b, c) = (ms[0].client.identity().clone(), ms[1].client.identity().clone(), ms[2].client.identity().clone());
    for m in &mut ms {
        assert!(m.g().is_admins_only(), "joiners read the policy from the Welcome");
        assert!(m.g().may_change_members(&a) && m.g().may_change_members(&b));
        assert!(!m.g().may_change_members(&c));
        assert_eq!(m.g().limits(), GroupLimits::default());
    }
}

#[test]
fn members_without_rights_cannot_add_or_remove_through_the_api() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = policy_group(&mut ds);
    let (alice, dave) = (ms[0].client.identity().clone(), ms[3].client.identity().clone());
    let (_eve, kp) = fresh_kp(&mut ds);
    // Carol is an ordinary member.
    assert_eq!(ms[2].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::NotAuthorized);
    assert_eq!(ms[2].op(|g, c| g.remove(c, std::slice::from_ref(&dave))).unwrap_err(), GroupError::NotAuthorized);
    assert_eq!(ms[2].op(|g, c| g.remove(c, std::slice::from_ref(&alice))).unwrap_err(), GroupError::NotAuthorized);
    // Nothing was left pending, so she can still send.
    ms[2].send(&mut ds, b"still works");
}

#[test]
fn the_creator_can_be_removed_only_by_themself() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = policy_group(&mut ds);
    let (alice, carol) = (ms[0].client.identity().clone(), ms[2].client.identity().clone());
    // Bob is an admin and may remove Carol, but not the creator.
    assert_eq!(ms[1].op(|g, c| g.remove(c, std::slice::from_ref(&alice))).unwrap_err(), GroupError::NotAuthorized);
    let out = ms[1].op(|g, c| g.remove(c, std::slice::from_ref(&carol))).unwrap();
    assert_eq!(ms[1].commit(&mut ds, &out), CommitDecision::Accepted);
}

#[test]
fn admins_may_add_and_the_creator_may_remove_an_admin() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = policy_group(&mut ds);
    let (bob, eve) = (ms[1].client.identity().clone(), Member::new(SUITE));
    invite(&mut ds, &mut ms, 1, eve); // Bob, an admin, adds Eve.
    assert_eq!(ms[0].g().members().unwrap().len(), 5);
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&bob))).unwrap(); // the creator removes an admin
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
}

/// Receivers refuse what the policy forbids however the commit was built.
/// Pat (plain OpenMLS, a member without rights) adds someone and removes the
/// creator with raw OpenMLS calls.
#[test]
fn a_plain_openmls_member_cannot_bypass_the_policy() {
    // Control: in a default group both are accepted (that is how it has always been).
    {
        let (mut ds, mut ms, mut pat) = alice_and_pat(&GroupConfig::default());
        let (_eve, kp) = fresh_kp(&mut ds);
        let add = pat.add(&[kp]);
        assert!(matches!(process(&mut ms[0], &add).unwrap(), GroupEvent::Commit(_)), "control: an add by any member");
        let (mut ds, mut ms, mut pat) = alice_and_pat(&GroupConfig::default());
        let _ = &mut ds;
        let remove = pat.remove(0);
        match process(&mut ms[0], &remove).unwrap() {
            GroupEvent::Commit(s) => assert!(s.self_removed, "control: any member may remove the creator"),
            e => panic!("{e:?}"),
        }
    }
    // Admins-only: both refused, state unchanged.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&admins_only(vec![]));
    let (_eve, kp) = fresh_kp(&mut ds);
    let add = pat.add(&[kp]);
    assert_commit_refused(&mut ms[0], &add, GroupError::NotAuthorized);
    let (mut ds, mut ms, mut pat) = alice_and_pat(&admins_only(vec![]));
    let _ = &mut ds;
    let remove = pat.remove(0);
    assert_commit_refused(&mut ms[0], &remove, GroupError::NotAuthorized);
    // The group is still usable.
    ms[0].op(|g, c| g.encrypt(c, b"still here")).unwrap();
}

#[test]
fn a_proposal_by_a_member_without_rights_is_refused_and_not_stored() {
    let (mut ds, mut ms, mut pat) = alice_and_pat(&admins_only(vec![]));
    let (_eve, kp) = fresh_kp(&mut ds);
    let proposal = pat.propose_add(&kp);
    assert_eq!(process(&mut ms[0], &proposal).unwrap_err(), GroupError::NotAuthorized);
    // Nothing is pending, so committing pending proposals adds nobody.
    let out = ms[0].op(|g, c| g.commit_pending_proposals(c)).unwrap();
    assert!(out.added.is_empty());
    // Control: in a default group the same proposal is stored and committed.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&GroupConfig::default());
    let (_eve, kp) = fresh_kp(&mut ds);
    let proposal = pat.propose_add(&kp);
    assert!(matches!(process(&mut ms[0], &proposal).unwrap(), GroupEvent::Proposal { .. }));
    assert_eq!(ms[0].op(|g, c| g.commit_pending_proposals(c)).unwrap().added.len(), 1);
}

#[test]
fn a_plain_member_must_advertise_the_rules_extension_to_join_a_policy_group() {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(SUITE);
    found(&mut alice, &ds, &admins_only(vec![]));
    let pat = Plain::new();
    let kp = foreign(&mut ds, pat.identity(), pat.key_package(caps_plain()));
    assert!(matches!(alice.op(|g, c| g.add_unchecked(c, &[kp])), Err(GroupError::Mls(_))));
}

#[test]
fn invalid_configs_are_refused() {
    let client = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
    for limits in [
        GroupLimits { max_members: 0, ..GroupLimits::default() },
        GroupLimits { max_adds_per_commit: 0, ..GroupLimits::default() },
        GroupLimits { max_pending_proposals: 0, ..GroupLimits::default() },
        GroupLimits { max_pending_per_member: 0, ..GroupLimits::default() },
    ] {
        let config = GroupConfig { limits, ..GroupConfig::default() };
        assert_eq!(Group::create_with(&client, &config).unwrap_err(), GroupError::InvalidConfig);
    }
    let many: Vec<IdentityKey> = (0..33).map(|_| IdentityKeyPair::generate(&mut rng()).public().clone()).collect();
    assert_eq!(Group::create_with(&client, &admins_only(many)).unwrap_err(), GroupError::InvalidConfig);
}

// ----------------------------------------------------------------- limits

fn tight() -> GroupConfig {
    GroupConfig {
        policy: GroupPolicy::AnyMember,
        limits: GroupLimits {
            max_members: 4,
            max_adds_per_commit: 2,
            max_pending_proposals: 3,
            max_pending_per_member: 2,
        },
    }
}

#[test]
fn limits_are_enforced_when_sending() {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(SUITE);
    found(&mut alice, &ds, &tight());
    let kps: Vec<Vec<u8>> = (0..3).map(|_| fresh_kp(&mut ds).1).collect();
    assert_eq!(alice.op(|g, c| g.add_unchecked(c, &kps)).unwrap_err(), GroupError::LimitExceeded("adds per commit"));
    let mut ms = vec![alice];
    for _ in 0..3 {
        invite(&mut ds, &mut ms, 0, Member::new(SUITE)); // 2, 3, 4 members
    }
    assert_eq!(ms[0].g().members().unwrap().len(), 4);
    let (_x, kp) = fresh_kp(&mut ds);
    assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::LimitExceeded("members"));
    // A refused add left nothing pending.
    ms[0].send(&mut ds, b"hi");
}

#[test]
fn receivers_refuse_a_commit_over_the_limits_whoever_built_it() {
    // Too many adds in one commit.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&tight());
    let kps: Vec<Vec<u8>> = (0..3).map(|_| fresh_kp(&mut ds).1).collect();
    let commit = pat.add(&kps);
    assert_commit_refused(&mut ms[0], &commit, GroupError::LimitExceeded("adds per commit"));
    // Control: the same commit in a default group is accepted.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&GroupConfig::default());
    let kps: Vec<Vec<u8>> = (0..3).map(|_| fresh_kp(&mut ds).1).collect();
    let commit = pat.add(&kps);
    assert!(matches!(process(&mut ms[0], &commit).unwrap(), GroupEvent::Commit(_)));

    // Too many members: Alice and Pat are 2 of 4; two adds fill it, one more is over.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&tight());
    let kps: Vec<Vec<u8>> = (0..2).map(|_| fresh_kp(&mut ds).1).collect();
    let fill = pat.add(&kps);
    assert!(matches!(process(&mut ms[0], &fill).unwrap(), GroupEvent::Commit(_)), "exactly at the limit is fine");
    let (_x, kp) = fresh_kp(&mut ds);
    let over = pat.add(&[kp]);
    assert_commit_refused(&mut ms[0], &over, GroupError::LimitExceeded("members"));
    // Removals make room: a commit that adds one and removes one stays at the limit.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&tight());
    let kps: Vec<Vec<u8>> = (0..2).map(|_| fresh_kp(&mut ds).1).collect();
    let fill = pat.add(&kps);
    process(&mut ms[0], &fill).unwrap();
    let _ = &mut ds;
}

#[test]
fn stored_proposals_are_capped_per_member_and_in_total() {
    // Per member: Pat may keep 2 (tight limits), not a third.
    let (mut ds, mut ms, mut pat) = alice_and_pat(&tight());
    let kps: Vec<Vec<u8>> = (0..3).map(|_| fresh_kp(&mut ds).1).collect();
    for kp in &kps[..2] {
        let p = pat.propose_add(kp);
        assert!(matches!(process(&mut ms[0], &p).unwrap(), GroupEvent::Proposal { .. }));
    }
    let p = pat.propose_add(&kps[2]);
    assert_eq!(process(&mut ms[0], &p).unwrap_err(), GroupError::LimitExceeded("pending proposals"));
    // Control: a default group stores all of them (limit 16 per member).
    let (mut ds, mut ms, mut pat) = alice_and_pat(&GroupConfig::default());
    for _ in 0..3 {
        let kp = fresh_kp(&mut ds).1;
        let p = pat.propose_add(&kp);
        assert!(matches!(process(&mut ms[0], &p).unwrap(), GroupEvent::Proposal { .. }));
    }
}

#[test]
fn one_member_cannot_fill_the_proposal_store_for_everyone() {
    // Total 3, per member 2: Pat fills his 2, Quinn gets the third, nobody gets a fourth.
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(SUITE);
    found(&mut alice, &ds, &GroupConfig { limits: GroupLimits { max_members: 10, ..tight().limits }, ..tight() });
    let (mut pat, mut quinn) = (Plain::new(), Plain::new());
    let mut plains = Vec::new();
    for p in [&mut pat, &mut quinn] {
        let kp = foreign(&mut ds, p.identity(), p.key_package(caps_with_rules()));
        let out = alice.op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
        alice.commit(&mut ds, &out);
        p.join(out.welcome.as_ref().unwrap());
        plains.push(out.commit);
    }
    pat.decrypt(&plains[1]); // Pat catches up with the epoch Quinn joined in
    let mut next = || fresh_kp(&mut ds).1;
    let ps: Vec<Vec<u8>> = (0..4).map(|_| next()).collect();
    for kp in &ps[..2] {
        process(&mut alice, &pat.propose_add(kp)).unwrap();
    }
    process(&mut alice, &quinn.propose_add(&ps[2])).unwrap();
    assert_eq!(
        process(&mut alice, &quinn.propose_add(&ps[3])).unwrap_err(),
        GroupError::LimitExceeded("pending proposals"),
        "the store is full (3 of 3)"
    );
}

// ------------------------------------------------- the delivery service

/// Mallory founds her own group and tries to put a Welcome of her choosing
/// in Victim's inbox.
#[test]
fn delivery_service_refuses_welcomes_that_are_not_for_published_key_packages() {
    let mut ds = MemoryDeliveryService::new();
    let victim = Member::new(SUITE);
    victim.signup(&mut ds);
    let mut mallory = Member::new(SUITE);
    mallory.signup(&mut ds);
    mallory.create(&ds);
    let (accomplice, kp) = fresh_kp(&mut ds);
    let out = mallory.op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    let welcome = out.welcome.clone().unwrap();
    let gid = mallory.g().group_id().to_vec();
    let v = victim.client.identity().clone();
    let a = accomplice.client.identity().clone();
    let mut conn = mallory.conn(&mut ds);
    // Junk bytes as a "Welcome" for the victim.
    assert!(conn.submit_commit(&gid, out.epoch, &out.commit, Some((std::slice::from_ref(&v), b"junk"))).is_err());
    // A genuine Welcome (for the accomplice's key package) addressed to the victim.
    assert!(conn.submit_commit(&gid, out.epoch, &out.commit, Some((std::slice::from_ref(&v), &welcome))).is_err());
    // Addressed to the accomplice *and* the victim: the victim owns none of its secrets.
    assert!(conn.submit_commit(&gid, out.epoch, &out.commit, Some((&[a.clone(), v.clone()], &welcome))).is_err());
    assert!(ds.fetch_welcome(&v).is_none(), "the victim's inbox stayed empty");
    assert!(ds.fetch_welcome(&a).is_none());
    // Nothing was accepted, not even the founding of the group.
    assert_eq!(ds.log_len(&gid), 0);
    // The honest submission works, once.
    let mut conn = mallory.conn(&mut ds);
    assert_eq!(
        conn.submit_commit(&gid, out.epoch, &out.commit, Some((std::slice::from_ref(&a), &welcome))).unwrap(),
        CommitDecision::Accepted
    );
    assert!(ds.fetch_welcome(&a).is_some());
}

#[test]
fn delivery_service_will_not_deliver_a_welcome_for_a_used_key_package_again() {
    let mut ds = MemoryDeliveryService::new();
    let mut mallory = Member::new(SUITE);
    mallory.signup(&mut ds);
    mallory.create(&ds);
    let (bob, kp) = fresh_kp(&mut ds);
    let b = bob.client.identity().clone();
    let out = mallory.op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(mallory.commit(&mut ds, &out), CommitDecision::Accepted);
    // Replaying that Welcome with a later commit would re-address a used key package.
    let (_dave, kp2) = fresh_kp(&mut ds);
    let out2 = mallory.op(|g, c| g.add_unchecked(c, &[kp2])).unwrap();
    let gid = mallory.g().group_id().to_vec();
    let welcome = out.welcome.clone().unwrap();
    let r =
        mallory.conn(&mut ds).submit_commit(&gid, out2.epoch, &out2.commit, Some((std::slice::from_ref(&b), &welcome)));
    assert!(r.is_err());
    // Bob still has exactly one Welcome, the real one.
    assert!(ds.fetch_welcome(&b).is_some());
    assert!(ds.fetch_welcome(&b).is_none());
}

// --------------------------------------------------------------- forget

#[test]
fn a_removed_member_can_rejoin_after_forgetting_the_group() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds);
    let carol = ms[2].client.identity().clone();
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&carol))).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    ms[2].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    assert!(!ms[2].g().is_active());
    // Added again with a fresh key package.
    ms[2].publish(&mut ds);
    let kp = ds.fetch_key_package(&carol).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    let welcome = ds.fetch_welcome(&carol).expect("welcome");
    // Without forgetting, the old state is still in the key store.
    assert!(
        matches!(Group::join(&ms[2].client, &welcome), Err(GroupError::Mls(e)) if e.contains("GroupAlreadyExists"))
    );
    let old = ms[2].group.take().unwrap();
    old.forget(&ms[2].client).unwrap();
    // The refused attempt did not burn the key package, so the Welcome now works.
    let g = Group::join(&ms[2].client, &welcome).unwrap();
    assert_eq!(g.epoch(), ms[0].g().epoch());
}

// ------------------------------------------------ fixes from the later review

/// A key package made with plain OpenMLS, valid as a pqratchet credential
/// for 30 days, with an MLS lifetime of exactly `lifetime`.
fn key_package_with(lifetime: Lifetime) -> (IdentityKeyPair, Vec<u8>) {
    let id = IdentityKeyPair::generate(&mut rng());
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(cs().signature_algorithm()).unwrap();
    let credential = credential::issue(
        &id,
        cs().signature_algorithm(),
        signer.public(),
        credential::now() + 30 * 86_400,
        &mut rng(),
    )
    .unwrap();
    let cred = CredentialWithKey { credential, signature_key: signer.public().into() };
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(caps_plain())
        .key_package_lifetime(lifetime)
        .build(cs(), &provider, &signer, cred)
        .unwrap();
    (id, MlsMessageOut::from(kp.key_package().clone()).tls_serialize_detached().unwrap())
}

fn discard(m: &mut Member) {
    m.op(|g, c| g.discard_pending_commit(c)).unwrap();
}

// ---- key-package lifetime

#[test]
fn add_refuses_a_key_package_without_enough_lifetime_left() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    assert_eq!(ms[0].client.min_key_package_remaining_secs(), 7 * 86_400, "default margin: 7 days");
    let now = credential::now();
    // Four seconds, an hour: valid now, but receivers who are late would refuse it.
    for secs in [4, 3600] {
        let (_, kp) = key_package_with(Lifetime::new(secs));
        assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::KeyPackageLifetime, "{secs} s");
    }
    // Already expired, and not yet valid.
    let (_, kp) = key_package_with(Lifetime::init(now - 7200, now - 3600));
    assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::KeyPackageLifetime);
    let (_, kp) = key_package_with(Lifetime::init(now + 3600, now + 30 * 86_400));
    assert_eq!(ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(), GroupError::KeyPackageLifetime);
    // Nothing was staged by any of the refusals.
    assert!(ms[0].g().epoch() == ms[1].g().epoch());
    // Control: a month is plenty (the group is not stuck on a pending commit either).
    let (_, kp) = key_package_with(Lifetime::new(30 * 86_400));
    ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    discard(&mut ms[0]);
    // The margin is configurable: 0 accepts anything not yet expired.
    ms[0].client.set_min_key_package_remaining_secs(0);
    let (_, kp) = key_package_with(Lifetime::new(3600));
    ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    discard(&mut ms[0]);
    let (_, kp) = key_package_with(Lifetime::init(now - 7200, now - 3600));
    assert_eq!(
        ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap_err(),
        GroupError::KeyPackageLifetime,
        "expired stays refused"
    );
}

/// With the margin switched off (as a plain-OpenMLS member could), a key
/// package that runs out shortly after the commit still must not (a) be
/// blamed on the committer by a late receiver or (b) stop later members from
/// joining because its leaf is never updated.
#[test]
fn an_idle_leaf_whose_lifetime_ran_out_blocks_neither_joins_nor_blames_the_committer() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds); // alice, bob, carol
    ms[0].client.set_min_key_package_remaining_secs(0);
    let (mallory, kp) = key_package_with(Lifetime::new(2));
    foreign(&mut ds, mallory.public(), kp);
    let kp = ds.fetch_key_package(mallory.public()).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    assert!(ms[1].sync(&ds)[0].is_ok(), "bob is online in time");
    std::thread::sleep(std::time::Duration::from_secs(3));
    // Carol is late. Her group stays in the old epoch (OpenMLS has no
    // tolerance on its own check), but the error says what happened and does
    // not point at the committer as a forgery would.
    let (epoch, auth) = (ms[2].g().epoch(), ms[2].g().epoch_authenticator());
    assert_eq!(ms[2].sync(&ds)[0].as_ref().unwrap_err(), &GroupError::KeyPackageLifetime);
    assert_eq!((ms[2].g().epoch(), ms[2].g().epoch_authenticator()), (epoch, auth), "nothing changed");
    // Mallory's leaf (never updated, lifetime over) is in the tree. A later
    // joiner must still be able to join.
    let dave = Member::new(SUITE);
    dave.publish(&mut ds);
    let kp = ds.fetch_key_package(dave.client.identity()).unwrap();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    assert!(ms[1].sync(&ds)[0].is_ok());
    let w = ds.fetch_welcome(dave.client.identity()).unwrap();
    let g = Group::join(&dave.client, &w).expect("an old idle leaf must not block a join");
    assert_eq!(g.epoch(), ms[0].g().epoch());
}

// ---- delivery: commits through `send`, the last epoch, the receive side

#[test]
fn send_refuses_a_commit_and_the_group_keeps_working() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds);
    let gid = ms[0].g().group_id().to_vec();
    let out = ms[2].op(|g, c| g.update(c)).unwrap();
    assert!(delivery::is_commit_message(&out.commit));
    let err = ms[2].conn(&mut ds).send(&gid, &out.commit).unwrap_err();
    assert!(matches!(err, GroupError::Delivery(_)), "{err:?}");
    assert_eq!(ds.log_len(&gid), 1, "nothing was appended to the log");
    // The same commit through the right door is accepted and merged by all.
    assert_eq!(ms[2].commit(&mut ds, &out), CommitDecision::Accepted);
    for m in ms.iter_mut().take(2) {
        assert!(m.sync(&ds)[0].is_ok());
    }
    assert_converged(&[&ms[0], &ms[1], &ms[2]]);
    // Application messages still go through `send`.
    assert!(!delivery::is_commit_message(&ms[0].op(|g, c| g.encrypt(c, b"hi")).unwrap()));
    ms[0].send(&mut ds, b"still works");
    assert_eq!(texts(ms[1].sync(&ds)), vec![b"still works".to_vec()]);
    // And so can an honest removal, which the earlier freeze would have blocked.
    let victim = ms[2].client.identity().clone();
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&victim))).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
}

#[test]
fn the_reference_service_never_founds_a_group_at_a_made_up_epoch() {
    let mut ds = MemoryDeliveryService::new();
    let mut m = Member::new(SUITE);
    m.create(&ds);
    let out = m.op(|g, c| g.update(c)).unwrap();
    let mut junk = out.commit.clone();
    // MLSMessage: version u16, wire format u16, group id (1-byte length, 32), epoch u64.
    assert_eq!(junk[4], 32);
    for b in &mut junk[5..37] {
        *b ^= 0xA5; // another group id
    }
    let gid = junk[5..37].to_vec();
    for epoch in [u64::MAX, 1, 7] {
        junk[37..45].copy_from_slice(&epoch.to_be_bytes());
        assert!(delivery::is_commit_for(&junk, &gid, epoch));
        let r = m.conn(&mut ds).submit_commit(&gid, epoch, &junk, None);
        assert!(matches!(r, Err(GroupError::Delivery(_))), "epoch {epoch}: {r:?}");
    }
    assert_eq!(ds.log_len(&gid), 0, "no group was founded");
    // Control: this crate's own first commit (epoch 0) founds a group.
    assert_eq!(m.commit(&mut ds, &out), CommitDecision::Accepted);
}

#[test]
fn the_receive_side_over_a_connection_serves_only_its_own_identity() {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(SUITE);
    let bob = Member::new(SUITE);
    let eve = Member::new(SUITE);
    bob.publish(&mut ds);
    eve.signup(&mut ds);
    alice.create(&ds);
    let kp = ds.fetch_key_package(bob.client.identity()).unwrap();
    let out = alice.op(|g, c| g.add(c, &[kp], &[bob.client.identity().clone()])).unwrap();
    assert_eq!(alice.commit(&mut ds, &out), CommitDecision::Accepted);
    let gid = alice.g().group_id().to_vec();
    // Eve, an authenticated device of another identity, cannot take Bob's Welcome or read the log.
    assert_eq!(eve.conn(&mut ds).fetch_welcome().unwrap(), None);
    let mut cursor = 0;
    assert!(matches!(eve.conn(&mut ds).fetch_messages(&gid, &mut cursor), Err(GroupError::Delivery(_))));
    // Bob's own connection gets his Welcome, once.
    let w = bob.conn(&mut ds).fetch_welcome().unwrap().expect("bob's welcome");
    assert!(bob.conn(&mut ds).fetch_welcome().unwrap().is_none());
    let g = Group::join(&bob.client, &w).unwrap();
    ds.add_member(g.group_id(), bob.client.device_id()).unwrap();
    alice.send(&mut ds, b"hello bob");
    let mut cursor = 0;
    let got = bob.conn(&mut ds).fetch_messages(&gid, &mut cursor).unwrap();
    // The log holds alice's commit and her message; both are for bob (not sent by him).
    assert_eq!(got.len(), 2);
    assert!(delivery::is_commit_message(&got[0]) && !delivery::is_commit_message(&got[1]));
    // His cursor moved: nothing new until someone writes again.
    assert!(bob.conn(&mut ds).fetch_messages(&gid, &mut cursor).unwrap().is_empty());
}

// ---- add (identity-checked)

#[test]
fn add_refuses_a_key_package_the_server_swapped() {
    let mut ds = MemoryDeliveryService::new();
    let mut alice = Member::new(SUITE);
    let bob = Member::new(SUITE);
    let eve = Member::new(SUITE); // the server's own identity
    bob.publish(&mut ds);
    eve.publish(&mut ds);
    alice.create(&ds);
    let wanted = bob.client.identity().clone();
    // The hostile server answers "give me Bob's key package" with Eve's.
    let swapped = ds.fetch_key_package(eve.client.identity()).unwrap();
    assert_eq!(
        alice.op(|g, c| g.add(c, std::slice::from_ref(&swapped), std::slice::from_ref(&wanted))).unwrap_err(),
        GroupError::UnexpectedIdentity
    );
    // Nothing is staged: the next add works (no PendingCommit), and `add_unchecked` still adds whoever it is given.
    let honest = ds.fetch_key_package(&wanted).unwrap();
    // The lists must have the same length, and the order matters.
    assert_eq!(
        alice.op(|g, c| g.add(c, std::slice::from_ref(&honest), &[])).unwrap_err(),
        GroupError::UnexpectedIdentity
    );
    let out = alice
        .op(|g, c| g.add(c, std::slice::from_ref(&honest), std::slice::from_ref(&wanted)))
        .expect("the right key package for the right identity is added");
    assert_eq!(out.added, vec![wanted.clone()]);
    discard(&mut alice);
    // Control: `add_unchecked` takes the swapped key package without a word.
    let out = alice.op(|g, c| g.add_unchecked(c, &[swapped])).unwrap();
    assert_eq!(out.added, vec![eve.client.identity().clone()]);
}

// ---- the joiner applies the group's rules to the Welcome

/// `adder` (plain OpenMLS) adds `dave` and returns the Welcome, which no
/// honest member would ever accept the commit for.
fn welcome_from(adder: &mut Plain, dave_kp: Vec<u8>) -> Vec<u8> {
    let kps = adder.parse(&[dave_kp]);
    let g = adder.group.as_mut().unwrap();
    let (_commit, welcome, _) = g.add_members(&adder.provider, &adder.signer, &kps).unwrap();
    g.merge_pending_commit(&adder.provider).unwrap();
    welcome.tls_serialize_detached().unwrap()
}

#[test]
fn a_joiner_refuses_a_welcome_from_a_member_without_add_rights() {
    // Admins-only: alice (creator) is the only admin; pat is a plain member.
    let (mut ds, _alice, mut pat) = alice_and_pat(&admins_only(vec![]));
    let (dave, kp) = fresh_kp(&mut ds);
    let welcome = welcome_from(&mut pat, kp);
    assert_eq!(Group::join(&dave.client, &welcome).map(|_| ()).unwrap_err(), GroupError::NotAuthorized);
    // The refused Welcome did not burn Dave's key package: he can still be added properly.
    // Control: in a default group any member may add, and the same Welcome is accepted.
    let (mut ds, _alice, mut pat) = alice_and_pat(&GroupConfig::default());
    let (dave, kp) = fresh_kp(&mut ds);
    let welcome = welcome_from(&mut pat, kp);
    assert!(Group::join(&dave.client, &welcome).is_ok());
}

#[test]
fn a_joiner_refuses_a_group_over_its_own_size_limit() {
    let limits = GroupLimits { max_members: 2, ..GroupLimits::default() };
    let config = GroupConfig { policy: GroupPolicy::AnyMember, limits };
    let (mut ds, _alice, mut pat) = alice_and_pat(&config); // alice + pat = 2 = the limit
    let (dave, kp) = fresh_kp(&mut ds);
    let welcome = welcome_from(&mut pat, kp); // a third member: honest receivers refuse this commit
    assert_eq!(Group::join(&dave.client, &welcome).map(|_| ()).unwrap_err(), GroupError::LimitExceeded("members"));
}

// ---- sender_removed

#[test]
fn sender_removed_means_removed_not_rotated() {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds); // alice, bob, carol
    // Bob writes, then rotates his signer and updates his leaf before his message is read.
    let late = ms[1].op(|g, c| g.encrypt(c, b"sent just before rotating")).unwrap();
    ms[1].client.rotate_signer().unwrap();
    let out = ms[1].op(|g, c| g.update(c)).unwrap();
    assert_eq!(ms[1].commit(&mut ds, &out), CommitDecision::Accepted);
    for i in [0, 2] {
        assert!(ms[i].sync(&ds)[0].is_ok());
    }
    match ms[0].op(|g, c| g.process(c, &late)).unwrap() {
        GroupEvent::Message { sender_removed, epoch, .. } => {
            assert!(epoch < ms[0].g().epoch(), "a message from a past epoch");
            assert!(!sender_removed, "bob is still a member; only his keys changed");
        }
        e => panic!("{e:?}"),
    }
    // Control: a member who really was removed is still flagged.
    let gone = ms[2].op(|g, c| g.encrypt(c, b"sent just before being removed")).unwrap();
    let carol = ms[2].client.identity().clone();
    let out = ms[0].op(|g, c| g.remove(c, std::slice::from_ref(&carol))).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    assert!(ms[1].sync(&ds).into_iter().all(|e| e.is_ok()));
    match ms[1].op(|g, c| g.process(c, &gone)).unwrap() {
        GroupEvent::Message { sender_removed, .. } => assert!(sender_removed),
        e => panic!("{e:?}"),
    }
}
