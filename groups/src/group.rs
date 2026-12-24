//! A group chat: an MLS group whose every member is a verified pqratchet
//! hybrid identity (SPEC §28.4).

use core::fmt;
use std::collections::HashMap;

use openmls::prelude::hash_ref::ProposalRef;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::storage::StorageProvider as _;
use pqratchet::IdentityKey;
use sha2::{Digest, Sha256};

use crate::client::GroupClient;
use crate::credential;
use crate::delivery::{CommitDecision, DeliveryService};
use crate::error::{GroupError, Result, mls};
use crate::policy::{Action, GroupConfig, GroupLimits, RULES_EXTENSION_TYPE, Rules};
use crate::suite::GroupSuite;

/// How many past epochs' keys a member keeps, so that application messages
/// sent just before a commit can still be read after it (SPEC §28.5). A
/// larger value tolerates more reordering by the delivery service and
/// delays forward secrecy by as many epochs. Messages from past epochs are
/// flagged ([`GroupEvent::Message`]'s `epoch` and `sender_removed`).
pub const MAX_PAST_EPOCHS: usize = 2;

/// Application messages are padded to a multiple of this many bytes, so
/// their length shows only roughly how long the text is (SPEC §28.5).
pub const PADDING: usize = 256;

/// Length of the random group ids made by [`Group::create`].
pub const GROUP_ID_LEN: usize = 32;

/// A commit this member made, not yet merged.
///
/// Send `commit` to the group through the delivery service and, if it is
/// accepted, `welcome` to the new members; then call
/// [`Group::merge_pending_commit`]. If the delivery service accepted
/// someone else's commit for the same epoch instead, call
/// [`Group::discard_pending_commit`] and process theirs.
/// [`Group::publish_commit`] does all of that.
#[derive(Clone, Debug)]
pub struct CommitOutput {
    /// The commit, an MLS `PrivateMessage`, for every current member.
    pub commit: Vec<u8>,
    /// The Welcome for the members this commit adds, if any.
    pub welcome: Option<Vec<u8>>,
    /// Every identity this commit adds (to address the Welcome), read from
    /// the staged commit, so it includes adds from pending proposals.
    pub added: Vec<IdentityKey>,
    /// Every identity this commit removes.
    pub removed: Vec<IdentityKey>,
    /// The epoch the commit was made in.
    pub epoch: u64,
}

/// A summary of a commit that was merged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSummary {
    /// Who made the commit.
    pub committer: IdentityKey,
    /// The group's epoch after the commit.
    pub epoch: u64,
    /// Identities added (each verified, SPEC §28.3).
    pub added: Vec<IdentityKey>,
    /// Identities removed.
    pub removed: Vec<IdentityKey>,
    /// Whether this member was removed. The group is then inactive.
    pub self_removed: bool,
}

/// What a standalone proposal asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProposalKind {
    /// Add this (verified) identity.
    Add(IdentityKey),
    /// Remove this identity.
    Remove(IdentityKey),
    /// The proposer leaves.
    SelfRemove,
    /// The proposer refreshes its own leaf.
    Update,
}

/// What processing an incoming message produced.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupEvent {
    /// An application message.
    Message {
        /// The sender's verified identity.
        sender: IdentityKey,
        /// The decrypted message.
        plaintext: Vec<u8>,
        /// The epoch it was sent in. Older than [`Group::epoch`] means it
        /// was sent before a commit this member has already applied.
        epoch: u64,
        /// The sender's leaf is no longer in the group: the message was sent
        /// in a past epoch by a device that has since been removed. Either
        /// it was genuinely in flight, or a removed member ignored its
        /// removal and kept sending; apps should mark it, not show it as
        /// an ordinary message (SPEC §28.5).
        sender_removed: bool,
    },
    /// A commit from another member, checked and merged.
    Commit(CommitSummary),
    /// A standalone proposal, checked and stored. It takes effect only
    /// when a member commits pending proposals
    /// ([`Group::commit_pending_proposals`]).
    Proposal {
        /// Who proposed it.
        sender: IdentityKey,
        /// What it does.
        kind: ProposalKind,
    },
}

/// A group chat.
///
/// Wraps an OpenMLS [`MlsGroup`] and adds the checks that make every leaf a
/// verified pqratchet identity: no key package, commit, proposal or Welcome
/// is accepted unless every new or changed leaf carries a valid group
/// credential (SPEC §28.3, §28.4). The calls take the [`GroupClient`] that
/// holds this member's keys.
pub struct Group {
    mls: MlsGroup,
    suite: GroupSuite,
    verified: Verified,
    /// Who may change the group and how big it may get, read from the
    /// group context (SPEC §28.8): the same for every member.
    rules: Rules,
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Group")
            .field("group_id", &self.mls.group_id().as_slice())
            .field("epoch", &self.mls.epoch().as_u64())
            .field("suite", &self.suite)
            .field("members", &self.mls.members().count())
            .finish_non_exhaustive()
    }
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(PADDING)
        .build()
}

/// How a leaf is being checked (SPEC §28.3).
///
/// Expiry is judged exactly only by the member making a commit: receivers
/// judging it by their own clocks would disagree with each other (late or
/// skewed members) and split the group. Receivers only refuse credentials
/// expired by a wide margin ([`credential::RECEIVER_EXPIRY_GRACE`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// This member is bringing the leaf into the group itself (adding a
    /// key package, committing its own leaf): the credential must not have
    /// expired by this member's clock.
    NewLeaf,
    /// Someone else's commit or proposal brings the leaf in (an add, an
    /// update, a commit's path): refused only if its credential expired
    /// more than the grace period ago.
    ReceivedLeaf,
    /// A leaf already in the group: never refused for its age, so members
    /// stay attributable after their credentials expire.
    Existing,
}

impl Group {
    /// Start a new group with `client` as its only member, under a fresh
    /// random 32-byte group id (RFC 9420 expects ids to be unique; two
    /// groups with the same id would share a log on the delivery service).
    ///
    /// The group requires the pqratchet credential type of every member
    /// (RFC 9420 required capabilities), sends handshake messages only as
    /// encrypted `PrivateMessage`s, pads application messages, and puts the
    /// ratchet tree in Welcome messages.
    ///
    /// # Errors
    ///
    /// [`GroupError::CredentialExpired`] or [`GroupError::Mls`].
    pub fn create(client: &GroupClient) -> Result<Self> {
        Self::create_with(client, &GroupConfig::default())
    }

    /// [`Group::create`] with a [`GroupConfig`]: who may add and remove
    /// members, and the group's limits. The default config makes exactly the
    /// group [`Group::create`] makes. Anything else is written into the
    /// group context as a required extension ([`crate::RULES_EXTENSION_TYPE`]),
    /// so every member enforces the same rules and plain OpenMLS clients can
    /// join only if they advertise it. The rules cannot change later.
    ///
    /// # Errors
    ///
    /// [`GroupError::InvalidConfig`] for a zero limit or more than
    /// [`crate::policy::MAX_ADMINS`] admins, [`GroupError::CredentialExpired`]
    /// or [`GroupError::Mls`].
    pub fn create_with(client: &GroupClient, config: &GroupConfig) -> Result<Self> {
        let (rules, rules_ext) = Rules::for_new_group(client.identity(), config)?;
        let id: [u8; GROUP_ID_LEN] = client.provider.rand().random_array().map_err(mls)?;
        let ext_types: &[ExtensionType] =
            if rules_ext.is_some() { &[ExtensionType::Unknown(RULES_EXTENSION_TYPE)] } else { &[] };
        let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            ext_types,
            &[],
            &[credential::credential_type()],
        ));
        let mut context = vec![required];
        if let Some(bytes) = rules_ext {
            context.push(Extension::Unknown(RULES_EXTENSION_TYPE, UnknownExtension(bytes)));
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(client.suite().ciphersuite())
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(MAX_PAST_EPOCHS)
            .padding_size(PADDING)
            .capabilities(client.capabilities())
            .with_group_context_extensions(Extensions::from_vec(context).map_err(mls)?)
            .build();
        let mut verified = Verified::default();
        verified.check(client.suite(), &client.credential.credential, client.signer.public(), Use::NewLeaf)?;
        let mls = MlsGroup::new_with_group_id(
            &client.provider,
            &client.signer,
            &config,
            GroupId::from_slice(&id),
            client.credential.clone(),
        )
        .map_err(mls)?;
        Ok(Self { mls, suite: client.suite(), verified, rules })
    }

    /// Join a group from a Welcome addressed to one of `client`'s key
    /// packages. Every member in the Welcome's ratchet tree must carry a
    /// valid group credential, or the join is refused.
    ///
    /// A refused Welcome leaves the client's key package usable. OpenMLS
    /// deletes the key package as soon as it finds the Welcome's
    /// `new_member` reference (a plaintext field), before the Welcome is
    /// decrypted or checked, so without this a corrupted or hostile Welcome
    /// would use up the invitation and the genuine one would fail with
    /// `NoMatchingKeyPackage`. As with one-time prekeys in the 1:1 protocol,
    /// the key package is used up only if the join succeeds.
    ///
    /// # Errors
    ///
    /// [`GroupError::Malformed`] if the bytes are not a Welcome,
    /// [`GroupError::WrongCipherSuite`], [`GroupError::InvalidCredential`],
    /// [`GroupError::NotAuthorized`] if the member who made the Welcome
    /// had no right to add (an admins-only group), [`GroupError::LimitExceeded`]
    /// if the group is over its own size limit, or [`GroupError::Mls`] (for
    /// example, no matching key package).
    ///
    /// The join does **not** check the MLS lifetime of the leaves already in
    /// the group: a member who has been idle for longer than its key package
    /// lived must not stop everyone else from joining. Those leaves are
    /// judged by their pqratchet credentials like every other existing leaf
    /// (SPEC §28.3). The member who made the Welcome is checked against the
    /// group's rules, as every commit is.
    pub fn join(client: &GroupClient, welcome: &[u8]) -> Result<Self> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| GroupError::Malformed)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
            return Err(GroupError::Malformed);
        };
        if welcome.ciphersuite() != client.suite().ciphersuite() {
            return Err(GroupError::WrongCipherSuite);
        }
        // Save only what a failed attempt can delete: the key packages the
        // Welcome names (it deletes them as soon as it finds them). Copying
        // the whole key store for every Welcome would let junk Welcomes cost
        // the size of the store each, and a restore that re-inserted
        // "whatever is missing" could undo a deletion another operation
        // meant (SPEC §28.8).
        let storage = client.provider.storage();
        let saved: Vec<_> = welcome
            .secrets()
            .iter()
            .filter_map(|egs| {
                let reference = egs.new_member();
                let bundle = storage.key_package::<_, KeyPackageBundle>(&reference).ok().flatten()?;
                Some((reference, bundle))
            })
            .collect();
        let joined = Self::join_welcome(client, welcome);
        if joined.is_err() {
            for (reference, bundle) in &saved {
                // Best effort: if the store refuses, the join error is what
                // the caller needs to see.
                let _ = storage.write_key_package(reference, bundle);
            }
        }
        joined
    }

    fn join_welcome(client: &GroupClient, welcome: Welcome) -> Result<Self> {
        // OpenMLS would check the MLS lifetime of every leaf in the tree that
        // was never updated against *this* member's exact clock. That refuses
        // a group because some other member has been idle for longer than its
        // key package lived (84 days by default), which blocks every later
        // join with nobody at fault. Who is in the tree is judged by the
        // pqratchet credential of each leaf, below, exactly as for every
        // other receiver (SPEC §28.3): a leaf already in the group is never
        // refused for its age. The key packages *this* crate adds are bounded
        // when they are added ([`GroupClient::min_key_package_remaining_secs`]).
        let staged = StagedWelcome::build_from_welcome(&client.provider, &join_config(), welcome)
            .map_err(mls)?
            .skip_lifetime_validation()
            .build()
            .map_err(mls)?;
        let rules = rules_of(staged.group_context().extensions())?;
        let mut verified = Verified::default();
        for m in staged.members() {
            verified.check(client.suite(), &m.credential, &m.signature_key, Use::Existing)?;
        }
        // The part of `vet` a joiner can run: the member who made the
        // Welcome must have had the right to add, and the group must fit its
        // own size limit. Without this, a member without add rights (using
        // plain OpenMLS) could welcome someone into an epoch nobody else is
        // in, and the joiner would believe it had joined the real group.
        let adder = {
            let leaf = staged.welcome_sender().map_err(mls)?;
            verified.check(client.suite(), leaf.credential(), leaf.signature_key().as_slice(), Use::Existing)?
        };
        rules.authorize(&adder, Action::Add)?;
        if staged.members().count() > rules.limits.max_members as usize {
            return Err(GroupError::LimitExceeded("members"));
        }
        let mls = staged.into_group(&client.provider).map_err(mls)?;
        Ok(Self { mls, suite: client.suite(), verified, rules })
    }

    /// The group's limits ([`crate::GroupLimits`]), as written in its context.
    pub fn limits(&self) -> GroupLimits {
        self.rules.limits
    }

    /// Whether only admins may add and remove members of this group.
    pub fn is_admins_only(&self) -> bool {
        self.rules.admins_only()
    }

    /// Whether `identity` may add and remove members: always true in a group
    /// where any member may, and only for the creator and the admins in an
    /// admins-only group. Anyone may leave either way.
    pub fn may_change_members(&self, identity: &IdentityKey) -> bool {
        !self.rules.admins_only() || self.rules.is_admin(identity)
    }

    /// Leave the group. Returns a Remove proposal for this member's own
    /// leaf, to send to the group through the delivery service
    /// ([`DeliveryService::send`]); the others see it as a
    /// [`ProposalKind::SelfRemove`]. It takes effect when another member
    /// commits it ([`Group::commit_pending_proposals`]); this member cannot
    /// commit its own removal. Until then it is still a member, so do not
    /// send application messages you expect to stay private from the group
    /// after leaving. Anyone may leave, whatever the group's policy, including
    /// its creator. After the commit this group is inactive
    /// ([`CommitSummary::self_removed`]); call [`Group::forget`] to delete its
    /// state.
    ///
    /// # Errors
    ///
    /// [`GroupError::NotAMember`], [`GroupError::PendingCommit`], or
    /// [`GroupError::Mls`].
    pub fn leave(&mut self, client: &GroupClient) -> Result<Vec<u8>> {
        self.no_pending()?;
        let leaf_key = self.own_leaf_key()?;
        let signer = client.signer_for(&leaf_key).ok_or(GroupError::NotAMember)?;
        let msg = self.mls.leave_group(&client.provider, signer).map_err(mls)?;
        msg.tls_serialize_detached().map_err(mls)
    }

    /// Delete this group's state from the client's key store: epoch keys,
    /// ratchet tree and pending proposals. Call it after being removed (or
    /// when giving up a group). Without it the old state stays in the store
    /// and the same client cannot be added to the same group again
    /// ([`Group::join`] fails with `GroupAlreadyExists`).
    ///
    /// # Errors
    ///
    /// [`GroupError::Mls`] if the key store fails.
    pub fn forget(mut self, client: &GroupClient) -> Result<()> {
        self.mls.delete(client.provider.storage()).map_err(mls)
    }

    fn check_leaf(&mut self, cred: &Credential, signature_key: &[u8], use_: Use) -> Result<IdentityKey> {
        self.verified.check(self.suite, cred, signature_key, use_)
    }

    fn identity_at(&mut self, index: LeafNodeIndex) -> Result<IdentityKey> {
        let m = self.mls.member_at(index).ok_or(GroupError::UnknownMember)?;
        self.check_leaf(&m.credential, &m.signature_key, Use::Existing)
    }

    /// The group's id.
    pub fn group_id(&self) -> &[u8] {
        self.mls.group_id().as_slice()
    }

    /// The current epoch. Every merged commit increases it by one.
    pub fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    /// The cipher suite.
    pub fn suite(&self) -> GroupSuite {
        self.suite
    }

    /// Whether this member is still in the group.
    pub fn is_active(&self) -> bool {
        self.mls.is_active()
    }

    /// The epoch authenticator (RFC 9420 §8.7). All members in the same
    /// epoch have the same value; comparing it out of band detects a
    /// split view of the group.
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        self.mls.epoch_authenticator().as_slice().to_vec()
    }

    /// The verified identities of all members, in leaf order. A user with
    /// several devices appears once per device.
    ///
    /// # Errors
    ///
    /// [`GroupError::InvalidCredential`] cannot happen for a group built
    /// by this crate, since every leaf was checked when it arrived.
    pub fn members(&mut self) -> Result<Vec<IdentityKey>> {
        let members: Vec<Member> = self.mls.members().collect();
        members.into_iter().map(|m| self.check_leaf(&m.credential, &m.signature_key, Use::Existing)).collect()
    }

    /// Add the devices whose key packages are given, **only if each belongs
    /// to the identity you meant**: `expected[i]` is the identity key
    /// package `i` must carry ([`GroupError::UnexpectedIdentity`] if the
    /// lists differ in length or a key package belongs to someone else;
    /// nothing is staged). Key packages usually come from a delivery
    /// service, which is the adversary here: without this check it could hand
    /// you one for an identity it controls and so join the group.
    ///
    /// Each key package must also verify (MLS signature), use the group's
    /// suite, carry a valid, unexpired group credential, and have at least
    /// [`GroupClient::min_key_package_remaining_secs`] of MLS lifetime left.
    /// Pending proposals from other members are **not** included; see
    /// [`Group::commit_pending_proposals`]. To add whoever the key packages
    /// name, see [`Group::add_unchecked`].
    ///
    /// # Errors
    ///
    /// [`GroupError::UnexpectedIdentity`], [`GroupError::Malformed`],
    /// [`GroupError::WrongCipherSuite`], [`GroupError::InvalidCredential`],
    /// [`GroupError::CredentialExpired`], [`GroupError::KeyPackageLifetime`],
    /// [`GroupError::PendingCommit`], or [`GroupError::Mls`].
    pub fn add(
        &mut self,
        client: &GroupClient,
        key_packages: &[Vec<u8>],
        expected: &[IdentityKey],
    ) -> Result<CommitOutput> {
        if key_packages.len() != expected.len() {
            return Err(GroupError::UnexpectedIdentity);
        }
        self.add_checked(client, key_packages, Some(expected))
    }

    /// [`Group::add`] without the identity check: **this adds whoever the
    /// key packages belong to.** If a key package came from a delivery
    /// service (or anyone else you do not fully trust to hand out the right
    /// one), a hostile source can answer with a key package of an identity
    /// it controls and so join the group. Use it only when you made the key
    /// packages yourself or will compare [`CommitOutput::added`] with what
    /// you asked for before you publish the commit; otherwise use
    /// [`Group::add`].
    ///
    /// # Errors
    ///
    /// As [`Group::add`], except [`GroupError::UnexpectedIdentity`].
    pub fn add_unchecked(&mut self, client: &GroupClient, key_packages: &[Vec<u8>]) -> Result<CommitOutput> {
        self.add_checked(client, key_packages, None)
    }

    fn add_checked(
        &mut self,
        client: &GroupClient,
        key_packages: &[Vec<u8>],
        expected: Option<&[IdentityKey]>,
    ) -> Result<CommitOutput> {
        self.no_pending()?;
        let mut kps = Vec::with_capacity(key_packages.len());
        for (i, bytes) in key_packages.iter().enumerate() {
            let msg = MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).map_err(|_| GroupError::Malformed)?;
            let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
                return Err(GroupError::Malformed);
            };
            let kp = kp_in.validate(client.provider.crypto(), ProtocolVersion::Mls10).map_err(|e| match e {
                KeyPackageVerifyError::LifetimeError(_) => GroupError::KeyPackageLifetime,
                _ => GroupError::InvalidCredential,
            })?;
            if kp.ciphersuite() != self.suite.ciphersuite() {
                return Err(GroupError::WrongCipherSuite);
            }
            check_key_package_lifetime(&kp, client.min_key_package_remaining_secs())?;
            let leaf = kp.leaf_node();
            let identity = self.check_leaf(leaf.credential(), leaf.signature_key().as_slice(), Use::NewLeaf)?;
            if expected.is_some_and(|e| e[i] != identity) {
                return Err(GroupError::UnexpectedIdentity);
            }
            kps.push(kp);
        }
        if kps.is_empty() {
            return Err(GroupError::UnknownMember);
        }
        // Cheap checks before any key work; `stage` judges the staged commit
        // by the same rules receivers apply.
        self.rules.authorize(client.identity(), Action::Add)?;
        let limits = self.rules.limits;
        if kps.len() > limits.max_adds_per_commit as usize {
            return Err(GroupError::LimitExceeded("adds per commit"));
        }
        if self.mls.members().count() + kps.len() > limits.max_members as usize {
            return Err(GroupError::LimitExceeded("members"));
        }
        self.commit(client, kps, Vec::new(), false, false)
    }

    /// Remove every device of the given identities. Pending proposals from
    /// other members are not included.
    ///
    /// # Errors
    ///
    /// [`GroupError::UnknownMember`] if one of them is not in the group,
    /// [`GroupError::PendingCommit`], or [`GroupError::Mls`].
    pub fn remove(&mut self, client: &GroupClient, identities: &[IdentityKey]) -> Result<CommitOutput> {
        self.no_pending()?;
        let members: Vec<Member> = self.mls.members().collect();
        let mut leaves = Vec::new();
        for id in identities {
            let before = leaves.len();
            for m in &members {
                if &self.check_leaf(&m.credential, &m.signature_key, Use::Existing)? == id {
                    leaves.push(m.index);
                }
            }
            if leaves.len() == before {
                return Err(GroupError::UnknownMember);
            }
            self.rules.authorize(client.identity(), Action::Remove(id))?;
        }
        self.commit(client, Vec::new(), leaves, false, false)
    }

    /// Refresh this member's leaf encryption key and the path secrets
    /// above it. This heals the group's *confidentiality* after a device
    /// compromise (post-compromise security): an attacker who copied the
    /// device's group secrets can no longer read once the update is merged.
    /// It does not heal *signing*: if the device's leaf signing key may
    /// have leaked, call [`GroupClient::rotate_signer`] first; this update
    /// then also moves the leaf to the new key and credential. Pending
    /// proposals are not included.
    ///
    /// # Errors
    ///
    /// [`GroupError::PendingCommit`] or [`GroupError::Mls`].
    pub fn update(&mut self, client: &GroupClient) -> Result<CommitOutput> {
        self.no_pending()?;
        self.commit(client, Vec::new(), Vec::new(), false, true)
    }

    /// Commit the proposals other members sent and this member stored
    /// (adds, removes, updates). The output lists who they add and remove.
    ///
    /// # Errors
    ///
    /// [`GroupError::PendingCommit`], [`GroupError::KeyPackageLifetime`] (a
    /// proposed key package has run out or too little is left; the proposal is
    /// dropped), [`GroupError::CredentialExpired`], or [`GroupError::Mls`].
    pub fn commit_pending_proposals(&mut self, client: &GroupClient) -> Result<CommitOutput> {
        self.no_pending()?;
        self.commit(client, Vec::new(), Vec::new(), true, false)
    }

    fn commit(
        &mut self,
        client: &GroupClient,
        adds: Vec<KeyPackage>,
        removes: Vec<LeafNodeIndex>,
        consume_proposals: bool,
        force_path: bool,
    ) -> Result<CommitOutput> {
        let epoch = self.epoch();
        let leaf_key = self.own_leaf_key()?;
        let old_signer = client.signer_for(&leaf_key).ok_or(GroupError::NotAMember)?;
        let rotate = leaf_key != client.signer.public();
        // Our own credential: after a rotation the commit installs the new
        // one; otherwise the leaf keeps the current one. Either way it must
        // be current, or the app should rotate first.
        if credential::now() > client.credential_not_after() {
            return Err(GroupError::CredentialExpired);
        }
        // Adds swept in from pending proposals are ours to vouch for now:
        // check them before staging anything.
        if consume_proposals {
            let pending: Vec<(ProposalRef, Credential, Vec<u8>, Result<()>)> = self
                .mls
                .pending_proposals()
                .filter_map(|q| match q.proposal() {
                    Proposal::Add(a) => {
                        let kp = a.key_package();
                        let l = kp.leaf_node();
                        Some((
                            q.proposal_reference_ref().clone(),
                            l.credential().clone(),
                            l.signature_key().as_slice().to_vec(),
                            check_key_package_lifetime(kp, client.min_key_package_remaining_secs()),
                        ))
                    }
                    _ => None,
                })
                .collect();
            // A proposed add whose credential has lapsed (or fails) since it was
            // proposed can never be committed by anyone: drop it from the
            // store so it does not block sending, and report the first error.
            let mut first_err = None;
            for (r, c, k, lifetime) in pending {
                if let Err(e) = lifetime.and_then(|()| self.check_leaf(&c, &k, Use::NewLeaf).map(|_| ())) {
                    let _ = self.mls.remove_pending_proposal(client.provider.storage(), &r);
                    first_err.get_or_insert(e);
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
        }
        let out = self.stage(client, adds, removes, consume_proposals, force_path, rotate, old_signer, epoch);
        if out.is_err() && self.mls.pending_commit().is_some() {
            // Never leave a half-made commit behind.
            let _ = self.mls.clear_pending_commit(client.provider.storage());
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn stage(
        &mut self,
        client: &GroupClient,
        adds: Vec<KeyPackage>,
        removes: Vec<LeafNodeIndex>,
        consume_proposals: bool,
        force_path: bool,
        rotate: bool,
        old_signer: &openmls_basic_credential::SignatureKeyPair,
        epoch: u64,
    ) -> Result<CommitOutput> {
        let builder = self
            .mls
            .commit_builder()
            .propose_adds(adds)
            .propose_removals(removes)
            .consume_proposal_store(consume_proposals)
            .force_self_update(force_path)
            .load_psks(client.provider.storage())
            .map_err(mls)?;
        let complete = if rotate {
            let new = NewSignerBundle { signer: &client.signer, credential_with_key: client.credential.clone() };
            builder.build_with_new_signer(client.provider.rand(), client.provider.crypto(), old_signer, new, |_| true)
        } else {
            builder.build(client.provider.rand(), client.provider.crypto(), old_signer, |_| true)
        }
        .map_err(mls)?;
        let bundle = complete.stage_commit(&client.provider).map_err(mls)?;
        let (commit, welcome, _info) = bundle.into_messages();
        // Judge what was actually staged by the rules every receiver applies
        // (authorization, limits, credentials): never send a commit that
        // honest members would refuse. The expiry of adds was checked above
        // (explicit adds in `add`, swept-in ones before staging).
        let staged = self.mls.pending_commit().ok_or_else(|| mls("no pending commit"))?;
        let queued: Vec<QueuedProposal> = staged.queued_proposals().cloned().collect();
        let (added, removed) = self.vet(&queued)?;
        Ok(CommitOutput {
            commit: commit.tls_serialize_detached().map_err(mls)?,
            welcome: welcome.map(|w| w.tls_serialize_detached()).transpose().map_err(mls)?,
            added,
            removed,
            epoch,
        })
    }

    fn own_leaf_key(&self) -> Result<Vec<u8>> {
        Ok(self.mls.own_leaf_node().ok_or(GroupError::NotAMember)?.signature_key().as_slice().to_vec())
    }

    fn no_pending(&self) -> Result<()> {
        if !self.mls.is_active() {
            return Err(GroupError::NotAMember);
        }
        if self.mls.pending_commit().is_some() {
            return Err(GroupError::PendingCommit);
        }
        Ok(())
    }

    /// Apply our own pending commit, after the delivery service accepted it.
    ///
    /// # Errors
    ///
    /// [`GroupError::Mls`] if there is none or OpenMLS fails.
    pub fn merge_pending_commit(&mut self, client: &GroupClient) -> Result<()> {
        self.mls.merge_pending_commit(&client.provider).map_err(mls)
    }

    /// Drop our own pending commit, after the delivery service accepted
    /// someone else's commit for the same epoch.
    ///
    /// # Errors
    ///
    /// [`GroupError::Mls`] if the key store fails.
    pub fn discard_pending_commit(&mut self, client: &GroupClient) -> Result<()> {
        self.mls.clear_pending_commit(client.provider.storage()).map_err(mls)
    }

    /// Submit a commit to the delivery service, then merge it if accepted
    /// or discard it if another commit won the epoch.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] from the service, or [`GroupError::Mls`].
    pub fn publish_commit<D: DeliveryService + ?Sized>(
        &mut self,
        client: &GroupClient,
        ds: &mut D,
        output: &CommitOutput,
    ) -> Result<CommitDecision> {
        let welcome = output.welcome.as_deref().map(|w| (output.added.as_slice(), w));
        let decision = ds.submit_commit(self.group_id(), output.epoch, &output.commit, welcome)?;
        match decision {
            CommitDecision::Accepted => self.merge_pending_commit(client)?,
            CommitDecision::Rejected => self.discard_pending_commit(client)?,
        }
        Ok(decision)
    }

    /// Encrypt an application message for the group.
    ///
    /// # Errors
    ///
    /// [`GroupError::NotAMember`], [`GroupError::PendingCommit`], or
    /// [`GroupError::Mls`].
    pub fn encrypt(&mut self, client: &GroupClient, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.no_pending()?;
        let leaf_key = self.own_leaf_key()?;
        let signer = client.signer_for(&leaf_key).ok_or(GroupError::NotAMember)?;
        let msg = self.mls.create_message(&client.provider, signer, plaintext).map_err(mls)?;
        msg.tls_serialize_detached().map_err(mls)
    }

    /// Process a message from the group: decrypt an application message,
    /// or check and merge a commit, or check and store a proposal.
    ///
    /// A commit is merged only if every leaf it adds or changes carries a
    /// valid group credential (unexpired for new leaves), no member changes
    /// identity, and it uses no refused feature (SPEC §28.4). Otherwise
    /// nothing changes and [`GroupError::CommitRefused`] names the
    /// committer.
    ///
    /// # Errors
    ///
    /// [`GroupError::Malformed`], [`GroupError::WrongGroup`],
    /// [`GroupError::CannotDecrypt`], [`GroupError::CommitRefused`],
    /// [`GroupError::KeyPackageLifetime`] (a key package the commit adds ran
    /// out by this member's clock before the commit arrived: the group stays
    /// in its epoch and nobody is to blame, see the error's documentation),
    /// [`GroupError::InvalidCredential`], [`GroupError::IdentityChanged`],
    /// [`GroupError::UnsupportedProposal`], or [`GroupError::Mls`].
    pub fn process(&mut self, client: &GroupClient, message: &[u8]) -> Result<GroupEvent> {
        let msg = MlsMessageIn::tls_deserialize_exact(message).map_err(|_| GroupError::Malformed)?;
        let pm = msg.try_into_protocol_message().map_err(|_| GroupError::Malformed)?;
        if pm.group_id() != self.mls.group_id() {
            return Err(GroupError::WrongGroup);
        }
        // A commit for the current epoch that does not decrypt is what a
        // forged or replayed commit looks like (its header is not
        // authenticated to the server). If the server accepted it, the group
        // is stuck and there is nobody to blame (SPEC §28.4).
        let current_commit = pm.content_type() == ContentType::Commit && pm.epoch() == self.mls.epoch();
        let processed = self.mls.process_message(&client.provider, pm).map_err(|e| match e {
            // A key package the commit adds ran out by this member's clock
            // before the commit arrived: late delivery, not a forged commit,
            // and not necessarily the committer's fault.
            ProcessMessageError::ValidationError(ValidationError::KeyPackageVerifyError(
                KeyPackageVerifyError::LifetimeError(_),
            )) => GroupError::KeyPackageLifetime,
            ProcessMessageError::ValidationError(_) if current_commit => GroupError::UnreadableCommit,
            ProcessMessageError::ValidationError(_) => GroupError::CannotDecrypt,
            other => mls(other),
        })?;
        if !matches!(processed.sender(), Sender::Member(_)) {
            return Err(GroupError::UnsupportedProposal);
        }
        // Attribute by the credential of the leaf whose key OpenMLS checked
        // the signature with, not by the current occupant of the leaf
        // index: a message from a past epoch may come from a member who has
        // since been removed and whose leaf now belongs to someone else.
        let sender_cred = processed.credential().clone();
        let sender = self.verified.sender(&sender_cred)?;
        let msg_epoch = processed.epoch().as_u64();
        let sender_leaf = match processed.sender() {
            Sender::Member(i) => Some(*i),
            _ => None,
        };
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                // Removed means the leaf that sent it is gone or now belongs
                // to someone else. Comparing credentials would call a member
                // "removed" after it rotated its signer (a new leaf key and
                // credential, the same member and identity).
                let sender_removed = match sender_leaf.and_then(|i| self.mls.member_at(i)) {
                    Some(m) => self.verified.sender(&m.credential).map_or(true, |now| now != sender),
                    None => true,
                };
                Ok(GroupEvent::Message { sender, plaintext: app.into_bytes(), epoch: msg_epoch, sender_removed })
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                let kind = self.check_proposal(&queued)?;
                let Sender::Member(by) = *queued.sender() else {
                    return Err(GroupError::UnsupportedProposal);
                };
                self.authorize_kind(by, &kind)?;
                self.check_room(by)?;
                self.mls.store_pending_proposal(client.provider.storage(), *queued).map_err(mls)?;
                Ok(GroupEvent::Proposal { sender, kind })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let summary = self.check_commit(&staged, &sender).map_err(|reason| GroupError::CommitRefused {
                    committer: Box::new(sender.clone()),
                    reason: Box::new(reason),
                })?;
                self.mls.merge_staged_commit(&client.provider, *staged).map_err(mls)?;
                Ok(GroupEvent::Commit(CommitSummary { epoch: self.epoch(), ..summary }))
            }
            _ => Err(GroupError::UnsupportedProposal),
        }
    }

    fn check_commit(&mut self, staged: &StagedCommit, committer: &IdentityKey) -> Result<CommitSummary> {
        let queued: Vec<QueuedProposal> = staged.queued_proposals().cloned().collect();
        let (added, removed) = self.vet(&queued)?;
        if let Some(leaf) = staged.update_path_leaf_node() {
            let id = self.check_leaf(leaf.credential(), leaf.signature_key().as_slice(), Use::ReceivedLeaf)?;
            if &id != committer {
                return Err(GroupError::IdentityChanged);
            }
        }
        Ok(CommitSummary {
            committer: committer.clone(),
            epoch: 0,
            added,
            removed,
            self_removed: staged.self_removed(),
        })
    }

    /// Check every proposal a commit carries (by value or by reference) and
    /// say who it adds and removes. This one function judges our own staged
    /// commit and everyone else's: credentials, who proposed each change
    /// against the group's policy, and the group's limits. It returns
    /// `(added, removed)`.
    fn vet(&mut self, proposals: &[QueuedProposal]) -> Result<(Vec<IdentityKey>, Vec<IdentityKey>)> {
        let (mut added, mut removed) = (Vec::new(), Vec::new());
        let mut gone = std::collections::HashSet::new();
        for q in proposals {
            let Sender::Member(by) = *q.sender() else {
                return Err(GroupError::UnsupportedProposal);
            };
            let kind = self.check_proposal(q)?;
            self.authorize_kind(by, &kind)?;
            match kind {
                ProposalKind::Add(id) => added.push(id),
                ProposalKind::Remove(id) => {
                    if let Proposal::Remove(r) = q.proposal() {
                        gone.insert(r.removed().u32());
                    }
                    removed.push(id);
                }
                ProposalKind::SelfRemove => {
                    gone.insert(by.u32());
                    removed.push(self.verified.sender_of_queued(q, &self.mls)?);
                }
                ProposalKind::Update => {}
            }
        }
        let limits = self.rules.limits;
        if added.len() > limits.max_adds_per_commit as usize {
            return Err(GroupError::LimitExceeded("adds per commit"));
        }
        let after = (self.mls.members().count() + added.len()).saturating_sub(gone.len());
        if after > limits.max_members as usize {
            return Err(GroupError::LimitExceeded("members"));
        }
        Ok((added, removed))
    }

    /// Whether the group's policy lets the member at `by` make this change.
    fn authorize_kind(&mut self, by: LeafNodeIndex, kind: &ProposalKind) -> Result<()> {
        if !self.rules.admins_only() {
            return Ok(());
        }
        let who = self.identity_at(by)?;
        match kind {
            ProposalKind::Add(_) => self.rules.authorize(&who, Action::Add),
            ProposalKind::Remove(target) => self.rules.authorize(&who, Action::Remove(target)),
            ProposalKind::SelfRemove | ProposalKind::Update => Ok(()),
        }
    }

    /// Whether another proposal from `by` fits in the store.
    fn check_room(&self, by: LeafNodeIndex) -> Result<()> {
        let limits = self.rules.limits;
        let (mut total, mut mine) = (0usize, 0usize);
        for q in self.mls.pending_proposals() {
            total += 1;
            if matches!(q.sender(), Sender::Member(i) if *i == by) {
                mine += 1;
            }
        }
        if total >= limits.max_pending_proposals as usize || mine >= limits.max_pending_per_member as usize {
            return Err(GroupError::LimitExceeded("pending proposals"));
        }
        Ok(())
    }

    /// Check one proposal and say what it does.
    fn check_proposal(&mut self, q: &QueuedProposal) -> Result<ProposalKind> {
        let Sender::Member(by) = *q.sender() else {
            return Err(GroupError::UnsupportedProposal);
        };
        match q.proposal() {
            Proposal::Add(add) => {
                let kp = add.key_package();
                if kp.ciphersuite() != self.suite.ciphersuite() {
                    return Err(GroupError::WrongCipherSuite);
                }
                let leaf = kp.leaf_node();
                Ok(ProposalKind::Add(self.check_leaf(
                    leaf.credential(),
                    leaf.signature_key().as_slice(),
                    Use::ReceivedLeaf,
                )?))
            }
            Proposal::Update(up) => {
                let leaf = up.leaf_node();
                let new = self.check_leaf(leaf.credential(), leaf.signature_key().as_slice(), Use::ReceivedLeaf)?;
                if new != self.identity_at(by)? {
                    return Err(GroupError::IdentityChanged);
                }
                Ok(ProposalKind::Update)
            }
            Proposal::Remove(r) => {
                let target = self.identity_at(r.removed())?;
                // A member removing its own leaf is leaving.
                Ok(if r.removed() == by { ProposalKind::SelfRemove } else { ProposalKind::Remove(target) })
            }
            Proposal::SelfRemove => Ok(ProposalKind::SelfRemove),
            _ => Err(GroupError::UnsupportedProposal),
        }
    }
}

/// Whether a key package's MLS lifetime lets this member add it: already
/// valid, and with at least `min_remaining_secs` left, so that members who
/// process the commit a little late (OpenMLS checks each receiver's exact
/// clock, with no tolerance) do not refuse it and split off.
fn check_key_package_lifetime(kp: &KeyPackage, min_remaining_secs: u64) -> Result<()> {
    let lifetime = kp.life_time();
    let now = credential::now();
    if lifetime.not_before() > now || lifetime.not_after() < now.saturating_add(min_remaining_secs.max(1)) {
        return Err(GroupError::KeyPackageLifetime);
    }
    Ok(())
}

/// Leaves this member has verified.
#[derive(Default)]
struct Verified {
    /// (credential, leaf key) pairs, by SHA-256 of both, so each composite
    /// signature is checked once per group rather than on every message.
    pairs: HashMap<[u8; 32], credential::Verified>,
    /// The same credentials by SHA-256 of the credential alone. A
    /// credential is only ever inserted here after it verified against the
    /// leaf key it arrived with, so a message whose MLS signature OpenMLS
    /// checked against that leaf can be attributed from its credential,
    /// even when it comes from a past epoch whose leaf has since been
    /// replaced (SPEC §28.4).
    credentials: HashMap<[u8; 32], IdentityKey>,
}

impl Verified {
    fn sender(&self, cred: &Credential) -> Result<IdentityKey> {
        self.credentials.get(&cred_hash(cred)).cloned().ok_or(GroupError::InvalidCredential)
    }

    fn sender_of_queued(&self, q: &QueuedProposal, mls: &MlsGroup) -> Result<IdentityKey> {
        let Sender::Member(i) = *q.sender() else {
            return Err(GroupError::UnsupportedProposal);
        };
        let m = mls.member_at(i).ok_or(GroupError::UnknownMember)?;
        self.sender(&m.credential)
    }

    fn check(&mut self, suite: GroupSuite, cred: &Credential, signature_key: &[u8], use_: Use) -> Result<IdentityKey> {
        let mut h = Sha256::new();
        h.update(cred_hash(cred));
        h.update(signature_key);
        let key: [u8; 32] = h.finalize().into();
        let v = match self.pairs.get(&key) {
            Some(v) => v.clone(),
            None => {
                let v = credential::verify(cred, suite.ciphersuite().signature_algorithm(), signature_key)?;
                self.pairs.insert(key, v.clone());
                self.credentials.insert(cred_hash(cred), v.identity.clone());
                v
            }
        };
        let expired = match use_ {
            Use::NewLeaf => !v.is_current(credential::now()),
            Use::ReceivedLeaf => v.is_long_expired(credential::now()),
            Use::Existing => false,
        };
        if expired {
            return Err(GroupError::CredentialExpired);
        }
        Ok(v.identity)
    }
}

/// The rules in a group context: the extension if there is one, else the
/// plain defaults (SPEC §28.8).
fn rules_of(context: &Extensions<GroupContext>) -> Result<Rules> {
    match context.unknown(RULES_EXTENSION_TYPE) {
        Some(ext) => Rules::decode(&ext.0),
        None => Ok(Rules::plain()),
    }
}

/// SHA-256 over the credential type and its length-prefixed content.
fn cred_hash(cred: &Credential) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(u16::from(cred.credential_type()).to_be_bytes());
    h.update((cred.serialized_content().len() as u64).to_be_bytes());
    h.update(cred.serialized_content());
    h.finalize().into()
}
