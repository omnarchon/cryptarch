//! A group chat: an MLS group whose every member is a verified pqratchet
//! hybrid identity (SPEC §28.4).

use core::fmt;
use std::collections::HashMap;

use openmls::prelude::hash_ref::ProposalRef;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use pqratchet::IdentityKey;
use sha2::{Digest, Sha256};

use crate::client::GroupClient;
use crate::credential;
use crate::delivery::{CommitDecision, DeliveryService};
use crate::error::{GroupError, Result, mls};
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
        let id: [u8; GROUP_ID_LEN] = client.provider.rand().random_array().map_err(mls)?;
        let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[],
            &[],
            &[credential::credential_type()],
        ));
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(client.suite().ciphersuite())
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(MAX_PAST_EPOCHS)
            .padding_size(PADDING)
            .capabilities(client.capabilities())
            .with_group_context_extensions(Extensions::single(required).map_err(mls)?)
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
        Ok(Self { mls, suite: client.suite(), verified })
    }

    /// Join a group from a Welcome addressed to one of `client`'s key
    /// packages. Every member in the Welcome's ratchet tree must carry a
    /// valid group credential, or the join is refused.
    ///
    /// # Errors
    ///
    /// [`GroupError::Malformed`] if the bytes are not a Welcome,
    /// [`GroupError::WrongCipherSuite`], [`GroupError::InvalidCredential`],
    /// or [`GroupError::Mls`] (for example, no matching key package).
    pub fn join(client: &GroupClient, welcome: &[u8]) -> Result<Self> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| GroupError::Malformed)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
            return Err(GroupError::Malformed);
        };
        if welcome.ciphersuite() != client.suite().ciphersuite() {
            return Err(GroupError::WrongCipherSuite);
        }
        let staged = StagedWelcome::new_from_welcome(&client.provider, &join_config(), welcome, None).map_err(mls)?;
        let mut verified = Verified::default();
        for m in staged.members() {
            verified.check(client.suite(), &m.credential, &m.signature_key, Use::Existing)?;
        }
        let mls = staged.into_group(&client.provider).map_err(mls)?;
        Ok(Self { mls, suite: client.suite(), verified })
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

    /// Add the devices whose key packages are given. Each key package must
    /// verify (MLS signature and lifetime), use the group's suite, and
    /// carry a valid, unexpired group credential. Pending proposals from
    /// other members are **not** included; see
    /// [`Group::commit_pending_proposals`].
    ///
    /// # Errors
    ///
    /// [`GroupError::Malformed`], [`GroupError::WrongCipherSuite`],
    /// [`GroupError::InvalidCredential`], [`GroupError::CredentialExpired`],
    /// [`GroupError::PendingCommit`], or [`GroupError::Mls`].
    pub fn add(&mut self, client: &GroupClient, key_packages: &[Vec<u8>]) -> Result<CommitOutput> {
        self.no_pending()?;
        let mut kps = Vec::with_capacity(key_packages.len());
        for bytes in key_packages {
            let msg = MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).map_err(|_| GroupError::Malformed)?;
            let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
                return Err(GroupError::Malformed);
            };
            let kp = kp_in
                .validate(client.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| GroupError::InvalidCredential)?;
            if kp.ciphersuite() != self.suite.ciphersuite() {
                return Err(GroupError::WrongCipherSuite);
            }
            let leaf = kp.leaf_node();
            self.check_leaf(leaf.credential(), leaf.signature_key().as_slice(), Use::NewLeaf)?;
            kps.push(kp);
        }
        if kps.is_empty() {
            return Err(GroupError::UnknownMember);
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
    /// [`GroupError::PendingCommit`] or [`GroupError::Mls`].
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
            let pending: Vec<(ProposalRef, Credential, Vec<u8>)> = self
                .mls
                .pending_proposals()
                .filter_map(|q| match q.proposal() {
                    Proposal::Add(a) => {
                        let l = a.key_package().leaf_node();
                        Some((
                            q.proposal_reference_ref().clone(),
                            l.credential().clone(),
                            l.signature_key().as_slice().to_vec(),
                        ))
                    }
                    _ => None,
                })
                .collect();
            // A proposed add whose credential has lapsed (or fails) since it was
            // proposed can never be committed by anyone: drop it from the
            // store so it does not block sending, and report the first error.
            let mut first_err = None;
            for (r, c, k) in pending {
                if let Err(e) = self.check_leaf(&c, &k, Use::NewLeaf) {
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
        // Read who is added and removed from what was actually staged.
        let (mut added, mut removed) = (Vec::new(), Vec::new());
        let staged = self.mls.pending_commit().ok_or_else(|| mls("no pending commit"))?;
        let adds: Vec<(Credential, Vec<u8>)> = staged
            .add_proposals()
            .map(|a| {
                let l = a.add_proposal().key_package().leaf_node();
                (l.credential().clone(), l.signature_key().as_slice().to_vec())
            })
            .collect();
        let gone: Vec<LeafNodeIndex> = staged.remove_proposals().map(|r| r.remove_proposal().removed()).collect();
        for (c, k) in adds {
            // Already checked for expiry above (explicit adds in `add`,
            // swept-in ones before staging).
            added.push(self.check_leaf(&c, &k, Use::Existing)?);
        }
        for i in gone {
            removed.push(self.identity_at(i)?);
        }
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
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let sender_removed = !self.mls.members().any(|m| m.credential == sender_cred);
                Ok(GroupEvent::Message { sender, plaintext: app.into_bytes(), epoch: msg_epoch, sender_removed })
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                let kind = self.check_proposal(&queued)?;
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
        let mut added = Vec::new();
        let mut removed = Vec::new();
        for q in staged.queued_proposals() {
            match self.check_proposal(q)? {
                ProposalKind::Add(id) => added.push(id),
                ProposalKind::Remove(id) => removed.push(id),
                ProposalKind::SelfRemove => removed.push(self.verified.sender_of_queued(q, &self.mls)?),
                ProposalKind::Update => {}
            }
        }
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
            Proposal::Remove(r) => Ok(ProposalKind::Remove(self.identity_at(r.removed())?)),
            Proposal::SelfRemove => Ok(ProposalKind::SelfRemove),
            _ => Err(GroupError::UnsupportedProposal),
        }
    }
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

/// SHA-256 over the credential type and its length-prefixed content.
fn cred_hash(cred: &Credential) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(u16::from(cred.credential_type()).to_be_bytes());
    h.update((cred.serialized_content().len() as u64).to_be_bytes());
    h.update(cred.serialized_content());
    h.finalize().into()
}
