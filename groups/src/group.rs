//! A group chat: an MLS group whose every member is a verified pqratchet
//! hybrid identity (SPEC §28.4).

use core::fmt;
use std::collections::HashMap;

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
/// delays forward secrecy by as many epochs.
pub const MAX_PAST_EPOCHS: usize = 2;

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
    /// The identities this commit adds, to address the Welcome.
    pub added: Vec<IdentityKey>,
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
    },
    /// A commit from another member, checked and merged.
    Commit(CommitSummary),
    /// A standalone proposal, checked and stored. It takes effect with the
    /// next commit that includes it.
    Proposal {
        /// Who proposed it.
        sender: IdentityKey,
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

/// Leaves this member has verified.
#[derive(Default)]
struct Verified {
    /// (credential, leaf key) pairs, by SHA-256 of both, so each composite
    /// signature is checked once per group rather than on every message.
    pairs: HashMap<[u8; 32], IdentityKey>,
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
}

fn cred_hash(cred: &Credential) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(u16::from(cred.credential_type()).to_be_bytes());
    h.update(cred.serialized_content());
    h.finalize().into()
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
        .build()
}

impl Group {
    /// Start a new group with `client` as its only member.
    ///
    /// The group requires the pqratchet credential type of every member
    /// (RFC 9420 required capabilities), sends handshake messages only as
    /// encrypted `PrivateMessage`s, and puts the ratchet tree in Welcome
    /// messages.
    ///
    /// # Errors
    ///
    /// [`GroupError::Mls`] if OpenMLS fails.
    pub fn create(client: &GroupClient, group_id: &[u8]) -> Result<Self> {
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
            .capabilities(client.capabilities())
            .with_group_context_extensions(Extensions::single(required).map_err(mls)?)
            .build();
        let mls = MlsGroup::new_with_group_id(
            &client.provider,
            &client.signer,
            &config,
            GroupId::from_slice(group_id),
            client.credential.clone(),
        )
        .map_err(mls)?;
        let mut group = Self { mls, suite: client.suite(), verified: Verified::default() };
        group.check_leaf(client.credential.credential.clone(), client.device_id())?;
        Ok(group)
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
        let mut group_check = Self::checker(client.suite());
        for m in staged.members() {
            group_check.check_leaf(m.credential, &m.signature_key)?;
        }
        let mls = staged.into_group(&client.provider).map_err(mls)?;
        Ok(Self { mls, suite: client.suite(), verified: group_check.verified })
    }

    fn checker(suite: GroupSuite) -> Checker {
        Checker { suite, verified: Verified::default() }
    }

    fn check_leaf(&mut self, cred: Credential, signature_key: &[u8]) -> Result<IdentityKey> {
        check_leaf(self.suite, &mut self.verified, &cred, signature_key)
    }

    fn identity_at(&mut self, index: LeafNodeIndex) -> Result<IdentityKey> {
        let m = self.mls.member_at(index).ok_or(GroupError::UnknownMember)?;
        self.check_leaf(m.credential, &m.signature_key)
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
        members.into_iter().map(|m| self.check_leaf(m.credential, &m.signature_key)).collect()
    }

    /// Add the devices whose key packages are given. Each key package must
    /// verify (MLS signature and lifetime), use the group's suite, and
    /// carry a valid group credential.
    ///
    /// # Errors
    ///
    /// [`GroupError::Malformed`], [`GroupError::WrongCipherSuite`],
    /// [`GroupError::InvalidCredential`], [`GroupError::PendingCommit`], or
    /// [`GroupError::Mls`].
    pub fn add(&mut self, client: &GroupClient, key_packages: &[Vec<u8>]) -> Result<CommitOutput> {
        self.no_pending()?;
        let mut kps = Vec::with_capacity(key_packages.len());
        let mut added = Vec::with_capacity(key_packages.len());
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
            added.push(self.check_leaf(leaf.credential().clone(), leaf.signature_key().as_slice())?);
            kps.push(kp);
        }
        let epoch = self.epoch();
        let (commit, welcome, _info) = self.mls.add_members(&client.provider, &client.signer, &kps).map_err(mls)?;
        Ok(CommitOutput {
            commit: commit.tls_serialize_detached().map_err(mls)?,
            welcome: Some(welcome.tls_serialize_detached().map_err(mls)?),
            added,
            epoch,
        })
    }

    /// Remove every device of the given identities.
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
                if &self.check_leaf(m.credential.clone(), &m.signature_key)? == id {
                    leaves.push(m.index);
                }
            }
            if leaves.len() == before {
                return Err(GroupError::UnknownMember);
            }
        }
        let epoch = self.epoch();
        let (commit, welcome, _info) =
            self.mls.remove_members(&client.provider, &client.signer, &leaves).map_err(mls)?;
        Ok(CommitOutput {
            commit: commit.tls_serialize_detached().map_err(mls)?,
            welcome: welcome.map(|w| w.tls_serialize_detached()).transpose().map_err(mls)?,
            added: Vec::new(),
            epoch,
        })
    }

    /// Refresh this member's leaf encryption key and the path secrets
    /// above it, together with any proposals received so far. This is
    /// what heals the group after a device compromise (post-compromise
    /// security); apps should call it regularly, for example daily or
    /// every N messages.
    ///
    /// # Errors
    ///
    /// [`GroupError::PendingCommit`] or [`GroupError::Mls`].
    pub fn update(&mut self, client: &GroupClient) -> Result<CommitOutput> {
        self.no_pending()?;
        let epoch = self.epoch();
        let bundle =
            self.mls.self_update(&client.provider, &client.signer, LeafNodeParameters::default()).map_err(mls)?;
        let (commit, welcome, _info) = bundle.into_contents();
        Ok(CommitOutput {
            commit: commit.tls_serialize_detached().map_err(mls)?,
            welcome: welcome.map(|w| w.tls_serialize_detached()).transpose().map_err(mls)?,
            added: Vec::new(),
            epoch,
        })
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
        let decision = ds.submit_commit(self.group_id(), output.epoch, client.device_id(), &output.commit, welcome)?;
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
        let msg = self.mls.create_message(&client.provider, &client.signer, plaintext).map_err(mls)?;
        msg.tls_serialize_detached().map_err(mls)
    }

    /// Process a message from the group: decrypt an application message,
    /// or check and merge a commit, or check and store a proposal.
    ///
    /// A commit is merged only if every leaf it adds or changes carries a
    /// valid group credential, no member changes identity, and it uses no
    /// refused feature (SPEC §28.4). Otherwise nothing changes and an
    /// error is returned; the app should then treat the group as
    /// compromised by the committer, since every honest member of the
    /// group has refused the same commit.
    ///
    /// # Errors
    ///
    /// [`GroupError::Malformed`], [`GroupError::WrongGroup`],
    /// [`GroupError::CannotDecrypt`], [`GroupError::InvalidCredential`],
    /// [`GroupError::IdentityChanged`], [`GroupError::UnsupportedProposal`],
    /// or [`GroupError::Mls`].
    pub fn process(&mut self, client: &GroupClient, message: &[u8]) -> Result<GroupEvent> {
        let msg = MlsMessageIn::tls_deserialize_exact(message).map_err(|_| GroupError::Malformed)?;
        let pm = msg.try_into_protocol_message().map_err(|_| GroupError::Malformed)?;
        if pm.group_id() != self.mls.group_id() {
            return Err(GroupError::WrongGroup);
        }
        let processed = self.mls.process_message(&client.provider, pm).map_err(|e| match e {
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
        let sender = self.verified.sender(processed.credential())?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok(GroupEvent::Message { sender, plaintext: app.into_bytes() })
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                self.check_proposal(&queued)?;
                self.mls.store_pending_proposal(client.provider.storage(), *queued).map_err(mls)?;
                Ok(GroupEvent::Proposal { sender })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let mut added = Vec::new();
                let mut removed = Vec::new();
                for q in staged.queued_proposals() {
                    if let Some(id) = self.check_proposal(q)? {
                        added.push(id);
                    }
                    if let Proposal::Remove(r) = q.proposal() {
                        removed.push(self.identity_at(r.removed())?);
                    }
                }
                if let Some(leaf) = staged.update_path_leaf_node() {
                    let id = self.check_leaf(leaf.credential().clone(), leaf.signature_key().as_slice())?;
                    if id != sender {
                        return Err(GroupError::IdentityChanged);
                    }
                }
                let self_removed = staged.self_removed();
                self.mls.merge_staged_commit(&client.provider, *staged).map_err(mls)?;
                Ok(GroupEvent::Commit(CommitSummary {
                    committer: sender,
                    epoch: self.epoch(),
                    added,
                    removed,
                    self_removed,
                }))
            }
            _ => Err(GroupError::UnsupportedProposal),
        }
    }

    /// Check one proposal. Returns the identity an Add brings in.
    fn check_proposal(&mut self, q: &QueuedProposal) -> Result<Option<IdentityKey>> {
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
                Ok(Some(self.check_leaf(leaf.credential().clone(), leaf.signature_key().as_slice())?))
            }
            Proposal::Update(up) => {
                let leaf = up.leaf_node();
                let new = self.check_leaf(leaf.credential().clone(), leaf.signature_key().as_slice())?;
                if new != self.identity_at(by)? {
                    return Err(GroupError::IdentityChanged);
                }
                Ok(None)
            }
            Proposal::Remove(_) | Proposal::SelfRemove => Ok(None),
            _ => Err(GroupError::UnsupportedProposal),
        }
    }
}

struct Checker {
    suite: GroupSuite,
    verified: Verified,
}

impl Checker {
    fn check_leaf(&mut self, cred: Credential, signature_key: &[u8]) -> Result<IdentityKey> {
        check_leaf(self.suite, &mut self.verified, &cred, signature_key)
    }
}

fn check_leaf(suite: GroupSuite, cache: &mut Verified, cred: &Credential, signature_key: &[u8]) -> Result<IdentityKey> {
    let mut h = Sha256::new();
    h.update((cred.serialized_content().len() as u64).to_be_bytes());
    h.update(cred.serialized_content());
    h.update(signature_key);
    let key: [u8; 32] = h.finalize().into();
    if let Some(id) = cache.pairs.get(&key) {
        return Ok(id.clone());
    }
    let id = credential::verify(cred, suite.ciphersuite().signature_algorithm(), signature_key)?;
    cache.pairs.insert(key, id.clone());
    cache.credentials.insert(cred_hash(cred), id.clone());
    Ok(id)
}
