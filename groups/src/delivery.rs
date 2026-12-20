//! The delivery service: what the app's server must do for groups.
//!
//! MLS needs one thing from the server beyond storing and forwarding
//! bytes: for each group and epoch it must accept **exactly one** commit
//! and refuse the others, so all members apply the same commits in the same
//! order (RFC 9420 §14, SPEC §28.5). The server sees only encrypted
//! `PrivateMessage`s, plus the group id and epoch in their header.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use pqratchet::IdentityKey;
use rand_core::TryRng as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{GroupError, Result};

/// Whether the delivery service took a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitDecision {
    /// This commit is the group's commit for its epoch. Merge it.
    Accepted,
    /// Another commit already took this epoch. Discard ours, process
    /// theirs, and try again in the new epoch if still needed.
    Rejected,
}

/// What the app's server provides, seen from one device. The app
/// implements this over its own network protocol, as **this device's
/// authenticated connection** to its server; [`MemoryConnection`] is an
/// in-memory version for tests and examples.
///
/// No method takes a sender: the server must know who is calling from the
/// connection itself (the app's login), never from anything in the
/// request, because device ids are not secret
/// ([`crate::GroupClient::device_id`]).
pub trait DeliveryService {
    /// Store a one-time key package for `owner`.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the service fails.
    fn publish_key_package(&mut self, owner: &IdentityKey, key_package: Vec<u8>) -> Result<()>;

    /// Take (and delete) one of `owner`'s key packages.
    ///
    /// **The caller must not trust the answer to be `owner`'s.** The
    /// service is the adversary the rest of this crate defends against, and
    /// it can answer with a key package of an identity it controls.
    /// [`crate::Group::add`] adds whoever the key package belongs to; when you
    /// asked for a particular person, add with
    /// [`crate::Group::add_expecting`], which refuses anyone else.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if there is none or the service fails.
    fn fetch_key_package(&mut self, owner: &IdentityKey) -> Result<Vec<u8>>;

    /// Offer a commit made in `epoch`. The service accepts it only if no
    /// commit has been accepted for that epoch of that group, and then
    /// forwards it to every other member and the Welcome to the new
    /// members.
    ///
    /// **The Welcome is the service's to vet** (SPEC §28.8 item 12): it
    /// cannot read the commit, but it can see which key packages the Welcome
    /// is for (each secret names its key package by hash). It must accept a
    /// Welcome only together with an accepted commit from an authenticated
    /// member, and only if every secret names a key package *it* published
    /// that no earlier Welcome has used, whose owner is one of the
    /// identities the committer addressed, and every addressed identity owns
    /// one of them. [`MemoryConnection`] does this ([`welcome_is_for`]).
    ///
    /// This is a **limit, not a wall**. It stops a device from addressing a
    /// Welcome to key packages it never obtained, but a device can found a
    /// throwaway group of its own, fetch a victim's key package, and attach a
    /// corrupted Welcome that names it: the service cannot read the Welcome,
    /// so it delivers it. That costs the sender one fetched key package per
    /// junk Welcome and costs the victim that key package (the genuine
    /// invitation must then use another one). Rate-limit key-package fetches
    /// per requester, cap the size of a Welcome, and keep last-resort key
    /// packages available (SPEC §28.8 items 5 and 12).
    ///
    /// The service cannot read commits, so it cannot tell a valid one from
    /// one members will refuse; a commit that members refuse leaves them in
    /// the old epoch while the service has moved on (SPEC §28.5). It must at
    /// least check the parts it can see: that the bytes are an MLS
    /// `PrivateMessage` of content type commit, for this group and epoch
    /// ([`is_commit_for`]), **and** that the connection's authenticated
    /// device is a member of the group by the server's own accounts. The
    /// header is not
    /// authenticated to the server, so without the second check anyone can
    /// replay an old commit with its epoch rewritten and freeze the group;
    /// members then see [`crate::GroupError::UnreadableCommit`], which
    /// names nobody to the members, but the server knows who submitted it:
    /// it should record the authenticated submitter of every commit so a
    /// report can name them. Apps should also let
    /// members report a refused commit ([`crate::GroupError::CommitRefused`]
    /// names the committer) so the group can be re-created without them.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the service fails.
    fn submit_commit(
        &mut self,
        group_id: &[u8],
        epoch: u64,
        commit: &[u8],
        welcome: Option<(&[IdentityKey], &[u8])>,
    ) -> Result<CommitDecision>;

    /// Forward an application message (or proposal) to the other members.
    ///
    /// **A commit must never be forwarded through this method.** Commits go
    /// through [`DeliveryService::submit_commit`], which accepts exactly one
    /// per epoch. A service that forwards a commit here lets a member move
    /// the group to the next epoch behind its back: every member merges it, the
    /// service still waits for a commit in the old epoch and answers
    /// [`CommitDecision::Rejected`] to every honest commit from then on, so
    /// nobody can be removed and no error names anyone. The service cannot read
    /// a commit, but it can see that a `PrivateMessage` is one: the content
    /// type is in the header and is bound by the AEAD, so a member cannot
    /// relabel a commit as an application message without every receiver
    /// failing to decrypt it. Refuse such a message ([`is_commit_message`]).
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the service refuses or fails.
    fn send(&mut self, group_id: &[u8], message: &[u8]) -> Result<()>;

    /// Take the oldest Welcome waiting for **this connection's own
    /// identity** (never anyone else's), if there is one. The receive side
    /// needs the same authentication as the send side: a service that lets
    /// any caller take any identity's Welcome lets one user stop another from
    /// ever joining. The default refuses; [`MemoryConnection`] implements it.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the service fails or does not implement
    /// the receive side.
    fn fetch_welcome(&mut self) -> Result<Option<Vec<u8>>> {
        Err(GroupError::Delivery("receive side not implemented".into()))
    }

    /// The messages of `group_id` after `*cursor` that this connection's
    /// device did not send itself, in order; advances the cursor. Only a
    /// member of the group may read its log (a reader who is not a member
    /// gets ciphertext it cannot read, but also learns who talks when and how
    /// much). The default refuses; [`MemoryConnection`] implements it.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if this device is not a member of the group,
    /// or the service fails or does not implement the receive side.
    fn fetch_messages(&mut self, group_id: &[u8], cursor: &mut usize) -> Result<Vec<Vec<u8>>> {
        let _ = (group_id, cursor);
        Err(GroupError::Delivery("receive side not implemented".into()))
    }
}

/// What a device holds to log in to a [`MemoryDeliveryService`]: its device
/// id, the identity (account) it belongs to, and a random 32-byte secret.
/// Stands in for the app's real login (account password, device token,
/// mutual TLS…). `Debug` leaves the secret out, and the secret is wiped
/// when the login is dropped.
pub struct DeviceLogin {
    device: Vec<u8>,
    identity: IdentityKey,
    secret: Zeroizing<[u8; 32]>,
}

impl DeviceLogin {
    /// A new login for `device` of `identity`, with a fresh random secret.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the system random number generator fails.
    pub fn new(device: &[u8], identity: &IdentityKey) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::SysRng.try_fill_bytes(secret.as_mut()).map_err(|e| GroupError::Delivery(e.to_string()))?;
        Ok(Self { device: device.to_vec(), identity: identity.clone(), secret })
    }

    /// The device id this login is for.
    pub fn device(&self) -> &[u8] {
        &self.device
    }

    /// The identity (account) this device belongs to.
    pub fn identity(&self) -> &IdentityKey {
        &self.identity
    }
}

impl fmt::Debug for DeviceLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceLogin").field("device", &self.device).finish_non_exhaustive()
    }
}

/// What the service keeps for a registered device.
#[derive(Debug)]
struct Registration {
    /// SHA-256 of the login secret.
    secret_hash: [u8; 32],
    /// The identity (account) the device signed up for.
    identity: IdentityKey,
}

fn secret_hash(secret: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

/// Constant-time equality of two hashes.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug, Default)]
struct GroupLog {
    next_epoch: u64,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Devices allowed to submit commits. A real server knows this from its
    /// own account layer; the in-memory one is told (SPEC §28.4).
    members: HashSet<Vec<u8>>,
}

/// An in-memory delivery service for tests and examples. Not a server.
///
/// It models what a real server must do about senders (SPEC §28.4): a
/// device first registers a [`DeviceLogin`] ([`Self::register_device`]),
/// then every request goes through a [`MemoryConnection`] opened with that
/// login ([`Self::connect`]), and the connection, not the request, says
/// who is sending. Knowing a member's device id is not enough to commit or
/// send as them. Each log entry keeps the authenticated device that
/// submitted it, so a refused commit can be traced to its submitter
/// ([`Self::submitter`]).
///
/// Members read a group's ordered log with [`MemoryDeliveryService::fetch`],
/// keeping their own cursor; their own messages are skipped.
#[derive(Debug, Default)]
pub struct MemoryDeliveryService {
    key_packages: HashMap<Vec<u8>, VecDeque<Vec<u8>>>,
    /// SHA-256 of the HPKE init key of every key package ever accepted, so
    /// a one-time key package cannot be published (and used) twice.
    seen_init_keys: HashSet<[u8; 32]>,
    /// Every key package accepted, by its hash reference: its owner, and
    /// whether a Welcome has used it. A Welcome is delivered only for
    /// unused entries (SPEC §28.8 item 12).
    published: HashMap<Vec<u8>, (IdentityKey, bool)>,
    /// One shared copy per Welcome, however many members it adds: a
    /// Welcome for 999 members is about 12 MB (SPEC §28.6).
    welcomes: HashMap<Vec<u8>, VecDeque<Arc<[u8]>>>,
    groups: HashMap<Vec<u8>, GroupLog>,
    /// Each registered device's login (secret hash and identity).
    logins: HashMap<Vec<u8>, Registration>,
}

/// One device's authenticated connection to a [`MemoryDeliveryService`],
/// from [`MemoryDeliveryService::connect`]. Everything it submits is
/// recorded as coming from that device.
#[derive(Debug)]
pub struct MemoryConnection<'a> {
    service: &'a mut MemoryDeliveryService,
    device: Vec<u8>,
    identity: IdentityKey,
}

impl MemoryConnection<'_> {
    /// The device this connection is logged in as.
    pub fn device(&self) -> &[u8] {
        &self.device
    }

    /// The identity (account) this connection's device signed up for.
    pub fn identity(&self) -> &IdentityKey {
        &self.identity
    }
}

impl MemoryDeliveryService {
    /// An empty service.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a device's login, as the app's account layer would when
    /// the device signs up. Its id can then only be used through
    /// [`Self::connect`] with this login, and it may publish key packages
    /// only for the login's identity. The identity is taken as given (a
    /// real server knows it from its own accounts); the service does not
    /// rely on it alone to stop a key package being published twice.
    ///
    /// A device must register when it is created, before its id is shown
    /// to anyone: device ids are not secret, and whoever registers an id
    /// first owns it here ([`Self::add_member`]).
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the device id is already registered.
    pub fn register_device(&mut self, login: &DeviceLogin) -> Result<()> {
        if self.logins.contains_key(&login.device) {
            return Err(GroupError::Delivery("device already registered".into()));
        }
        self.logins.insert(
            login.device.clone(),
            Registration { secret_hash: secret_hash(&login.secret), identity: login.identity.clone() },
        );
        Ok(())
    }

    /// Whether `device` has registered a login.
    pub fn is_registered(&self, device: &[u8]) -> bool {
        self.logins.contains_key(device)
    }

    /// Log in: open a connection for `login`'s device.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] for an unknown device or a wrong secret.
    pub fn connect(&mut self, login: &DeviceLogin) -> Result<MemoryConnection<'_>> {
        match self.logins.get(&login.device) {
            Some(r) if same(&r.secret_hash, &secret_hash(&login.secret)) => {
                let identity = r.identity.clone();
                Ok(MemoryConnection { device: login.device.clone(), identity, service: self })
            }
            _ => Err(GroupError::Delivery("login refused".into())),
        }
    }

    /// The authenticated device that submitted entry `index` of a group's
    /// log (as counted by [`Self::log_len`]), so a commit members report as
    /// refused or unreadable can be traced to who sent it.
    pub fn submitter(&self, group_id: &[u8], index: usize) -> Option<&[u8]> {
        self.groups.get(group_id)?.entries.get(index).map(|(s, _)| s.as_slice())
    }

    /// Take (and delete) one of `owner`'s key packages.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if there is none.
    pub fn fetch_key_package(&mut self, owner: &IdentityKey) -> Result<Vec<u8>> {
        self.key_packages
            .get_mut(&owner.to_bytes())
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| GroupError::Delivery("no key package".into()))
    }

    /// Messages in `group_id` after `*cursor` not sent by `reader`, in
    /// order. Advances the cursor.
    ///
    /// **Unauthenticated: a test convenience.** It names the reader and
    /// takes no login, so anyone can read any group's ciphertext log. Over
    /// a connection use [`DeliveryService::fetch_messages`], which only a
    /// member's authenticated device may call.
    pub fn fetch(&self, group_id: &[u8], reader: &[u8], cursor: &mut usize) -> Vec<Vec<u8>> {
        let Some(log) = self.groups.get(group_id) else {
            return Vec::new();
        };
        let out = log.entries[(*cursor).min(log.entries.len())..]
            .iter()
            .filter(|(s, _)| s != reader)
            .map(|(_, m)| m.clone())
            .collect();
        *cursor = log.entries.len();
        out
    }

    /// Take the oldest Welcome waiting for `identity`.
    ///
    /// **Unauthenticated: a test convenience.** Anyone can take anyone's
    /// Welcome, so the invitee never joins. Over a connection use
    /// [`DeliveryService::fetch_welcome`], which serves only the connection's
    /// own identity.
    pub fn fetch_welcome(&mut self, identity: &IdentityKey) -> Option<Vec<u8>> {
        self.welcomes.get_mut(&identity.to_bytes())?.pop_front().map(|w| w.to_vec())
    }

    /// Allow `device` to submit commits and messages to `group_id`. A real
    /// server does this from its own authenticated accounts when a member
    /// joins; here the app (or test) says so.
    ///
    /// The device must already have registered its login
    /// ([`Self::register_device`]): otherwise anyone who knows its id (which
    /// is not secret) could register it first and act as that member. This
    /// only checks that *a* login exists for the id, so the device must
    /// register when it is created, before anyone can learn its id; a real
    /// server binds the device id to the account when the device signs up,
    /// before it can be added anywhere.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if `device` has not registered a login, or
    /// `group_id` has not been founded by a first commit.
    pub fn add_member(&mut self, group_id: &[u8], device: &[u8]) -> Result<()> {
        if !self.logins.contains_key(device) {
            return Err(GroupError::Delivery("device not registered".into()));
        }
        let log = self.groups.get_mut(group_id).ok_or_else(|| GroupError::Delivery("unknown group".into()))?;
        log.members.insert(device.to_vec());
        Ok(())
    }

    /// Stop `device` from submitting commits and messages to `group_id`,
    /// for example after its removal. A group whose member list becomes
    /// empty stays closed: nobody can found it again.
    pub fn remove_member(&mut self, group_id: &[u8], device: &[u8]) {
        if let Some(log) = self.groups.get_mut(group_id) {
            log.members.remove(device);
        }
    }

    /// The number of entries in a group's log.
    pub fn log_len(&self, group_id: &[u8]) -> usize {
        self.groups.get(group_id).map_or(0, |l| l.entries.len())
    }
}

impl DeliveryService for MemoryConnection<'_> {
    fn publish_key_package(&mut self, owner: &IdentityKey, key_package: Vec<u8>) -> Result<()> {
        // A device publishes only its own account's key packages, and only
        // key packages whose credential names that account. The identity a
        // login names is only what the device said at sign-up, though, so
        // what really stops a member who has seen someone's one-time key
        // package from putting it back (and its HPKE init key being used
        // twice) is that the service refuses any init key it has accepted
        // before.
        if owner != &self.identity {
            return Err(GroupError::Delivery("key package owner is not this device's identity".into()));
        }
        let Some((identity, init_key, reference)) = key_package_parts(&key_package) else {
            return Err(GroupError::Delivery("not a valid key package".into()));
        };
        if &identity != owner {
            return Err(GroupError::Delivery("key package is not for this identity".into()));
        }
        if !self.service.seen_init_keys.insert(Sha256::digest(&init_key).into()) {
            return Err(GroupError::Delivery("key package was published before".into()));
        }
        self.service.published.insert(reference, (owner.clone(), false));
        self.service.key_packages.entry(owner.to_bytes()).or_default().push_back(key_package);
        Ok(())
    }

    fn fetch_key_package(&mut self, owner: &IdentityKey) -> Result<Vec<u8>> {
        self.service.fetch_key_package(owner)
    }

    fn submit_commit(
        &mut self,
        group_id: &[u8],
        epoch: u64,
        commit: &[u8],
        welcome: Option<(&[IdentityKey], &[u8])>,
    ) -> Result<CommitDecision> {
        if !is_commit_for(commit, group_id, epoch) {
            return Err(GroupError::Delivery("not a commit for this group and epoch".into()));
        }
        // The Welcome, if any, must be for key packages this service
        // published, unused, and for exactly the identities addressed.
        // Checked before anything changes (not even founding the group).
        if let Some((to, w)) = welcome {
            let known: Vec<(Vec<u8>, IdentityKey, bool)> = welcome_recipients(w)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| self.service.published.get(&r).map(|(o, u)| (r, o.clone(), *u)))
                .collect();
            if !welcome_is_for(&known, to, w) {
                return Err(GroupError::Delivery("welcome is not for key packages published here".into()));
            }
        }
        // The sender is the device this connection logged in as.
        let sender = &self.device;
        // The first commit to an unknown group founds it, with its
        // committer as the only member. Only then: a group whose member
        // list is empty later (everyone removed) is not up for grabs. A
        // group founded by this crate starts at epoch 0, so a first commit
        // that names any other epoch is refused (its header is not
        // authenticated to the server: it could otherwise pick any epoch).
        if !self.service.groups.contains_key(group_id) && epoch != 0 {
            return Err(GroupError::Delivery("a new group's first commit is for epoch 0".into()));
        }
        let log = self.service.groups.entry(group_id.to_vec()).or_insert_with(|| GroupLog {
            next_epoch: epoch,
            entries: Vec::new(),
            members: HashSet::from([sender.clone()]),
        });
        if !log.members.contains(sender) {
            return Err(GroupError::Delivery("sender is not a member of this group".into()));
        }
        if epoch != log.next_epoch {
            return Ok(CommitDecision::Rejected);
        }
        log.next_epoch = log.next_epoch.checked_add(1).ok_or_else(|| GroupError::Delivery("epoch overflow".into()))?;
        log.entries.push((sender.clone(), commit.to_vec()));
        if let Some((to, w)) = welcome {
            for r in welcome_recipients(w).unwrap_or_default() {
                if let Some(entry) = self.service.published.get_mut(&r) {
                    entry.1 = true;
                }
            }
            let w: Arc<[u8]> = Arc::from(w);
            for id in to {
                self.service.welcomes.entry(id.to_bytes()).or_default().push_back(Arc::clone(&w));
            }
        }
        Ok(CommitDecision::Accepted)
    }

    fn send(&mut self, group_id: &[u8], message: &[u8]) -> Result<()> {
        // A commit must go through `submit_commit`, which takes one per
        // epoch. Forwarding it here would let a member advance the group's
        // epoch behind the service's back and freeze every honest commit.
        if is_commit_message(message) {
            return Err(GroupError::Delivery("commits must be submitted with submit_commit".into()));
        }
        // Same check as for commits: only members append to the log, and a
        // message never creates a group.
        match self.service.groups.get_mut(group_id) {
            Some(log) if log.members.contains(&self.device) => {
                log.entries.push((self.device.clone(), message.to_vec()));
                Ok(())
            }
            _ => Err(GroupError::Delivery("sender is not a member of this group".into())),
        }
    }

    fn fetch_welcome(&mut self) -> Result<Option<Vec<u8>>> {
        // Only this connection's own identity's inbox.
        Ok(self.service.welcomes.get_mut(&self.identity.to_bytes()).and_then(VecDeque::pop_front).map(|w| w.to_vec()))
    }

    fn fetch_messages(&mut self, group_id: &[u8], cursor: &mut usize) -> Result<Vec<Vec<u8>>> {
        match self.service.groups.get(group_id) {
            Some(log) if log.members.contains(&self.device) => {
                let out = log.entries[(*cursor).min(log.entries.len())..]
                    .iter()
                    .filter(|(s, _)| *s != self.device)
                    .map(|(_, m)| m.clone())
                    .collect();
                *cursor = log.entries.len();
                Ok(out)
            }
            _ => Err(GroupError::Delivery("device is not a member of this group".into())),
        }
    }
}

/// The identity named by the credential of the key package in `bytes`, if
/// they are a well-formed, self-signed key package whose credential
/// verifies: what the server can check about a key package without keys.
pub fn key_package_identity(bytes: &[u8]) -> Option<IdentityKey> {
    key_package_parts(bytes).map(|(identity, _, _)| identity)
}

/// The identity, HPKE init key and hash reference of a valid key package
/// (see [`key_package_identity`]).
fn key_package_parts(bytes: &[u8]) -> Option<(IdentityKey, Vec<u8>, Vec<u8>)> {
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider as _, ProtocolVersion};
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).ok()?;
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
        return None;
    };
    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let kp = kp_in.validate(provider.crypto(), ProtocolVersion::Mls10).ok()?;
    let leaf = kp.leaf_node();
    let v = crate::credential::verify(
        leaf.credential(),
        kp.ciphersuite().signature_algorithm(),
        leaf.signature_key().as_slice(),
    )
    .ok()?;
    let reference = kp.hash_ref(provider.crypto()).ok()?.as_slice().to_vec();
    Some((v.identity, kp.hpke_init_key().as_slice().to_vec(), reference))
}

/// The hash references of the key packages a Welcome is for, from its
/// plaintext secrets list: all the server can learn about its recipients.
fn welcome_recipients(welcome: &[u8]) -> Option<Vec<Vec<u8>>> {
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
    let msg = MlsMessageIn::tls_deserialize_exact(welcome).ok()?;
    let MlsMessageBodyIn::Welcome(w) = msg.extract() else {
        return None;
    };
    Some(w.secrets().iter().map(|e| e.new_member().as_slice().to_vec()).collect())
}

/// Whether `welcome` may be delivered to `to`: it is a Welcome, every
/// secret in it names a key package in `published` that is unused, the
/// owner of each is one of `to`, and each of `to` owns at least one
/// (SPEC §28.8 item 12). The check a delivery service must make on the
/// Welcome that comes with a commit.
pub fn welcome_is_for(published: &[(Vec<u8>, IdentityKey, bool)], to: &[IdentityKey], welcome: &[u8]) -> bool {
    let Some(refs) = welcome_recipients(welcome) else {
        return false;
    };
    if refs.is_empty() || to.is_empty() {
        return false;
    }
    let mut covered = vec![false; to.len()];
    let mut seen = HashSet::new();
    for r in &refs {
        let Some((_, owner, used)) = published.iter().find(|(p, _, _)| p == r) else {
            return false;
        };
        let Some(i) = to.iter().position(|t| t == owner) else {
            return false;
        };
        if *used || !seen.insert(r.clone()) {
            return false;
        }
        covered[i] = true;
    }
    covered.iter().all(|c| *c)
}

/// Whether `bytes` are an MLS `PrivateMessage` carrying a commit, for any
/// group and epoch. A service must refuse these in
/// [`DeliveryService::send`] (they belong to
/// [`DeliveryService::submit_commit`]): the content type is part of the
/// header and of the AEAD's associated data, so a member cannot relabel a
/// commit as an application message without every receiver failing to
/// decrypt it.
pub fn is_commit_message(bytes: &[u8]) -> bool {
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls::prelude::{ContentType, MlsMessageBodyIn, MlsMessageIn};
    let Ok(msg) = MlsMessageIn::tls_deserialize_exact(bytes) else {
        return false;
    };
    match msg.extract() {
        MlsMessageBodyIn::PrivateMessage(pm) => pm.content_type() == ContentType::Commit,
        _ => false,
    }
}

/// Whether `bytes` are an MLS `PrivateMessage` carrying a commit for
/// `group_id` in `epoch`: everything the server can check without keys.
pub fn is_commit_for(bytes: &[u8], group_id: &[u8], epoch: u64) -> bool {
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls::prelude::{ContentType, MlsMessageBodyIn, MlsMessageIn};
    let Ok(msg) = MlsMessageIn::tls_deserialize_exact(bytes) else {
        return false;
    };
    match msg.extract() {
        MlsMessageBodyIn::PrivateMessage(pm) => {
            pm.group_id().as_slice() == group_id
                && pm.epoch().as_u64() == epoch
                && pm.content_type() == ContentType::Commit
        }
        _ => false,
    }
}
