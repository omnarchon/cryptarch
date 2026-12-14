//! The delivery service: what the app's server must do for groups.
//!
//! MLS needs one thing from the server beyond storing and forwarding
//! bytes: for each group and epoch it must accept **exactly one** commit
//! and refuse the others, so all members apply the same commits in the same
//! order (RFC 9420 §14, SPEC §28.5). The server sees only encrypted
//! `PrivateMessage`s, plus the group id and epoch in their header.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use pqratchet::IdentityKey;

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

/// What the app's server provides. The app implements this over its own
/// network protocol; [`MemoryDeliveryService`] is an in-memory version for
/// tests and examples.
pub trait DeliveryService {
    /// Store a one-time key package for `owner`.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the service fails.
    fn publish_key_package(&mut self, owner: &IdentityKey, key_package: Vec<u8>) -> Result<()>;

    /// Take (and delete) one of `owner`'s key packages.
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
    /// The service cannot read commits, so it cannot tell a valid one from
    /// one members will refuse; a commit that members refuse leaves them in
    /// the old epoch while the service has moved on (SPEC §28.5). It must at
    /// least check the parts it can see: that the bytes are an MLS
    /// `PrivateMessage` of content type commit, for this group and epoch
    /// ([`is_commit_for`]), **and** that the sender is an authenticated member
    /// of the group by the server's own accounts. The header is not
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
        sender: &[u8],
        commit: &[u8],
        welcome: Option<(&[IdentityKey], &[u8])>,
    ) -> Result<CommitDecision>;

    /// Forward an application message (or proposal) to the other members.
    ///
    /// # Errors
    ///
    /// [`GroupError::Delivery`] if the service fails.
    fn send(&mut self, group_id: &[u8], sender: &[u8], message: &[u8]) -> Result<()>;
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
/// **Do not copy its membership check into a real server.** It trusts the
/// `sender` id the caller passes, and device ids are not secret
/// ([`crate::GroupClient::device_id`]), so anyone who knows a member's id
/// can submit commits as them. A real server must take the sender from the
/// authenticated connection (the app's login), never from the request, and
/// should keep who submitted each commit so it can name them when members
/// report it (SPEC §28.4).
///
/// Members read a group's ordered log with [`MemoryDeliveryService::fetch`],
/// keeping their own cursor; their own messages are skipped.
#[derive(Debug, Default)]
pub struct MemoryDeliveryService {
    key_packages: HashMap<Vec<u8>, VecDeque<Vec<u8>>>,
    /// One shared copy per Welcome, however many members it adds: a
    /// Welcome for 999 members is about 12 MB (SPEC §28.6).
    welcomes: HashMap<Vec<u8>, VecDeque<Arc<[u8]>>>,
    groups: HashMap<Vec<u8>, GroupLog>,
}

impl MemoryDeliveryService {
    /// An empty service.
    pub fn new() -> Self {
        Self::default()
    }

    /// Messages in `group_id` after `*cursor` not sent by `reader`, in
    /// order. Advances the cursor.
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
    pub fn fetch_welcome(&mut self, identity: &IdentityKey) -> Option<Vec<u8>> {
        self.welcomes.get_mut(&identity.to_bytes())?.pop_front().map(|w| w.to_vec())
    }

    /// Allow `device` to submit commits to `group_id`. A real server does this
    /// from its own authenticated accounts when a member joins; here the app
    /// (or test) says so.
    pub fn add_member(&mut self, group_id: &[u8], device: &[u8]) {
        self.groups.entry(group_id.to_vec()).or_default().members.insert(device.to_vec());
    }

    /// Stop `device` from submitting commits to `group_id`, for example after
    /// its removal.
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

impl DeliveryService for MemoryDeliveryService {
    fn publish_key_package(&mut self, owner: &IdentityKey, key_package: Vec<u8>) -> Result<()> {
        self.key_packages.entry(owner.to_bytes()).or_default().push_back(key_package);
        Ok(())
    }

    fn fetch_key_package(&mut self, owner: &IdentityKey) -> Result<Vec<u8>> {
        self.key_packages
            .get_mut(&owner.to_bytes())
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| GroupError::Delivery("no key package".into()))
    }

    fn submit_commit(
        &mut self,
        group_id: &[u8],
        epoch: u64,
        sender: &[u8],
        commit: &[u8],
        welcome: Option<(&[IdentityKey], &[u8])>,
    ) -> Result<CommitDecision> {
        if !is_commit_for(commit, group_id, epoch) {
            return Err(GroupError::Delivery("not a commit for this group and epoch".into()));
        }
        let log = self.groups.entry(group_id.to_vec()).or_insert_with(|| GroupLog {
            next_epoch: epoch,
            entries: Vec::new(),
            members: HashSet::new(),
        });
        // The first committer of a group bootstraps its member list.
        if log.members.is_empty() {
            log.members.insert(sender.to_vec());
        }
        if !log.members.contains(sender) {
            return Err(GroupError::Delivery("sender is not a member of this group".into()));
        }
        if epoch != log.next_epoch {
            return Ok(CommitDecision::Rejected);
        }
        log.next_epoch += 1;
        log.entries.push((sender.to_vec(), commit.to_vec()));
        if let Some((to, w)) = welcome {
            let w: Arc<[u8]> = Arc::from(w);
            for id in to {
                self.welcomes.entry(id.to_bytes()).or_default().push_back(Arc::clone(&w));
            }
        }
        Ok(CommitDecision::Accepted)
    }

    fn send(&mut self, group_id: &[u8], sender: &[u8], message: &[u8]) -> Result<()> {
        self.groups.entry(group_id.to_vec()).or_default().entries.push((sender.to_vec(), message.to_vec()));
        Ok(())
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
