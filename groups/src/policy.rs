//! Who may change a group, and how big it may get (SPEC §28.8 items 10, 11).
//!
//! MLS lets every member add and remove every other member. That is this
//! crate's default ([`GroupPolicy::AnyMember`]), and a group made with
//! [`GroupConfig::default`] is byte-for-byte what [`crate::Group::create`]
//! always made. A group can instead be created with:
//!
//! * [`GroupPolicy::AdminsOnly`]: only the creator and the named admins may
//!   add or remove members; anyone may leave; and the creator can never be
//!   removed by anyone but themself. A member has to be an admin
//!   *as an identity*, so all of an admin's devices have the rights.
//! * [`GroupLimits`]: the largest group, the most adds in one commit and the
//!   most proposals waiting to be committed.
//!
//! Both are written into the group's context as a private-use MLS extension
//! ([`RULES_EXTENSION_TYPE`]), so they are part of the confirmed state every
//! member agrees on (RFC 9420 §8.1) and are required of every member's key
//! package. Every receiver enforces them on every commit and proposal, however
//! it was built, so a member using plain OpenMLS cannot skip them: the commit
//! is refused with [`crate::GroupError::CommitRefused`] and nothing changes.
//! The rules are fixed when the group is created. Changing them means making
//! a new group, as group-context changes are refused (SPEC §28.4).
//!
//! A group made with the default config carries no extension and uses the
//! default limits ([`GroupLimits::default`]). Those defaults are part of the
//! protocol: members of one group must run versions that agree on them.

use pqratchet::IdentityKey;
use sha2::{Digest, Sha256};

use crate::error::{GroupError, Result};

/// The private-use MLS extension type (RFC 9420 §17.3, `0xF000..=0xFFFF`)
/// that carries a group's [`GroupConfig`] in its group context. Plain OpenMLS
/// clients must list it in their key package capabilities to be added to a
/// group that uses it.
pub const RULES_EXTENSION_TYPE: u16 = 0xF0A1;

/// Who may add and remove members.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupPolicy {
    /// Every member may add and remove every other member (the default, and
    /// the only behaviour before policies existed).
    #[default]
    AnyMember,
    /// Only the creator and `admins` may add or remove members. Anyone may
    /// leave. The creator can be removed by nobody but themself.
    AdminsOnly {
        /// Identities with admin rights, besides the creator (at most
        /// [`MAX_ADMINS`]).
        admins: Vec<IdentityKey>,
    },
}

/// Most designated admins in a group.
pub const MAX_ADMINS: usize = 32;

/// How big a group may get and how much a member may queue up. Enforced by
/// everyone who receives a commit or proposal, and by the member who sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupLimits {
    /// The most members a group may have after any commit. Default 2,048:
    /// twice the size the 1,000-member test exercises, with a Welcome of
    /// about 25 MB (SPEC §28.6).
    pub max_members: u32,
    /// The most Add proposals one commit may carry. Default 1,024, so the
    /// 999-member batched add still works. Each added member costs every
    /// honest member about 0.4 ms (measured, SPEC §28.8 item 11): a
    /// full-size commit is about 0.4 s of work, not unbounded.
    pub max_adds_per_commit: u32,
    /// The most proposals a member keeps waiting for a commit, in total.
    /// Default 256 (each costs a few hundred bytes plus a signature check).
    pub max_pending_proposals: u32,
    /// The most of those from any one member. Default 16, so one member
    /// cannot fill the store and block everyone else's proposals.
    pub max_pending_per_member: u32,
}

impl Default for GroupLimits {
    fn default() -> Self {
        Self { max_members: 2048, max_adds_per_commit: 1024, max_pending_proposals: 256, max_pending_per_member: 16 }
    }
}

/// What a group is created with: [`GroupPolicy`] and [`GroupLimits`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupConfig {
    /// Who may add and remove members.
    pub policy: GroupPolicy,
    /// Size and queue limits.
    pub limits: GroupLimits,
}

/// The rules a group runs under, as read from its context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rules {
    /// `Some` for an admins-only group: the creator's hash first.
    admins: Option<Vec<[u8; 32]>>,
    pub(crate) limits: GroupLimits,
}

const VERSION: u8 = 1;

fn id_hash(id: &IdentityKey) -> [u8; 32] {
    Sha256::digest(id.to_bytes()).into()
}

impl Rules {
    /// The rules of a group made without the extension.
    pub(crate) fn plain() -> Self {
        Self { admins: None, limits: GroupLimits::default() }
    }

    /// The rules for a new group made by `creator`, and the extension bytes
    /// to write into its context (`None` if there is nothing to write).
    pub(crate) fn for_new_group(creator: &IdentityKey, config: &GroupConfig) -> Result<(Self, Option<Vec<u8>>)> {
        if config.limits.max_members == 0
            || config.limits.max_adds_per_commit == 0
            || config.limits.max_pending_proposals == 0
            || config.limits.max_pending_per_member == 0
        {
            return Err(GroupError::InvalidConfig);
        }
        let admins = match &config.policy {
            GroupPolicy::AnyMember => None,
            GroupPolicy::AdminsOnly { admins } => {
                if admins.len() > MAX_ADMINS {
                    return Err(GroupError::InvalidConfig);
                }
                let mut v = vec![id_hash(creator)];
                for a in admins {
                    let h = id_hash(a);
                    if !v.contains(&h) {
                        v.push(h);
                    }
                }
                Some(v)
            }
        };
        let rules = Self { admins, limits: config.limits };
        if rules == Self::plain() {
            return Ok((rules, None));
        }
        let bytes = rules.encode();
        Ok((rules, Some(bytes)))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION, u8::from(self.admins.is_some())];
        let admins = self.admins.as_deref().unwrap_or(&[]);
        out.push(admins.len() as u8);
        for a in admins {
            out.extend_from_slice(a);
        }
        for n in [
            self.limits.max_members,
            self.limits.max_adds_per_commit,
            self.limits.max_pending_proposals,
            self.limits.max_pending_per_member,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out
    }

    /// Strict parse of the extension bytes.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = GroupError::InvalidConfig;
        let [version, mode, n_admins, rest @ ..] = bytes else {
            return Err(bad);
        };
        if *version != VERSION || *mode > 1 {
            return Err(bad);
        }
        let n = usize::from(*n_admins);
        if n > MAX_ADMINS + 1 || (*mode == 0 && n != 0) || (*mode == 1 && n == 0) || rest.len() != n * 32 + 16 {
            return Err(bad);
        }
        let (hashes, limits) = rest.split_at(n * 32);
        let admins = (*mode == 1).then(|| hashes.as_chunks::<32>().0.to_vec());
        let word =
            |i: usize| u32::from_be_bytes([limits[i * 4], limits[i * 4 + 1], limits[i * 4 + 2], limits[i * 4 + 3]]);
        let limits = GroupLimits {
            max_members: word(0),
            max_adds_per_commit: word(1),
            max_pending_proposals: word(2),
            max_pending_per_member: word(3),
        };
        if limits.max_members == 0
            || limits.max_adds_per_commit == 0
            || limits.max_pending_proposals == 0
            || limits.max_pending_per_member == 0
        {
            return Err(GroupError::InvalidConfig);
        }
        Ok(Self { admins, limits })
    }

    /// Whether the group is admins-only.
    pub(crate) fn admins_only(&self) -> bool {
        self.admins.is_some()
    }

    pub(crate) fn is_admin(&self, id: &IdentityKey) -> bool {
        let h = id_hash(id);
        self.admins.as_ref().is_some_and(|a| a.contains(&h))
    }

    pub(crate) fn is_creator(&self, id: &IdentityKey) -> bool {
        let h = id_hash(id);
        self.admins.as_ref().and_then(|a| a.first()).is_some_and(|c| *c == h)
    }

    /// Whether `by` may make a change that `kind` describes. Leaving (a
    /// remove of oneself) is always allowed.
    pub(crate) fn authorize(&self, by: &IdentityKey, action: Action<'_>) -> Result<()> {
        if !self.admins_only() {
            return Ok(());
        }
        match action {
            Action::Add => self.admin(by),
            Action::Remove(target) if target == by => Ok(()),
            Action::Remove(target) => {
                self.admin(by)?;
                if self.is_creator(target) { Err(GroupError::NotAuthorized) } else { Ok(()) }
            }
        }
    }

    fn admin(&self, by: &IdentityKey) -> Result<()> {
        if self.is_admin(by) { Ok(()) } else { Err(GroupError::NotAuthorized) }
    }
}

/// A change to the member list, for [`Rules::authorize`].
#[derive(Clone, Copy)]
pub(crate) enum Action<'a> {
    Add,
    Remove(&'a IdentityKey),
}
