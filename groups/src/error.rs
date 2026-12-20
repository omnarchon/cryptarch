//! Errors of the groups crate.

use core::fmt;

/// Why a group operation failed.
///
/// Every error leaves the group as it was: a commit that fails a check is
/// never merged, and a message that fails to decrypt changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupError {
    /// A member's credential is not a valid pqratchet group credential:
    /// wrong type, a classic (v1) identity, a bad hybrid signature, or a
    /// binding to a different leaf signature key (SPEC §28.3).
    InvalidCredential,
    /// A credential has passed its `not_after` time, so it can no longer
    /// bring a new key package or leaf into a group (SPEC §28.3).
    CredentialExpired,
    /// A commit from the group was refused (SPEC §28.4). The group stays in
    /// its epoch; since every honest member refuses the same commit, the
    /// app should tell the user and re-create the group without the
    /// committer.
    CommitRefused {
        /// The committer, whose MLS signature on the commit verified.
        committer: Box<pqratchet::IdentityKey>,
        /// Why it was refused.
        reason: Box<GroupError>,
    },
    /// A commit for this member's current epoch could not be decrypted or
    /// authenticated: a forged or replayed commit, since the server cannot
    /// authenticate the header. If the server accepted it, the group is
    /// stuck and no member is to blame; the app should report it to the
    /// server and re-create the group with everyone (SPEC §28.4).
    UnreadableCommit,
    /// A leaf changed identity in an update. A member may rotate its leaf
    /// keys, but never become someone else (SPEC §28.4).
    IdentityChanged,
    /// The key package or message uses another cipher suite than the group.
    WrongCipherSuite,
    /// The commit or proposal uses a feature this crate refuses: external
    /// commits or senders, group-context changes, re-initialisation or
    /// pre-shared keys (SPEC §28.4).
    UnsupportedProposal,
    /// The identity is a classic (v1) identity. Groups need a hybrid one.
    ClassicIdentity,
    /// No member of the group has this identity.
    UnknownMember,
    /// Bytes from the network did not parse as the expected MLS message.
    Malformed,
    /// The message is for another group.
    WrongGroup,
    /// The message was sent in an epoch this member no longer (or never)
    /// had keys for, was already decrypted, or did not authenticate.
    CannotDecrypt,
    /// This member was removed and can no longer send or commit.
    NotAMember,
    /// A commit of ours is still waiting for the delivery service. Merge or
    /// discard it first.
    PendingCommit,
    /// The group's policy does not let this member make that change: only
    /// admins may add or remove members of an admins-only group, and nobody
    /// but the creator may remove the creator (SPEC §28.8).
    NotAuthorized,
    /// A group limit ([`crate::GroupLimits`]) would be exceeded; the string
    /// names which one.
    LimitExceeded(&'static str),
    /// A [`crate::GroupConfig`] or the rules in a group's context are not
    /// valid (a zero limit, too many admins, or unreadable bytes).
    InvalidConfig,
    /// A key package's MLS lifetime is not acceptable now. When adding: it
    /// has less than [`crate::GroupClient::min_key_package_remaining_secs`]
    /// left, has run out, or does not start yet. When processing a commit:
    /// a key package it adds ran out by this member's clock before the
    /// commit arrived. The group stays in its epoch. Unlike
    /// [`GroupError::UnreadableCommit`] this names nobody to blame: the
    /// committer may be honest and this member merely late, so an app should
    /// not re-create the group without the committer on this error alone
    /// (SPEC §28.3).
    KeyPackageLifetime,
    /// A key package belongs to a different identity than the one the caller
    /// expected ([`crate::Group::add_expecting`]): the delivery service, or
    /// whoever supplied it, handed out someone else's.
    UnexpectedIdentity,
    /// The delivery service refused the operation.
    Delivery(String),
    /// An error inside OpenMLS, with its description.
    Mls(String),
}

impl fmt::Display for GroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupError::InvalidCredential => f.write_str("invalid pqratchet group credential"),
            GroupError::CredentialExpired => f.write_str("credential expired"),
            GroupError::CommitRefused { reason, .. } => write!(f, "commit refused: {reason}"),
            GroupError::UnreadableCommit => f.write_str("unreadable commit for the current epoch"),
            GroupError::IdentityChanged => f.write_str("a member's update changed its identity"),
            GroupError::WrongCipherSuite => f.write_str("wrong MLS cipher suite"),
            GroupError::UnsupportedProposal => f.write_str("unsupported MLS proposal or sender"),
            GroupError::ClassicIdentity => f.write_str("groups need a hybrid identity"),
            GroupError::UnknownMember => f.write_str("no such member"),
            GroupError::Malformed => f.write_str("malformed MLS message"),
            GroupError::WrongGroup => f.write_str("message is for another group"),
            GroupError::CannotDecrypt => f.write_str("cannot decrypt or authenticate message"),
            GroupError::NotAMember => f.write_str("not a member of this group"),
            GroupError::PendingCommit => f.write_str("a commit is still pending"),
            GroupError::NotAuthorized => f.write_str("the group's policy does not allow this member to do that"),
            GroupError::LimitExceeded(what) => write!(f, "group limit exceeded: {what}"),
            GroupError::InvalidConfig => f.write_str("invalid group configuration"),
            GroupError::KeyPackageLifetime => f.write_str("a key package's lifetime is too short or has run out"),
            GroupError::UnexpectedIdentity => {
                f.write_str("a key package belongs to a different identity than expected")
            }
            GroupError::Delivery(e) => write!(f, "delivery service: {e}"),
            GroupError::Mls(e) => write!(f, "MLS: {e}"),
        }
    }
}

impl std::error::Error for GroupError {}

/// Map any OpenMLS error into [`GroupError::Mls`].
pub(crate) fn mls<E: fmt::Debug>(e: E) -> GroupError {
    GroupError::Mls(format!("{e:?}"))
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, GroupError>;
