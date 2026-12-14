//! Errors. Every variant except [`Error::Decode`] means the log (or
//! whoever stands between the client and the log) misbehaved.

use core::fmt;

/// What went wrong while verifying a log's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A message could not be parsed.
    Decode,
    /// The log key is not a hybrid (Ed25519 + ML-DSA-65) identity.
    ClassicLogKey,
    /// A tree head's signature does not verify under the log key.
    BadSignature,
    /// The log offered a tree smaller than one this client already saw.
    Rollback,
    /// A consistency proof does not show the new tree extends the old one:
    /// the log rewrote its history or shows different clients different
    /// logs.
    Inconsistent,
    /// A log-tree inclusion proof does not lead to the signed root.
    BadInclusion,
    /// A prefix-tree proof does not lead to the log entry's prefix root.
    BadPrefixProof,
    /// A commitment does not open to the value the log claims.
    BadCommitment,
    /// The newest log entry is older than the client allows.
    Stale,
    /// A log entry's timestamp is further in the future than allowed, or
    /// timestamps go backwards.
    BadTimestamp,
    /// A monitoring answer skipped log entries or covered the wrong range.
    BadRange,
    /// While monitoring its own label, the owner found a key or version it
    /// never published: the log served someone a key that is not theirs.
    UnexpectedValue,
    /// Two signed tree heads for the same log cannot both be honest: the
    /// log showed different clients different histories.
    Fork,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::Decode => "malformed key-transparency message",
            Error::ClassicLogKey => "log key must be a hybrid identity",
            Error::BadSignature => "tree head signature does not verify",
            Error::Rollback => "log tree is smaller than one already seen",
            Error::Inconsistent => "log tree is not an extension of the one already seen",
            Error::BadInclusion => "log inclusion proof does not verify",
            Error::BadPrefixProof => "prefix tree proof does not verify",
            Error::BadCommitment => "commitment does not open to the claimed value",
            Error::Stale => "log is older than allowed",
            Error::BadTimestamp => "log timestamp is out of order or in the future",
            Error::BadRange => "monitoring answer covers the wrong log entries",
            Error::UnexpectedValue => "log holds a key the owner never published",
            Error::Fork => "log shows different clients different histories",
        };
        f.write_str(s)
    }
}

impl core::error::Error for Error {}

/// Result with this crate's [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
