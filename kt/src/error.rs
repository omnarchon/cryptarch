//! Errors, and what kind of problem each one is ([`Error::kind`]).

use core::fmt;

/// What went wrong while verifying a log's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A message could not be parsed.
    Decode,
    /// The caller passed an empty label or one over 255 bytes.
    InvalidLabel,
    /// The log key is not a hybrid (Ed25519 + ML-DSA-65) identity.
    ClassicLogKey,
    /// A tree head's signature does not verify under the log key.
    BadSignature,
    /// The log offered a tree smaller than one this client already saw.
    /// Often a lagging replica; retry before warning anyone.
    Rollback,
    /// A consistency proof does not show the new tree extends the old one.
    Inconsistent,
    /// A log-tree inclusion proof does not lead to the signed root.
    BadInclusion,
    /// A prefix-tree proof does not lead to the log entry's prefix root.
    BadPrefixProof,
    /// The newest log entry is older than the client allows, or the owner's
    /// monitor has not seen a fresh entry within that time.
    Stale,
    /// A log entry's timestamp is further in the future than allowed,
    /// timestamps go backwards, or an entry added since this client last
    /// looked is stamped earlier than [`crate::LogConfig::max_head_lag_ms`]
    /// allows (a backdating log, or a replica that lags more than that).
    BadTimestamp,
    /// A monitoring or audit answer skipped entries, covered the wrong
    /// range, or made no progress.
    BadRange,
    /// While monitoring its own label, the owner found a key or version it
    /// never announced: the log served someone a key that is not theirs.
    /// [`crate::Monitor::incident`] has the details.
    UnexpectedValue,
    /// Two signed tree heads of the same size have different roots: proof,
    /// checkable by anyone, that the log showed different clients
    /// different histories.
    Fork,
    /// Two heads of different sizes came with a missing or invalid
    /// consistency proof. Not proof of anything yet; ask the log or an
    /// auditor for the proof.
    Unproven,
    /// A tree head or key transition names a log key this client does not
    /// know yet. Fetch the log's key transitions from the newest key the
    /// client knows, apply them, and retry.
    UnknownLogKey,
    /// A tree head is signed by a log key that does not sign heads of
    /// that size, and this is not provable to others: the key's range was
    /// set by an app pin, the head's signature does not verify, or the key
    /// is one a pin replaced (drop a saved head it signed). When a signed
    /// transition set the range, the error is
    /// [`Error::RetiredKeyStillSigning`] instead.
    RetiredLogKey,
    /// A tree head is validly signed by a log key outside the range that
    /// a transition signed by the same key gave it: a retired key still
    /// signing, or a new key signing before its start. Proof, checkable by
    /// anyone, that the key is compromised or the log equivocated (for
    /// example rotated for only some clients). Keep the head and
    /// [`crate::LogKeys::evidence_for`].
    RetiredKeyStillSigning,
    /// A key transition cannot be applied: it does not follow the newest
    /// key, its start is not after the retiring key's start, it is from or
    /// to a key a pin replaced, or the key history is full.
    BadTransition,
    /// The same retiring log key signed two different transitions: proof,
    /// checkable by anyone, that the key is compromised or the log
    /// equivocated. Keep both.
    ConflictingTransition,
    /// [`crate::LogKeys::restore`] found a stored transition from a key
    /// that is neither in the rebuilt history nor known to be replaced:
    /// storage lost a transition, or the app's pin lists are wrong (a pin
    /// that a lower pin replaced must move from `pins` to `retired`).
    /// Fetching cannot fix it. Drop the stored transitions and the saved
    /// head, restore from the app's own pins only, and start again with
    /// [`crate::Verifier::new`].
    StoredHistoryGap,
    /// Log entries disagree about a label: a version that a search or
    /// contact monitoring saw is gone or has another commitment in a later
    /// entry, or an entry holds a version greater than the log's answer
    /// claims. (When the owner finds this for their own label, it is
    /// [`Error::UnexpectedValue`] instead.)
    InconsistentLabel,
    /// A log key transition is not recorded in the log entry where it
    /// takes effect (SPEC §27.12), or an entry records a transition the
    /// log did not supply.
    UnloggedTransition,
}

/// What kind of problem an [`Error`] is, for deciding what to tell the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Transferable evidence that the log lied: keep the messages and
    /// report them. Warn the user.
    Evidence,
    /// The answer was malformed or does not verify. The log (or someone
    /// between it and the client) misbehaved. Warn the user.
    Misbehaviour,
    /// Probably temporary (a lagging replica, a missing gossip proof).
    /// Retry; warn only if it persists.
    Transient,
    /// Timestamps are off. Either the log or this device's clock is wrong.
    /// Retry; warn only if it persists after checking the clock.
    Clock,
    /// A bug in the calling app.
    Caller,
}

impl Error {
    /// What kind of problem this is.
    pub fn kind(self) -> ErrorKind {
        match self {
            Error::Fork | Error::UnexpectedValue | Error::ConflictingTransition | Error::RetiredKeyStillSigning => {
                ErrorKind::Evidence
            }
            Error::Decode
            | Error::BadSignature
            | Error::Inconsistent
            | Error::BadInclusion
            | Error::BadPrefixProof
            | Error::BadRange
            | Error::RetiredLogKey
            | Error::BadTransition
            | Error::InconsistentLabel
            | Error::UnloggedTransition => ErrorKind::Misbehaviour,
            Error::Rollback | Error::Unproven | Error::UnknownLogKey => ErrorKind::Transient,
            Error::Stale | Error::BadTimestamp => ErrorKind::Clock,
            Error::InvalidLabel | Error::ClassicLogKey | Error::StoredHistoryGap => ErrorKind::Caller,
        }
    }

    /// Whether the user should be warned right away.
    pub fn is_warning(self) -> bool {
        matches!(self.kind(), ErrorKind::Evidence | ErrorKind::Misbehaviour)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::Decode => "malformed key-transparency message",
            Error::InvalidLabel => "label must be 1 to 255 bytes",
            Error::ClassicLogKey => "log key must be a hybrid identity",
            Error::BadSignature => "tree head signature does not verify",
            Error::Rollback => "log tree is smaller than one already seen",
            Error::Inconsistent => "log tree is not an extension of the one already seen",
            Error::BadInclusion => "log inclusion proof does not verify",
            Error::BadPrefixProof => "prefix tree proof does not verify",
            Error::Stale => "log is older than allowed",
            Error::BadTimestamp => "log timestamp is out of order or in the future",
            Error::BadRange => "answer covers the wrong log entries",
            Error::UnexpectedValue => "log holds a key the owner never published",
            Error::Fork => "log signed two different trees of the same size",
            Error::Unproven => "no valid proof that two tree heads are consistent",
            Error::UnknownLogKey => "tree head is signed by a log key not known yet",
            Error::RetiredLogKey => "tree head is signed by a log key not valid for its size",
            Error::RetiredKeyStillSigning => "log key signed a tree head outside the range it signed for itself",
            Error::BadTransition => "log key transition does not follow the key history",
            Error::ConflictingTransition => "log key signed two different transitions",
            Error::StoredHistoryGap => "stored log key transitions do not follow the app's pins",
            Error::InconsistentLabel => "log entries disagree about a label's versions",
            Error::UnloggedTransition => "log key transition is not recorded in the log",
        };
        f.write_str(s)
    }
}

impl core::error::Error for Error {}

/// Result with this crate's [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
