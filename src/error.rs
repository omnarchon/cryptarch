//! The one error type for the whole crate.
//!
//! Variants say *what kind* of thing went wrong, never anything about secret
//! values, so they are safe to log.

use core::fmt;

/// Everything that can go wrong in `cryptarch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A public key could not be parsed, or is a weak / low-order key.
    InvalidKey,
    /// A byte string had the wrong length.
    InvalidLength,
    /// A signature did not verify.
    InvalidSignature,
    /// A KEM ciphertext had the wrong length.
    InvalidCiphertext,
    /// An X25519 exchange produced an all-zero result (the other side sent a
    /// low-order point). Rejected because it would contribute no secrecy.
    NonContributoryDh,
    /// Authenticated decryption failed: wrong key, or the data was tampered with.
    Decrypt,
    /// Encryption failed (for example, the message is too long for the AEAD).
    Encrypt,
    /// The key derivation function was asked for an impossible output length.
    KdfOutputLength,
    /// The initial message names a prekey we do not hold. This is also what a
    /// reused one-time prekey looks like, because one-time prekeys are deleted
    /// after their first use.
    UnknownPreKey,
    /// A ratchet message would need more skipped message keys than the
    /// configured limit (`RatchetConfig::max_skip`). Nothing was changed.
    TooManySkippedMessages,
    /// A ratchet message repeats, or is older than, one already decrypted on
    /// the current receiving chain (or, in the Triple Ratchet, belongs to a
    /// retired post-quantum epoch). Nothing was changed.
    ///
    /// A message that arrives too late from a chain that has since been
    /// replaced is *not* reported this way: its ratchet key is no longer
    /// known, so it cannot be told apart from a forgery and fails as
    /// [`Error::Decrypt`] (SPEC §10).
    DuplicateMessage,
    /// This side cannot send yet: Bob must receive Alice's first message
    /// before he can reply.
    NoSendingChain,
    /// A chain has sent 2^32 - 1 messages; no more can be sent on it.
    CounterExhausted,
    /// Bytes from the network or from storage did not parse: wrong length,
    /// unknown type, bad flags, or trailing data. Nothing was changed.
    Malformed,
    /// The bytes use a format version this build does not understand.
    UnsupportedVersion,
    /// The message (or saved state) is larger than this crate accepts.
    MessageTooLarge,
    /// A prekey message belongs to a different session than the one it was
    /// given to (for example, the peer reinstalled and started over). Start
    /// a new session with [`crate::Session::accept`] if that is expected.
    WrongSession,
    /// A contact pinned with a hybrid (post-quantum) identity presented a
    /// classic-only one, or the old classic key after a known upgrade: a
    /// possible downgrade attack (SPEC §26.8). Also returned when
    /// [`crate::session::SessionOptions::require_post_quantum_ratchet`] is
    /// set and the session would use the classic Double Ratchet. Always a
    /// hard refusal: never let the user accept it or re-pin from it, unlike
    /// [`Error::IdentityChanged`].
    Downgrade,
    /// A contact's identity key is not the one pinned, and is not a valid
    /// upgrade of it (SPEC §26.8). Ask the user before trusting it. Never
    /// handle [`Error::Downgrade`] this way.
    IdentityChanged,
    /// The session is not padded (SPEC §29): it cannot send cover
    /// messages, or `SessionOptions::require_padding` refused it.
    NotPadded,
    /// A sealed-sender envelope named a different sender than the identity
    /// of the session or prekey message it carried (SPEC §29). Nothing was
    /// decrypted.
    SenderMismatch,
    /// A sealed-sender recipient key is past its `not_after` time
    /// (SPEC §29.5). Fetch the recipient's current key.
    KeyExpired,
    /// Triple Ratchet: the message uses a post-quantum epoch this session
    /// has not reached. The session was restored from a save its peer has
    /// already moved past, and it will not read that peer's messages again
    /// (SPEC §30.3). Nothing was changed.
    ///
    /// Like [`Error::Decrypt`], this is reported before the message is
    /// authenticated, so anyone who can inject messages can cause it. Do
    /// not replace the session on one such error. Offer to only when the
    /// peer's messages keep failing with it and none of the peer's messages
    /// decrypts in between: a genuine message that still decrypts means
    /// the failures are forgeries.
    SessionBehind,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::InvalidKey => "invalid or weak public key",
            Error::InvalidLength => "invalid length",
            Error::InvalidSignature => "signature verification failed",
            Error::InvalidCiphertext => "invalid KEM ciphertext",
            Error::NonContributoryDh => "non-contributory Diffie-Hellman result",
            Error::Decrypt => "decryption failed",
            Error::Encrypt => "encryption failed",
            Error::KdfOutputLength => "invalid KDF output length",
            Error::UnknownPreKey => "unknown or already used prekey",
            Error::TooManySkippedMessages => "too many skipped messages",
            Error::DuplicateMessage => "duplicate or expired message",
            Error::NoSendingChain => "cannot send before receiving the first message",
            Error::CounterExhausted => "message counter exhausted",
            Error::Malformed => "malformed encoding",
            Error::UnsupportedVersion => "unsupported format version",
            Error::MessageTooLarge => "message too large",
            Error::WrongSession => "message belongs to a different session",
            Error::Downgrade => "classic identity from a contact pinned as hybrid",
            Error::IdentityChanged => "identity key differs from the pinned one",
            Error::NotPadded => "session is not padded",
            Error::SenderMismatch => "sealed sender does not match the session",
            Error::KeyExpired => "recipient key has expired",
            Error::SessionBehind => "session restored from a save its peer has moved past",
        };
        f.write_str(s)
    }
}

impl core::error::Error for Error {}

/// Shorthand for `Result<T, cryptarch::Error>`.
pub type Result<T> = core::result::Result<T, Error>;
