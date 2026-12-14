//! Showing the result next to the safety number (SPEC §27.8).
//!
//! A contact's key can be confirmed in two independent ways, and the app
//! should show them separately rather than merge them into one tick:
//!
//! * **Verified in person**: the two people compared their 60-digit
//!   [`pqratchet::SafetyNumber`]. This needs no trust in anyone.
//! * **Verified by log**: the key matches what the transparency log shows
//!   everyone for that contact. This holds only if the contact monitors
//!   their own label and clients' views of the log are cross-checked, but
//!   it happens automatically, for every contact.

use pqratchet::IdentityKey;

use crate::error::Error;
use crate::verifier::SearchResult;

/// What the transparency log says about the key a contact presented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogCheck {
    /// The presented key is the one the log shows everyone.
    Matches {
        /// The key's version in the log.
        version: u32,
    },
    /// The log shows a **different** key for this contact. Treat this like
    /// a changed safety number: warn the user and do not mark the contact
    /// as verified.
    Different,
    /// The contact has no key in the log (they may not use it).
    NotListed,
    /// The log's answer failed verification in a way that shows the log
    /// misbehaved ([`Error::is_warning`]). Warn, and keep the answer for a
    /// report.
    Failed(Error),
    /// The check could not be completed for a reason that is probably not
    /// an attack: a lagging replica, a clock problem, or an app bug. Retry;
    /// warn only if it persists.
    Unavailable(Error),
    /// No check was made (offline, or the app does not use a log).
    NotChecked,
}

impl LogCheck {
    /// Compare the key a contact presented (in a prekey bundle or a
    /// session) with the outcome of [`crate::Verifier::search`].
    pub fn of(presented: &IdentityKey, outcome: Result<Option<SearchResult>, Error>) -> Self {
        match outcome {
            Err(e) if e.is_warning() => LogCheck::Failed(e),
            Err(e) => LogCheck::Unavailable(e),
            Ok(None) => LogCheck::NotListed,
            Ok(Some(r)) if r.identity == *presented => LogCheck::Matches { version: r.version },
            Ok(Some(_)) => LogCheck::Different,
        }
    }

    /// Whether the log confirms the key.
    pub fn is_verified(&self) -> bool {
        matches!(self, LogCheck::Matches { .. })
    }

    /// Whether the app should warn the user.
    pub fn is_warning(&self) -> bool {
        matches!(self, LogCheck::Different | LogCheck::Failed(_))
    }
}

/// Both ways a contact's key can be confirmed, shown side by side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactVerification {
    /// The user compared safety numbers with this contact, and the key has
    /// not changed since. The app tracks this.
    pub in_person: bool,
    /// The transparency log's view.
    pub log: LogCheck,
}

impl ContactVerification {
    /// A short, user-facing summary. Apps will want their own wording; this
    /// is the minimum the two states should convey.
    pub fn summary(&self) -> &'static str {
        match (self.in_person, &self.log) {
            (_, LogCheck::Different) => "Warning: this key is not the one the key directory shows for this contact",
            (_, LogCheck::Failed(_)) => "Warning: the key directory gave an answer that does not check out",
            (true, LogCheck::Matches { .. }) => "Verified in person and by the key directory",
            (true, _) => "Verified in person",
            (false, LogCheck::Matches { .. }) => "Verified by the key directory (not yet in person)",
            (false, _) => "Not verified",
        }
    }
}
