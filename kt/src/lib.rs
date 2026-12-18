//! Key transparency for pqratchet (roadmap Phase 4, SPEC §27).
//!
//! **Experimental and unaudited. The wire format is a prototype** and will
//! change before any log server is built against it: owner monitoring
//! currently costs one lookup per log entry, and SPEC §27.10 lists the
//! choice still to be made (KEYTRANS distinguished entries, or
//! checkpoints).
//!
//! A key-transparency log publishes every user's identity key in an
//! append-only structure, so that a server cannot quietly hand Bob a fake
//! key for Alice:
//!
//! * Bob's app checks that the key it was given is the one the log shows
//!   ([`Verifier::search`]).
//! * Alice's app checks every log entry for her own label and raises an
//!   alarm if a key she never published appears ([`Monitor`]). The app
//!   must also warn if monitoring falls behind
//!   ([`Monitor::checked_through_ms`]), since a log can stop answering.
//! * Clients and auditors check that everyone sees the same log
//!   ([`Verifier::check_gossip`], [`Auditor`]), so the server cannot
//!   show Bob one log and Alice another.
//!
//! The structure follows the IETF KEYTRANS working group's design: a log
//! tree whose entries are prefix-tree roots, signed tree heads, and
//! commitments to values. It is a deliberately smaller subset; SPEC §27
//! lists every difference. The log's signatures are hybrid Ed25519 +
//! ML-DSA-65, by a dedicated [`LogSigningKey`] that is never a user
//! identity; every tree head names its key, and a log rotates keys with a
//! [`KeyTransition`] signed by both the old and the new key.
//!
//! This crate is the client side plus a reference log
//! ([`reference::ReferenceLog`], feature `reference-log`) for tests.
//! Running a production log is the app's job.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod auditor;
mod codec;
mod error;
mod hash;
mod log_key;
mod log_tree;
mod prefix_tree;
pub mod status;
mod types;
mod verifier;

#[cfg(feature = "reference-log")]
pub mod reference;

pub use auditor::{Auditor, AuditorKeyId, AuditorPublicKey, AuditorSigningKey, AuditorTreeHead};
pub use error::{Error, ErrorKind, Result};
pub use hash::Hash;
pub use log_key::{
    GossipHead, KeyTransition, LogKeyId, LogKeys, LogPublicKey, LogSigningKey, MAX_GOSSIP_TRANSITIONS, MAX_LOG_KEYS,
    MAX_REPLACED_KEYS,
};
pub use prefix_tree::PrefixProof;
pub use status::{ContactVerification, LogCheck};
pub use types::{
    AuditResponse, CIPHERSUITE, HeadUpdate, LogEntry, Lookup, MAX_ENTRIES, MAX_LABEL_LEN, MonitorResponse,
    MonitoredEntry, SearchResponse, TreeHead, WIRE_VERSION,
};
pub use verifier::{
    DEFAULT_MAX_AGE_MS, DEFAULT_MAX_AHEAD_MS, DEFAULT_MAX_AUDITOR_LAG_MS, Incident, LogConfig, Monitor,
    MonitorProgress, SearchResult, Verifier, compare_heads,
};
