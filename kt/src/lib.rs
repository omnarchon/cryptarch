//! Key transparency for cryptarch (roadmap Phase 4, SPEC §27).
//!
//! **Experimental and unaudited. The wire format is a prototype** (version
//! 3) and may still change before a log server is built against it (SPEC
//! §27.10).
//!
//! A key-transparency log publishes every user's identity key in an
//! append-only structure, so that a server cannot quietly hand Bob a fake
//! key for Alice:
//!
//! * Bob's app checks that the key it was given is the one the log shows
//!   ([`Verifier::search`]).
//! * Alice's app checks each new version of her own label as the log
//!   reports it, and every *distinguished* log entry (about one per
//!   reasonable monitoring window), and raises an alarm if a key she never
//!   published appears ([`Monitor`]). The app must also warn if monitoring
//!   falls behind ([`Monitor::checked_through_ms`]), since a log can stop
//!   answering.
//! * Bob keeps checking a key he found in a recent entry until a
//!   distinguished entry covers it ([`ContactMonitor`]), so the log cannot
//!   show it to him and remove it before Alice looks.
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

mod algo;
mod auditor;
mod codec;
mod contact;
mod error;
mod hash;
mod ibst;
mod ladder;
mod log_key;
mod log_tree;
mod monitor;
mod prefix_tree;
mod proof;
pub mod status;
mod types;
mod verifier;

#[cfg(feature = "reference-log")]
pub mod reference;

pub use auditor::{Auditor, AuditorKeyId, AuditorPublicKey, AuditorSigningKey, AuditorTreeHead};
pub use contact::ContactMonitor;
pub use error::{Error, ErrorKind, Result};
pub use hash::Hash;
pub use ladder::LadderStep;
pub use log_key::{
    GossipHead, KeyTransition, LogKeyId, LogKeys, LogPublicKey, LogSigningKey, MAX_GOSSIP_TRANSITIONS, MAX_LOG_KEYS,
    MAX_REPLACED_KEYS,
};
pub use monitor::{Incident, Monitor, MonitorProgress};
pub use prefix_tree::PrefixProof;
pub use proof::{CombinedProof, Ladder, MAX_PROOF_ITEMS, ProvenEntry};
pub use status::{ContactVerification, LogCheck};
pub use types::{
    AuditResponse, CIPHERSUITE, ContactRequest, ContactResponse, HeadUpdate, LabelValue, LogEntry, MAX_AUDIT_LEN,
    MAX_ENTRIES, MAX_HEAD_LEN, MAX_LABEL_LEN, MAX_LIST, MAX_MESSAGE_LEN, MAX_REQUEST_LEN, MonitorRequest,
    MonitorResponse, SearchResponse, TreeHead, VersionUpdate, WIRE_VERSION,
};
pub use verifier::{
    AuditorCoverage, ContactEntry, DEFAULT_MAX_AGE_MS, DEFAULT_MAX_AHEAD_MS, DEFAULT_MAX_AUDITOR_LAG_MS,
    DEFAULT_MAX_HEAD_LAG_MS, DEFAULT_RMW_MS, LogConfig, SearchResult, Verifier, compare_heads,
};
