//! # cryptarch
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! Signal-style end-to-end encryption for two people, with hybrid
//! post-quantum protection, assembled from vetted RustCrypto and dalek
//! crates. No new cryptography: this crate is careful glue, a written
//! specification (`docs/SPEC.md`) and tests.
//!
//! ## Start here: [`Session`]
//!
//! Most applications need only [`IdentityKeyPair`], the prekey types in
//! [`handshake`], [`Session`], [`StorageKey`] and the byte formats in
//! [`wire`]. Everything else is public so reviewers can check it piece by
//! piece.
//!
//! ```
//! use cryptarch::{IdentityKeyPair, Session, StorageKey, wire};
//! use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//!
//! // Each person creates a long-term identity once and stores it encrypted.
//! let alice_id = IdentityKeyPair::generate(&mut rng);
//! let bob_id = IdentityKeyPair::generate(&mut rng);
//!
//! // Bob uploads the public half of his prekeys and keeps the private half.
//! let (mut server, mut bob_prekeys) =
//!     PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
//! let bundle = wire::decode_bundle(&wire::encode_bundle(&server.next_bundle()))?;
//!
//! // Alice checks the bundle's signatures, runs PQXDH and sends her first message.
//! let (mut alice, first) = Session::initiate(&alice_id, &bundle, b"hi Bob", &mut rng)?;
//!
//! // Bob accepts it; used one-time prekeys are deleted only if it decrypts.
//! let (mut bob, text) = Session::accept(&bob_id, &mut bob_prekeys, &first, &mut rng)?;
//! assert_eq!(text, b"hi Bob");
//!
//! let reply = bob.encrypt(b"hi Alice")?;
//! assert_eq!(alice.decrypt(&reply, &mut rng)?, b"hi Alice");
//!
//! // People compare this to rule out a man-in-the-middle.
//! assert_eq!(alice.safety_number(), bob.safety_number());
//!
//! // Save after every change, overwriting the previous blob.
//! let key = StorageKey::generate(&mut rng);
//! let saved = alice.export_encrypted(&key, &mut rng)?;
//! let _alice = Session::import_encrypted(&key, &saved, &mut rng)?;
//! # Ok::<(), cryptarch::Error>(())
//! ```
//!
//! ## Layers
//!
//! | Module | What it does | Spec |
//! |--------|--------------|------|
//! | [`primitives`] | Thin wrappers: ML-KEM, X25519, Ed25519, ChaCha20-Poly1305 (+ optional AES-256-GCM), HKDF, HMAC, SHA-2 | SPEC §1 |
//! | [`keys`] | Long-term identity keys | SPEC §2 |
//! | [`handshake`] | PQXDH: prekey bundles, `initiate`, `accept` | SPEC §3–§8 |
//! | [`ratchet`] | The Double Ratchet with a capped skipped-key cache | SPEC §9–§12 |
//! | `pq_ratchet` | The Triple Ratchet (SPQR), feature `experimental-spqr` | SPEC §19–§23 |
//! | [`session`] | [`Session`]: ties the above together | SPEC §14 |
//! | [`wire`] | Versioned, strictly parsed byte formats | SPEC §13, §22 |
//! | [`storage`] | Encrypted export / import of saved state | SPEC §17 |
//! | [`safety`] | 60-digit safety numbers | SPEC §16 |
//! | [`padding`] | Padding to size buckets, cover messages | SPEC §29 |
//! | [`sealed`] | Sealed-sender envelopes: hide who sent a message from the server | SPEC §29 |
//!
//! ## Cargo features
//!
//! | Feature | Default | Effect |
//! |---------|---------|--------|
//! | `aes-gcm` | no | Adds `primitives::aead::Aes256Gcm`. The protocol always uses ChaCha20-Poly1305. |
//! | `experimental-spqr` | no | **Experimental.** Adds `pq_ratchet` and `Session::initiate_pq`: ML-KEM-768 exchanges during the chat, mixed into every message key. Wire and storage formats may change. |
//!
//! ## Guarantees and limits
//!
//! * `#![no_std]` + `alloc`; builds for `wasm32-unknown-unknown` and bare
//!   metal. `#![forbid(unsafe_code)]`. MSRV 1.88.
//! * Every secret type is wiped on drop, is not `Clone`, and has a redacted
//!   `Debug`. Secret comparisons use [`subtle`](https://docs.rs/subtle);
//!   timing checks of our own code live in `ct-checks/` (SPEC §24).
//! * Every function that takes untrusted bytes parses strictly and returns
//!   an [`Error`] without changing any state; errors never contain secret
//!   values.
//! * Not wire-compatible with Signal. What this protects against, and what
//!   it does not (rollback of saved state, a compromised device), is in
//!   `docs/THREAT_MODEL.md`; what metadata stays visible, and what the
//!   [`padding`] and [`sealed`] building blocks hide, is in
//!   `docs/METADATA.md`.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

mod codec;
mod error;
pub mod handshake;
pub mod keys;
pub mod padding;
#[cfg(feature = "experimental-spqr")]
#[cfg_attr(docsrs, doc(cfg(feature = "experimental-spqr")))]
pub mod pq_ratchet;
pub mod primitives;
pub mod ratchet;
pub mod safety;
pub mod sealed;
pub mod session;
pub mod storage;
#[cfg(kani)]
mod verification;
pub mod wire;

pub use error::{Error, Result};
pub use keys::{IdentityKey, IdentityKeyPair};
pub use padding::Padding;
pub use primitives::SharedSecret;
pub use safety::SafetyNumber;
pub use session::{Received, Session};
pub use storage::StorageKey;

/// Compiles and runs the README example as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// Timing-check hooks (built only with `--cfg cryptarch_ct`, as the
/// `ct-checks/` crate does): expose crate-private KDF glue so dudect can
/// time it. Never part of the public API.
#[cfg(cryptarch_ct)]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod ct_hooks {
    use crate::primitives::SharedSecret;

    /// `KDF_RK`; returns `rk' || ck`.
    pub fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> [u8; 64] {
        let mut out = [0u8; 64];
        if let Ok((a, b)) =
            crate::ratchet::kdf::kdf_rk(&SharedSecret::from_bytes(*rk), &SharedSecret::from_bytes(*dh_out))
        {
            out[..32].copy_from_slice(a.as_bytes());
            out[32..].copy_from_slice(b.as_bytes());
        }
        out
    }

    /// `KDF_CK`; returns `ck' || mk`.
    pub fn kdf_ck(ck: &[u8; 32]) -> [u8; 64] {
        let (a, b) = crate::ratchet::kdf::kdf_ck(&SharedSecret::from_bytes(*ck));
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(a.as_bytes());
        out[32..].copy_from_slice(b.as_bytes());
        out
    }

    /// `KDF_HYBRID`; returns the AEAD key.
    #[cfg(feature = "experimental-spqr")]
    pub fn hybrid(ec_mk: &[u8; 32], pq_mk: &[u8; 32]) -> [u8; 32] {
        match crate::pq_ratchet::kdf::hybrid(&SharedSecret::from_bytes(*ec_mk), &SharedSecret::from_bytes(*pq_mk)) {
            Ok(k) => *k.key,
            Err(_) => [0; 32],
        }
    }
}
