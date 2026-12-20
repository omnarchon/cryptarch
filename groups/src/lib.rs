//! # pqratchet-groups
//!
//! **Experimental and unaudited. Do not use to protect real people yet.**
//!
//! Post-quantum group chats for [`pqratchet`], built on MLS (RFC 9420)
//! through [OpenMLS](https://github.com/openmls/openmls) instead of a
//! home-grown group protocol (SPEC §28):
//!
//! * **Confidentiality**: the default suite uses the hybrid X-Wing KEM
//!   (X25519 + ML-KEM-768), so a recorded group conversation stays secret
//!   unless *both* are broken ([`GroupSuite`]).
//! * **Authentication inside the group**: every commit, proposal and
//!   message is signed with the member's ML-DSA leaf key.
//! * **Who is who**: each leaf key is bound to the member's hybrid
//!   Ed25519 + ML-DSA-65 pqratchet identity by a [`credential`], checked on
//!   every key package, commit, proposal and Welcome. The same identity
//!   and safety number cover one-to-one and group chats.
//!
//! The suites' code points come from draft-ietf-mls-pq-ciphersuites and are
//! still provisional.
//!
//! ```
//! use pqratchet::IdentityKeyPair;
//! use pqratchet_groups::{DeliveryService, DeviceLogin, Group, GroupClient, GroupEvent, GroupSuite, MemoryDeliveryService};
//!
//! # fn main() -> Result<(), pqratchet_groups::GroupError> {
//! let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//! let mut ds = MemoryDeliveryService::new();
//! let alice = GroupClient::new(IdentityKeyPair::generate(&mut rng), GroupSuite::default())?;
//! let bob = GroupClient::new(IdentityKeyPair::generate(&mut rng), GroupSuite::default())?;
//!
//! // Each device signs up with the server as soon as it is created, before
//! // anyone can learn its (non-secret) device id. The server then takes the
//! // sender of everything a device submits from its login, never from the
//! // request.
//! let alice_login = DeviceLogin::new(alice.device_id(), alice.identity())?;
//! ds.register_device(&alice_login)?;
//! let bob_login = DeviceLogin::new(bob.device_id(), bob.identity())?;
//! ds.register_device(&bob_login)?;
//!
//! // Bob publishes a key package; only his own login may do so.
//! ds.connect(&bob_login)?.publish_key_package(bob.identity(), bob.key_package()?)?;
//!
//! // Alice starts a group and adds Bob. The key package comes from the
//! // server, which is the adversary: `add_expecting` refuses it unless it
//! // really belongs to Bob (plain `add` would add whoever it names).
//! let mut a = Group::create(&alice)?;
//! let kp = ds.connect(&alice_login)?.fetch_key_package(bob.identity())?;
//! let commit = a.add_expecting(&alice, &[kp], &[bob.identity().clone()])?;
//! a.publish_commit(&alice, &mut ds.connect(&alice_login)?, &commit)?;
//!
//! // Bob joins from the Welcome (a connection serves only its own
//! // identity's Welcomes).
//! let welcome = ds.connect(&bob_login)?.fetch_welcome()?.expect("welcome");
//! let mut b = Group::join(&bob, &welcome)?;
//! // The server lets Bob's (already registered) device post to the group.
//! ds.add_member(b.group_id(), bob.device_id())?;
//!
//! let ct = a.encrypt(&alice, b"hello, quantum-safe group")?;
//! match b.process(&bob, &ct)? {
//!     GroupEvent::Message { sender, plaintext, .. } => {
//!         assert_eq!(&sender, alice.identity());
//!         assert_eq!(plaintext, b"hello, quantum-safe group");
//!     }
//!     _ => unreachable!(),
//! }
//! # Ok(()) }
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod client;
pub mod credential;
pub mod delivery;
pub mod error;
pub mod group;
pub mod policy;
pub mod suite;

pub use client::GroupClient;
pub use delivery::{CommitDecision, DeliveryService, DeviceLogin, MemoryConnection, MemoryDeliveryService};
pub use error::{GroupError, Result};
pub use group::{CommitOutput, CommitSummary, Group, GroupEvent, ProposalKind};
pub use policy::{GroupConfig, GroupLimits, GroupPolicy, RULES_EXTENSION_TYPE};
pub use suite::GroupSuite;
