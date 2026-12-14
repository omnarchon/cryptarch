//! The pqratchet group credential (SPEC §28.3).
//!
//! MLS authenticates each member with a *leaf signature key*: every commit,
//! proposal and application message is signed with it. The credential says
//! whose key that is. Ours carries the member's hybrid pqratchet identity
//! and a hybrid (Ed25519 + ML-DSA-65) signature by that identity over the
//! leaf signature key, so:
//!
//! * one identity, one safety number and one key-transparency entry cover
//!   both one-to-one chats and groups;
//! * to put a key into a group under someone's name, an attacker must
//!   forge that person's identity signature, which needs breaking both
//!   Ed25519 and ML-DSA-65.
//!
//! ```text
//! MLS Credential  { credential_type = 0xF0A5 (private use),
//!                   serialized_content = GroupCredential }
//! GroupCredential = version (0x01) || Enc(IK) (1985) || sig (3373)
//! sig             = IK.sign(Purpose::GroupCredential,
//!                           scheme (u16, big-endian) || leaf_signature_key)
//! ```

use openmls::prelude::{Credential, CredentialType, SignatureScheme};
use pqratchet::IdentityKey;
use pqratchet::IdentityKeyPair;
use pqratchet::keys::{HYBRID_ENCODED_LEN, Purpose};
use rand_core::CryptoRng;

use crate::error::{GroupError, Result};

/// The MLS credential type of a pqratchet group credential. RFC 9420 §17.1
/// reserves 0xF000..=0xFFFF for private use.
pub const CREDENTIAL_TYPE: u16 = 0xF0A5;

/// Version byte of the encoding.
pub const CREDENTIAL_VERSION: u8 = 0x01;

/// Length of a hybrid composite signature (ML-DSA-65 + Ed25519).
const SIGNATURE_LEN: usize = 3373;

/// Encoded length of a group credential: 5359 bytes.
pub const CREDENTIAL_LEN: usize = 1 + HYBRID_ENCODED_LEN + SIGNATURE_LEN;

/// The MLS credential type value.
pub fn credential_type() -> CredentialType {
    CredentialType::Other(CREDENTIAL_TYPE)
}

fn binding_body(scheme: SignatureScheme, leaf_signature_key: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + leaf_signature_key.len());
    body.extend_from_slice(&(scheme as u16).to_be_bytes());
    body.extend_from_slice(leaf_signature_key);
    body
}

/// Make the credential that binds `leaf_signature_key` to `identity`.
///
/// # Errors
///
/// [`GroupError::ClassicIdentity`] for a classic (v1) identity.
pub fn issue<R: CryptoRng + ?Sized>(
    identity: &IdentityKeyPair,
    scheme: SignatureScheme,
    leaf_signature_key: &[u8],
    rng: &mut R,
) -> Result<Credential> {
    if !identity.is_hybrid() {
        return Err(GroupError::ClassicIdentity);
    }
    let sig = identity
        .sign_group_credential(&binding_body(scheme, leaf_signature_key), rng)
        .map_err(|_| GroupError::ClassicIdentity)?;
    let mut out = Vec::with_capacity(CREDENTIAL_LEN);
    out.push(CREDENTIAL_VERSION);
    identity.public().write_to(&mut out);
    sig.write_to(&mut out);
    debug_assert_eq!(out.len(), CREDENTIAL_LEN);
    Ok(Credential::new(credential_type(), out))
}

/// Check that `credential` is a pqratchet group credential binding
/// `leaf_signature_key` (for `scheme`) to a hybrid identity, and return that
/// identity.
///
/// This is the only check that ties an MLS leaf to a person, so it runs on
/// every leaf a member learns about: when adding a key package, on every
/// commit and proposal, and on every member of a group it joins.
///
/// # Errors
///
/// [`GroupError::InvalidCredential`] if anything is wrong.
pub fn verify(credential: &Credential, scheme: SignatureScheme, leaf_signature_key: &[u8]) -> Result<IdentityKey> {
    if credential.credential_type() != credential_type() {
        return Err(GroupError::InvalidCredential);
    }
    let bytes = credential.serialized_content();
    if bytes.len() != CREDENTIAL_LEN || bytes[0] != CREDENTIAL_VERSION {
        return Err(GroupError::InvalidCredential);
    }
    let (ik_bytes, sig_bytes) = bytes[1..].split_at(HYBRID_ENCODED_LEN);
    let identity = IdentityKey::from_bytes(ik_bytes).map_err(|_| GroupError::InvalidCredential)?;
    if !identity.is_hybrid() {
        return Err(GroupError::InvalidCredential);
    }
    let sig = identity.signature_from_slice(sig_bytes).map_err(|_| GroupError::InvalidCredential)?;
    identity
        .verify(Purpose::GroupCredential, &binding_body(scheme, leaf_signature_key), &sig)
        .map_err(|_| GroupError::InvalidCredential)?;
    Ok(identity)
}
