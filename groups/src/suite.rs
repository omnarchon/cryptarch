//! The MLS cipher suites this crate offers (SPEC §28.2).

use openmls::prelude::Ciphersuite;

/// An MLS cipher suite from draft-ietf-mls-pq-ciphersuites.
///
/// Both suites are post-quantum for confidentiality *and* for the
/// per-message signatures inside the group. Membership is additionally
/// bound to each member's hybrid Ed25519 + ML-DSA-65 cryptarch identity
/// through the credential (SPEC §28.3).
///
/// The draft's code points are still provisional, so groups made with one
/// release may not be readable by a later one until the RFC is out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum GroupSuite {
    /// `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`
    /// (provisional 0x0052). Hybrid X-Wing KEM (X25519 + ML-KEM-768), so
    /// a group's secrets hold if *either* X25519 or ML-KEM holds; the
    /// same AEAD (ChaCha20-Poly1305) as cryptarch's one-to-one sessions;
    /// ML-DSA-44 leaf signatures. The default.
    #[default]
    XWingMlDsa44,
    /// `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (provisional 0x0051).
    /// ML-KEM-768 alone (no X25519) with ML-DSA-65 leaf signatures, the
    /// same ML-DSA level as the identities. Larger and not hybrid at the
    /// KEM; offered for deployments that must use FIPS-only primitives.
    MlKem768MlDsa65,
}

impl GroupSuite {
    /// The OpenMLS cipher suite.
    pub fn ciphersuite(self) -> Ciphersuite {
        match self {
            GroupSuite::XWingMlDsa44 => Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
            GroupSuite::MlKem768MlDsa65 => Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        }
    }

    /// The suite for an OpenMLS cipher suite, if this crate offers it.
    pub fn from_ciphersuite(cs: Ciphersuite) -> Option<Self> {
        [GroupSuite::XWingMlDsa44, GroupSuite::MlKem768MlDsa65].into_iter().find(|s| s.ciphersuite() == cs)
    }
}
