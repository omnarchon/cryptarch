//! A member's device: identity, MLS leaf signing key and key store.

use core::fmt;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use pqratchet::{IdentityKey, IdentityKeyPair};

use crate::credential;
use crate::error::{GroupError, Result, mls};
use crate::suite::GroupSuite;

/// One device taking part in group chats.
///
/// Holds the user's hybrid pqratchet identity, an MLS leaf signature key
/// for the chosen [`GroupSuite`] (ML-DSA-44 or ML-DSA-65), the credential
/// binding the two (SPEC §28.3), and an OpenMLS key store for its key
/// packages and group secrets.
///
/// The key store is in memory; persisting group state across restarts is
/// not implemented yet (SPEC §28.8).
pub struct GroupClient {
    identity: IdentityKeyPair,
    suite: GroupSuite,
    pub(crate) provider: OpenMlsRustCrypto,
    pub(crate) signer: SignatureKeyPair,
    pub(crate) credential: CredentialWithKey,
}

impl fmt::Debug for GroupClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupClient")
            .field("identity", self.identity.public())
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl GroupClient {
    /// Set up a device for `identity`, generating a fresh leaf signature key.
    ///
    /// # Errors
    ///
    /// [`GroupError::ClassicIdentity`] for a classic (v1) identity.
    pub fn new(identity: IdentityKeyPair, suite: GroupSuite) -> Result<Self> {
        if !identity.is_hybrid() {
            return Err(GroupError::ClassicIdentity);
        }
        let provider = OpenMlsRustCrypto::default();
        let scheme = suite.ciphersuite().signature_algorithm();
        let signer = SignatureKeyPair::new(scheme).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let cred = credential::issue(&identity, scheme, signer.public(), &mut rng)?;
        let credential = CredentialWithKey { credential: cred, signature_key: signer.public().into() };
        Ok(Self { identity, suite, provider, signer, credential })
    }

    /// The user's identity, as peers see it (and as safety numbers use it).
    pub fn identity(&self) -> &IdentityKey {
        self.identity.public()
    }

    /// The cipher suite of this device's groups.
    pub fn suite(&self) -> GroupSuite {
        self.suite
    }

    /// The leaf signature public key, which identifies this device in a
    /// group (two devices of one user have the same identity but different
    /// leaf keys).
    pub fn device_id(&self) -> &[u8] {
        self.signer.public()
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
        Capabilities::new(None, Some(&[self.suite.ciphersuite()]), None, None, Some(&[credential::credential_type()]))
    }

    /// Make a fresh one-time key package, to publish on the delivery
    /// service so others can add this device to groups. Its private keys
    /// stay in this client's key store until a Welcome uses them.
    ///
    /// Returns the TLS-encoded `MLSMessage` carrying the key package.
    ///
    /// # Errors
    ///
    /// [`GroupError::Mls`] if OpenMLS fails.
    pub fn key_package(&self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(self.capabilities())
            .build(self.suite.ciphersuite(), &self.provider, &self.signer, self.credential.clone())
            .map_err(mls)?;
        let msg = MlsMessageOut::from(bundle.key_package().clone());
        msg.tls_serialize_detached().map_err(mls)
    }
}
