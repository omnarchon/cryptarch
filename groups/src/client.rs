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
    validity_secs: u64,
    device_id: [u8; 16],
    pub(crate) provider: OpenMlsRustCrypto,
    pub(crate) signer: SignatureKeyPair,
    pub(crate) credential: CredentialWithKey,
    not_after: u64,
    /// Earlier leaf signing keys, still needed to sign in groups whose leaf
    /// has not been moved to the current key yet (SPEC §28.3).
    retired: Vec<SignatureKeyPair>,
}

impl fmt::Debug for GroupClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupClient")
            .field("identity", self.identity.public())
            .field("suite", &self.suite)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl GroupClient {
    /// Set up a device for `identity`, generating a fresh leaf signature key
    /// bound to it for [`credential::DEFAULT_VALIDITY_SECS`] (30 days).
    ///
    /// # Errors
    ///
    /// [`GroupError::ClassicIdentity`] for a classic (v1) identity.
    pub fn new(identity: IdentityKeyPair, suite: GroupSuite) -> Result<Self> {
        Self::with_validity(identity, suite, credential::DEFAULT_VALIDITY_SECS)
    }

    /// Like [`GroupClient::new`], with credentials valid for `validity_secs`.
    ///
    /// # Errors
    ///
    /// [`GroupError::ClassicIdentity`] for a classic (v1) identity.
    pub fn with_validity(identity: IdentityKeyPair, suite: GroupSuite, validity_secs: u64) -> Result<Self> {
        if !identity.is_hybrid() {
            return Err(GroupError::ClassicIdentity);
        }
        let provider = OpenMlsRustCrypto::default();
        let device_id: [u8; 16] = provider.rand().random_array().map_err(mls)?;
        let (signer, credential, not_after) = Self::make_signer(&identity, suite, validity_secs, &provider)?;
        Ok(Self {
            identity,
            suite,
            validity_secs,
            device_id,
            provider,
            signer,
            credential,
            not_after,
            retired: Vec::new(),
        })
    }

    fn make_signer(
        identity: &IdentityKeyPair,
        suite: GroupSuite,
        validity_secs: u64,
        provider: &OpenMlsRustCrypto,
    ) -> Result<(SignatureKeyPair, CredentialWithKey, u64)> {
        let scheme = suite.ciphersuite().signature_algorithm();
        let signer = SignatureKeyPair::new(scheme).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        let not_after = credential::now().saturating_add(validity_secs);
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let cred = credential::issue(identity, scheme, signer.public(), not_after, &mut rng)?;
        let credential = CredentialWithKey { credential: cred, signature_key: signer.public().into() };
        Ok((signer, credential, not_after))
    }

    /// Replace this device's leaf signing key and credential with fresh
    /// ones (call it before the credential expires, or after a suspected
    /// compromise of the device's signing key). New key packages use the
    /// new key at once; each group moves its leaf to it on the next
    /// [`Group::update`](crate::Group::update) from this device. The old
    /// key is kept only to sign that move.
    ///
    /// # Errors
    ///
    /// [`GroupError::Mls`] if OpenMLS fails.
    pub fn rotate_signer(&mut self) -> Result<()> {
        let (signer, credential, not_after) =
            Self::make_signer(&self.identity, self.suite, self.validity_secs, &self.provider)?;
        let old = core::mem::replace(&mut self.signer, signer);
        self.retired.push(old);
        self.credential = credential;
        self.not_after = not_after;
        Ok(())
    }

    /// The signer whose public key is `leaf_key`: the current one or a
    /// retired one.
    pub(crate) fn signer_for(&self, leaf_key: &[u8]) -> Option<&SignatureKeyPair> {
        core::iter::once(&self.signer).chain(self.retired.iter()).find(|s| s.public() == leaf_key)
    }

    /// The user's identity, as peers see it (and as safety numbers use it).
    pub fn identity(&self) -> &IdentityKey {
        self.identity.public()
    }

    /// The cipher suite of this device's groups.
    pub fn suite(&self) -> GroupSuite {
        self.suite
    }

    /// Until when (Unix seconds) the current credential is valid for new
    /// key packages and leaves.
    pub fn credential_not_after(&self) -> u64 {
        self.not_after
    }

    /// A random id for this device, stable across key rotations. Names the
    /// device to the delivery service; it is not secret and carries no
    /// authority (the server must authenticate the device by its own login,
    /// see [`crate::DeliveryService`]).
    pub fn device_id(&self) -> &[u8] {
        &self.device_id
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
        // Every key package advertises the rules extension (SPEC §28.8), so
        // this device can be added to a group that uses one.
        Capabilities::new(
            None,
            Some(&[self.suite.ciphersuite()]),
            Some(&[ExtensionType::Unknown(crate::policy::RULES_EXTENSION_TYPE)]),
            None,
            Some(&[credential::credential_type()]),
        )
    }

    /// Make a fresh one-time key package, to publish on the delivery
    /// service so others can add this device to groups. Its private keys
    /// stay in this client's key store until a Welcome uses them.
    ///
    /// Returns the TLS-encoded `MLSMessage` carrying the key package.
    ///
    /// # Errors
    ///
    /// [`GroupError::CredentialExpired`] if the credential has expired
    /// (call [`GroupClient::rotate_signer`]), or [`GroupError::Mls`].
    pub fn key_package(&self) -> Result<Vec<u8>> {
        if credential::now() > self.not_after {
            return Err(GroupError::CredentialExpired);
        }
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(self.capabilities())
            .build(self.suite.ciphersuite(), &self.provider, &self.signer, self.credential.clone())
            .map_err(mls)?;
        let msg = MlsMessageOut::from(bundle.key_package().clone());
        msg.tls_serialize_detached().map_err(mls)
    }
}
