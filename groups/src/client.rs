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

/// Default for [`GroupClient::min_key_package_remaining_secs`]: 7 days, the
/// grace receivers give an expired credential ([`credential::RECEIVER_EXPIRY_GRACE`]).
pub const DEFAULT_MIN_KEY_PACKAGE_REMAINING_SECS: u64 = credential::RECEIVER_EXPIRY_GRACE;

/// One device taking part in group chats.
///
/// Holds the user's hybrid pqratchet identity, an MLS leaf signature key
/// for the chosen [`GroupSuite`] (ML-DSA-44 or ML-DSA-65), the credential
/// binding the two (SPEC §28.3), and an OpenMLS key store for its key
/// packages and group secrets.
///
/// The key store is in memory; persisting group state across restarts is
/// not implemented yet (SPEC §28.8).
///
/// # What this client does not wipe or protect
///
/// * **The key store never wipes secrets.** OpenMLS's in-memory store keeps
///   leaf signing keys, key-package private keys and epoch secrets as plain
///   serialised bytes in a hash map. Overwriting or deleting an entry, and
///   [`Group::forget`](crate::Group::forget), drop the old bytes without
///   wiping them, so a later reader of this process's memory (a crash dump,
///   swap, a memory-disclosure bug elsewhere in the app) can recover old
///   epoch secrets. The 1:1 protocol's types wipe themselves on drop; groups
///   do not yet. Treat a device that is lost or compromised as having
///   exposed every group it was in.
/// * **Randomness is a userspace generator seeded once.** OpenMLS's RustCrypto
///   provider draws group keys, HPKE ephemerals and ids from a ChaCha20
///   generator seeded from the operating system when the client is created
///   and never reseeded. A `fork()` (or a restored virtual-machine
///   snapshot) after creation gives the parent and child the same
///   stream. Create each `GroupClient` in the process that will use it, after
///   any fork. (The 1:1 protocol asks the operating system on every call and
///   is not affected.)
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
    /// How much MLS lifetime a key package must have left to be added
    /// ([`Self::min_key_package_remaining_secs`]).
    min_key_package_remaining: u64,
}

/// Overwrite every stored value with zeros, in place. The in-memory store
/// keeps each group secret (epoch secrets, HPKE and signature private keys)
/// as plain bytes in a map and frees them unwiped when OpenMLS deletes or
/// replaces them; this reaches whatever is still held. Keys (labels and
/// public identifiers) are left alone.
fn zero_values(values: &mut std::collections::HashMap<Vec<u8>, Vec<u8>>) {
    use zeroize::Zeroize as _;
    for v in values.values_mut() {
        // The slice, not the `Vec`: `Vec::zeroize` also clears it. Capacity beyond the length held nothing.
        v.as_mut_slice().zeroize();
    }
}

impl Drop for GroupClient {
    /// Wipes whatever the key store still holds: every group secret and
    /// private key of every group this client was in. What OpenMLS already
    /// deleted or replaced earlier (past epochs' secrets) was freed by the
    /// store without wiping; see SPEC §28.8.
    fn drop(&mut self) {
        // A poisoned lock still guards the data: wipe it anyway.
        let mut values = match self.provider.storage().values.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        zero_values(&mut values);
        values.clear();
    }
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
            min_key_package_remaining: DEFAULT_MIN_KEY_PACKAGE_REMAINING_SECS,
        })
    }

    /// The least MLS lifetime, in seconds, a key package must have left for
    /// [`Group::add`](crate::Group::add) to accept it. Default
    /// [`DEFAULT_MIN_KEY_PACKAGE_REMAINING_SECS`] (7 days, the same grace
    /// receivers give a credential, SPEC §28.3).
    ///
    /// OpenMLS checks a key package's lifetime against each receiver's exact
    /// clock when it processes the Add, and offers no tolerance. A key
    /// package that is about to expire would split off every member who
    /// processes the commit late, so the member making the commit refuses
    /// one without enough margin ([`GroupError::KeyPackageLifetime`]). A
    /// plain-OpenMLS member can still add one; its commit is then refused by
    /// the receivers who see it late, with the same error.
    pub fn min_key_package_remaining_secs(&self) -> u64 {
        self.min_key_package_remaining
    }

    /// Change [`Self::min_key_package_remaining_secs`]. `0` only requires
    /// that the key package has not run out. Lowering it trades the risk of
    /// splitting off members who are offline longer than the margin for being
    /// able to add key packages with short lifetimes.
    pub fn set_min_key_package_remaining_secs(&mut self, secs: u64) {
        self.min_key_package_remaining = secs;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_values_wipes_in_place() {
        let mut m = std::collections::HashMap::new();
        m.insert(b"epoch secret".to_vec(), vec![0xAB; 48]);
        m.insert(b"private key".to_vec(), vec![0xCD; 32]);
        zero_values(&mut m);
        assert!(m.values().all(|v| v.iter().all(|&b| b == 0)));
        assert_eq!(m.values().map(Vec::len).sum::<usize>(), 80, "lengths are kept: wiped, not removed");
    }

    #[test]
    fn a_live_client_holds_secrets_and_drop_runs() {
        let mut r = rand_core::UnwrapErr(getrandom::SysRng);
        let id = pqratchet::IdentityKeyPair::generate(&mut r);
        let client = GroupClient::new(id, GroupSuite::default()).expect("client");
        assert!(!client.provider.storage().values.read().expect("lock").is_empty(), "the signer is stored");
        drop(client); // must not panic
    }
}
