//! # pqratchet-embed
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! A small facade over [`pqratchet`] that every language binding wraps:
//! Swift and Kotlin (through UniFFI, `bindings/uniffi`), C
//! (`bindings/c`) and JavaScript (through wasm-bindgen, `bindings/wasm`).
//! Keeping one facade means the bindings stay thin and change together
//! when the core API changes.
//!
//! The facade is deliberately byte-oriented:
//!
//! * Everything that leaves a device is `Vec<u8>` in the core's versioned
//!   wire format (bundles, messages, public keys).
//! * Everything that is saved is an encrypted blob under a 32-byte storage
//!   key ([`generate_storage_key`]). The app stores blobs; it never sees a
//!   private key.
//! * Objects ([`Identity`], [`PreKeyStore`], [`Session`]) are `Send + Sync`
//!   (each holds a mutex) so foreign runtimes may share them across threads.
//! * Randomness comes from the operating system (`getrandom`), or from
//!   `crypto.getRandomValues` in browsers (feature `wasm`).
//! * Errors are one flat enum, [`PqError`], with stable numeric codes that
//!   are identical in every language.
//!
//! What a binding cannot do is wipe memory the foreign runtime owns:
//! plaintexts returned to Swift, Kotlin or JavaScript live in that
//! runtime's heap until its garbage collector reuses them. Secrets that
//! stay inside Rust (keys, chains) are wiped on drop as in the core.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::session::SessionOptions as CoreOptions;
use pqratchet::{IdentityKey, IdentityKeyPair, StorageKey, wire};
use zeroize::Zeroizing;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("pqratchet");

/// Version of this facade's API. Bumped on any breaking change, so a
/// foreign package can check it was built against the library it loads.
pub const API_VERSION: u32 = 1;

/// Length of a storage key in bytes.
pub const STORAGE_KEY_LEN: usize = 32;

/// Default number of one-time prekeys of each kind (X25519 and ML-KEM).
pub const DEFAULT_ONE_TIME_PREKEYS: u32 = 10;

/// The largest number of one-time prekeys one call may add. Each ML-KEM-1024
/// prekey is about 1.6 KB public and signing each costs a hybrid signature.
pub const MAX_ONE_TIME_PREKEYS_PER_CALL: u32 = 1000;

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

// ---------------------------------------------------------------- errors

/// Everything that can go wrong, with codes that are stable across every
/// language binding (C returns the code; Swift, Kotlin and JavaScript
/// throw an error that carries it). Codes are never reused.
///
/// No variant ever contains secret data, so they are safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
#[repr(u32)]
pub enum PqError {
    /// A public key could not be parsed, or is weak.
    InvalidKey = 1,
    /// A byte string had the wrong length.
    InvalidLength = 2,
    /// A signature did not verify.
    InvalidSignature = 3,
    /// A KEM ciphertext had the wrong length.
    InvalidCiphertext = 4,
    /// The peer sent a low-order X25519 key.
    NonContributoryDh = 5,
    /// Decryption failed: wrong key, or tampered data.
    Decrypt = 6,
    /// Encryption failed.
    Encrypt = 7,
    /// The prekey message names a prekey this device does not hold (or a
    /// one-time prekey that was already used).
    UnknownPreKey = 8,
    /// The message would need more skipped keys than allowed.
    TooManySkippedMessages = 9,
    /// The message was already decrypted, or arrived too late.
    DuplicateMessage = 10,
    /// The responder cannot send before it has received a message.
    NoSendingChain = 11,
    /// A sending chain is exhausted.
    CounterExhausted = 12,
    /// Bytes did not parse.
    Malformed = 13,
    /// The bytes use a format version this build does not understand.
    UnsupportedVersion = 14,
    /// A message or blob is larger than accepted.
    MessageTooLarge = 15,
    /// A prekey message belongs to a different session.
    WrongSession = 16,
    /// A contact pinned with a post-quantum identity presented a classic one.
    Downgrade = 17,
    /// A contact's identity is not the pinned one.
    IdentityChanged = 18,
    /// A storage key was not exactly 32 bytes.
    InvalidStorageKey = 19,
    /// An argument was out of range (for example, too many prekeys at once).
    InvalidArgument = 20,
    /// A bug or an unexpected state inside the library. Please report it.
    Internal = 99,
}

impl PqError {
    /// The stable numeric code.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// A short English description, safe to log.
    pub fn message(self) -> &'static str {
        match self {
            PqError::InvalidKey => "invalid or weak public key",
            PqError::InvalidLength => "invalid length",
            PqError::InvalidSignature => "signature verification failed",
            PqError::InvalidCiphertext => "invalid KEM ciphertext",
            PqError::NonContributoryDh => "non-contributory Diffie-Hellman result",
            PqError::Decrypt => "decryption failed",
            PqError::Encrypt => "encryption failed",
            PqError::UnknownPreKey => "unknown or already used prekey",
            PqError::TooManySkippedMessages => "too many skipped messages",
            PqError::DuplicateMessage => "duplicate or expired message",
            PqError::NoSendingChain => "cannot send before receiving the first message",
            PqError::CounterExhausted => "message counter exhausted",
            PqError::Malformed => "malformed encoding",
            PqError::UnsupportedVersion => "unsupported format version",
            PqError::MessageTooLarge => "message too large",
            PqError::WrongSession => "message belongs to a different session",
            PqError::Downgrade => "contact downgraded from a post-quantum identity",
            PqError::IdentityChanged => "contact identity changed",
            PqError::InvalidStorageKey => "storage key must be 32 bytes",
            PqError::InvalidArgument => "argument out of range",
            PqError::Internal => "internal error",
        }
    }
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for PqError {}

impl From<pqratchet::Error> for PqError {
    fn from(e: pqratchet::Error) -> Self {
        use pqratchet::Error as E;
        match e {
            E::InvalidKey => PqError::InvalidKey,
            E::InvalidLength => PqError::InvalidLength,
            E::InvalidSignature => PqError::InvalidSignature,
            E::InvalidCiphertext => PqError::InvalidCiphertext,
            E::NonContributoryDh => PqError::NonContributoryDh,
            E::Decrypt => PqError::Decrypt,
            E::Encrypt => PqError::Encrypt,
            E::UnknownPreKey => PqError::UnknownPreKey,
            E::TooManySkippedMessages => PqError::TooManySkippedMessages,
            E::DuplicateMessage => PqError::DuplicateMessage,
            E::NoSendingChain => PqError::NoSendingChain,
            E::CounterExhausted => PqError::CounterExhausted,
            E::Malformed => PqError::Malformed,
            E::UnsupportedVersion => PqError::UnsupportedVersion,
            E::MessageTooLarge => PqError::MessageTooLarge,
            E::WrongSession => PqError::WrongSession,
            E::Downgrade => PqError::Downgrade,
            E::IdentityChanged => PqError::IdentityChanged,
            // KdfOutputLength, and anything a newer core adds before this
            // facade learns about it.
            _ => PqError::Internal,
        }
    }
}

/// Result type of the facade.
pub type Result<T> = core::result::Result<T, PqError>;

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    // A poisoned lock means a panic happened mid-update; the state may be
    // half-changed, so refuse to use it rather than risk reusing keys.
    m.lock().map_err(|_| PqError::Internal)
}

fn storage_key(bytes: Vec<u8>) -> Result<StorageKey> {
    let bytes = Zeroizing::new(bytes);
    let arr: Zeroizing<[u8; STORAGE_KEY_LEN]> =
        Zeroizing::new(bytes.as_slice().try_into().map_err(|_| PqError::InvalidStorageKey)?);
    Ok(StorageKey::from_bytes(*arr))
}

// ------------------------------------------------------------ free functions

/// A fresh random 32-byte key for encrypting saved state. Keep it in the
/// platform's key store (Keychain, Android Keystore, a non-extractable
/// WebCrypto key), never next to the blobs it protects.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_storage_key() -> Vec<u8> {
    StorageKey::generate(&mut rng()).to_bytes().to_vec()
}

/// The facade's [`API_VERSION`].
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn api_version() -> u32 {
    API_VERSION
}

/// What kind of wire bytes these are, read from the two-byte prefix only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[repr(u32)]
pub enum MessageKind {
    /// Starts a session: pass it to [`accept_session`] if there is no
    /// session with this contact yet, otherwise to [`Session::decrypt`].
    PreKeyMessage = 1,
    /// A message inside an established session: [`Session::decrypt`].
    Message = 2,
    /// A prekey bundle.
    PreKeyBundle = 3,
    /// A published identity upgrade (classic to hybrid).
    IdentityUpgrade = 5,
    /// A kind this version of the facade does not know yet (newer core
    /// formats). Pass it to whichever API the newer docs name.
    Other = 255,
}

/// Classify wire bytes without parsing the rest.
///
/// # Errors
///
/// [`PqError::Malformed`] or [`PqError::UnsupportedVersion`].
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn message_kind(bytes: Vec<u8>) -> Result<MessageKind> {
    Ok(match wire::kind(&bytes)? {
        wire::Kind::PreKeyMessage => MessageKind::PreKeyMessage,
        wire::Kind::Message | wire::Kind::PqMessage => MessageKind::Message,
        wire::Kind::PreKeyBundle => MessageKind::PreKeyBundle,
        wire::Kind::IdentityUpgrade => MessageKind::IdentityUpgrade,
        // New wire kinds in the core must not break the bindings' build.
        #[allow(unreachable_patterns)]
        _ => MessageKind::Other,
    })
}

/// The 60-digit safety number for two public identity keys (as returned by
/// [`Identity::public_key`] or [`Session::remote_identity`]). Equal on both
/// sides; people compare it to rule out a man-in-the-middle.
///
/// # Errors
///
/// [`PqError::InvalidKey`] or [`PqError::Malformed`] if a key does not parse.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn safety_number(local_public_key: Vec<u8>, remote_public_key: Vec<u8>) -> Result<String> {
    let a = IdentityKey::from_bytes(&local_public_key)?;
    let b = IdentityKey::from_bytes(&remote_public_key)?;
    Ok(pqratchet::SafetyNumber::new(&a, &b).as_str().to_owned())
}

// ------------------------------------------------------------------ identity

/// A long-term identity: hybrid Ed25519 + ML-DSA-65 (SPEC §26) by default.
/// Create one per user (or device) once, and save it with
/// [`Identity::export_encrypted`].
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Identity {
    inner: IdentityKeyPair,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("hybrid", &self.inner.is_hybrid()).finish_non_exhaustive()
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Identity {
    /// A new hybrid (post-quantum) identity.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self { inner: IdentityKeyPair::generate(&mut rng()) })
    }

    /// Restore an identity saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Decrypt`] for a wrong key
    /// or a modified blob, [`PqError::Malformed`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn import_encrypted(storage_key: Vec<u8>, blob: Vec<u8>) -> Result<Arc<Self>> {
        let key = self::storage_key(storage_key)?;
        Ok(Arc::new(Self { inner: IdentityKeyPair::import_encrypted(&key, &blob)? }))
    }

    /// Encrypt the private identity for storage.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], or [`PqError::Encrypt`].
    pub fn export_encrypted(&self, storage_key: Vec<u8>) -> Result<Vec<u8>> {
        let key = self::storage_key(storage_key)?;
        Ok(self.inner.export_encrypted(&key, &mut rng())?)
    }

    /// The public identity key, to publish and to pin for contacts.
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public().to_bytes()
    }

    /// Whether this identity has the post-quantum (ML-DSA-65) half.
    pub fn is_hybrid(&self) -> bool {
        self.inner.is_hybrid()
    }
}

impl Identity {
    /// The core key pair, for Rust callers that need the full API.
    pub fn as_core(&self) -> &IdentityKeyPair {
        &self.inner
    }
}

// ------------------------------------------------------------------- prekeys

/// What to give the server for one user.
///
/// The server hands each entry of `bundles` to at most one person, then
/// deletes it; once they run out it hands out `last_resort_bundle` to
/// everyone. Every upload **replaces** everything the server held for
/// this user. All bundles are already in wire format and signed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PreKeyUpload {
    /// The user's public identity key.
    pub identity: Vec<u8>,
    /// One-time bundles, each to be given out once.
    pub bundles: Vec<Vec<u8>>,
    /// The bundle to give out when no one-time bundle is left.
    pub last_resort_bundle: Vec<u8>,
}

/// The private half of a user's prekeys. Lives on the user's device only;
/// save it with [`Self::export_encrypted`] after every change (creating it,
/// adding keys, rotating, and **after every [`accept_session`]**, which
/// deletes the one-time prekey it used).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PreKeyStore {
    inner: Mutex<PreKeyState>,
}

struct PreKeyState {
    secrets: PreKeySecrets,
    // The upload made with the secrets, until anything changes, so a fresh
    // store does not sign every prekey twice.
    fresh_upload: Option<pqratchet::handshake::PreKeyUpload>,
}

impl fmt::Debug for PreKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreKeyStore").finish_non_exhaustive()
    }
}

fn check_count(n: u32) -> Result<usize> {
    if n > MAX_ONE_TIME_PREKEYS_PER_CALL {
        return Err(PqError::InvalidArgument);
    }
    usize::try_from(n).map_err(|_| PqError::InvalidArgument)
}

fn to_upload(mut up: pqratchet::handshake::PreKeyUpload) -> PreKeyUpload {
    let identity = up.identity.to_bytes();
    let mut bundles = Vec::new();
    while !up.one_time_prekeys.is_empty() || !up.kem_one_time_prekeys.is_empty() {
        bundles.push(wire::encode_bundle(&up.next_bundle()));
    }
    let last_resort_bundle = wire::encode_bundle(&up.next_bundle());
    PreKeyUpload { identity, bundles, last_resort_bundle }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl PreKeyStore {
    /// Create prekeys for `identity`: a signed X25519 prekey, a last-resort
    /// ML-KEM-1024 prekey, and `one_time_prekeys` one-time prekeys of each
    /// kind. Call [`Self::upload`] next.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidArgument`] above [`MAX_ONE_TIME_PREKEYS_PER_CALL`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(identity: &Identity, one_time_prekeys: u32) -> Result<Arc<Self>> {
        let n = check_count(one_time_prekeys)?;
        let options = PreKeyOptions { one_time_prekeys: n, kem_one_time_prekeys: n };
        let (upload, secrets) = PreKeySecrets::generate(&identity.inner, options, &mut rng());
        Ok(Arc::new(Self { inner: Mutex::new(PreKeyState { secrets, fresh_upload: Some(upload) }) }))
    }

    /// Restore prekeys saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Decrypt`], [`PqError::Malformed`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn import_encrypted(storage_key: Vec<u8>, blob: Vec<u8>) -> Result<Arc<Self>> {
        let key = self::storage_key(storage_key)?;
        let secrets = PreKeySecrets::import_encrypted(&key, &blob)?;
        Ok(Arc::new(Self { inner: Mutex::new(PreKeyState { secrets, fresh_upload: None }) }))
    }

    /// Encrypt the private prekeys for storage.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Encrypt`], [`PqError::MessageTooLarge`].
    pub fn export_encrypted(&self, storage_key: Vec<u8>) -> Result<Vec<u8>> {
        let key = self::storage_key(storage_key)?;
        Ok(lock(&self.inner)?.secrets.export_encrypted(&key, &mut rng())?)
    }

    /// Everything the server should hold for this user right now, signed by
    /// `identity`. Replace the server's copy with it.
    ///
    /// # Errors
    ///
    /// [`PqError::UnknownPreKey`] if the store has no signed prekey (cannot
    /// happen for stores made by [`Self::new`]).
    pub fn upload(&self, identity: &Identity) -> Result<PreKeyUpload> {
        let mut state = lock(&self.inner)?;
        if let Some(up) = state.fresh_upload.take()
            && up.identity == *identity.inner.public()
        {
            return Ok(to_upload(up));
        }
        Ok(to_upload(state.secrets.resign(&identity.inner, &mut rng())?))
    }

    /// Add `count` more one-time prekeys of each kind (top up when
    /// [`Self::one_time_prekeys_remaining`] runs low), then upload again.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidArgument`] above [`MAX_ONE_TIME_PREKEYS_PER_CALL`].
    pub fn add_one_time_prekeys(&self, identity: &Identity, count: u32) -> Result<()> {
        let n = check_count(count)?;
        let mut state = lock(&self.inner)?;
        let mut rng = rng();
        state.fresh_upload = None;
        state.secrets.add_one_time_prekeys(n, &mut rng);
        state.secrets.add_kem_one_time_prekeys(&identity.inner, n, &mut rng);
        Ok(())
    }

    /// Make a new signed X25519 prekey and a new last-resort ML-KEM prekey
    /// (do this every few weeks), then upload again. The previous ones are
    /// kept so messages already in flight still work.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the store's lock is poisoned.
    pub fn rotate_signed_prekeys(&self, identity: &Identity) -> Result<()> {
        let mut state = lock(&self.inner)?;
        let mut rng = rng();
        state.fresh_upload = None;
        state.secrets.rotate_signed_prekey(&identity.inner, &mut rng);
        state.secrets.rotate_last_resort_kem_prekey(&identity.inner, &mut rng);
        Ok(())
    }

    /// How many one-time bundles the server can still hand out (the smaller
    /// of the two one-time prekey counts).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the store's lock is poisoned.
    pub fn one_time_prekeys_remaining(&self) -> Result<u32> {
        let state = lock(&self.inner)?;
        let n = state.secrets.one_time_prekey_count().min(state.secrets.kem_one_time_prekey_count());
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }
}

// ------------------------------------------------------------------ sessions

/// Options for starting or accepting a session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SessionOptions {
    /// Initiator only. **Experimental**: run the SPQR post-quantum ratchet
    /// during the chat, not only in the handshake.
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub post_quantum_ratchet: bool,
    /// Initiator only: sign the handshake with the hybrid identity, giving
    /// the responder post-quantum authentication of the initiator at the
    /// cost of deniability.
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub sign_initiator: bool,
    /// Responder only: refuse prekey messages without an initiator signature.
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub require_initiator_signature: bool,
    /// The contact's identity key as pinned earlier (from
    /// [`Session::remote_identity`]). A downgrade or change is refused.
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub pinned_peer: Option<Vec<u8>>,
}

impl SessionOptions {
    fn to_core(&self) -> Result<CoreOptions> {
        let pinned_peer = match &self.pinned_peer {
            Some(b) => Some(IdentityKey::from_bytes(b)?),
            None => None,
        };
        Ok(CoreOptions {
            triple_ratchet: self.post_quantum_ratchet,
            sign_initiator: self.sign_initiator,
            require_initiator_signature: self.require_initiator_signature,
            pinned_peer,
            ..CoreOptions::default()
        })
    }
}

/// A new session and the first message to send.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct InitiatedSession {
    /// The session. Save it before sending `message`.
    pub session: Arc<Session>,
    /// The prekey message to send to the contact.
    pub message: Vec<u8>,
}

/// A session accepted from a prekey message, and that message's plaintext.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AcceptedSession {
    /// The session. Save it, and the prekey store, before showing `plaintext`.
    pub session: Arc<Session>,
    /// The first message's plaintext.
    pub plaintext: Vec<u8>,
}

/// Start a session with the owner of `bundle` (wire bytes from the server)
/// and encrypt `first_message`. Checks the bundle's signatures first.
///
/// # Errors
///
/// [`PqError::Malformed`] for a bundle that does not parse,
/// [`PqError::InvalidSignature`] for a forged one, [`PqError::Downgrade`] /
/// [`PqError::IdentityChanged`] if it fails the pin in `options`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn initiate_session(
    identity: &Identity,
    bundle: Vec<u8>,
    first_message: Vec<u8>,
    options: SessionOptions,
) -> Result<InitiatedSession> {
    let first_message = Zeroizing::new(first_message);
    let bundle = wire::decode_bundle(&bundle)?;
    let (session, message) = pqratchet::Session::initiate_with_options(
        &identity.inner,
        &bundle,
        &first_message,
        &options.to_core()?,
        &mut rng(),
    )?;
    Ok(InitiatedSession { session: Arc::new(Session { inner: Mutex::new(session) }), message })
}

/// Accept a session from a prekey message (see [`message_kind`]). Deletes
/// the one-time prekeys it used from `prekeys` only if the message
/// decrypts, so save `prekeys` afterwards.
///
/// # Errors
///
/// [`PqError::UnknownPreKey`] for a reused or unknown prekey,
/// [`PqError::Decrypt`] for a tampered message, and the pin errors.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn accept_session(
    identity: &Identity,
    prekeys: &PreKeyStore,
    message: Vec<u8>,
    options: SessionOptions,
) -> Result<AcceptedSession> {
    let options = options.to_core()?;
    let mut state = lock(&prekeys.inner)?;
    let (session, plaintext) =
        pqratchet::Session::accept_with_options(&identity.inner, &mut state.secrets, &message, &options, &mut rng())?;
    // The one-time prekeys just used are gone; a cached upload would still
    // list them.
    state.fresh_upload = None;
    Ok(AcceptedSession { session: Arc::new(Session { inner: Mutex::new(session) }), plaintext })
}

/// An end-to-end encrypted conversation with one contact.
///
/// Save it with [`Self::export_encrypted`] after **every** `encrypt` and
/// `decrypt`, overwriting the previous blob; never restore an older one.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Session {
    inner: Mutex<pqratchet::Session>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Session {
    /// Restore a session saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Decrypt`], [`PqError::Malformed`],
    /// [`PqError::UnsupportedVersion`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn import_encrypted(storage_key: Vec<u8>, blob: Vec<u8>) -> Result<Arc<Self>> {
        let key = self::storage_key(storage_key)?;
        Ok(Arc::new(Self { inner: Mutex::new(pqratchet::Session::import_encrypted(&key, &blob)?) }))
    }

    /// Encrypt the session state for storage.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Encrypt`], [`PqError::MessageTooLarge`].
    pub fn export_encrypted(&self, storage_key: Vec<u8>) -> Result<Vec<u8>> {
        let key = self::storage_key(storage_key)?;
        Ok(lock(&self.inner)?.export_encrypted(&key, &mut rng())?)
    }

    /// Encrypt a message to the contact. Until the contact has replied this
    /// is a prekey message (it repeats the handshake).
    ///
    /// # Errors
    ///
    /// [`PqError::NoSendingChain`] for a responder that has not received
    /// anything yet, [`PqError::MessageTooLarge`], [`PqError::CounterExhausted`].
    pub fn encrypt(&self, plaintext: Vec<u8>) -> Result<Vec<u8>> {
        let plaintext = Zeroizing::new(plaintext);
        Ok(lock(&self.inner)?.encrypt(&plaintext)?)
    }

    /// Decrypt a message from the contact. On any error the session is
    /// unchanged.
    ///
    /// # Errors
    ///
    /// [`PqError::Decrypt`] for a forged or corrupted message,
    /// [`PqError::DuplicateMessage`] for a replay, [`PqError::Malformed`],
    /// [`PqError::TooManySkippedMessages`], [`PqError::WrongSession`].
    pub fn decrypt(&self, message: Vec<u8>) -> Result<Vec<u8>> {
        Ok(lock(&self.inner)?.decrypt(&message, &mut rng())?)
    }

    /// The 60-digit safety number, equal on both sides.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn safety_number(&self) -> Result<String> {
        Ok(lock(&self.inner)?.safety_number().as_str().to_owned())
    }

    /// The contact's public identity key; pin it for next time.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn remote_identity(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.inner)?.remote_identity().to_bytes())
    }

    /// Whether this side can send now (a responder cannot before it has
    /// received a message).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn can_send(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.can_send())
    }

    /// Whether the post-quantum ratchet (SPQR) runs in this session.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn has_post_quantum_ratchet(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.has_pq_ratchet())
    }

    /// Whether the initiator signed the handshake with its hybrid identity.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn initiator_signed(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.initiator_signed())
    }

    /// The wire protocol version (1 classic identities, 2 hybrid).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn protocol_version(&self) -> Result<u8> {
        Ok(lock(&self.inner)?.version())
    }
}

impl Session {
    /// Start a session; see [`initiate_session`].
    ///
    /// # Errors
    ///
    /// As [`initiate_session`].
    pub fn initiate(
        identity: &Identity,
        bundle: Vec<u8>,
        first_message: Vec<u8>,
        options: SessionOptions,
    ) -> Result<InitiatedSession> {
        initiate_session(identity, bundle, first_message, options)
    }

    /// Accept a session; see [`accept_session`].
    ///
    /// # Errors
    ///
    /// As [`accept_session`].
    pub fn accept(
        identity: &Identity,
        prekeys: &PreKeyStore,
        message: Vec<u8>,
        options: SessionOptions,
    ) -> Result<AcceptedSession> {
        accept_session(identity, prekeys, message, options)
    }
}
