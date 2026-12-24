//! # cryptarch-embed
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! A small facade over [`cryptarch`] that every language binding wraps:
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
//! * Saved sessions and prekey stores carry a **save marker**
//!   ([`Session::save_marker`]): a random id fixed when the object is
//!   created, and a counter that goes up with every change. Keep the
//!   marker of the latest save outside the backed-up data and pass it to
//!   `import_encrypted`: restoring an older blob, or a blob of an earlier
//!   session with the same contact, would lose the messages sent since it
//!   was saved, or break the session for good if it is older than a
//!   ratchet step, so it is refused with [`PqError::StaleState`]. (The core
//!   makes sure a restored session never reuses a message key or nonce,
//!   even without a marker: `docs/SPEC.md` §30.)
//!
//! Secret byte strings (storage keys, plaintexts) are [`SecretBytes`],
//! wiped when dropped, including the copies the Swift and Kotlin
//! conversion makes on the Rust side. What a binding cannot do is wipe
//! memory the foreign runtime owns: plaintexts returned to Swift, Kotlin or
//! JavaScript live in that runtime's heap until its garbage collector
//! reuses them.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::session::SessionOptions as CoreOptions;
use cryptarch::{IdentityKey, IdentityKeyPair, StorageKey, wire};
use zeroize::Zeroizing;

mod envelope;
#[cfg(feature = "uniffi")]
mod ffi_secret;

use envelope::{Keys, Kind};

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("cryptarch");

/// A secret byte string (storage key or plaintext), wiped when dropped.
/// Foreign languages see ordinary bytes (`Data`, `ByteArray`,
/// `Uint8Array`).
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// How many generations of signed and last-resort prekeys a store keeps:
/// the current one and the one before it, so bundles already handed out
/// keep working for one rotation period. Older ones are deleted by
/// [`PreKeyStore::rotate_signed_prekeys`], for forward secrecy.
pub const SIGNED_PREKEY_GENERATIONS_KEPT: usize = 2;

/// Version of this facade's API. Bumped on any breaking change, so a
/// foreign package can check it was built against the library it loads.
pub const API_VERSION: u32 = 1;

/// Length of a storage key in bytes.
pub const STORAGE_KEY_LEN: usize = 32;

/// Length of a save marker in bytes ([`Session::save_marker`]): a 16-byte
/// object id and a big-endian 64-bit save counter.
pub const SAVE_MARKER_LEN: usize = envelope::ID_LEN + 8;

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
    /// A contact pinned with a post-quantum identity presented a classic one,
    /// or the old classic key after a known upgrade (SPEC §26.8). Always
    /// refuse it: never let the user accept it or re-pin from it.
    Downgrade = 17,
    /// A contact's identity is not the pinned one. Ask the user before
    /// trusting it.
    IdentityChanged = 18,
    /// A storage key was not exactly 32 bytes.
    InvalidStorageKey = 19,
    /// An argument was out of range (for example, too many prekeys at once),
    /// of the wrong type, or an output buffer was too small or not empty.
    InvalidArgument = 20,
    /// The saved state is not the newest one saved: its save counter is
    /// below the save marker given, or it belongs to another session or
    /// store than the marker's. Continuing from it would lose messages, or
    /// fail to decrypt anything; start a new session with this contact
    /// instead.
    StaleState = 21,
    /// The session is not padded, so it cannot send cover messages, or an
    /// unpadded session was refused because padding is required.
    NotPadded = 22,
    /// A prekey message came from another identity than the sealed-sender
    /// envelope named.
    SenderMismatch = 23,
    /// Post-quantum sessions: the message uses a key exchange this session
    /// never reached, because it was restored from a save the contact has
    /// moved past. It will not read that contact's messages again. Checked
    /// before the message is authenticated, so anyone who can inject
    /// messages can cause it: offer to start a new session only when the
    /// contact's messages keep failing with it and none of them decrypts in
    /// between.
    SessionBehind = 24,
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
            PqError::InvalidArgument => "invalid argument",
            PqError::StaleState => "saved state is not the newest saved state",
            PqError::NotPadded => "session is not padded",
            PqError::SenderMismatch => "sender does not match the sealed-sender envelope",
            PqError::SessionBehind => "session restored from a save its peer has moved past",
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

impl From<cryptarch::Error> for PqError {
    fn from(e: cryptarch::Error) -> Self {
        use cryptarch::Error as E;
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
            E::NotPadded => PqError::NotPadded,
            E::SenderMismatch => PqError::SenderMismatch,
            E::SessionBehind => PqError::SessionBehind,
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

// A fresh random object id for a new session or prekey store.
fn new_id() -> Result<[u8; envelope::ID_LEN]> {
    let mut id = [0u8; envelope::ID_LEN];
    getrandom::fill(&mut id).map_err(|_| PqError::Internal)?;
    Ok(id)
}

fn save_marker(id: &[u8; envelope::ID_LEN], generation: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(SAVE_MARKER_LEN);
    out.extend_from_slice(id);
    out.extend_from_slice(&generation.to_be_bytes());
    out
}

// Refuse a blob that is not the one the last save marker describes, or a
// later save of the same object.
fn check_marker(opened: &envelope::Opened<'_>, last: Option<&[u8]>) -> Result<()> {
    let Some(last) = last else { return Ok(()) };
    if last.len() != SAVE_MARKER_LEN {
        return Err(PqError::InvalidArgument);
    }
    let (id, generation) = last.split_at(envelope::ID_LEN);
    let mut g = [0u8; 8];
    g.copy_from_slice(generation);
    if opened.id[..] != *id || opened.generation < u64::from_be_bytes(g) {
        return Err(PqError::StaleState);
    }
    Ok(())
}

// ------------------------------------------------------------ free functions

/// A fresh random 32-byte key for encrypting saved state. Keep it in the
/// platform's key store (Keychain, Android Keystore, a non-extractable
/// WebCrypto key), never next to the blobs it protects.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_storage_key() -> SecretBytes {
    Zeroizing::new(StorageKey::generate(&mut rng()).to_bytes().to_vec())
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
    /// A sealed-sender envelope (the server sees only the recipient).
    SealedEnvelope = 6,
    /// A recipient's sealed-sender key.
    RecipientKey = 7,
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
        wire::Kind::Message | wire::Kind::PqMessage | wire::Kind::SaltedMessage | wire::Kind::SaltedPqMessage => {
            MessageKind::Message
        }
        wire::Kind::PreKeyBundle => MessageKind::PreKeyBundle,
        wire::Kind::IdentityUpgrade => MessageKind::IdentityUpgrade,
        wire::Kind::SealedEnvelope => MessageKind::SealedEnvelope,
        wire::Kind::RecipientKey => MessageKind::RecipientKey,
        // New wire kinds in the core must not break the bindings' build.
        #[allow(unreachable_patterns)]
        _ => MessageKind::Other,
    })
}

/// Length of a [`handshake_id`], in bytes.
pub const HANDSHAKE_ID_LEN: usize = 32;

/// The replay-cache id of a prekey message: a 32-byte hash of everything in
/// it that selects the handshake (not the first ratchet message riding along,
/// and not the initiator's signature). Both sides compute the same value.
///
/// A first message that used no one-time prekey can be replayed to a
/// recipient that still holds the signed prekey, and the library cannot tell:
/// it keeps no history. Keep the ids of the handshakes you accepted, compare
/// before calling accept, and refuse a repeat (SPEC section 8 and 15).
///
/// # Errors
///
/// [`PqError::Malformed`] or [`PqError::UnsupportedVersion`] if `bytes` do not
/// parse, [`PqError::InvalidArgument`] if they are not a prekey message.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn handshake_id(bytes: Vec<u8>) -> Result<Vec<u8>> {
    let incoming = wire::decode_incoming(&bytes)?;
    let initial = incoming.initial().ok_or(PqError::InvalidArgument)?;
    Ok(wire::handshake_id(initial)?.to_vec())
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
    Ok(cryptarch::SafetyNumber::new(&a, &b).as_str().to_owned())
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
    pub fn import_encrypted(storage_key: SecretBytes, blob: Vec<u8>) -> Result<Arc<Self>> {
        let keys = Keys::new(storage_key)?;
        Ok(Arc::new(Self { inner: IdentityKeyPair::import_encrypted(&keys.core, &blob)? }))
    }

    /// Encrypt the private identity for storage.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], or [`PqError::Encrypt`].
    pub fn export_encrypted(&self, storage_key: SecretBytes) -> Result<Vec<u8>> {
        let keys = Keys::new(storage_key)?;
        Ok(self.inner.export_encrypted(&keys.core, &mut rng())?)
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
/// deletes the one-time prekey it used), and keep [`Self::save_marker`]
/// for the next import.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PreKeyStore {
    inner: Mutex<PreKeyState>,
}

struct PreKeyState {
    secrets: PreKeySecrets,
    // Fixed when the store is created; saved in the envelope.
    id: [u8; envelope::ID_LEN],
    // Bumped on every change; saved in the envelope.
    generation: u64,
    // (signed prekey id, last-resort KEM prekey id) per rotation, oldest
    // first, at most SIGNED_PREKEY_GENERATIONS_KEPT entries.
    rotations: Vec<(u32, u32)>,
    // The upload made with the secrets, until anything changes, so a fresh
    // store does not sign every prekey twice.
    fresh_upload: Option<cryptarch::handshake::PreKeyUpload>,
}

impl PreKeyState {
    fn changed(&mut self) {
        self.fresh_upload = None;
        self.generation = self.generation.saturating_add(1);
    }

    fn encode_rotations(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 * self.rotations.len());
        out.push(u8::try_from(self.rotations.len()).unwrap_or(u8::MAX));
        for (spk, lr) in &self.rotations {
            out.extend_from_slice(&spk.to_be_bytes());
            out.extend_from_slice(&lr.to_be_bytes());
        }
        out
    }

    fn decode_rotations(meta: &[u8]) -> Result<Vec<(u32, u32)>> {
        let (&n, rest) = meta.split_first().ok_or(PqError::Malformed)?;
        if rest.len() != 8 * usize::from(n) {
            return Err(PqError::Malformed);
        }
        Ok(rest
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| {
                let id = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                (id(&c[..4]), id(&c[4..]))
            })
            .collect())
    }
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

fn to_upload(mut up: cryptarch::handshake::PreKeyUpload) -> PreKeyUpload {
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
        let rotations = vec![(upload.signed_prekey.id, upload.last_resort_kem_prekey.id)];
        let state = PreKeyState { secrets, id: new_id()?, generation: 1, rotations, fresh_upload: Some(upload) };
        Ok(Arc::new(Self { inner: Mutex::new(state) }))
    }

    /// Restore prekeys saved with [`Self::export_encrypted`]. Pass the
    /// [`Self::save_marker`] of the newest store saved (kept outside the
    /// backed-up data), or `None` only if there is none.
    ///
    /// # Errors
    ///
    /// [`PqError::StaleState`] for a blob older than `last_save_marker`, or
    /// of another store; [`PqError::InvalidArgument`] for a marker that is
    /// not [`SAVE_MARKER_LEN`] bytes; [`PqError::InvalidStorageKey`],
    /// [`PqError::Decrypt`], [`PqError::Malformed`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn import_encrypted(
        storage_key: SecretBytes,
        blob: Vec<u8>,
        last_save_marker: Option<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let keys = Keys::new(storage_key)?;
        let opened = envelope::open(&keys, Kind::PreKeys, &blob)?;
        check_marker(&opened, last_save_marker.as_deref())?;
        let rotations = PreKeyState::decode_rotations(opened.meta)?;
        let secrets = PreKeySecrets::import_encrypted(&keys.core, opened.core)?;
        let state =
            PreKeyState { secrets, id: opened.id, generation: opened.generation, rotations, fresh_upload: None };
        Ok(Arc::new(Self { inner: Mutex::new(state) }))
    }

    /// Encrypt the private prekeys for storage, with the save counter.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Encrypt`], [`PqError::MessageTooLarge`].
    pub fn export_encrypted(&self, storage_key: SecretBytes) -> Result<Vec<u8>> {
        let keys = Keys::new(storage_key)?;
        let state = lock(&self.inner)?;
        let core = state.secrets.export_encrypted(&keys.core, &mut rng())?;
        envelope::seal(&keys, Kind::PreKeys, &state.id, state.generation, &state.encode_rotations(), &core)
    }

    /// [`Self::export_encrypted`] and [`Self::save_marker`] in one step, so
    /// the marker always describes the blob, even if other threads use the
    /// store meanwhile. Prefer this when saving.
    ///
    /// # Errors
    ///
    /// As [`Self::export_encrypted`].
    pub fn export_with_marker(&self, storage_key: SecretBytes) -> Result<SavedState> {
        let keys = Keys::new(storage_key)?;
        let state = lock(&self.inner)?;
        let core = state.secrets.export_encrypted(&keys.core, &mut rng())?;
        let blob = envelope::seal(&keys, Kind::PreKeys, &state.id, state.generation, &state.encode_rotations(), &core)?;
        Ok(SavedState { blob, save_marker: save_marker(&state.id, state.generation) })
    }

    /// The save marker ([`SAVE_MARKER_LEN`] bytes): this store's id and its
    /// save counter, which goes up with every change. After each save,
    /// store it where backups and restores cannot roll it back, and pass
    /// it to [`Self::import_encrypted`].
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the store's lock is poisoned.
    pub fn save_marker(&self) -> Result<Vec<u8>> {
        let state = lock(&self.inner)?;
        Ok(save_marker(&state.id, state.generation))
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
        state.changed();
        state.secrets.add_one_time_prekeys(n, &mut rng);
        state.secrets.add_kem_one_time_prekeys(&identity.inner, n, &mut rng);
        Ok(())
    }

    /// Make a new signed X25519 prekey and a new last-resort ML-KEM prekey
    /// (do this every few weeks), then upload again. The previous ones are
    /// kept for one more rotation so bundles already handed out still work;
    /// older ones are deleted ([`SIGNED_PREKEY_GENERATIONS_KEPT`]).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the store's lock is poisoned.
    pub fn rotate_signed_prekeys(&self, identity: &Identity) -> Result<()> {
        let mut state = lock(&self.inner)?;
        let mut rng = rng();
        state.changed();
        let spk = state.secrets.rotate_signed_prekey(&identity.inner, &mut rng).id;
        let lr = state.secrets.rotate_last_resort_kem_prekey(&identity.inner, &mut rng).id;
        state.rotations.push((spk, lr));
        while state.rotations.len() > SIGNED_PREKEY_GENERATIONS_KEPT {
            let (old_spk, old_lr) = state.rotations.remove(0);
            state.secrets.remove_signed_prekey(old_spk);
            state.secrets.remove_last_resort_kem_prekey(old_lr);
        }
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
    /// Refuse to run an unpadded session ([`PqError::NotPadded`]). Messages
    /// are padded by default whenever either identity is hybrid (SPEC §29).
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub require_padding: bool,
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
            require_padding: self.require_padding,
            ..CoreOptions::default()
        })
    }
}

/// A saved blob and the save marker that describes it, taken together
/// under one lock, so another thread's `encrypt` or `decrypt` cannot slip
/// in between (re-review N6). Store `blob`, then keep `save_marker` where
/// backups cannot roll it back.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SavedState {
    /// The encrypted blob, for `import_encrypted`.
    pub blob: Vec<u8>,
    /// Its save marker ([`SAVE_MARKER_LEN`] bytes), for `import_encrypted`.
    pub save_marker: Vec<u8>,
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
/// Not `Clone`, and its `Debug` leaves the plaintext out.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AcceptedSession {
    /// The session. Save it, and the prekey store, before showing `plaintext`.
    pub session: Arc<Session>,
    /// The first message's plaintext, or `None` if it was a cover message
    /// (show nothing). (The last field on purpose: see `ffi_secret`.)
    pub plaintext: Option<SecretBytes>,
}

impl fmt::Debug for AcceptedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedSession").field("session", &self.session).finish_non_exhaustive()
    }
}

fn new_session(core: cryptarch::Session, id: [u8; envelope::ID_LEN], generation: u64) -> Arc<Session> {
    Arc::new(Session { inner: Mutex::new(SessionState { core, id, generation }) })
}

fn received(r: cryptarch::session::Received) -> Option<SecretBytes> {
    match r {
        cryptarch::session::Received::Message(m) => Some(Zeroizing::new(m)),
        cryptarch::session::Received::Cover => None,
    }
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
    first_message: SecretBytes,
    options: SessionOptions,
) -> Result<InitiatedSession> {
    let bundle = wire::decode_bundle(&bundle)?;
    let (session, message) = cryptarch::Session::initiate_with_options(
        &identity.inner,
        &bundle,
        &first_message,
        &options.to_core()?,
        &mut rng(),
    )?;
    Ok(InitiatedSession { session: new_session(session, new_id()?, 1), message })
}

/// Accept a session from a prekey message (see [`message_kind`]). Deletes
/// the one-time prekeys it used from `prekeys` only if the message
/// decrypts, so save `prekeys` afterwards. The first message may be a cover
/// message (the contact sends cover traffic before hearing back); its
/// plaintext is then `None`.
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
    let id = new_id()?;
    let mut state = lock(&prekeys.inner)?;
    let (session, first) =
        cryptarch::Session::accept_received(&identity.inner, &mut state.secrets, &message, &options, &mut rng())?;
    // The one-time prekeys just used are gone; a cached upload would still
    // list them, and the saved store must move forward.
    state.changed();
    Ok(AcceptedSession { session: new_session(session, id, 1), plaintext: received(first) })
}

/// An end-to-end encrypted conversation with one contact.
///
/// Save it with [`Self::export_encrypted`] after **every** `encrypt` and
/// `decrypt` (before sending what `encrypt` returned), overwriting the
/// previous blob, and keep [`Self::save_marker`] somewhere backups cannot
/// roll back.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Session {
    inner: Mutex<SessionState>,
}

struct SessionState {
    core: cryptarch::Session,
    // Fixed when the session starts; saved in the envelope, so a backup of
    // an earlier session with the same contact is told apart.
    id: [u8; envelope::ID_LEN],
    generation: u64,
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
    /// `last_save_marker` is the [`Self::save_marker`] of the newest blob
    /// the app saved for this contact, kept outside the backed-up data (for
    /// example in the Keychain with a `ThisDeviceOnly` accessibility, or in
    /// Android's no-backup storage). An older blob is refused, and so is a
    /// blob of any other session (an earlier one with this contact, or one
    /// with someone else): messages sent since it was saved would be lost,
    /// and a blob older than a ratchet step could not decrypt anything.
    /// (Message keys are never reused, marker or not: the core salts a
    /// restored session's keys, `docs/SPEC.md` §30.) Pass `None` only when
    /// no marker exists.
    ///
    /// # Errors
    ///
    /// [`PqError::StaleState`] for a blob older than `last_save_marker` or
    /// of another session; [`PqError::InvalidArgument`] for a marker that is
    /// not [`SAVE_MARKER_LEN`] bytes; [`PqError::InvalidStorageKey`],
    /// [`PqError::Decrypt`], [`PqError::Malformed`],
    /// [`PqError::UnsupportedVersion`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn import_encrypted(
        storage_key: SecretBytes,
        blob: Vec<u8>,
        last_save_marker: Option<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let keys = Keys::new(storage_key)?;
        let opened = envelope::open(&keys, Kind::Session, &blob)?;
        check_marker(&opened, last_save_marker.as_deref())?;
        let core = cryptarch::Session::import_encrypted(&keys.core, opened.core, &mut rng())?;
        Ok(new_session(core, opened.id, opened.generation))
    }

    /// Encrypt the session state for storage, with its save counter.
    ///
    /// # Errors
    ///
    /// [`PqError::InvalidStorageKey`], [`PqError::Encrypt`], [`PqError::MessageTooLarge`].
    pub fn export_encrypted(&self, storage_key: SecretBytes) -> Result<Vec<u8>> {
        let keys = Keys::new(storage_key)?;
        let state = lock(&self.inner)?;
        let core = state.core.export_encrypted(&keys.core, &mut rng())?;
        envelope::seal(&keys, Kind::Session, &state.id, state.generation, &[], &core)
    }

    /// [`Self::export_encrypted`] and [`Self::save_marker`] in one step, so
    /// the marker always describes the blob, even if another thread
    /// encrypts or decrypts meanwhile. Prefer this when saving.
    ///
    /// # Errors
    ///
    /// As [`Self::export_encrypted`].
    pub fn export_with_marker(&self, storage_key: SecretBytes) -> Result<SavedState> {
        let keys = Keys::new(storage_key)?;
        let state = lock(&self.inner)?;
        let core = state.core.export_encrypted(&keys.core, &mut rng())?;
        let blob = envelope::seal(&keys, Kind::Session, &state.id, state.generation, &[], &core)?;
        Ok(SavedState { blob, save_marker: save_marker(&state.id, state.generation) })
    }

    /// The save marker ([`SAVE_MARKER_LEN`] bytes): this session's random
    /// id and its save counter, which goes up with every successful
    /// `encrypt`, `encrypt_cover` and `decrypt`. After each save, store it
    /// for this contact where backups cannot roll it back (replacing the
    /// marker of any earlier session with them), and pass it to
    /// [`Self::import_encrypted`].
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn save_marker(&self) -> Result<Vec<u8>> {
        let state = lock(&self.inner)?;
        Ok(save_marker(&state.id, state.generation))
    }

    /// Encrypt a message to the contact. Until the contact has replied this
    /// is a prekey message (it repeats the handshake).
    ///
    /// # Errors
    ///
    /// [`PqError::NoSendingChain`] for a responder that has not received
    /// anything yet, [`PqError::MessageTooLarge`], [`PqError::CounterExhausted`].
    pub fn encrypt(&self, plaintext: SecretBytes) -> Result<Vec<u8>> {
        let mut state = lock(&self.inner)?;
        let out = state.core.encrypt(&plaintext)?;
        state.generation = state.generation.saturating_add(1);
        Ok(out)
    }

    /// Decrypt a message from the contact: the plaintext, or `None` for a
    /// cover message (show nothing; save the session as usual). On any
    /// error the session is unchanged.
    ///
    /// # Errors
    ///
    /// [`PqError::Decrypt`] for a forged or corrupted message,
    /// [`PqError::DuplicateMessage`] for a replay, [`PqError::Malformed`],
    /// [`PqError::TooManySkippedMessages`], [`PqError::WrongSession`].
    pub fn decrypt(&self, message: Vec<u8>) -> Result<Option<SecretBytes>> {
        let mut state = lock(&self.inner)?;
        let out = received(state.core.decrypt_received(&message, &mut rng())?);
        state.generation = state.generation.saturating_add(1);
        Ok(out)
    }

    /// Encrypt a **cover message**: on the wire it looks like a real message
    /// with a `len`-byte plaintext, but the contact's [`Self::decrypt`]
    /// returns `None` for it. When and how long to
    /// send them is the app's policy (`docs/METADATA.md`). Save afterwards,
    /// as for [`Self::encrypt`].
    ///
    /// # Errors
    ///
    /// [`PqError::NotPadded`] for an unpadded session, and the errors of
    /// [`Self::encrypt`].
    pub fn encrypt_cover(&self, len: u32) -> Result<Vec<u8>> {
        let len = usize::try_from(len).map_err(|_| PqError::InvalidArgument)?;
        let mut state = lock(&self.inner)?;
        let out = state.core.encrypt_cover(len)?;
        state.generation = state.generation.saturating_add(1);
        Ok(out)
    }

    /// Whether this session pads its messages (and can send cover messages).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn is_padded(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.core.padding().is_some())
    }

    /// The 60-digit safety number, equal on both sides.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn safety_number(&self) -> Result<String> {
        Ok(lock(&self.inner)?.core.safety_number().as_str().to_owned())
    }

    /// The contact's public identity key; pin it for next time.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn remote_identity(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.inner)?.core.remote_identity().to_bytes())
    }

    /// Whether this side can send now (a responder cannot before it has
    /// received a message).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn can_send(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.core.can_send())
    }

    /// Whether the post-quantum ratchet (SPQR) runs in this session.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn has_post_quantum_ratchet(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.core.has_pq_ratchet())
    }

    /// Whether the initiator signed the handshake with its hybrid identity.
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn initiator_signed(&self) -> Result<bool> {
        Ok(lock(&self.inner)?.core.initiator_signed())
    }

    /// The wire protocol version (1 classic identities, 2 hybrid).
    ///
    /// # Errors
    ///
    /// [`PqError::Internal`] only if the session's lock is poisoned.
    pub fn protocol_version(&self) -> Result<u8> {
        Ok(lock(&self.inner)?.core.version())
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
        first_message: SecretBytes,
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
