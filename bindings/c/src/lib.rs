//! C bindings for cryptarch.
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! A thin layer over `cryptarch-embed`: opaque handles, `PqError` return
//! codes and caller-owned [`PqBytes`]. The header `include/cryptarch.h` is
//! generated from this file by cbindgen (`generate-header.sh`), and CI
//! checks that it is up to date. See the header's preamble for the rules.
//!
//! Every entry point catches panics (they become `PQ_ERROR_INTERNAL`), so
//! no Rust panic ever unwinds into C.

// The whole point of this crate is the C ABI. Every unsafe block below
// either dereferences a pointer the caller promised is valid (documented on
// each function) or rebuilds a box this crate created.
#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]

use std::ffi::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use cryptarch_embed::{self as embed, Identity, PqError, PreKeyStore, PreKeyUpload, Session, SessionOptions};
use zeroize::{Zeroize, Zeroizing};

/// Success.
pub const PQ_OK: u32 = 0;

/// Length of a storage key.
pub const PQ_STORAGE_KEY_LEN: usize = 32;
/// Length of a handshake id, in bytes.
pub const PQ_HANDSHAKE_ID_LEN: usize = 32;

/// Length of a safety number in digits, without the terminating NUL.
pub const PQ_SAFETY_NUMBER_LEN: usize = 60;

/// Length of a save marker ([`pq_session_save_marker`]).
pub const PQ_SAVE_MARKER_LEN: usize = 24;

/// Bytes returned by the library. Release with [`pq_bytes_free`].
#[repr(C)]
#[derive(Debug)]
pub struct PqBytes {
    /// Start of the data (NULL when `len` is 0).
    pub ptr: *mut u8,
    /// Number of bytes.
    pub len: usize,
}

impl PqBytes {
    /// Bytes from a secret, copied into a block of exactly the right size
    /// while the original wipes itself on drop. (Moving the `Vec` into a boxed
    /// slice looks cheaper, but `into_boxed_slice` reallocates when the `Vec`
    /// has spare capacity, and an allocator that moves memory on a shrinking
    /// `realloc` leaves the old block, with the secret in it, freed but not
    /// wiped.)
    fn from_secret(v: Zeroizing<Vec<u8>>) -> Self {
        if v.is_empty() {
            return PqBytes { ptr: std::ptr::null_mut(), len: 0 };
        }
        let b: Box<[u8]> = Box::from(v.as_slice());
        let len = b.len();
        PqBytes { ptr: Box::into_raw(b).cast::<u8>(), len }
    }

    fn from_vec(v: Vec<u8>) -> Self {
        if v.is_empty() {
            return PqBytes { ptr: std::ptr::null_mut(), len: 0 };
        }
        let b = v.into_boxed_slice();
        let len = b.len();
        PqBytes { ptr: Box::into_raw(b).cast::<u8>(), len }
    }
}

/// Options for [`pq_session_initiate`] and [`pq_session_accept`]. Pass NULL
/// for the defaults (everything off, no pinned identity).
///
/// The flags are bytes that must be exactly 0 or 1; any other value is
/// refused with `PQ_ERROR_INVALID_ARGUMENT`. (They are not `bool`: a Rust
/// `bool` holding any other byte is undefined behaviour, and a flag such as
/// `require_initiator_signature` must never be silently read as off, for
/// example from an uninitialised struct or a binding that does not write
/// canonical C booleans.)
#[repr(C)]
#[derive(Debug)]
pub struct PqSessionOptions {
    /// Initiator only, EXPERIMENTAL: run the post-quantum (SPQR) ratchet (0 or 1).
    pub post_quantum_ratchet: u8,
    /// Initiator only: sign the handshake with the hybrid identity (0 or 1).
    pub sign_initiator: u8,
    /// Responder only: refuse unsigned prekey messages (0 or 1).
    pub require_initiator_signature: u8,
    /// The contact's pinned public identity key, or NULL.
    pub pinned_peer: *const u8,
    /// Length of `pinned_peer`.
    pub pinned_peer_len: usize,
    /// Refuse an unpadded session (`PQ_ERROR_NOT_PADDED`) (0 or 1).
    pub require_padding: u8,
}

/// A prekey upload for the server: one-time bundles and a last-resort one.
#[derive(Debug)]
pub struct PqUpload(PreKeyUpload);

// ---------------------------------------------------------------- helpers

type FfiResult = Result<(), PqError>;

fn guard(f: impl FnOnce() -> FfiResult) -> u32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => PQ_OK,
        Ok(Err(e)) => e.code(),
        Err(_) => PqError::Internal.code(),
    }
}

/// Copy an input buffer. NULL is allowed only with length 0.
unsafe fn input(ptr: *const u8, len: usize) -> Result<Vec<u8>, PqError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(PqError::InvalidArgument);
    }
    // SAFETY: the caller promises `ptr` points to `len` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
}

unsafe fn obj<'a, T>(ptr: *const T) -> Result<&'a T, PqError> {
    // SAFETY: the caller promises a live handle from this library, or NULL.
    unsafe { ptr.as_ref() }.ok_or(PqError::InvalidArgument)
}

unsafe fn out<'a, T>(ptr: *mut T) -> Result<&'a mut T, PqError> {
    // SAFETY: the caller promises a writable location, or NULL.
    unsafe { ptr.as_mut() }.ok_or(PqError::InvalidArgument)
}

/// An output `PqBytes` must be empty (zero-initialised or freed): writing
/// over a filled one would leak its bytes unwiped (security review L4).
unsafe fn out_bytes<'a>(ptr: *mut PqBytes) -> Result<&'a mut PqBytes, PqError> {
    let o = unsafe { out(ptr) }?;
    if !o.ptr.is_null() || o.len != 0 {
        return Err(PqError::InvalidArgument);
    }
    Ok(o)
}

/// Copy a secret input (storage key, plaintext) into wiped-on-drop memory.
unsafe fn secret(ptr: *const u8, len: usize) -> Result<Zeroizing<Vec<u8>>, PqError> {
    Ok(Zeroizing::new(unsafe { input(ptr, len) }?))
}

/// An optional save marker: NULL with length 0 means none.
unsafe fn marker(ptr: *const u8, len: usize) -> Result<Option<Vec<u8>>, PqError> {
    if ptr.is_null() && len == 0 { Ok(None) } else { Ok(Some(unsafe { input(ptr, len) }?)) }
}

/// Check a caller buffer for a save marker before anything is written.
fn check_marker_buf(out_marker: *mut u8, out_marker_len: usize) -> Result<(), PqError> {
    if out_marker.is_null() {
        return Err(PqError::InvalidArgument);
    }
    if out_marker_len < PQ_SAVE_MARKER_LEN {
        return Err(PqError::InvalidLength);
    }
    Ok(())
}

/// Write a save marker into a caller buffer of at least
/// `PQ_SAVE_MARKER_LEN` bytes.
unsafe fn write_marker(m: &[u8], out_marker: *mut u8, out_marker_len: usize) -> Result<(), PqError> {
    check_marker_buf(out_marker, out_marker_len)?;
    if m.len() != PQ_SAVE_MARKER_LEN {
        return Err(PqError::Internal);
    }
    // SAFETY: checked above that the buffer holds PQ_SAVE_MARKER_LEN bytes.
    unsafe { std::ptr::copy_nonoverlapping(m.as_ptr(), out_marker, PQ_SAVE_MARKER_LEN) };
    Ok(())
}

fn handle<T>(a: Arc<T>) -> *mut T {
    Arc::into_raw(a).cast_mut()
}

unsafe fn release<T>(ptr: *mut T) {
    if !ptr.is_null() {
        // SAFETY: `ptr` came from `handle` and is released once.
        drop(unsafe { Arc::from_raw(ptr.cast_const()) });
    }
}

/// A flag byte: exactly 0 or 1, anything else is refused (fail closed).
fn flag(byte: u8) -> Result<bool, PqError> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(PqError::InvalidArgument),
    }
}

unsafe fn options(ptr: *const PqSessionOptions) -> Result<SessionOptions, PqError> {
    // SAFETY: the caller promises a valid options struct, or NULL.
    let Some(o) = (unsafe { ptr.as_ref() }) else { return Ok(SessionOptions::default()) };
    let pinned_peer = if o.pinned_peer.is_null() && o.pinned_peer_len == 0 {
        None
    } else {
        // SAFETY: as documented on the struct.
        Some(unsafe { input(o.pinned_peer, o.pinned_peer_len) }?)
    };
    Ok(SessionOptions {
        post_quantum_ratchet: flag(o.post_quantum_ratchet)?,
        sign_initiator: flag(o.sign_initiator)?,
        require_initiator_signature: flag(o.require_initiator_signature)?,
        pinned_peer,
        require_padding: flag(o.require_padding)?,
    })
}

// ------------------------------------------------------------ general

/// The API version (bumped on breaking changes).
#[unsafe(no_mangle)]
pub extern "C" fn pq_api_version() -> u32 {
    embed::api_version()
}

/// A static, NUL-terminated English description of a `PqError` code.
#[unsafe(no_mangle)]
pub extern "C" fn pq_error_message(code: u32) -> *const c_char {
    let s: &'static [u8] = match code {
        0 => b"ok\0",
        1 => b"invalid or weak public key\0",
        2 => b"invalid length\0",
        3 => b"signature verification failed\0",
        4 => b"invalid KEM ciphertext\0",
        5 => b"non-contributory Diffie-Hellman result\0",
        6 => b"decryption failed\0",
        7 => b"encryption failed\0",
        8 => b"unknown or already used prekey\0",
        9 => b"too many skipped messages\0",
        10 => b"duplicate or expired message\0",
        11 => b"cannot send before receiving the first message\0",
        12 => b"message counter exhausted\0",
        13 => b"malformed encoding\0",
        14 => b"unsupported format version\0",
        15 => b"message too large\0",
        16 => b"message belongs to a different session\0",
        17 => b"contact downgraded from a post-quantum identity\0",
        18 => b"contact identity changed\0",
        19 => b"storage key must be 32 bytes\0",
        20 => b"invalid argument\0",
        21 => b"saved state is not the newest saved state\0",
        22 => b"session is not padded\0",
        23 => b"sender does not match the sealed-sender envelope\0",
        24 => b"session restored from a save its peer has moved past\0",
        99 => b"internal error\0",
        _ => b"unknown error code\0",
    };
    s.as_ptr().cast()
}

/// Wipe and free bytes returned by the library, and reset `bytes` to empty.
/// Safe to call on an empty or already-freed `PqBytes`, or with NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_bytes_free(bytes: *mut PqBytes) {
    // SAFETY: the caller passes a PqBytes this library filled, or NULL.
    let Some(b) = (unsafe { bytes.as_mut() }) else { return };
    if !b.ptr.is_null() && b.len != 0 {
        // SAFETY: `ptr`/`len` came from `PqBytes::from_vec`.
        let mut boxed = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(b.ptr, b.len)) };
        boxed.zeroize();
    }
    b.ptr = std::ptr::null_mut();
    b.len = 0;
}

/// Write a fresh random storage key to `out_key`, a buffer of
/// `out_key_len` bytes that must be at least `PQ_STORAGE_KEY_LEN`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_generate_storage_key(out_key: *mut u8, out_key_len: usize) -> u32 {
    guard(|| {
        if out_key.is_null() {
            return Err(PqError::InvalidArgument);
        }
        if out_key_len < PQ_STORAGE_KEY_LEN {
            return Err(PqError::InvalidLength);
        }
        let key = embed::generate_storage_key();
        // SAFETY: the caller provides `out_key_len` (checked above) writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(key.as_ptr(), out_key, PQ_STORAGE_KEY_LEN) };
        Ok(())
    })
}

/// Classify wire bytes (`PqMessageKind`) from their two-byte prefix.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_message_kind(bytes: *const u8, len: usize, out_kind: *mut u32) -> u32 {
    guard(|| {
        // SAFETY: documented in the header preamble.
        let k = embed::message_kind(unsafe { input(bytes, len) }?)?;
        *unsafe { out(out_kind) }? = k as u32;
        Ok(())
    })
}

/// Write the replay-cache id of a prekey message to `out_id`, a buffer of
/// `out_id_len` bytes that must be at least `PQ_HANDSHAKE_ID_LEN`. Keep the
/// ids of the handshakes you accepted and refuse a repeat before calling
/// `pq_session_accept`: the library keeps no history of its own.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_handshake_id(bytes: *const u8, len: usize, out_id: *mut u8, out_id_len: usize) -> u32 {
    guard(|| {
        if out_id.is_null() {
            return Err(PqError::InvalidArgument);
        }
        if out_id_len < PQ_HANDSHAKE_ID_LEN {
            return Err(PqError::InvalidLength);
        }
        // SAFETY: documented in the header preamble.
        let id = embed::handshake_id(unsafe { input(bytes, len) }?)?;
        if id.len() != PQ_HANDSHAKE_ID_LEN {
            return Err(PqError::InvalidLength);
        }
        // SAFETY: the caller provides `out_id_len` (checked above) writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(id.as_ptr(), out_id, PQ_HANDSHAKE_ID_LEN) };
        Ok(())
    })
}

// ------------------------------------------------------------ identity

/// Create a new hybrid (post-quantum) identity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_identity_generate(out_identity: *mut *mut Identity) -> u32 {
    guard(|| {
        let o = unsafe { out(out_identity) }?;
        *o = handle(Identity::generate());
        Ok(())
    })
}

/// Restore an identity saved with [`pq_identity_export`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_identity_import(
    key: *const u8,
    key_len: usize,
    blob: *const u8,
    blob_len: usize,
    out_identity: *mut *mut Identity,
) -> u32 {
    guard(|| {
        let o = unsafe { out(out_identity) }?;
        let id = Identity::import_encrypted(unsafe { secret(key, key_len) }?, unsafe { input(blob, blob_len) }?)?;
        *o = handle(id);
        Ok(())
    })
}

/// Encrypt the private identity for storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_identity_export(
    identity: *const Identity,
    key: *const u8,
    key_len: usize,
    out_blob: *mut PqBytes,
) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_blob) }?;
        *o = PqBytes::from_vec(unsafe { obj(identity) }?.export_encrypted(unsafe { secret(key, key_len) }?)?);
        Ok(())
    })
}

/// The public identity key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_identity_public_key(identity: *const Identity, out_key: *mut PqBytes) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_key) }?;
        *o = PqBytes::from_vec(unsafe { obj(identity) }?.public_key());
        Ok(())
    })
}

/// Whether the identity has its post-quantum (ML-DSA-65) half.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_identity_is_hybrid(identity: *const Identity, out_flag: *mut bool) -> u32 {
    guard(|| {
        let o = unsafe { out(out_flag) }?;
        *o = unsafe { obj(identity) }?.is_hybrid();
        Ok(())
    })
}

/// Free an identity handle (NULL is ignored).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_identity_free(identity: *mut Identity) {
    unsafe { release(identity) }
}

// ------------------------------------------------------------ prekeys

/// Create prekeys for `identity` with `one_time_prekeys` one-time prekeys of
/// each kind. Then call [`pq_prekeys_upload`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_new(
    identity: *const Identity,
    one_time_prekeys: u32,
    out_store: *mut *mut PreKeyStore,
) -> u32 {
    guard(|| {
        let o = unsafe { out(out_store) }?;
        *o = handle(PreKeyStore::new(unsafe { obj(identity) }?, one_time_prekeys)?);
        Ok(())
    })
}

/// Restore prekeys saved with [`pq_prekeys_export`]. `last_save_marker`
/// is the [`pq_prekeys_save_marker`] of the newest blob saved (kept where
/// backups cannot roll it back), or NULL with length 0 if there is none;
/// an older blob, or one of another store, gives `PQ_ERROR_STALE_STATE`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_import(
    key: *const u8,
    key_len: usize,
    blob: *const u8,
    blob_len: usize,
    last_save_marker: *const u8,
    last_save_marker_len: usize,
    out_store: *mut *mut PreKeyStore,
) -> u32 {
    guard(|| {
        let o = unsafe { out(out_store) }?;
        let store = PreKeyStore::import_encrypted(
            unsafe { secret(key, key_len) }?,
            unsafe { input(blob, blob_len) }?,
            unsafe { marker(last_save_marker, last_save_marker_len) }?,
        )?;
        *o = handle(store);
        Ok(())
    })
}

/// The prekey store's save marker (its id and a counter that goes up with
/// every change), into `out_marker` of at least `PQ_SAVE_MARKER_LEN` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_save_marker(
    store: *const PreKeyStore,
    out_marker: *mut u8,
    out_marker_len: usize,
) -> u32 {
    guard(|| {
        let m = unsafe { obj(store) }?.save_marker()?;
        unsafe { write_marker(&m, out_marker, out_marker_len) }
    })
}

/// Encrypt the private prekeys for storage. Do this after every change,
/// including after every [`pq_session_accept`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_export(
    store: *const PreKeyStore,
    key: *const u8,
    key_len: usize,
    out_blob: *mut PqBytes,
) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_blob) }?;
        *o = PqBytes::from_vec(unsafe { obj(store) }?.export_encrypted(unsafe { secret(key, key_len) }?)?);
        Ok(())
    })
}

/// [`pq_prekeys_export`] and [`pq_prekeys_save_marker`] in one step, so the
/// marker always describes the blob even if other threads use the store
/// meanwhile. Prefer this when saving.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_export_with_marker(
    store: *const PreKeyStore,
    key: *const u8,
    key_len: usize,
    out_blob: *mut PqBytes,
    out_marker: *mut u8,
    out_marker_len: usize,
) -> u32 {
    guard(|| {
        check_marker_buf(out_marker, out_marker_len)?;
        let o = unsafe { out_bytes(out_blob) }?;
        let saved = unsafe { obj(store) }?.export_with_marker(unsafe { secret(key, key_len) }?)?;
        unsafe { write_marker(&saved.save_marker, out_marker, out_marker_len) }?;
        *o = PqBytes::from_vec(saved.blob);
        Ok(())
    })
}

/// Everything the server should hold for this user now; replaces its copy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_upload(
    store: *const PreKeyStore,
    identity: *const Identity,
    out_upload: *mut *mut PqUpload,
) -> u32 {
    guard(|| {
        let o = unsafe { out(out_upload) }?;
        let up = unsafe { obj(store) }?.upload(unsafe { obj(identity) }?)?;
        *o = Box::into_raw(Box::new(PqUpload(up)));
        Ok(())
    })
}

/// Add `count` one-time prekeys of each kind; upload again afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_add_one_time(
    store: *const PreKeyStore,
    identity: *const Identity,
    count: u32,
) -> u32 {
    guard(|| unsafe { obj(store) }?.add_one_time_prekeys(unsafe { obj(identity) }?, count))
}

/// Rotate the signed and last-resort prekeys; upload again afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_rotate(store: *const PreKeyStore, identity: *const Identity) -> u32 {
    guard(|| unsafe { obj(store) }?.rotate_signed_prekeys(unsafe { obj(identity) }?))
}

/// How many one-time bundles remain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_remaining(store: *const PreKeyStore, out_count: *mut u32) -> u32 {
    guard(|| {
        let o = unsafe { out(out_count) }?;
        *o = unsafe { obj(store) }?.one_time_prekeys_remaining()?;
        Ok(())
    })
}

/// Free a prekey store handle (NULL is ignored).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_prekeys_free(store: *mut PreKeyStore) {
    unsafe { release(store) }
}

/// Number of one-time bundles in an upload.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_upload_bundle_count(upload: *const PqUpload) -> usize {
    // SAFETY: a live upload from this library, or NULL.
    unsafe { upload.as_ref() }.map_or(0, |u| u.0.bundles.len())
}

/// Borrow one-time bundle `index` of an upload (valid until the upload is
/// freed). Give each one to at most one person.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_upload_bundle(
    upload: *const PqUpload,
    index: usize,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> u32 {
    guard(|| {
        let b = unsafe { obj(upload) }?.0.bundles.get(index).ok_or(PqError::InvalidArgument)?;
        *unsafe { out(out_ptr) }? = b.as_ptr();
        *unsafe { out(out_len) }? = b.len();
        Ok(())
    })
}

/// Borrow the last-resort bundle of an upload (valid until it is freed).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_upload_last_resort(
    upload: *const PqUpload,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> u32 {
    guard(|| {
        let b = &unsafe { obj(upload) }?.0.last_resort_bundle;
        *unsafe { out(out_ptr) }? = b.as_ptr();
        *unsafe { out(out_len) }? = b.len();
        Ok(())
    })
}

/// Free an upload (NULL is ignored).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_upload_free(upload: *mut PqUpload) {
    if !upload.is_null() {
        // SAFETY: created by `pq_prekeys_upload` with Box::into_raw.
        drop(unsafe { Box::from_raw(upload) });
    }
}

// ------------------------------------------------------------ sessions

/// Start a session from a bundle and encrypt the first message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_initiate(
    identity: *const Identity,
    bundle: *const u8,
    bundle_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    options: *const PqSessionOptions,
    out_session: *mut *mut Session,
    out_message: *mut PqBytes,
) -> u32 {
    guard(|| {
        let (os, om) = (unsafe { out(out_session) }?, unsafe { out_bytes(out_message) }?);
        let r = embed::initiate_session(
            unsafe { obj(identity) }?,
            unsafe { input(bundle, bundle_len) }?,
            unsafe { secret(plaintext, plaintext_len) }?,
            unsafe { self::options(options) }?,
        )?;
        *os = handle(r.session);
        *om = PqBytes::from_vec(r.message);
        Ok(())
    })
}

/// Accept a session from a prekey message; returns its plaintext. If the
/// message was a cover message, `*out_is_cover` is true and `out_plaintext`
/// stays empty. Save the session and the prekey store afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_accept(
    identity: *const Identity,
    store: *const PreKeyStore,
    message: *const u8,
    message_len: usize,
    options: *const PqSessionOptions,
    out_session: *mut *mut Session,
    out_plaintext: *mut PqBytes,
    out_is_cover: *mut bool,
) -> u32 {
    guard(|| {
        let (os, op) = (unsafe { out(out_session) }?, unsafe { out_bytes(out_plaintext) }?);
        let oc = unsafe { out(out_is_cover) }?;
        let r = embed::accept_session(
            unsafe { obj(identity) }?,
            unsafe { obj(store) }?,
            unsafe { input(message, message_len) }?,
            unsafe { self::options(options) }?,
        )?;
        *os = handle(r.session);
        *oc = r.plaintext.is_none();
        if let Some(p) = r.plaintext {
            *op = PqBytes::from_secret(p);
        }
        Ok(())
    })
}

/// Encrypt a message. Save the session afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_encrypt(
    session: *const Session,
    plaintext: *const u8,
    plaintext_len: usize,
    out_message: *mut PqBytes,
) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_message) }?;
        *o = PqBytes::from_vec(unsafe { obj(session) }?.encrypt(unsafe { secret(plaintext, plaintext_len) }?)?);
        Ok(())
    })
}

/// Decrypt a message. If it was a cover message, `*out_is_cover` is true
/// and `out_plaintext` stays empty (show nothing). On error the session is
/// unchanged and nothing is written. Save the session afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_decrypt(
    session: *const Session,
    message: *const u8,
    message_len: usize,
    out_plaintext: *mut PqBytes,
    out_is_cover: *mut bool,
) -> u32 {
    guard(|| {
        let (op, oc) = (unsafe { out_bytes(out_plaintext) }?, unsafe { out(out_is_cover) }?);
        let received = unsafe { obj(session) }?.decrypt(unsafe { input(message, message_len) }?)?;
        *oc = received.is_none();
        if let Some(p) = received {
            *op = PqBytes::from_secret(p);
        }
        Ok(())
    })
}

/// Encrypt a cover message that looks like a real `len`-byte message on the
/// wire. Save the session afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_encrypt_cover(session: *const Session, len: u32, out_message: *mut PqBytes) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_message) }?;
        *o = PqBytes::from_vec(unsafe { obj(session) }?.encrypt_cover(len)?);
        Ok(())
    })
}

/// Whether the session pads its messages (and can send cover messages).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_is_padded(session: *const Session, out_flag: *mut bool) -> u32 {
    guard(|| {
        let o = unsafe { out(out_flag) }?;
        *o = unsafe { obj(session) }?.is_padded()?;
        Ok(())
    })
}

/// Encrypt the session for storage (overwrite the previous blob).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_export(
    session: *const Session,
    key: *const u8,
    key_len: usize,
    out_blob: *mut PqBytes,
) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_blob) }?;
        *o = PqBytes::from_vec(unsafe { obj(session) }?.export_encrypted(unsafe { secret(key, key_len) }?)?);
        Ok(())
    })
}

/// [`pq_session_export`] and [`pq_session_save_marker`] in one step, so the
/// marker always describes the blob even if another thread encrypts or
/// decrypts meanwhile. Prefer this when saving.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_export_with_marker(
    session: *const Session,
    key: *const u8,
    key_len: usize,
    out_blob: *mut PqBytes,
    out_marker: *mut u8,
    out_marker_len: usize,
) -> u32 {
    guard(|| {
        check_marker_buf(out_marker, out_marker_len)?;
        let o = unsafe { out_bytes(out_blob) }?;
        let saved = unsafe { obj(session) }?.export_with_marker(unsafe { secret(key, key_len) }?)?;
        unsafe { write_marker(&saved.save_marker, out_marker, out_marker_len) }?;
        *o = PqBytes::from_vec(saved.blob);
        Ok(())
    })
}

/// Restore a session saved with [`pq_session_export`]. `last_save_marker`
/// is the [`pq_session_save_marker`] of the newest blob saved for this
/// contact, kept where backups cannot roll it back, or NULL with length 0
/// if there is none. An older blob, or a blob of any other session (an
/// earlier one with this contact, or one with someone else), gives
/// `PQ_ERROR_STALE_STATE`: continuing from it would lose messages, or
/// decrypt nothing if it is older than a ratchet step.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_import(
    key: *const u8,
    key_len: usize,
    blob: *const u8,
    blob_len: usize,
    last_save_marker: *const u8,
    last_save_marker_len: usize,
    out_session: *mut *mut Session,
) -> u32 {
    guard(|| {
        let o = unsafe { out(out_session) }?;
        let session =
            Session::import_encrypted(unsafe { secret(key, key_len) }?, unsafe { input(blob, blob_len) }?, unsafe {
                marker(last_save_marker, last_save_marker_len)
            }?)?;
        *o = handle(session);
        Ok(())
    })
}

/// The session's save marker (its random id and a counter that goes up
/// with every encrypt and decrypt), into `out_marker` of at least
/// `PQ_SAVE_MARKER_LEN` bytes. Store it for this contact after each save,
/// replacing the marker of any earlier session with them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_save_marker(
    session: *const Session,
    out_marker: *mut u8,
    out_marker_len: usize,
) -> u32 {
    guard(|| {
        let m = unsafe { obj(session) }?.save_marker()?;
        unsafe { write_marker(&m, out_marker, out_marker_len) }
    })
}

/// Whether the initiator signed the handshake with its hybrid identity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_initiator_signed(session: *const Session, out_flag: *mut bool) -> u32 {
    guard(|| {
        let o = unsafe { out(out_flag) }?;
        *o = unsafe { obj(session) }?.initiator_signed()?;
        Ok(())
    })
}

/// Whether this side can send now (a responder cannot before it receives).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_can_send(session: *const Session, out_flag: *mut bool) -> u32 {
    guard(|| {
        let o = unsafe { out(out_flag) }?;
        *o = unsafe { obj(session) }?.can_send()?;
        Ok(())
    })
}

/// The wire protocol version (1 classic identities, 2 hybrid).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_protocol_version(session: *const Session, out_version: *mut u8) -> u32 {
    guard(|| {
        let o = unsafe { out(out_version) }?;
        *o = unsafe { obj(session) }?.protocol_version()?;
        Ok(())
    })
}

/// Write the 60-digit safety number and a NUL to `out_digits`, a buffer of
/// `out_digits_len` bytes that must be at least `PQ_SAFETY_NUMBER_LEN + 1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_safety_number(
    session: *const Session,
    out_digits: *mut c_char,
    out_digits_len: usize,
) -> u32 {
    guard(|| {
        if out_digits.is_null() {
            return Err(PqError::InvalidArgument);
        }
        if out_digits_len < PQ_SAFETY_NUMBER_LEN + 1 {
            return Err(PqError::InvalidLength);
        }
        let s = unsafe { obj(session) }?.safety_number()?;
        let b = s.as_bytes();
        if b.len() != PQ_SAFETY_NUMBER_LEN {
            return Err(PqError::Internal);
        }
        // SAFETY: the caller provides `out_digits_len` (checked above) writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(b.as_ptr().cast::<c_char>(), out_digits, b.len());
            *out_digits.add(b.len()) = 0;
        }
        Ok(())
    })
}

/// The contact's public identity key (pin it).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_remote_identity(session: *const Session, out_key: *mut PqBytes) -> u32 {
    guard(|| {
        let o = unsafe { out_bytes(out_key) }?;
        *o = PqBytes::from_vec(unsafe { obj(session) }?.remote_identity()?);
        Ok(())
    })
}

/// Whether the post-quantum ratchet runs in this session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_has_post_quantum_ratchet(session: *const Session, out_flag: *mut bool) -> u32 {
    guard(|| {
        let o = unsafe { out(out_flag) }?;
        *o = unsafe { obj(session) }?.has_post_quantum_ratchet()?;
        Ok(())
    })
}

/// Free a session handle (NULL is ignored).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_session_free(session: *mut Session) {
    unsafe { release(session) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flag byte other than 0 or 1 is refused, never read as "off": a
    /// `require_initiator_signature` of 2 must not disable the requirement.
    #[test]
    fn out_of_range_flag_bytes_are_refused() {
        let mut o = PqSessionOptions {
            post_quantum_ratchet: 0,
            sign_initiator: 0,
            require_initiator_signature: 1,
            pinned_peer: std::ptr::null(),
            pinned_peer_len: 0,
            require_padding: 0,
        };
        assert!(unsafe { options(&o) }.expect("canonical flags").require_initiator_signature);
        for bad in [2u8, 3, 0x80, 0xFE, 0xFF] {
            for field in 0..4 {
                let mut o = PqSessionOptions { pinned_peer: std::ptr::null(), ..o };
                match field {
                    0 => o.post_quantum_ratchet = bad,
                    1 => o.sign_initiator = bad,
                    2 => o.require_initiator_signature = bad,
                    _ => o.require_padding = bad,
                }
                assert_eq!(unsafe { options(&o) }.err(), Some(PqError::InvalidArgument), "field {field} byte {bad:#x}");
            }
        }
        o.sign_initiator = 1;
        assert!(unsafe { options(&o) }.expect("canonical").sign_initiator);
    }

    /// Secrets are copied into an exact-size block (never reallocated from a
    /// `Vec` with spare capacity) and read back unchanged.
    #[test]
    fn secret_bytes_are_copied_exactly() {
        let mut v = Vec::with_capacity(4096);
        v.extend_from_slice(b"the first plaintext");
        let b = PqBytes::from_secret(Zeroizing::new(v));
        assert_eq!(b.len, 19);
        assert_eq!(unsafe { std::slice::from_raw_parts(b.ptr, b.len) }, b"the first plaintext");
        let empty = PqBytes::from_secret(Zeroizing::new(Vec::new()));
        assert!(empty.ptr.is_null() && empty.len == 0);
        drop(unsafe { Vec::from_raw_parts(b.ptr, b.len, b.len) });
    }

    #[test]
    fn constants_match_the_facade() {
        assert_eq!(PQ_SAVE_MARKER_LEN, embed::SAVE_MARKER_LEN);
        assert_eq!(PQ_STORAGE_KEY_LEN, embed::STORAGE_KEY_LEN);
        assert_eq!(PQ_HANDSHAKE_ID_LEN, embed::HANDSHAKE_ID_LEN);
    }

    #[test]
    fn error_messages_match_the_facade() {
        let all = [
            PqError::InvalidKey,
            PqError::InvalidLength,
            PqError::InvalidSignature,
            PqError::InvalidCiphertext,
            PqError::NonContributoryDh,
            PqError::Decrypt,
            PqError::Encrypt,
            PqError::UnknownPreKey,
            PqError::TooManySkippedMessages,
            PqError::DuplicateMessage,
            PqError::NoSendingChain,
            PqError::CounterExhausted,
            PqError::Malformed,
            PqError::UnsupportedVersion,
            PqError::MessageTooLarge,
            PqError::WrongSession,
            PqError::Downgrade,
            PqError::IdentityChanged,
            PqError::InvalidStorageKey,
            PqError::InvalidArgument,
            PqError::StaleState,
            PqError::NotPadded,
            PqError::SenderMismatch,
            PqError::SessionBehind,
            PqError::Internal,
        ];
        for e in all {
            // SAFETY: pq_error_message returns a static NUL-terminated string.
            let s = unsafe { std::ffi::CStr::from_ptr(pq_error_message(e.code())) };
            assert_eq!(s.to_str().ok(), Some(e.message()));
        }
    }
}
