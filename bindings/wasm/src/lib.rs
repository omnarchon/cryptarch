//! WebAssembly bindings for cryptarch, for browsers and Node.js.
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! A thin wasm-bindgen layer over `cryptarch-embed`. Byte strings are
//! `Uint8Array`s; errors are thrown as `Error` objects with
//! `name === "PqError"`, a numeric `code` (the same codes as every other
//! binding) and a `kind` such as `"Decrypt"`. Build the npm package with
//! `bindings/wasm/build.sh`; `js/indexeddb-store.js` saves state in the
//! browser.

use std::sync::Arc;

use cryptarch_embed::{self as embed, PqError, SecretBytes, SessionOptions};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** Options for `Session.initiate` and `Session.accept`. All optional. */
export interface SessionOptions {
  /** Initiator only. EXPERIMENTAL: run the post-quantum (SPQR) ratchet. */
  postQuantumRatchet?: boolean;
  /** Initiator only: sign the handshake with the hybrid identity. */
  signInitiator?: boolean;
  /** Responder only: refuse unsigned prekey messages. */
  requireInitiatorSignature?: boolean;
  /** The contact's pinned public identity key. */
  pinnedPeer?: Uint8Array;
  /** Refuse an unpadded session (padding is on by default for hybrid identities). */
  requirePadding?: boolean;
}
/** What to give the server; see the README. */
export interface PreKeyUpload {
  identity: Uint8Array;
  bundles: Uint8Array[];
  lastResortBundle: Uint8Array;
}
/** A blob and the save marker that describes it (see `exportWithMarker`). */
export interface SavedState { blob: Uint8Array; saveMarker: Uint8Array; }
export interface InitiatedSession { session: Session; message: Uint8Array; }
/** `plaintext` is `undefined` if the first message was a cover message: show nothing. */
export interface AcceptedSession { session: Session; plaintext: Uint8Array | undefined; }
/** Thrown by every function that can fail. */
export interface PqError extends Error { name: "PqError"; code: number; kind: string; }
"#;

fn js_err(e: PqError) -> JsValue {
    let err = js_sys::Error::new(e.message());
    err.set_name("PqError");
    // Reflect::set only fails on frozen objects; a fresh Error is not.
    let _ = Reflect::set(&err, &"code".into(), &e.code().into());
    let _ = Reflect::set(&err, &"kind".into(), &format!("{e:?}").into());
    err.into()
}

type JsResult<T> = Result<T, JsValue>;

fn set(obj: &Object, key: &str, value: &JsValue) -> JsResult<()> {
    Reflect::set(obj, &key.into(), value).map(drop)
}

const OPTION_KEYS: [&str; 5] =
    ["postQuantumRatchet", "signInitiator", "requireInitiatorSignature", "pinnedPeer", "requirePadding"];

/// A boolean option: absent (`undefined`) means `false`; anything other
/// than `true` or `false` is refused, so a string `"true"` from a config
/// file never silently turns a security check off (review M1).
fn bool_prop(obj: &JsValue, key: &str) -> JsResult<bool> {
    let v = Reflect::get(obj, &key.into())?;
    if v.is_undefined() {
        return Ok(false);
    }
    v.as_bool().ok_or_else(|| js_err(PqError::InvalidArgument))
}

/// Read `SessionOptions` strictly: unknown keys (typos) and values of the
/// wrong type throw `InvalidArgument`.
fn options(value: &JsValue) -> JsResult<SessionOptions> {
    if value.is_undefined() || value.is_null() {
        return Ok(SessionOptions::default());
    }
    if !value.is_object() {
        return Err(js_err(PqError::InvalidArgument));
    }
    for key in Object::keys(value.unchecked_ref::<Object>()).iter() {
        let known = key.as_string().is_some_and(|k| OPTION_KEYS.contains(&k.as_str()));
        if !known {
            return Err(js_err(PqError::InvalidArgument));
        }
    }
    let pinned = Reflect::get(value, &"pinnedPeer".into())?;
    let pinned_peer = if pinned.is_undefined() || pinned.is_null() {
        None
    } else {
        Some(pinned.dyn_into::<Uint8Array>().map_err(|_| js_err(PqError::InvalidArgument))?.to_vec())
    };
    Ok(SessionOptions {
        post_quantum_ratchet: bool_prop(value, "postQuantumRatchet")?,
        sign_initiator: bool_prop(value, "signInitiator")?,
        require_initiator_signature: bool_prop(value, "requireInitiatorSignature")?,
        pinned_peer,
        require_padding: bool_prop(value, "requirePadding")?,
    })
}

/// Copy a secret straight into a JS `Uint8Array`; the Wasm-side copy is
/// wiped when `secret` drops, so no plaintext is left in linear memory
/// (review L1). wasm-bindgen's own `Vec<u8>` return would free it unwiped.
fn secret_out(secret: &SecretBytes) -> Uint8Array {
    Uint8Array::from(secret.as_slice())
}

/// A save marker from JS: a `Uint8Array`, or `null` when there is none.
/// Anything else, `undefined` included, is refused, so forgetting the
/// argument cannot turn the staleness check off silently.
fn marker_in(value: &JsValue) -> JsResult<Option<Vec<u8>>> {
    if value.is_null() {
        return Ok(None);
    }
    let m = value.dyn_ref::<Uint8Array>().ok_or_else(|| js_err(PqError::InvalidArgument))?;
    Ok(Some(m.to_vec()))
}

/// The facade's API version (bumped on breaking changes).
#[wasm_bindgen(js_name = apiVersion)]
pub fn api_version() -> u32 {
    embed::api_version()
}

/// A fresh random 32-byte storage key. In a browser, keep it wrapped by a
/// non-extractable WebCrypto key (see `js/indexeddb-store.js`).
#[wasm_bindgen(js_name = generateStorageKey)]
pub fn generate_storage_key() -> Uint8Array {
    secret_out(&embed::generate_storage_key())
}

/// The kind of wire bytes, from their prefix only.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// Starts a session: `Session.accept` if there is none with this contact yet.
    PreKeyMessage = 1,
    /// A message in an established session: `session.decrypt`.
    Message = 2,
    /// A prekey bundle.
    PreKeyBundle = 3,
    /// A published identity upgrade.
    IdentityUpgrade = 5,
    /// A sealed-sender envelope.
    SealedEnvelope = 6,
    /// A recipient's sealed-sender key.
    RecipientKey = 7,
    /// A kind this version does not know yet.
    Other = 255,
}

/// Classify wire bytes.
#[wasm_bindgen(js_name = messageKind)]
pub fn message_kind(bytes: Vec<u8>) -> JsResult<MessageKind> {
    Ok(match embed::message_kind(bytes).map_err(js_err)? {
        embed::MessageKind::PreKeyMessage => MessageKind::PreKeyMessage,
        embed::MessageKind::Message => MessageKind::Message,
        embed::MessageKind::PreKeyBundle => MessageKind::PreKeyBundle,
        embed::MessageKind::IdentityUpgrade => MessageKind::IdentityUpgrade,
        embed::MessageKind::SealedEnvelope => MessageKind::SealedEnvelope,
        embed::MessageKind::RecipientKey => MessageKind::RecipientKey,
        embed::MessageKind::Other => MessageKind::Other,
    })
}

/// The 32-byte replay-cache id of a prekey message. Keep the ids of the
/// handshakes you accepted and refuse a repeat before calling `accept`.
#[wasm_bindgen(js_name = handshakeId)]
pub fn handshake_id(bytes: Vec<u8>) -> JsResult<Vec<u8>> {
    embed::handshake_id(bytes).map_err(js_err)
}

/// The 60-digit safety number for two public identity keys.
#[wasm_bindgen(js_name = safetyNumber)]
pub fn safety_number(local_public_key: Vec<u8>, remote_public_key: Vec<u8>) -> JsResult<String> {
    embed::safety_number(local_public_key, remote_public_key).map_err(js_err)
}

/// A long-term hybrid (Ed25519 + ML-DSA-65) identity.
#[wasm_bindgen]
#[derive(Debug)]
pub struct Identity(Arc<embed::Identity>);

#[wasm_bindgen]
impl Identity {
    /// A new hybrid identity.
    pub fn generate() -> Identity {
        Identity(embed::Identity::generate())
    }

    /// Restore an identity saved with `exportEncrypted`.
    #[wasm_bindgen(js_name = importEncrypted)]
    pub fn import_encrypted(storage_key: Vec<u8>, blob: Vec<u8>) -> JsResult<Identity> {
        embed::Identity::import_encrypted(Zeroizing::new(storage_key), blob).map(Identity).map_err(js_err)
    }

    /// Encrypt the private identity for storage.
    #[wasm_bindgen(js_name = exportEncrypted)]
    pub fn export_encrypted(&self, storage_key: Vec<u8>) -> JsResult<Vec<u8>> {
        self.0.export_encrypted(Zeroizing::new(storage_key)).map_err(js_err)
    }

    /// The public identity key.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }

    /// Whether the identity has its post-quantum half.
    #[wasm_bindgen(js_name = isHybrid)]
    pub fn is_hybrid(&self) -> bool {
        self.0.is_hybrid()
    }
}

/// The private half of a user's prekeys. Save it after every change,
/// including after every `Session.accept`.
#[wasm_bindgen]
#[derive(Debug)]
pub struct PreKeyStore(Arc<embed::PreKeyStore>);

fn bytes(v: &[u8]) -> JsValue {
    Uint8Array::from(v).into()
}

fn saved_state(saved: embed::SavedState) -> JsResult<JsValue> {
    let obj = Object::new();
    set(&obj, "blob", &bytes(&saved.blob))?;
    set(&obj, "saveMarker", &bytes(&saved.save_marker))?;
    Ok(obj.into())
}

#[wasm_bindgen]
impl PreKeyStore {
    /// Create prekeys with `oneTimePrekeys` one-time prekeys of each kind.
    #[wasm_bindgen(constructor)]
    pub fn new(identity: &Identity, one_time_prekeys: u32) -> JsResult<PreKeyStore> {
        embed::PreKeyStore::new(&identity.0, one_time_prekeys).map(PreKeyStore).map_err(js_err)
    }

    /// Restore prekeys saved with `exportEncrypted`. `lastSaveMarker` is
    /// the `saveMarker()` of the newest store saved, or `null` if none.
    #[wasm_bindgen(js_name = importEncrypted)]
    pub fn import_encrypted(
        storage_key: Vec<u8>,
        blob: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array | null")] last_save_marker: JsValue,
    ) -> JsResult<PreKeyStore> {
        embed::PreKeyStore::import_encrypted(Zeroizing::new(storage_key), blob, marker_in(&last_save_marker)?)
            .map(PreKeyStore)
            .map_err(js_err)
    }

    /// The save marker (24 bytes: the store's id and a counter); keep the
    /// newest saved one and pass it to `importEncrypted`.
    #[wasm_bindgen(js_name = saveMarker)]
    pub fn save_marker(&self) -> JsResult<Vec<u8>> {
        self.0.save_marker().map_err(js_err)
    }

    /// Encrypt the private prekeys for storage.
    #[wasm_bindgen(js_name = exportEncrypted)]
    pub fn export_encrypted(&self, storage_key: Vec<u8>) -> JsResult<Vec<u8>> {
        self.0.export_encrypted(Zeroizing::new(storage_key)).map_err(js_err)
    }

    /// `exportEncrypted` and `saveMarker` in one step, so the marker always
    /// describes the blob. Prefer this when saving.
    #[wasm_bindgen(js_name = exportWithMarker, unchecked_return_type = "SavedState")]
    pub fn export_with_marker(&self, storage_key: Vec<u8>) -> JsResult<JsValue> {
        saved_state(self.0.export_with_marker(Zeroizing::new(storage_key)).map_err(js_err)?)
    }

    /// Everything the server should hold for this user now.
    #[wasm_bindgen(unchecked_return_type = "PreKeyUpload")]
    pub fn upload(&self, identity: &Identity) -> JsResult<JsValue> {
        let up = self.0.upload(&identity.0).map_err(js_err)?;
        let obj = Object::new();
        set(&obj, "identity", &bytes(&up.identity))?;
        let list: Array = up.bundles.iter().map(|b| bytes(b)).collect();
        set(&obj, "bundles", &list)?;
        set(&obj, "lastResortBundle", &bytes(&up.last_resort_bundle))?;
        Ok(obj.into())
    }

    /// Add `count` one-time prekeys of each kind; upload again afterwards.
    #[wasm_bindgen(js_name = addOneTimePrekeys)]
    pub fn add_one_time_prekeys(&self, identity: &Identity, count: u32) -> JsResult<()> {
        self.0.add_one_time_prekeys(&identity.0, count).map_err(js_err)
    }

    /// Rotate the signed and last-resort prekeys; upload again afterwards.
    #[wasm_bindgen(js_name = rotateSignedPrekeys)]
    pub fn rotate_signed_prekeys(&self, identity: &Identity) -> JsResult<()> {
        self.0.rotate_signed_prekeys(&identity.0).map_err(js_err)
    }

    /// How many one-time bundles remain.
    #[wasm_bindgen(js_name = oneTimePrekeysRemaining)]
    pub fn one_time_prekeys_remaining(&self) -> JsResult<u32> {
        self.0.one_time_prekeys_remaining().map_err(js_err)
    }
}

/// An end-to-end encrypted conversation with one contact. Save it after
/// every `encrypt` and `decrypt`.
#[wasm_bindgen]
#[derive(Debug)]
pub struct Session(Arc<embed::Session>);

#[wasm_bindgen]
impl Session {
    /// Start a session from a bundle and encrypt the first message.
    #[wasm_bindgen(unchecked_return_type = "InitiatedSession")]
    pub fn initiate(
        identity: &Identity,
        bundle: Vec<u8>,
        first_message: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "SessionOptions | undefined")] options: JsValue,
    ) -> JsResult<JsValue> {
        let r = embed::initiate_session(&identity.0, bundle, Zeroizing::new(first_message), self::options(&options)?)
            .map_err(js_err)?;
        let obj = Object::new();
        set(&obj, "session", &Session(r.session).into())?;
        set(&obj, "message", &bytes(&r.message))?;
        Ok(obj.into())
    }

    /// Accept a session from a prekey message.
    #[wasm_bindgen(unchecked_return_type = "AcceptedSession")]
    pub fn accept(
        identity: &Identity,
        prekeys: &PreKeyStore,
        message: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "SessionOptions | undefined")] options: JsValue,
    ) -> JsResult<JsValue> {
        let r = embed::accept_session(&identity.0, &prekeys.0, message, self::options(&options)?).map_err(js_err)?;
        let obj = Object::new();
        set(&obj, "session", &Session(r.session).into())?;
        let plaintext = r.plaintext.as_ref().map_or(JsValue::UNDEFINED, |p| secret_out(p).into());
        set(&obj, "plaintext", &plaintext)?;
        Ok(obj.into())
    }

    /// Restore a session saved with `exportEncrypted`. `lastSaveMarker` is
    /// the `saveMarker()` of the newest blob saved for this contact, or
    /// `null` if none.
    #[wasm_bindgen(js_name = importEncrypted)]
    pub fn import_encrypted(
        storage_key: Vec<u8>,
        blob: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array | null")] last_save_marker: JsValue,
    ) -> JsResult<Session> {
        embed::Session::import_encrypted(Zeroizing::new(storage_key), blob, marker_in(&last_save_marker)?)
            .map(Session)
            .map_err(js_err)
    }

    /// The save marker (24 bytes: the session's random id and a counter
    /// that goes up with every encrypt and decrypt). After each save, keep
    /// it for this contact (replacing any earlier session's) and pass it to
    /// `importEncrypted`: an older blob, or one of another session, is
    /// refused with `StaleState`, because continuing from it would lose the
    /// messages sent since it was saved, or decrypt nothing at all if it is
    /// older than a ratchet step.
    #[wasm_bindgen(js_name = saveMarker)]
    pub fn save_marker(&self) -> JsResult<Vec<u8>> {
        self.0.save_marker().map_err(js_err)
    }

    /// Encrypt the session for storage (overwrite the previous blob).
    #[wasm_bindgen(js_name = exportEncrypted)]
    pub fn export_encrypted(&self, storage_key: Vec<u8>) -> JsResult<Vec<u8>> {
        self.0.export_encrypted(Zeroizing::new(storage_key)).map_err(js_err)
    }

    /// `exportEncrypted` and `saveMarker` in one step, so the marker always
    /// describes the blob. Prefer this when saving.
    #[wasm_bindgen(js_name = exportWithMarker, unchecked_return_type = "SavedState")]
    pub fn export_with_marker(&self, storage_key: Vec<u8>) -> JsResult<JsValue> {
        saved_state(self.0.export_with_marker(Zeroizing::new(storage_key)).map_err(js_err)?)
    }

    /// Encrypt a message.
    pub fn encrypt(&self, plaintext: Vec<u8>) -> JsResult<Vec<u8>> {
        self.0.encrypt(Zeroizing::new(plaintext)).map_err(js_err)
    }

    /// Decrypt a message: the plaintext, or `undefined` for a cover
    /// message (show nothing). On error the session is unchanged.
    pub fn decrypt(&self, message: Vec<u8>) -> JsResult<Option<Uint8Array>> {
        self.0.decrypt(message).map(|p| p.as_ref().map(secret_out)).map_err(js_err)
    }

    /// Encrypt a cover message that looks like a real `len`-byte message.
    #[wasm_bindgen(js_name = encryptCover)]
    pub fn encrypt_cover(&self, len: u32) -> JsResult<Vec<u8>> {
        self.0.encrypt_cover(len).map_err(js_err)
    }

    /// Whether this session pads its messages (and can send cover messages).
    #[wasm_bindgen(js_name = isPadded)]
    pub fn is_padded(&self) -> JsResult<bool> {
        self.0.is_padded().map_err(js_err)
    }

    /// The 60-digit safety number.
    #[wasm_bindgen(js_name = safetyNumber)]
    pub fn safety_number(&self) -> JsResult<String> {
        self.0.safety_number().map_err(js_err)
    }

    /// The contact's public identity key (pin it).
    #[wasm_bindgen(js_name = remoteIdentity)]
    pub fn remote_identity(&self) -> JsResult<Vec<u8>> {
        self.0.remote_identity().map_err(js_err)
    }

    /// Whether this side can send now.
    #[wasm_bindgen(js_name = canSend)]
    pub fn can_send(&self) -> JsResult<bool> {
        self.0.can_send().map_err(js_err)
    }

    /// Whether the post-quantum ratchet runs in this session.
    #[wasm_bindgen(js_name = hasPostQuantumRatchet)]
    pub fn has_post_quantum_ratchet(&self) -> JsResult<bool> {
        self.0.has_post_quantum_ratchet().map_err(js_err)
    }

    /// Whether the initiator signed the handshake.
    #[wasm_bindgen(js_name = initiatorSigned)]
    pub fn initiator_signed(&self) -> JsResult<bool> {
        self.0.initiator_signed().map_err(js_err)
    }
}
