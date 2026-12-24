//! Sealed sender: hide from the server who sent a message (v2 roadmap
//! Phase 6, SPEC §29).
//!
//! A server that delivers ordinary [`crate::wire`] messages learns who sent
//! each one: from the connection, and from the message itself (a prekey
//! message carries the sender's identity key, and every message carries a
//! ratchet public key that links it to the rest of the conversation). A
//! **sealed-sender envelope** encrypts the whole wire message, together
//! with a short id of the sender, to a key of the recipient's. The server
//! sees only which recipient key it is for and how big it is (one of a few
//! padded sizes).
//!
//! The envelope is encrypted with a fresh X25519 key *and* a fresh ML-KEM-768
//! encapsulation, so recording envelopes today and breaking X25519 with a
//! quantum computer later does not reveal who sent them. The recipient key
//! is signed by the recipient's hybrid (Ed25519 + ML-DSA-65) identity.
//!
//! ```
//! use cryptarch::{IdentityKeyPair, Padding, Session, sealed};
//! use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
//! use cryptarch::session::SessionOptions;
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//!
//! let alice_id = IdentityKeyPair::generate(&mut rng);
//! let bob_id = IdentityKeyPair::generate(&mut rng);
//! let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
//!
//! // Times are Unix seconds, from the app's clock.
//! let now: u64 = 1_800_000_000;
//! let week = 7 * 24 * 3600;
//!
//! // Bob publishes a recipient key next to his prekeys and keeps the secret half.
//! let (bob_sealed, published) = sealed::RecipientKeyPair::generate(&bob_id, 1, now + week, now, &mut rng)?;
//! let published = published.to_bytes();
//!
//! // Alice checks it is signed by the Bob she knows and not expired, then seals to it.
//! let bob_key = sealed::RecipientKey::from_bytes(&published)?.verify(bob_id.public(), now)?;
//! let (mut alice, first) = Session::initiate(&alice_id, &server.next_bundle(), b"hi Bob", &mut rng)?;
//! let envelope = sealed::seal(&bob_key, alice_id.public(), &first, Padding::default(), now, &mut rng)?;
//!
//! // The server routes on the recipient key id only.
//! assert_eq!(sealed::key_id(&envelope)?, bob_sealed.id());
//!
//! // Bob opens it and learns who it claims to be from. `accept_sealed`
//! // checks that the prekey message inside really is from that sender.
//! let sealed::Opened::Message(m) = sealed::open(&bob_sealed, &envelope, now)? else { unreachable!() };
//! let (mut bob, text) =
//!     Session::accept_sealed(&bob_id, &mut bob_prekeys, &m, &SessionOptions::default(), &mut rng)?;
//! assert_eq!(text, cryptarch::Received::Message(b"hi Bob".to_vec()));
//! # Ok::<(), cryptarch::Error>(())
//! ```
//!
//! **What authenticates the sender.** The envelope itself does not: anyone
//! can seal anything to Bob and name any sender. What a sender cannot fake
//! is the *content*: Bob decrypts it with the session of the named sender
//! ([`crate::Session::decrypt_sealed`]), or starts a session with
//! [`crate::Session::accept_sealed`], and both refuse
//! ([`Error::SenderMismatch`]) a sender id that is not that session's peer.
//! **Never pass the content of an envelope to plain `Session::accept` or
//! `Session::decrypt`**: they do not know what the envelope claimed, so a
//! sender could file their own session under someone else's name.
//! Abuse control (who may send sealed messages to whom, rate limits) needs
//! the server and is the application's job: see `docs/METADATA.md`.
//!
//! **Rotation.** Anyone who later steals a [`RecipientKeyPair`] and recorded
//! the envelopes sent to it learns who sent them (not what they said, which
//! the session protects). Every recipient key carries a signed `not_after`
//! time, checked at every step: [`RecipientKey::verify`] refuses an expired
//! key, so a server cannot keep handing out an old one; [`seal`] refuses a
//! [`SealingKey`] the sender cached past `not_after`; and [`open`] refuses
//! envelopes more than [`OPEN_GRACE`] after it, so a key the app forgot to
//! delete stops working (all [`Error::KeyExpired`]). A key valid for more
//! than [`MAX_KEY_LIFETIME`] (for example `not_after = u64::MAX`, "never")
//! is refused by `verify` ([`Error::InvalidKey`]): there is no lifetime
//! that never ends. Rotate recipient keys (for example weekly), give each a
//! new id, keep the old secret only until envelopes in flight have arrived,
//! then drop it.

use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::keys::{IdentityKey, IdentityKeyPair, IdentitySignature, Purpose};
use crate::padding::{self, ContentType, Padding};
use crate::primitives::aead::{Aead, ChaCha20Poly1305, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::primitives::kem::mlkem768;
use crate::primitives::{composite, dh, hash, kdf};
use crate::storage::{self, StorageKey};
use crate::wire::{self, Kind};

/// HKDF info prefix for an envelope key (SPEC §29.6).
pub const INFO: &[u8] = b"cryptarch_v2_SealedSender_X25519_ML-KEM-768";

/// Label hashed with an identity key to make its [`SenderId`].
const SENDER_ID_LABEL: &[u8] = b"cryptarch_v2_SenderId";

/// Largest message (a wire message from a [`crate::Session`]) that can be
/// sealed: the largest ratchet ciphertext plus room for any prekey message
/// fields.
pub const MAX_MESSAGE_LEN: usize = wire::MAX_CIPHERTEXT_LEN + 64 * 1024;

/// Largest framed plaintext inside an envelope.
const MAX_FRAMED_LEN: usize = SenderId::LEN + MAX_MESSAGE_LEN + padding::FRAME_OVERHEAD;

/// Length of the envelope's public header: version, kind, recipient key id,
/// ephemeral X25519 key, ML-KEM-768 ciphertext.
const HEADER_LEN: usize = 2 + 4 + 32 + mlkem768::CIPHERTEXT_LEN;

/// Bytes an envelope adds around the sealed message, before padding: the
/// header (1126), the length field (4), the AEAD tag (16), the sender id
/// (32) and the framing (2).
pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + 4 + TAG_LEN + SenderId::LEN + padding::FRAME_OVERHEAD;

/// Length of an encoded [`RecipientKey`].
pub const RECIPIENT_KEY_LEN: usize = 2 + 4 + 8 + 32 + mlkem768::ENCAPSULATION_KEY_LEN + composite::SIGNATURE_LEN;

/// Version of the saved [`RecipientKeyPair`] state. Version 2 added
/// `not_after`; version 1 blobs are refused.
const STATE_VERSION: u8 = 2;

/// The longest a recipient key may be valid, counted from when a sender
/// verifies it: 90 days. [`RecipientKey::verify`] refuses a key whose
/// `not_after` is further ahead ([`Error::InvalidKey`]), so a recipient
/// cannot publish a key that never expires (`not_after = u64::MAX`) or one
/// that would stay usable for years if its secret leaked. Rotate well
/// within this (weekly, say); the margin covers senders whose clocks run
/// slow.
pub const MAX_KEY_LIFETIME: u64 = 90 * 24 * 3600;

/// How long after a recipient key's `not_after` [`open`] still accepts
/// envelopes sealed to it: 30 days, for envelopes sealed just before
/// expiry that sit on the server while the recipient is offline. After
/// that `open` refuses them ([`Error::KeyExpired`]); delete the secret by
/// then.
pub const OPEN_GRACE: u64 = 30 * 24 * 3600;

/// A short, fixed-size name for an identity key, carried inside sealed
/// envelopes so the recipient knows which session a message belongs to:
/// `SHA-256("cryptarch_v2_SenderId" || Enc(IK))`.
///
/// Public information (anyone with the identity key can compute it), but
/// only the recipient ever sees it in an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SenderId([u8; 32]);

impl SenderId {
    /// Length in bytes.
    pub const LEN: usize = 32;

    /// The sender id of `identity`.
    pub fn of(identity: &IdentityKey) -> Self {
        Self(hash::sha256(&[SENDER_ID_LABEL, &identity.to_bytes()]))
    }

    /// Whether this is the id of `identity` (compared in constant time).
    pub fn matches(&self, identity: &IdentityKey) -> bool {
        self.0.ct_eq(&Self::of(identity).0).into()
    }

    /// The 32 bytes. Do not use an id from an envelope to look up or file
    /// a contact before [`crate::Session::accept_sealed`] or
    /// [`crate::Session::decrypt_sealed`] has confirmed it: until then it
    /// is only a claim.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Wrap 32 bytes stored earlier.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// The body a recipient key's signature covers: `id (4) || not_after (8)
/// || EncodeEC(X) || EncodeKEM(K)`.
fn signed_body(id: u32, not_after: u64, x25519: &dh::PublicKey, mlkem: &mlkem768::EncapsulationKey) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + 8 + 33 + 1 + mlkem768::ENCAPSULATION_KEY_LEN);
    codec::put_u32(&mut body, id);
    codec::put_u64(&mut body, not_after);
    body.extend_from_slice(&x25519.encode());
    body.push(mlkem768::KEY_TYPE_ID);
    body.extend_from_slice(&mlkem.to_bytes());
    body
}

/// A recipient's published sealed-sender key, signed by their identity.
/// Check it with [`Self::verify`] before sealing to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientKey {
    /// The recipient's id for this key (they may hold several while
    /// rotating). Visible to the server in every envelope.
    pub id: u32,
    /// Last moment (Unix time, seconds) at which senders may seal to this
    /// key. Signed.
    pub not_after: u64,
    /// X25519 public key.
    pub x25519: dh::PublicKey,
    /// ML-KEM-768 encapsulation key.
    pub mlkem: mlkem768::EncapsulationKey,
    /// Composite signature by the recipient's hybrid identity, purpose
    /// [`Purpose::SealedSenderKey`].
    pub signature: IdentitySignature,
}

impl RecipientKey {
    /// Check the signature against the recipient's identity (the one the
    /// sender has pinned for them) and that the key has not expired at
    /// `now` (Unix time, seconds, from the sender's clock), and return a key
    /// to seal to.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if the signature is not `owner`'s, or
    /// `owner` is a classic identity; [`Error::KeyExpired`] if `now` is
    /// after `not_after`; [`Error::InvalidKey`] if `not_after` is more than
    /// [`MAX_KEY_LIFETIME`] after `now`.
    pub fn verify(&self, owner: &IdentityKey, now: u64) -> Result<SealingKey> {
        owner.verify(
            Purpose::SealedSenderKey,
            &signed_body(self.id, self.not_after, &self.x25519, &self.mlkem),
            &self.signature,
        )?;
        if now > self.not_after {
            return Err(Error::KeyExpired);
        }
        if self.not_after - now > MAX_KEY_LIFETIME {
            return Err(Error::InvalidKey);
        }
        Ok(SealingKey {
            id: self.id,
            not_after: self.not_after,
            x25519: self.x25519,
            mlkem: self.mlkem.clone(),
            mlkem_hash: hash::sha256(&[&self.mlkem.to_bytes()]),
            recipient: SenderId::of(owner),
        })
    }

    /// `02 | 07 | id u32 | not_after u64 | X (32) | K (1184) | signature (3373)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECIPIENT_KEY_LEN);
        out.extend_from_slice(&[wire::VERSION_2, Kind::RecipientKey as u8]);
        codec::put_u32(&mut out, self.id);
        codec::put_u64(&mut out, self.not_after);
        out.extend_from_slice(&self.x25519.to_bytes());
        out.extend_from_slice(&self.mlkem.to_bytes());
        self.signature.write_to(&mut out);
        out
    }

    /// Strict inverse of [`Self::to_bytes`]. Does not check the signature.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a wrong kind, length or trailing bytes,
    /// [`Error::UnsupportedVersion`] for another version, and
    /// [`Error::InvalidKey`] for a key that does not parse.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if wire::expect(&mut r, Kind::RecipientKey)? != wire::VERSION_2 {
            return Err(Error::Malformed);
        }
        let id = r.u32()?;
        let not_after = r.u64()?;
        let x25519 = dh::PublicKey::from_canonical_bytes(r.array()?)?;
        let mlkem = mlkem768::EncapsulationKey::from_bytes(r.take(mlkem768::ENCAPSULATION_KEY_LEN)?)?;
        let signature = IdentitySignature::Hybrid(composite::Signature::from_slice(r.take(composite::SIGNATURE_LEN)?)?);
        r.finish()?;
        Ok(Self { id, not_after, x25519, mlkem, signature })
    }
}

/// A [`RecipientKey`] whose signature has been checked: what [`seal`]
/// takes. Bound to the recipient's identity, so an envelope sealed to it
/// opens only for that recipient.
#[derive(Clone, Debug)]
pub struct SealingKey {
    id: u32,
    not_after: u64,
    x25519: dh::PublicKey,
    mlkem: mlkem768::EncapsulationKey,
    mlkem_hash: [u8; 32],
    recipient: SenderId,
}

impl SealingKey {
    /// The recipient key id.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// When the key expires (Unix time, seconds). Fetch a new one from the
    /// recipient's server before then: [`seal`] refuses it afterwards.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}

/// The secret half of a recipient key. Wiped on drop, not `Clone`,
/// redacted `Debug`.
pub struct RecipientKeyPair {
    id: u32,
    not_after: u64,
    owner: SenderId,
    x25519: dh::PrivateKey,
    x25519_public: dh::PublicKey,
    mlkem: mlkem768::DecapsulationKey,
    mlkem_hash: [u8; 32],
}

impl ZeroizeOnDrop for RecipientKeyPair {}

impl fmt::Debug for RecipientKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientKeyPair").field("id", &self.id).finish_non_exhaustive()
    }
}

impl RecipientKeyPair {
    /// A new recipient key with id `id`, valid until `not_after` (Unix
    /// time, seconds), signed by `identity`. Returns the secret half to
    /// keep and the [`RecipientKey`] to publish.
    ///
    /// `now` is the recipient's clock. The same lifetime rules senders
    /// apply in [`RecipientKey::verify`] are checked here, so a recipient
    /// cannot publish a key every sender would refuse (and then receive
    /// nothing, with no local error).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a classic identity (sealed sender needs a
    /// hybrid one; upgrade with [`IdentityKeyPair::upgrade`]), or if
    /// `not_after` is more than [`MAX_KEY_LIFETIME`] after `now`;
    /// [`Error::KeyExpired`] if `not_after` is before `now`.
    pub fn generate<R: CryptoRng + ?Sized>(
        identity: &IdentityKeyPair,
        id: u32,
        not_after: u64,
        now: u64,
        rng: &mut R,
    ) -> Result<(Self, RecipientKey)> {
        if now > not_after {
            return Err(Error::KeyExpired);
        }
        if not_after - now > MAX_KEY_LIFETIME {
            return Err(Error::InvalidKey);
        }
        Self::generate_unchecked(identity, id, not_after, rng)
    }

    /// [`Self::generate`] without the lifetime checks. Only for tests that
    /// play a recipient who publishes a bad key on purpose; apps use
    /// [`Self::generate`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a classic identity.
    #[doc(hidden)]
    pub fn generate_unchecked<R: CryptoRng + ?Sized>(
        identity: &IdentityKeyPair,
        id: u32,
        not_after: u64,
        rng: &mut R,
    ) -> Result<(Self, RecipientKey)> {
        if !identity.is_hybrid() {
            return Err(Error::InvalidKey);
        }
        let x25519 = dh::PrivateKey::generate(rng);
        let mlkem = mlkem768::DecapsulationKey::generate(rng);
        let x25519_public = x25519.public_key();
        let ek = mlkem.encapsulation_key();
        let signature =
            identity.sign_for(Purpose::SealedSenderKey, &signed_body(id, not_after, &x25519_public, &ek), rng)?;
        let pair = Self::from_parts(id, not_after, SenderId::of(identity.public()), x25519, mlkem);
        Ok((pair, RecipientKey { id, not_after, x25519: x25519_public, mlkem: ek, signature }))
    }

    fn from_parts(
        id: u32,
        not_after: u64,
        owner: SenderId,
        x25519: dh::PrivateKey,
        mlkem: mlkem768::DecapsulationKey,
    ) -> Self {
        let mlkem_hash = hash::sha256(&[&mlkem.encapsulation_key().to_bytes()]);
        Self { id, not_after, owner, x25519_public: x25519.public_key(), x25519, mlkem, mlkem_hash }
    }

    /// The key id, as [`key_id`] reads it from envelopes.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The signed expiry this key was published with (Unix time, seconds).
    /// [`open`] refuses envelopes to it from [`OPEN_GRACE`] after this.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Encrypt for storage under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Encrypt`] only if the AEAD itself fails.
    pub fn export_encrypted<R: CryptoRng + ?Sized>(&self, key: &StorageKey, rng: &mut R) -> Result<Vec<u8>> {
        let mut state = Zeroizing::new(Vec::with_capacity(1 + 4 + 8 + 32 + 32 + mlkem768::SEED_LEN));
        state.push(STATE_VERSION);
        codec::put_u32(&mut state, self.id);
        codec::put_u64(&mut state, self.not_after);
        state.extend_from_slice(self.owner.as_bytes());
        state.extend_from_slice(self.x25519.to_bytes().as_ref());
        state.extend_from_slice(self.mlkem.to_seed().as_ref());
        storage::seal(key, storage::Kind::SealedSender, &state, rng)
    }

    /// Restore a key saved with [`Self::export_encrypted`].
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong key or a modified blob,
    /// [`Error::Malformed`] for another kind of blob or bad contents,
    /// [`Error::UnsupportedVersion`] for another format version (including
    /// version 1, saved before keys stored their expiry).
    pub fn import_encrypted(key: &StorageKey, bytes: &[u8]) -> Result<Self> {
        let state = storage::open(key, storage::Kind::SealedSender, bytes)?;
        let mut r = Reader::new(&state);
        if r.u8()? != STATE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let id = r.u32()?;
        let not_after = r.u64()?;
        let owner = SenderId(r.array()?);
        let x25519 = dh::PrivateKey::from_bytes(*Zeroizing::new(r.array::<32>()?));
        let mlkem = mlkem768::DecapsulationKey::from_seed_slice(r.take(mlkem768::SEED_LEN)?)?;
        r.finish()?;
        Ok(Self::from_parts(id, not_after, owner, x25519, mlkem))
    }
}

/// The envelope key and nonce: HKDF-SHA-256 over `ss_KEM || ss_DH` with
/// info `INFO || recipient id || X_R || SHA-256(K_R) || header` (SPEC §29.6).
fn derive(
    ss_kem: &[u8; 32],
    ss_dh: &[u8; 32],
    recipient: &SenderId,
    x25519: &dh::PublicKey,
    mlkem_hash: &[u8; 32],
    header: &[u8],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN])> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_kem);
    ikm[32..].copy_from_slice(ss_dh);
    let mut info = Vec::with_capacity(INFO.len() + 32 + 32 + 32 + header.len());
    info.extend_from_slice(INFO);
    info.extend_from_slice(recipient.as_bytes());
    info.extend_from_slice(&x25519.to_bytes());
    info.extend_from_slice(mlkem_hash);
    info.extend_from_slice(header);
    let mut okm = Zeroizing::new([0u8; KEY_LEN + NONCE_LEN]);
    kdf::hkdf(kdf::Hash::Sha256, None, ikm.as_ref(), &info, okm.as_mut())?;
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(&okm[..KEY_LEN]);
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(&okm[KEY_LEN..]);
    Ok((k, n))
}

fn seal_framed<R: CryptoRng + ?Sized>(to: &SealingKey, framed: &[u8], rng: &mut R) -> Result<Vec<u8>> {
    let e = dh::PrivateKey::generate(rng);
    let ss_dh = e.diffie_hellman(&to.x25519)?;
    let (ct, ss_kem) = to.mlkem.encapsulate(rng);
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&[wire::VERSION_2, Kind::SealedEnvelope as u8]);
    codec::put_u32(&mut header, to.id);
    header.extend_from_slice(&e.public_key().to_bytes());
    header.extend_from_slice(&ct);
    let (k, n) = derive(ss_kem.as_bytes(), ss_dh.as_bytes(), &to.recipient, &to.x25519, &to.mlkem_hash, &header)?;
    let sealed = ChaCha20Poly1305::seal(&k, &n, &header, framed)?;
    let mut out = header;
    out.reserve(4 + sealed.len());
    codec::put_bytes_u32(&mut out, &sealed)?;
    Ok(out)
}

/// Seal `message` (normally the wire bytes from [`crate::Session::encrypt`])
/// from `sender` to the recipient of `to`, padded with `padding`. `now` is
/// the sender's clock (Unix time, seconds).
///
/// # Errors
///
/// [`Error::KeyExpired`] if `now` is after `to`'s `not_after` (fetch and
/// verify a fresh key), [`Error::MessageTooLarge`] for a message over
/// [`MAX_MESSAGE_LEN`], [`Error::NonContributoryDh`] / [`Error::Encrypt`]
/// if a primitive fails.
pub fn seal<R: CryptoRng + ?Sized>(
    to: &SealingKey,
    sender: &IdentityKey,
    message: &[u8],
    padding: Padding,
    now: u64,
    rng: &mut R,
) -> Result<Vec<u8>> {
    if now > to.not_after {
        return Err(Error::KeyExpired);
    }
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Error::MessageTooLarge);
    }
    let mut content = Zeroizing::new(Vec::with_capacity(SenderId::LEN + message.len()));
    content.extend_from_slice(SenderId::of(sender).as_bytes());
    content.extend_from_slice(message);
    let framed = padding::frame(ContentType::Message, &content, padding, MAX_FRAMED_LEN);
    seal_framed(to, &framed, rng)
}

/// A **cover envelope**: to the server it looks exactly like [`seal`] of a
/// `len`-byte message to the same recipient; the recipient's [`open`]
/// returns [`Opened::Cover`]. Needs no session. When and to whom to send
/// them is the application's policy (`docs/METADATA.md`).
///
/// # Errors
///
/// As [`seal`].
pub fn seal_cover<R: CryptoRng + ?Sized>(
    to: &SealingKey,
    len: usize,
    padding: Padding,
    now: u64,
    rng: &mut R,
) -> Result<Vec<u8>> {
    if now > to.not_after {
        return Err(Error::KeyExpired);
    }
    if len > MAX_MESSAGE_LEN {
        return Err(Error::MessageTooLarge);
    }
    let framed = padding::frame_cover(SenderId::LEN + len, padding, MAX_FRAMED_LEN);
    seal_framed(to, &framed, rng)
}

/// The recipient key id an envelope is sealed to, so the recipient can
/// pick the right [`RecipientKeyPair`] while rotating. This is all a
/// server can read from an envelope (besides its size).
///
/// # Errors
///
/// [`Error::Malformed`] if the bytes are not a sealed-sender envelope,
/// [`Error::UnsupportedVersion`] for another version.
pub fn key_id(envelope: &[u8]) -> Result<u32> {
    let mut r = Reader::new(envelope);
    wire::expect(&mut r, Kind::SealedEnvelope)?;
    r.u32()
}

/// What [`open`] found in an envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opened {
    /// A sealed message.
    Message(SealedMessage),
    /// A cover envelope ([`seal_cover`]): throw it away.
    Cover,
}

/// A message taken out of a sealed-sender envelope. The sender is only a
/// *claim* until the message decrypts in that sender's session
/// ([`crate::Session::decrypt_sealed`] or
/// [`crate::Session::accept_sealed`], which check it). The fields are
/// private so that a value can only come from [`open`] and the two checked
/// calls are the natural way to use it; [`Self::unverified_message`] is for
/// code that has to route the bytes itself and must do the sender check
/// on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMessage {
    pub(crate) sender: SenderId,
    pub(crate) message: Vec<u8>,
}

impl SealedMessage {
    /// Who the envelope says sent it (a claim, see the type's docs).
    pub fn sender(&self) -> SenderId {
        self.sender
    }

    /// The sealed bytes (normally a [`crate::wire`] message), **without any
    /// check that they came from [`Self::sender`]**. Prefer
    /// [`crate::Session::decrypt_sealed`] and
    /// [`crate::Session::accept_sealed`]; if you decrypt these bytes with a
    /// plain `decrypt` or `accept`, you must first compare the sender with
    /// the session's peer yourself ([`SenderId::matches`]).
    pub fn unverified_message(&self) -> &[u8] {
        &self.message
    }
}

/// Open an envelope sealed to `keys`. `now` is the recipient's clock (Unix
/// time, seconds).
///
/// # Errors
///
/// [`Error::Malformed`] / [`Error::UnsupportedVersion`] for bytes that are
/// not an envelope (or a bad framing inside one), [`Error::UnknownPreKey`]
/// for an envelope sealed to another key id, [`Error::KeyExpired`] if `now`
/// is more than [`OPEN_GRACE`] after the key's `not_after`, [`Error::InvalidKey`] /
/// [`Error::NonContributoryDh`] for a bad ephemeral key, and
/// [`Error::Decrypt`] for an envelope not sealed to this key or modified in
/// transit.
pub fn open(keys: &RecipientKeyPair, envelope: &[u8], now: u64) -> Result<Opened> {
    let mut r = Reader::new(envelope);
    if wire::expect(&mut r, Kind::SealedEnvelope)? != wire::VERSION_2 {
        return Err(Error::Malformed);
    }
    if r.u32()? != keys.id {
        return Err(Error::UnknownPreKey);
    }
    if now > keys.not_after.saturating_add(OPEN_GRACE) {
        return Err(Error::KeyExpired);
    }
    let e = dh::PublicKey::from_canonical_bytes(r.array()?)?;
    let ct = r.take(mlkem768::CIPHERTEXT_LEN)?;
    let sealed = r.bytes_u32(MAX_FRAMED_LEN + TAG_LEN)?;
    r.finish()?;
    if sealed.len() < TAG_LEN + padding::FRAME_OVERHEAD {
        return Err(Error::Malformed);
    }
    let header = &envelope[..HEADER_LEN];
    let ss_dh = keys.x25519.diffie_hellman(&e)?;
    let ss_kem = keys.mlkem.decapsulate(ct)?;
    let (k, n) =
        derive(ss_kem.as_bytes(), ss_dh.as_bytes(), &keys.owner, &keys.x25519_public, &keys.mlkem_hash, header)?;
    let framed = Zeroizing::new(ChaCha20Poly1305::open(&k, &n, header, sealed)?);
    match padding::unframe(&framed)? {
        (ContentType::Cover, _) => Ok(Opened::Cover),
        (ContentType::Message, content) => {
            if content.len() < SenderId::LEN {
                return Err(Error::Malformed);
            }
            let mut sender = [0u8; 32];
            sender.copy_from_slice(&content[..SenderId::LEN]);
            Ok(Opened::Message(SealedMessage { sender: SenderId(sender), message: content[SenderId::LEN..].to_vec() }))
        }
    }
}
