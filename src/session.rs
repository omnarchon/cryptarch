//! Sessions: the type most applications use.
//!
//! A [`Session`] wraps the PQXDH handshake and the Double Ratchet behind
//! four calls (`initiate`, `accept`, `encrypt`, `decrypt`) that take and
//! return **wire bytes** in the versioned [`crate::wire`] format, plus
//! encrypted save / restore and safety numbers.
//!
//! ```
//! use pqratchet::{IdentityKeyPair, Session, StorageKey};
//! use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//!
//! let alice_id = IdentityKeyPair::generate(&mut rng);
//! let bob_id = IdentityKeyPair::generate(&mut rng);
//! let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
//! let bundle = pqratchet::wire::encode_bundle(&server.next_bundle()); // what the server sends Alice
//!
//! // Alice starts a session and her first message in one step.
//! let bundle = pqratchet::wire::decode_bundle(&bundle)?;
//! let (mut alice, first) = Session::initiate(&alice_id, &bundle, b"hi Bob", &mut rng)?;
//!
//! // Bob accepts it. Used one-time prekeys are deleted only if it decrypts.
//! let (mut bob, text) = Session::accept(&bob_id, &mut bob_prekeys, &first, &mut rng)?;
//! assert_eq!(text, b"hi Bob");
//!
//! let reply = bob.encrypt(b"hi Alice")?;
//! assert_eq!(alice.decrypt(&reply, &mut rng)?, b"hi Alice");
//!
//! // Both see the same safety number.
//! assert_eq!(alice.safety_number(), bob.safety_number());
//!
//! // Save and restore (always overwrite the previous save).
//! let key = StorageKey::generate(&mut rng);
//! let saved = alice.export_encrypted(&key, &mut rng)?;
//! let mut alice = Session::import_encrypted(&key, &saved)?;
//! let m = alice.encrypt(b"still here")?;
//! assert_eq!(bob.decrypt(&m, &mut rng)?, b"still here");
//! # Ok::<(), pqratchet::Error>(())
//! ```

use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::handshake::{self, InitialMessage, PreKeyBundle, PreKeySecrets};
use crate::keys::{IdentityKey, IdentityKeyPair};
#[cfg(feature = "experimental-spqr")]
use crate::pq_ratchet::TripleRatchet;
use crate::ratchet::{DoubleRatchet, RatchetConfig};
use crate::safety::SafetyNumber;
use crate::storage::{self, StorageKey};
#[cfg(feature = "experimental-spqr")]
use crate::wire::PqPreKeyMessage;
use crate::wire::{self, Incoming, PreKeyMessage};

/// Appended to the handshake's `AD = IK_A || IK_B` before it seeds the
/// ratchet, binding every message to this session format and wire version
/// (PQXDH §3.3 allows extra information in AD).
pub const AD_LABEL: &[u8] = b"pqratchet_Session_v1";

/// The label for post-quantum (Triple Ratchet) sessions; differs from
/// [`AD_LABEL`] so the two kinds of session can never be confused.
#[cfg(feature = "experimental-spqr")]
pub const PQ_AD_LABEL: &[u8] = b"pqratchet_Session_v1_TripleRatchet";

/// Version of the session state inside a storage blob: 1 for classic
/// sessions (unchanged since M3), 2 for post-quantum ones.
const STATE_VERSION: u8 = 1;
#[cfg(feature = "experimental-spqr")]
const STATE_VERSION_PQ: u8 = 2;

/// The ratchet a session runs. The Triple Ratchet is boxed (it holds
/// ML-KEM state); the classic one stays inline as before.
#[allow(clippy::large_enum_variant)]
enum Engine {
    Classic(DoubleRatchet),
    #[cfg(feature = "experimental-spqr")]
    Triple(alloc::boxed::Box<TripleRatchet>),
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Engine::Classic(r) => r.fmt(f),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => r.fmt(f),
        }
    }
}

/// One side of an end-to-end encrypted conversation.
///
/// Not `Clone`, and must never be copied by other means: two copies of a
/// session (or an old saved copy restored) would reuse message keys.
/// Secrets wipe themselves on drop; `Debug` shows no secrets.
pub struct Session {
    ratchet: Engine,
    local: IdentityKey,
    remote: IdentityKey,
    initiator: bool,
    /// Alice only: her PQXDH initial message, re-sent with every message
    /// until she has decrypted something from Bob.
    pending: Option<InitialMessage>,
    handshake_id: [u8; 32],
}

impl ZeroizeOnDrop for Session {}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("remote", &self.remote)
            .field("initiator", &self.initiator)
            .field("awaiting_reply", &self.pending.is_some())
            .field("ratchet", &self.ratchet)
            .finish_non_exhaustive()
    }
}

fn session_ad(handshake_ad: &[u8], label: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(handshake_ad.len() + label.len());
    ad.extend_from_slice(handshake_ad);
    ad.extend_from_slice(label);
    ad
}

/// Handshake ids are public hashes, but compared in constant time anyway so
/// no comparison in the decrypt path depends on timing (SPEC §24).
fn same_id(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    a[..].ct_eq(&b[..]).into()
}

fn check_len(plaintext: &[u8]) -> Result<()> {
    if plaintext.len() > wire::MAX_PLAINTEXT_LEN { Err(Error::MessageTooLarge) } else { Ok(()) }
}

impl Session {
    /// Alice: check Bob's bundle, run PQXDH and encrypt the first message.
    /// Returns the session and the wire bytes to send Bob.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if a prekey signature in the bundle is bad,
    /// [`Error::NonContributoryDh`] or [`Error::InvalidKey`] for a weak or invalid key in it, and
    /// [`Error::Encrypt`] if encryption fails. Nothing is sent and no state is kept on error.
    /// [`Error::MessageTooLarge`] if `first_plaintext` is over [`wire::MAX_PLAINTEXT_LEN`].
    pub fn initiate<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        Self::initiate_with_config(local, bundle, first_plaintext, RatchetConfig::default(), rng)
    }

    /// [`Self::initiate`] with custom ratchet limits.
    ///
    /// # Errors
    ///
    /// As [`Self::initiate`].
    pub fn initiate_with_config<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        check_len(first_plaintext)?;
        let (out, initial) = handshake::initiate(local, bundle, rng)?;
        let mut ratchet = DoubleRatchet::init_alice(
            &out.shared_secret,
            session_ad(&out.associated_data, AD_LABEL),
            &bundle.signed_prekey.public,
            config,
            rng,
        )?;
        let message = ratchet.encrypt(first_plaintext)?;
        let handshake_id = wire::handshake_id(&initial)?;
        let bytes = wire::encode_prekey_message(&PreKeyMessage { initial: initial.clone(), message })?;
        let session = Self {
            ratchet: Engine::Classic(ratchet),
            local: *local.public(),
            remote: bundle.identity,
            initiator: true,
            pending: Some(initial),
            handshake_id,
        };
        Ok((session, bytes))
    }

    /// **Experimental.** Like [`Self::initiate`], but the session runs the
    /// post-quantum Triple Ratchet ([`crate::pq_ratchet`]): fresh ML-KEM-768
    /// secrets are mixed into the conversation as it goes, not only at the
    /// start. Bob's side picks this up automatically in [`Self::accept`]
    /// (he needs the `experimental-spqr` feature too).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if a prekey signature in the bundle is bad,
    /// [`Error::NonContributoryDh`] or [`Error::InvalidKey`] for a weak or invalid key in it, and
    /// [`Error::Encrypt`] if encryption fails. Nothing is sent and no state is kept on error.
    /// [`Error::MessageTooLarge`] if `first_plaintext` is over [`wire::MAX_PLAINTEXT_LEN`].
    #[cfg(feature = "experimental-spqr")]
    pub fn initiate_pq<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        Self::initiate_pq_with_config(local, bundle, first_plaintext, RatchetConfig::default(), rng)
    }

    /// [`Self::initiate_pq`] with custom ratchet limits.
    ///
    /// # Errors
    ///
    /// As [`Self::initiate_pq`].
    #[cfg(feature = "experimental-spqr")]
    pub fn initiate_pq_with_config<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        check_len(first_plaintext)?;
        let (out, initial) = handshake::initiate(local, bundle, rng)?;
        let mut ratchet = TripleRatchet::init_alice(
            &out.shared_secret,
            session_ad(&out.associated_data, PQ_AD_LABEL),
            &bundle.signed_prekey.public,
            config,
            rng,
        )?;
        let message = ratchet.encrypt(first_plaintext)?;
        let handshake_id = wire::pq_handshake_id(&initial)?;
        let bytes = wire::encode_pq_prekey_message(&PqPreKeyMessage { initial: initial.clone(), message })?;
        let session = Self {
            ratchet: Engine::Triple(alloc::boxed::Box::new(ratchet)),
            local: *local.public(),
            remote: bundle.identity,
            initiator: true,
            pending: Some(initial),
            handshake_id,
        };
        Ok((session, bytes))
    }

    /// Bob: start a session from a prekey message and return its plaintext.
    ///
    /// One-time prekeys are deleted **only if** the message decrypts; on any
    /// error `prekeys` is unchanged. Before calling this, check whether a
    /// session with the sender already exists ([`wire::decode_incoming`] then
    /// [`wire::Incoming::initial`] gives `identity`): if it does, pass the
    /// bytes to [`Self::decrypt`] instead (Alice re-sends prekey messages
    /// until she hears back).
    ///
    /// With the `experimental-spqr` feature this also accepts post-quantum
    /// prekey messages from `Session::initiate_pq`; check
    /// [`Self::has_pq_ratchet`] if your application requires one.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownPreKey`] if the message names a prekey we no longer hold (for example a
    /// one-time prekey that was already used), [`Error::InvalidCiphertext`] for a bad ML-KEM
    /// ciphertext, [`Error::NonContributoryDh`] for a low-order key, and [`Error::Decrypt`] if the
    /// first message does not authenticate. On any error `prekeys` is unchanged.
    /// [`Error::Malformed`] / [`Error::UnsupportedVersion`] if `prekey_message` is not a prekey
    /// message this build understands.
    pub fn accept<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        prekeys: &mut PreKeySecrets,
        prekey_message: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        Self::accept_with_config(local, prekeys, prekey_message, RatchetConfig::default(), rng)
    }

    /// [`Self::accept`] with custom ratchet limits.
    ///
    /// # Errors
    ///
    /// As [`Self::accept`].
    pub fn accept_with_config<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        prekeys: &mut PreKeySecrets,
        prekey_message: &[u8],
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        match wire::decode_incoming(prekey_message)? {
            Incoming::PreKey(p) => {
                let spk = prekeys.signed(p.initial.signed_prekey_id)?.duplicate();
                let (_, (ratchet, plaintext)) = handshake::accept_with(local, prekeys, &p.initial, |out| {
                    let mut ratchet = DoubleRatchet::init_bob(
                        &out.shared_secret,
                        session_ad(&out.associated_data, AD_LABEL),
                        spk,
                        config,
                    );
                    let plaintext = ratchet.decrypt(&p.message, rng)?;
                    Ok((ratchet, plaintext))
                })?;
                let session = Self {
                    ratchet: Engine::Classic(ratchet),
                    local: *local.public(),
                    remote: p.initial.identity,
                    initiator: false,
                    pending: None,
                    handshake_id: wire::handshake_id(&p.initial)?,
                };
                Ok((session, plaintext))
            }
            #[cfg(feature = "experimental-spqr")]
            Incoming::PqPreKey(p) => {
                let spk = prekeys.signed(p.initial.signed_prekey_id)?.duplicate();
                let (_, (ratchet, plaintext)) = handshake::accept_with(local, prekeys, &p.initial, |out| {
                    let mut ratchet = TripleRatchet::init_bob(
                        &out.shared_secret,
                        session_ad(&out.associated_data, PQ_AD_LABEL),
                        spk,
                        config,
                        rng,
                    )?;
                    let plaintext = ratchet.decrypt(&p.message, rng)?;
                    Ok((ratchet, plaintext))
                })?;
                let session = Self {
                    ratchet: Engine::Triple(alloc::boxed::Box::new(ratchet)),
                    local: *local.public(),
                    remote: p.initial.identity,
                    initiator: false,
                    pending: None,
                    handshake_id: wire::pq_handshake_id(&p.initial)?,
                };
                Ok((session, plaintext))
            }
            _ => Err(Error::Malformed),
        }
    }

    /// Encrypt a message; returns wire bytes. Plaintexts over
    /// [`wire::MAX_PLAINTEXT_LEN`] are refused. Bob cannot send before he
    /// has accepted Alice's first message ([`Error::NoSendingChain`]).
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLarge`] for a plaintext over [`wire::MAX_PLAINTEXT_LEN`], plus the errors
    /// of [`crate::ratchet::DoubleRatchet::encrypt`]: [`Error::NoSendingChain`],
    /// [`Error::CounterExhausted`], [`Error::Encrypt`]. The session is unchanged on error.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        check_len(plaintext)?;
        match &mut self.ratchet {
            Engine::Classic(r) => {
                let message = r.encrypt(plaintext)?;
                match &self.pending {
                    Some(initial) => wire::encode_prekey_message(&PreKeyMessage { initial: initial.clone(), message }),
                    None => wire::encode_message(&message),
                }
            }
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => {
                let message = r.encrypt(plaintext)?;
                match &self.pending {
                    Some(initial) => {
                        wire::encode_pq_prekey_message(&PqPreKeyMessage { initial: initial.clone(), message })
                    }
                    None => wire::encode_pq_message(&message),
                }
            }
        }
    }

    /// Decrypt wire bytes from the peer. All-or-nothing: on any error the
    /// session is unchanged.
    ///
    /// Accepts ordinary messages, and (on Bob's side) prekey messages that
    /// belong to *this* session. A prekey message from a different handshake
    /// gives [`Error::WrongSession`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] / [`Error::UnsupportedVersion`] / [`Error::MessageTooLarge`] for bytes
    /// that do not parse, [`Error::WrongSession`] for a prekey message of another handshake, and
    /// the ratchet's errors: [`Error::Decrypt`], [`Error::DuplicateMessage`],
    /// [`Error::TooManySkippedMessages`]. The session is unchanged on any error.
    pub fn decrypt<R: CryptoRng + ?Sized>(&mut self, bytes: &[u8], rng: &mut R) -> Result<Vec<u8>> {
        let plaintext = match (wire::decode_incoming(bytes)?, &mut self.ratchet) {
            (Incoming::Message(m), Engine::Classic(r)) => r.decrypt(&m, rng)?,
            (Incoming::PreKey(p), Engine::Classic(r)) => {
                if self.initiator || !same_id(&wire::handshake_id(&p.initial)?, &self.handshake_id) {
                    return Err(Error::WrongSession);
                }
                r.decrypt(&p.message, rng)?
            }
            #[cfg(feature = "experimental-spqr")]
            (Incoming::PqMessage(m), Engine::Triple(r)) => r.decrypt(&m, rng)?,
            #[cfg(feature = "experimental-spqr")]
            (Incoming::PqPreKey(p), Engine::Triple(r)) => {
                if self.initiator || !same_id(&wire::pq_handshake_id(&p.initial)?, &self.handshake_id) {
                    return Err(Error::WrongSession);
                }
                r.decrypt(&p.message, rng)?
            }
            // A prekey message of the other kind starts a different session.
            #[cfg(feature = "experimental-spqr")]
            (Incoming::PreKey(_) | Incoming::PqPreKey(_), _) => return Err(Error::WrongSession),
            // A classic message for a post-quantum session or the reverse:
            // never produced by an honest peer of this session.
            #[cfg(feature = "experimental-spqr")]
            (Incoming::Message(_) | Incoming::PqMessage(_), _) => return Err(Error::Malformed),
        };
        // Anything Alice decrypts came from Bob, so he has the session.
        self.pending = None;
        Ok(plaintext)
    }

    /// The other person's identity key.
    pub fn remote_identity(&self) -> &IdentityKey {
        &self.remote
    }

    /// Our own identity key.
    pub fn local_identity(&self) -> &IdentityKey {
        &self.local
    }

    /// The 60-digit code both people can compare to rule out a
    /// man-in-the-middle. Same value on both sides.
    pub fn safety_number(&self) -> SafetyNumber {
        SafetyNumber::new(&self.local, &self.remote)
    }

    /// Public identifier of the handshake that started this session; the
    /// same on both sides. See [`wire::handshake_id`].
    pub fn handshake_id(&self) -> &[u8; 32] {
        &self.handshake_id
    }

    /// Whether we started the session (Alice).
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// Alice only: whether she is still waiting for Bob's first reply (and
    /// so still sending prekey messages).
    pub fn awaiting_reply(&self) -> bool {
        self.pending.is_some()
    }

    /// Whether [`Self::encrypt`] can be called now.
    pub fn can_send(&self) -> bool {
        match &self.ratchet {
            Engine::Classic(r) => r.can_send(),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => r.can_send(),
        }
    }

    /// How many keys for not-yet-arrived messages are held.
    pub fn skipped_key_count(&self) -> usize {
        match &self.ratchet {
            Engine::Classic(r) => r.skipped_key_count(),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => r.skipped_key_count(),
        }
    }

    /// Whether this session runs the post-quantum Triple Ratchet (started
    /// with `initiate_pq`). Always `false` without the `experimental-spqr`
    /// feature.
    pub fn has_pq_ratchet(&self) -> bool {
        self.pq_epoch().is_some()
    }

    /// For post-quantum sessions, the number of completed ML-KEM-768
    /// exchanges (epochs) so far; `None` for classic sessions.
    pub fn pq_epoch(&self) -> Option<u64> {
        match &self.ratchet {
            Engine::Classic(_) => None,
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => Some(r.pq_epoch()),
        }
    }

    /// Encrypt the full session state under `key` for storage.
    ///
    /// Save after every `encrypt` and `decrypt`, **overwriting** the
    /// previous blob. Never restore an older blob: see [`crate::storage`].
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLarge`] if the state is larger than [`crate::storage::MAX_STATE_LEN`];
    /// [`Error::Encrypt`] only if the AEAD itself fails.
    pub fn export_encrypted<R: CryptoRng + ?Sized>(&self, key: &StorageKey, rng: &mut R) -> Result<Vec<u8>> {
        let (version, ratchet) = match &self.ratchet {
            Engine::Classic(r) => (STATE_VERSION, r.to_state_bytes()?),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => (STATE_VERSION_PQ, r.to_state_bytes()?),
        };
        let pending = match &self.pending {
            Some(i) => Some(wire::encode_initial(i)?),
            None => None,
        };
        let len = 1 + 1 + 32 + 32 + 32 + 1 + pending.as_ref().map_or(0, |p| 4 + p.len()) + ratchet.len();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.push(version);
        out.push(u8::from(self.initiator));
        out.extend_from_slice(&self.local.to_bytes());
        out.extend_from_slice(&self.remote.to_bytes());
        out.extend_from_slice(&self.handshake_id);
        match &pending {
            Some(p) => {
                out.push(1);
                codec::put_bytes_u32(&mut out, p)?;
            }
            None => out.push(0),
        }
        out.extend_from_slice(&ratchet);
        storage::seal(key, storage::Kind::Session, &out, rng)
    }

    /// Restore a session saved with [`Self::export_encrypted`]. Fails with
    /// [`Error::Decrypt`] for a wrong key or a modified blob.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong key or a modified blob, [`Error::Malformed`] if it is not a
    /// blob of this kind or its contents do not parse, [`Error::UnsupportedVersion`] for a newer
    /// format, and [`Error::MessageTooLarge`] for a blob over [`crate::storage::MAX_STATE_LEN`].
    /// [`Error::UnsupportedVersion`] also for a post-quantum session in a build without
    /// `experimental-spqr`.
    pub fn import_encrypted(key: &StorageKey, bytes: &[u8]) -> Result<Self> {
        let state = storage::open(key, storage::Kind::Session, bytes)?;
        let mut r = Reader::new(&state);
        let version = r.u8()?;
        #[cfg(feature = "experimental-spqr")]
        let known = version == STATE_VERSION || version == STATE_VERSION_PQ;
        #[cfg(not(feature = "experimental-spqr"))]
        let known = version == STATE_VERSION;
        if !known {
            return Err(Error::UnsupportedVersion);
        }
        let initiator = r.flag()?;
        let local = IdentityKey::from_bytes(&r.array()?)?;
        let remote = IdentityKey::from_bytes(&r.array()?)?;
        let handshake_id = r.array()?;
        let pending = if r.flag()? { Some(wire::decode_initial(r.bytes_u32(4096)?)?) } else { None };
        if pending.is_some() && !initiator {
            return Err(Error::Malformed);
        }
        let ratchet = match version {
            #[cfg(feature = "experimental-spqr")]
            STATE_VERSION_PQ => Engine::Triple(alloc::boxed::Box::new(TripleRatchet::from_state(&mut r)?)),
            _ => Engine::Classic(DoubleRatchet::from_state(&mut r)?),
        };
        r.finish()?;
        Ok(Self { ratchet, local, remote, initiator, pending, handshake_id })
    }
}
