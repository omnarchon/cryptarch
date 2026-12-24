//! Sessions: the type most applications use.
//!
//! A [`Session`] wraps the PQXDH handshake and the Double Ratchet behind
//! four calls (`initiate`, `accept`, `encrypt`, `decrypt`) that take and
//! return **wire bytes** in the versioned [`crate::wire`] format, plus
//! encrypted save / restore and safety numbers.
//!
//! ```
//! use cryptarch::{IdentityKeyPair, Session, StorageKey};
//! use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//!
//! let alice_id = IdentityKeyPair::generate(&mut rng);
//! let bob_id = IdentityKeyPair::generate(&mut rng);
//! let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
//! let bundle = cryptarch::wire::encode_bundle(&server.next_bundle()); // what the server sends Alice
//!
//! // Alice starts a session and her first message in one step.
//! let bundle = cryptarch::wire::decode_bundle(&bundle)?;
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
//! let mut alice = Session::import_encrypted(&key, &saved, &mut rng)?;
//! let m = alice.encrypt(b"still here")?;
//! assert_eq!(bob.decrypt(&m, &mut rng)?, b"still here");
//! # Ok::<(), cryptarch::Error>(())
//! ```

use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::handshake::{self, InitialMessage, PreKeyBundle, PreKeySecrets};
use crate::keys::{IdentityCheck, IdentityKey, IdentityKeyPair, IdentityUpgrade, check_identity};
use crate::padding::{self, ContentType, Padding};
#[cfg(feature = "experimental-spqr")]
use crate::pq_ratchet::TripleRatchet;
use crate::ratchet::{DoubleRatchet, RatchetConfig};
use crate::safety::SafetyNumber;
use crate::sealed::{SealedMessage, SenderId};
use crate::storage::{self, StorageKey};
#[cfg(feature = "experimental-spqr")]
use crate::wire::PqPreKeyMessage;
use crate::wire::{self, Incoming, PreKeyMessage};

/// Appended to the handshake's `AD = IK_A || IK_B` before it seeds the
/// ratchet, binding every message to this session format and wire version
/// (PQXDH §3.3 allows extra information in AD).
pub const AD_LABEL: &[u8] = b"cryptarch_Session_v1";

/// The label for post-quantum (Triple Ratchet) sessions; differs from
/// [`AD_LABEL`] so the two kinds of session can never be confused.
#[cfg(feature = "experimental-spqr")]
pub const PQ_AD_LABEL: &[u8] = b"cryptarch_Session_v1_TripleRatchet";

/// [`AD_LABEL`] for version-2 sessions (a hybrid identity on either side,
/// SPEC §26.3). The AD before it is `Enc(IK_A) || Enc(IK_B)`.
pub const AD_LABEL_V2: &[u8] = b"cryptarch_Session_v2";

/// [`PQ_AD_LABEL`] for version-2 sessions.
#[cfg(feature = "experimental-spqr")]
pub const PQ_AD_LABEL_V2: &[u8] = b"cryptarch_Session_v2_TripleRatchet";

/// Appended to the session's associated data (after the label) when the
/// session is padded, so the padding flag of the handshake cannot be
/// changed in transit (SPEC §29.2).
pub const PADDED_AD_SUFFIX: &[u8] = b"_Padded";

/// Version of the session state inside a storage blob: 1 for classic
/// sessions (unchanged since M3), 2 for post-quantum ones.
const STATE_VERSION: u8 = 1;
#[cfg(feature = "experimental-spqr")]
const STATE_VERSION_PQ: u8 = 2;
/// State versions 3 and 4: version-2 sessions (typed identities, SPEC §26),
/// classic and post-quantum ratchet.
const STATE_VERSION_V2: u8 = 3;
#[cfg(feature = "experimental-spqr")]
const STATE_VERSION_V2_PQ: u8 = 4;
/// State version 5: a padded session. Followed by the inner state version
/// (1 to 4), the sender's padding policy (5 bytes) and that version's
/// layout, so unpadded sessions keep their old bytes (SPEC §29.4).
const STATE_VERSION_PADDED: u8 = 5;

/// Options for starting or accepting a session (SPEC §26.4, §26.8).
#[derive(Clone, Debug, Default)]
pub struct SessionOptions {
    /// Ratchet limits.
    pub config: RatchetConfig,
    /// Initiator only: run the post-quantum Triple Ratchet (needs the
    /// `experimental-spqr` feature; otherwise `initiate_with_options`
    /// fails with [`Error::Malformed`]).
    pub triple_ratchet: bool,
    /// Initiator only: sign the handshake transcript with the hybrid
    /// identity. Gives Bob post-quantum authentication of Alice, and costs
    /// Alice's deniability (Bob can prove she started this session). Off by
    /// default. Fails with [`Error::InvalidKey`] for a classic identity.
    pub sign_initiator: bool,
    /// Responder only: refuse prekey messages without a valid initiator
    /// signature ([`Error::InvalidSignature`]).
    pub require_initiator_signature: bool,
    /// The identity pinned for this contact, if any. Checked with
    /// [`crate::keys::check_identity`] before any key agreement; a
    /// downgrade or an unexplained change is refused.
    pub pinned_peer: Option<IdentityKey>,
    /// A published upgrade of the pinned (classic) identity, if the
    /// contact has migrated (SPEC §26.6).
    pub peer_upgrade: Option<IdentityUpgrade>,
    /// How this side pads the messages it sends (SPEC §29.2).
    ///
    /// The initiator's choice also decides whether the session is padded
    /// at all:
    ///
    /// * `None` (the default): pad version-2 sessions (a hybrid identity
    ///   on either side) with [`Padding::default`], and leave version-1
    ///   sessions (two classic identities) unpadded, because a peer still
    ///   on 0.1.0-alpha has a classic identity and cannot read padded
    ///   messages.
    /// * `Some(Padding::Off)`: never pad. The session cannot send cover
    ///   messages.
    /// * `Some(policy)`: always pad with `policy`, also toward classic
    ///   identities (only if you know the peer runs this version or later).
    ///
    /// A responder follows whatever the prekey message says and pads its
    /// own messages with `policy`, or [`Padding::default`] for `None`
    /// (`Some(Padding::Off)` then means framing without extra bytes).
    pub padding: Option<Padding>,
    /// Refuse to run an unpadded session ([`Error::NotPadded`]): on the
    /// initiator's side if `padding` would leave it unpadded, on the
    /// responder's side for a prekey message without the padding flag.
    /// Either side also refuses if its own `padding` never adds a byte
    /// (`Some(Padding::Off)` or `Some(Padding::Block(0 | 1))`,
    /// [`Padding::is_exact`]), since its messages would show their exact
    /// length. A policy that adds some padding passes the check however
    /// weak it is (for example `Block(2)` or `Padme { min_len: 0 }` still
    /// reveal most lengths), so pick the policy, not just this flag.
    pub require_padding: bool,
    /// Refuse a session that does not run the post-quantum Triple Ratchet
    /// ([`Error::Downgrade`]): on the responder's side for a prekey message
    /// that starts a classic Double Ratchet session, on the initiator's side
    /// if `triple_ratchet` is not set. Without this a responder accepts both
    /// kinds, and an app that needs post-quantum protection must remember to
    /// check [`Session::has_pq_ratchet`] after `accept`. The check runs
    /// before any one-time prekey is touched, so a refusal changes nothing.
    pub require_post_quantum_ratchet: bool,
    /// Responder only: the sender named by the sealed-sender envelope this
    /// prekey message came in ([`crate::sealed`]). If set, a prekey message
    /// from any other identity is refused with [`Error::SenderMismatch`].
    pub expected_sender: Option<SenderId>,
}

/// What [`Session::decrypt_received`] found in a message.
///
/// `Debug` shows only the kind and the length: the plaintext must not end up
/// in a log by accident (every key type in this crate has a redacted `Debug`
/// too).
#[derive(Clone, PartialEq, Eq)]
pub enum Received {
    /// A real message and its plaintext.
    Message(Vec<u8>),
    /// A cover message ([`Session::encrypt_cover`]): nothing to show.
    Cover,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Received::Message(m) => write!(f, "Received::Message(<{} bytes>)", m.len()),
            Received::Cover => f.write_str("Received::Cover"),
        }
    }
}

impl Received {
    /// The plaintext, or an empty one for a cover message (what
    /// [`Session::decrypt`] returns).
    pub fn into_plaintext(self) -> Vec<u8> {
        match self {
            Received::Message(m) => m,
            Received::Cover => Vec::new(),
        }
    }

    /// Whether this was a cover message.
    pub fn is_cover(&self) -> bool {
        matches!(self, Received::Cover)
    }
}

fn unframe_received(framed: &[u8]) -> Result<Received> {
    match padding::unframe(framed)? {
        (ContentType::Message, m) => Ok(Received::Message(m)),
        (ContentType::Cover, _) => Ok(Received::Cover),
    }
}

/// The bytes a session encrypts for `content`: framed and padded for a
/// padded session, the plaintext itself otherwise.
fn seal_body(padding: Option<Padding>, content: &[u8]) -> Zeroizing<Vec<u8>> {
    match padding {
        Some(p) => padding::frame(ContentType::Message, content, p, wire::MAX_FRAMED_LEN),
        None => Zeroizing::new(content.to_vec()),
    }
}

fn check_pin(options: &SessionOptions, presented: &IdentityKey) -> Result<Option<IdentityCheck>> {
    match &options.pinned_peer {
        Some(pinned) => check_identity(pinned, presented, options.peer_upgrade.as_ref()).map(Some),
        None => Ok(None),
    }
}

fn ad_label(version: u8, pq: bool) -> &'static [u8] {
    #[cfg(feature = "experimental-spqr")]
    if pq {
        return if version == 1 { PQ_AD_LABEL } else { PQ_AD_LABEL_V2 };
    }
    let _ = pq;
    if version == 1 { AD_LABEL } else { AD_LABEL_V2 }
}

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
/// Not `Clone`, and must never be copied by other means: two live copies
/// of a session would reuse message keys. (A saved copy restored with
/// [`Session::import_encrypted`] is salted against that: SPEC §30.)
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
    /// Wire and protocol version: 1 or 2 ([`handshake::protocol_version`]).
    version: u8,
    /// Whether the handshake carried a verified initiator signature.
    initiator_signed: bool,
    /// What the pin check found when the session started (not saved).
    identity_check: Option<IdentityCheck>,
    /// `Some(policy)` for a padded (framed) session (SPEC §29).
    padding: Option<Padding>,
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

fn session_ad(handshake_ad: &[u8], label: &[u8], padded: bool) -> Vec<u8> {
    let mut ad = Vec::with_capacity(handshake_ad.len() + label.len() + PADDED_AD_SUFFIX.len());
    ad.extend_from_slice(handshake_ad);
    ad.extend_from_slice(label);
    if padded {
        ad.extend_from_slice(PADDED_AD_SUFFIX);
    }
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
        let options = SessionOptions { config, ..SessionOptions::default() };
        Self::initiate_with_options(local, bundle, first_plaintext, &options, rng)
    }

    /// [`Self::initiate`] with [`SessionOptions`]: an initiator signature,
    /// the Triple Ratchet, and a pinned identity for the contact.
    ///
    /// # Errors
    ///
    /// As [`Self::initiate`], plus [`Error::Downgrade`] /
    /// [`Error::IdentityChanged`] if the bundle's identity fails the pin
    /// check, [`Error::InvalidKey`] if `sign_initiator` is set for a classic
    /// identity, [`Error::Malformed`] for `triple_ratchet` without the
    /// `experimental-spqr` feature, and [`Error::Downgrade`] if
    /// `require_post_quantum_ratchet` is set without `triple_ratchet`.
    pub fn initiate_with_options<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        options: &SessionOptions,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        check_len(first_plaintext)?;
        #[cfg(not(feature = "experimental-spqr"))]
        if options.triple_ratchet {
            return Err(Error::Malformed);
        }
        if options.require_post_quantum_ratchet && !options.triple_ratchet {
            return Err(Error::Downgrade);
        }
        let identity_check = check_pin(options, &bundle.identity)?;
        let padding = match options.padding {
            None if handshake::protocol_version(local.public(), &bundle.identity) == 2 => Some(Padding::default()),
            None | Some(Padding::Off) => None,
            Some(p) => Some(p),
        };
        if options.require_padding && padding.is_none_or(|p| p.is_exact()) {
            return Err(Error::NotPadded);
        }
        let hs = handshake::HandshakeOptions {
            triple_ratchet: options.triple_ratchet,
            sign_initiator: options.sign_initiator,
            padded: padding.is_some(),
        };
        let (out, initial) = handshake::initiate_with(local, bundle, hs, rng)?;
        let ad = session_ad(&out.associated_data, ad_label(out.version, options.triple_ratchet), padding.is_some());
        let first = seal_body(padding, first_plaintext);
        let first_plaintext: &[u8] = &first;
        let handshake_id = wire::handshake_id(&initial)?;
        #[cfg(feature = "experimental-spqr")]
        let (ratchet, bytes) = if options.triple_ratchet {
            let mut ratchet =
                TripleRatchet::init_alice(&out.shared_secret, ad, &bundle.signed_prekey.public, options.config, rng)?;
            let message = ratchet.encrypt(first_plaintext)?;
            let bytes = wire::encode_pq_prekey_message_version(
                &PqPreKeyMessage { initial: initial.clone(), message },
                out.version,
            )?;
            (Engine::Triple(alloc::boxed::Box::new(ratchet)), bytes)
        } else {
            Self::alice_classic(&out, ad, bundle, &initial, first_plaintext, options.config, rng)?
        };
        #[cfg(not(feature = "experimental-spqr"))]
        let (ratchet, bytes) = Self::alice_classic(&out, ad, bundle, &initial, first_plaintext, options.config, rng)?;
        let session = Self {
            ratchet,
            local: local.public().clone(),
            remote: bundle.identity.clone(),
            initiator: true,
            pending: Some(initial),
            handshake_id,
            version: out.version,
            initiator_signed: out.initiator_signed,
            identity_check,
            padding,
        };
        Ok((session, bytes))
    }

    fn alice_classic<R: CryptoRng + ?Sized>(
        out: &handshake::HandshakeOutput,
        ad: Vec<u8>,
        bundle: &PreKeyBundle,
        initial: &InitialMessage,
        first_plaintext: &[u8],
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Engine, Vec<u8>)> {
        let mut ratchet = DoubleRatchet::init_alice(&out.shared_secret, ad, &bundle.signed_prekey.public, config, rng)?;
        let message = ratchet.encrypt(first_plaintext)?;
        let bytes =
            wire::encode_prekey_message_version(&PreKeyMessage { initial: initial.clone(), message }, out.version)?;
        Ok((Engine::Classic(ratchet), bytes))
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
        let options = SessionOptions { config, triple_ratchet: true, ..SessionOptions::default() };
        Self::initiate_with_options(local, bundle, first_plaintext, &options, rng)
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
        let options = SessionOptions { config, ..SessionOptions::default() };
        Self::accept_with_options(local, prekeys, prekey_message, &options, rng)
    }

    /// [`Self::accept`] with [`SessionOptions`]: a pinned identity for the
    /// sender, and whether an initiator signature is required.
    ///
    /// # Errors
    ///
    /// As [`Self::accept`], plus [`Error::Downgrade`] /
    /// [`Error::IdentityChanged`] if the sender's identity fails the pin
    /// check (or, for `Downgrade`, the session is classic while
    /// `require_post_quantum_ratchet` is set), [`Error::InvalidSignature`] for a bad initiator signature or a
    /// missing one when `require_initiator_signature` is set, and
    /// [`Error::Malformed`] if the message's wire version does not match
    /// the two identities. `prekeys` is unchanged on any error.
    pub fn accept_with_options<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        prekeys: &mut PreKeySecrets,
        prekey_message: &[u8],
        options: &SessionOptions,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        Self::accept_received(local, prekeys, prekey_message, options, rng).map(|(s, r)| (s, r.into_plaintext()))
    }

    /// [`Self::accept_with_options`], saying whether the message that
    /// started the session was a cover message (Alice re-sends prekey
    /// messages until she hears back, and a cover message may arrive
    /// first).
    ///
    /// # Errors
    ///
    /// As [`Self::accept_with_options`], plus [`Error::SenderMismatch`] if
    /// `options.expected_sender` is set and names someone else, and
    /// [`Error::Malformed`] for a padded message whose framing is bad.
    pub fn accept_received<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        prekeys: &mut PreKeySecrets,
        prekey_message: &[u8],
        options: &SessionOptions,
        rng: &mut R,
    ) -> Result<(Self, Received)> {
        let incoming = wire::decode_incoming(prekey_message)?;
        let initial = incoming.initial().ok_or(Error::Malformed)?;
        let version = handshake::protocol_version(&initial.identity, local.public());
        if wire::version(prekey_message)? != version {
            return Err(Error::Malformed);
        }
        if let Some(sender) = &options.expected_sender
            && !sender.matches(&initial.identity)
        {
            return Err(Error::SenderMismatch);
        }
        let identity_check = check_pin(options, &initial.identity)?;
        let padded = initial.padded;
        if options.require_post_quantum_ratchet && !initial.triple_ratchet {
            return Err(Error::Downgrade);
        }
        if options.require_padding && (!padded || options.padding.is_some_and(|p| p.is_exact())) {
            return Err(Error::NotPadded);
        }
        if options.require_initiator_signature && initial.initiator_signature.is_none() {
            return Err(Error::InvalidSignature);
        }
        let config = options.config;
        let (ratchet, plaintext, initial) = match incoming {
            Incoming::PreKey(p) => {
                let spk = prekeys.signed(p.initial.signed_prekey_id)?.duplicate();
                let (_, (ratchet, plaintext)) = handshake::accept_with(local, prekeys, &p.initial, |out| {
                    let mut ratchet = DoubleRatchet::init_bob(
                        &out.shared_secret,
                        session_ad(&out.associated_data, ad_label(version, false), padded),
                        spk,
                        config,
                    );
                    let plaintext = if padded {
                        ratchet.decrypt_checked(&p.message, unframe_received, rng)?
                    } else {
                        Received::Message(ratchet.decrypt(&p.message, rng)?)
                    };
                    Ok((ratchet, plaintext))
                })?;
                (Engine::Classic(ratchet), plaintext, p.initial)
            }
            #[cfg(feature = "experimental-spqr")]
            Incoming::PqPreKey(p) => {
                let spk = prekeys.signed(p.initial.signed_prekey_id)?.duplicate();
                let (_, (ratchet, plaintext)) = handshake::accept_with(local, prekeys, &p.initial, |out| {
                    let mut ratchet = TripleRatchet::init_bob(
                        &out.shared_secret,
                        session_ad(&out.associated_data, ad_label(version, true), padded),
                        spk,
                        config,
                        rng,
                    )?;
                    let plaintext = if padded {
                        ratchet.decrypt_checked(&p.message, unframe_received, rng)?
                    } else {
                        Received::Message(ratchet.decrypt(&p.message, rng)?)
                    };
                    Ok((ratchet, plaintext))
                })?;
                (Engine::Triple(alloc::boxed::Box::new(ratchet)), plaintext, p.initial)
            }
            _ => return Err(Error::Malformed),
        };
        let session = Self {
            ratchet,
            local: local.public().clone(),
            handshake_id: wire::handshake_id(&initial)?,
            initiator_signed: initial.initiator_signature.is_some(),
            remote: initial.identity,
            initiator: false,
            pending: None,
            version,
            identity_check,
            padding: if padded { Some(options.padding.unwrap_or_default()) } else { None },
        };
        Ok((session, plaintext))
    }

    /// Start a session from a prekey message that came out of a
    /// sealed-sender envelope ([`crate::sealed::open`]). Always checks that
    /// the identity in the prekey message is the sender the envelope named
    /// ([`Error::SenderMismatch`] otherwise), whatever
    /// `options.expected_sender` says. Use this, not [`Self::accept`], for
    /// sealed messages: plain `accept` does not know the envelope's claim.
    ///
    /// # Errors
    ///
    /// As [`Self::accept_received`].
    pub fn accept_sealed<R: CryptoRng + ?Sized>(
        local: &IdentityKeyPair,
        prekeys: &mut PreKeySecrets,
        sealed: &SealedMessage,
        options: &SessionOptions,
        rng: &mut R,
    ) -> Result<(Self, Received)> {
        let options = SessionOptions { expected_sender: Some(sealed.sender), ..options.clone() };
        Self::accept_received(local, prekeys, &sealed.message, &options, rng)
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
        let body = seal_body(self.padding, plaintext);
        self.encrypt_body(&body)
    }

    /// Encrypt a **cover message**: on the wire it looks exactly like a
    /// real message whose plaintext is `len` bytes long (same kind, same
    /// padded size, and it moves the ratchet on like one), but the peer's
    /// [`Self::decrypt_received`] reports [`Received::Cover`] and
    /// [`Self::decrypt`] returns an empty plaintext.
    ///
    /// The library decides nothing about *when* to send cover messages or
    /// how long to make them: that is the application's timing policy
    /// (see `docs/METADATA.md`). Pick `len` from the same distribution as
    /// real messages, or the bucket sizes will tell them apart.
    ///
    /// # Errors
    ///
    /// [`Error::NotPadded`] for a session started without padding, and the
    /// errors of [`Self::encrypt`].
    pub fn encrypt_cover(&mut self, len: usize) -> Result<Vec<u8>> {
        let policy = self.padding.ok_or(Error::NotPadded)?;
        if len > wire::MAX_PLAINTEXT_LEN {
            return Err(Error::MessageTooLarge);
        }
        let body = padding::frame_cover(len, policy, wire::MAX_FRAMED_LEN);
        self.encrypt_body(&body)
    }

    fn encrypt_body(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        match &mut self.ratchet {
            Engine::Classic(r) => {
                let message = r.encrypt(plaintext)?;
                match &self.pending {
                    Some(initial) => wire::encode_prekey_message_version(
                        &PreKeyMessage { initial: initial.clone(), message },
                        self.version,
                    ),
                    None => wire::encode_message_version(&message, self.version),
                }
            }
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => {
                let message = r.encrypt(plaintext)?;
                match &self.pending {
                    Some(initial) => wire::encode_pq_prekey_message_version(
                        &PqPreKeyMessage { initial: initial.clone(), message },
                        self.version,
                    ),
                    None => wire::encode_pq_message_version(&message, self.version),
                }
            }
        }
    }

    /// Decrypt wire bytes from the peer. All-or-nothing: on any error the
    /// session is unchanged.
    ///
    /// A cover message ([`Self::encrypt_cover`]) decrypts to an empty
    /// plaintext, which looks like a real empty message: if the peer may
    /// send cover traffic, call [`Self::decrypt_received`] instead.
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
    /// [`Error::TooManySkippedMessages`], and (Triple Ratchet)
    /// [`Error::SessionBehind`]. The session is unchanged on any error.
    pub fn decrypt<R: CryptoRng + ?Sized>(&mut self, bytes: &[u8], rng: &mut R) -> Result<Vec<u8>> {
        self.decrypt_received(bytes, rng).map(Received::into_plaintext)
    }

    /// [`Self::decrypt`], saying whether the message was a cover message.
    /// Applications that use cover traffic should call this instead.
    ///
    /// # Errors
    ///
    /// As [`Self::decrypt`], plus [`Error::Malformed`] for a padded message
    /// whose framing is bad. The session is unchanged on any error.
    pub fn decrypt_received<R: CryptoRng + ?Sized>(&mut self, bytes: &[u8], rng: &mut R) -> Result<Received> {
        // A session speaks one wire version; a message in the other one was
        // never produced by this session's peer (SPEC §26.5).
        if wire::version(bytes)? != self.version {
            return Err(Error::WrongSession);
        }
        let padded = self.padding.is_some();
        let check = |p: &[u8]| if padded { unframe_received(p) } else { Ok(Received::Message(p.to_vec())) };
        let plaintext = match (wire::decode_incoming(bytes)?, &mut self.ratchet) {
            (Incoming::Message(m), Engine::Classic(r)) => r.decrypt_checked(&m, check, rng)?,
            (Incoming::PreKey(p), Engine::Classic(r)) => {
                if self.initiator || !same_id(&wire::handshake_id(&p.initial)?, &self.handshake_id) {
                    return Err(Error::WrongSession);
                }
                r.decrypt_checked(&p.message, check, rng)?
            }
            #[cfg(feature = "experimental-spqr")]
            (Incoming::PqMessage(m), Engine::Triple(r)) => r.decrypt_checked(&m, check, rng)?,
            #[cfg(feature = "experimental-spqr")]
            (Incoming::PqPreKey(p), Engine::Triple(r)) => {
                if self.initiator || !same_id(&wire::handshake_id(&p.initial)?, &self.handshake_id) {
                    return Err(Error::WrongSession);
                }
                r.decrypt_checked(&p.message, check, rng)?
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

    /// Decrypt the content of a sealed-sender envelope
    /// ([`crate::sealed::open`]) that belongs to this session.
    ///
    /// # Errors
    ///
    /// [`Error::SenderMismatch`] if the envelope names someone other than
    /// this session's peer (nothing is decrypted), otherwise as
    /// [`Self::decrypt_received`].
    pub fn decrypt_sealed<R: CryptoRng + ?Sized>(&mut self, sealed: &SealedMessage, rng: &mut R) -> Result<Received> {
        if !sealed.sender.matches(&self.remote) {
            return Err(Error::SenderMismatch);
        }
        self.decrypt_received(&sealed.message, rng)
    }

    /// The padding policy this side sends with, or `None` for an unpadded
    /// session (SPEC §29).
    pub fn padding(&self) -> Option<Padding> {
        self.padding
    }

    /// The other person's identity key.
    pub fn remote_identity(&self) -> &IdentityKey {
        &self.remote
    }

    /// The wire and protocol version of this session: 1 (both identities
    /// classic) or 2 (SPEC §26).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Whether the handshake carried an initiator signature (SPEC §26.4):
    /// Alice signed it (for Alice), or Bob verified it (for Bob).
    pub fn initiator_signed(&self) -> bool {
        self.initiator_signed
    }

    /// What the pin check in [`Self::initiate_with_options`] /
    /// [`Self::accept_with_options`] found: `Some(Upgraded)` means pin the
    /// new remote identity. `None` if no pin was given or after a restore.
    pub fn identity_check(&self) -> Option<IdentityCheck> {
        self.identity_check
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

    /// Whether the messages this session sends now carry a restore salt:
    /// `true` after [`Self::import_encrypted`] until the next ratchet step
    /// gives it a fresh sending chain (SPEC §30).
    pub fn salts_messages(&self) -> bool {
        match &self.ratchet {
            Engine::Classic(r) => r.is_salted(),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => r.is_salted(),
        }
    }

    /// Whether [`Self::encrypt`] can be called now.
    pub fn can_send(&self) -> bool {
        match &self.ratchet {
            Engine::Classic(r) => r.can_send(),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => r.can_send(),
        }
    }

    /// How many keys for not-yet-arrived messages are held. In a post-quantum
    /// session this counts both ratchets' caches, so it can reach twice
    /// [`RatchetConfig::max_skipped_keys`].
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
    /// previous blob. Restoring an older blob does not reuse message keys
    /// ([`Self::import_encrypted`]), but loses the messages sent since it
    /// was saved, and breaks the session if it is older than a ratchet
    /// step: see [`crate::storage`].
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLarge`] if the state is larger than [`crate::storage::MAX_STATE_LEN`];
    /// [`Error::Encrypt`] only if the AEAD itself fails.
    pub fn export_encrypted<R: CryptoRng + ?Sized>(&self, key: &StorageKey, rng: &mut R) -> Result<Vec<u8>> {
        let v2 = self.version != 1;
        let (version, ratchet) = match &self.ratchet {
            Engine::Classic(r) => (if v2 { STATE_VERSION_V2 } else { STATE_VERSION }, r.to_state_bytes()?),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => (if v2 { STATE_VERSION_V2_PQ } else { STATE_VERSION_PQ }, r.to_state_bytes()?),
        };
        let pending = match &self.pending {
            // Version-1 states keep their 0.1 layout: no Triple Ratchet flag.
            Some(i) if !v2 => {
                let mut i = i.clone();
                i.triple_ratchet = false;
                Some(wire::encode_pending(&i, wire::VERSION_1)?)
            }
            Some(i) => Some(wire::encode_pending(i, wire::VERSION_2)?),
            None => None,
        };
        let ids = if v2 { 1 + 8 + self.local.encoded_len() + self.remote.encoded_len() } else { 64 };
        let len = 1 + 1 + ids + 32 + 1 + pending.as_ref().map_or(0, |p| 4 + p.len()) + ratchet.len();
        let mut out = Zeroizing::new(Vec::with_capacity(len + 7));
        if let Some(p) = self.padding {
            out.push(STATE_VERSION_PADDED);
            out.push(version);
            out.extend_from_slice(&p.to_state_bytes());
        } else {
            out.push(version);
        }
        out.push(u8::from(self.initiator));
        if v2 {
            out.push(u8::from(self.initiator_signed));
            codec::put_bytes_u32(&mut out, &self.local.to_bytes())?;
            codec::put_bytes_u32(&mut out, &self.remote.to_bytes())?;
        } else {
            out.extend_from_slice(&self.local.ed25519_bytes());
            out.extend_from_slice(&self.remote.ed25519_bytes());
        }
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
    /// `rng` draws a fresh **restore salt** (SPEC §30). This layer cannot
    /// tell the newest save from an older one (a backup restore, or a crash
    /// between sending and saving), and an older state would encrypt new
    /// messages under message keys and nonces it already used. So until
    /// its next ratchet step (the next message it decrypts that starts a
    /// new chain), a restored session mixes the salt into every message key
    /// and sends the salt with each message: no message key is ever used
    /// twice, however often the same blob is restored. The peer reads these
    /// messages as usual. Pass the operating system's RNG (or one seeded
    /// from it): a seeded RNG that gives the same bytes on two restores
    /// gives the same salt, and the keystream is reused again.
    ///
    /// An older blob is still not harmless. Messages it had already sent
    /// are lost (the peer reports [`Error::DuplicateMessage`] for their
    /// numbers), and a blob older than a ratchet step of its own (a reply
    /// the peer has read) can no longer talk to the peer at all ([`Error::Decrypt`] both ways; SPEC §30.3). In the
    /// Triple Ratchet, a blob whose post-quantum exchange the peer has
    /// already finished no longer reads that peer's messages
    /// ([`Error::SessionBehind`]). There the post-quantum check runs before
    /// the DH ratchet, so the peer refuses a broken restored session's
    /// messages as [`Error::DuplicateMessage`], not [`Error::Decrypt`]: only
    /// the restored side gets a clear error. Keeping only the newest save
    /// remains the rule.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong key or a modified blob, [`Error::Malformed`] if it is not a
    /// blob of this kind or its contents do not parse, [`Error::UnsupportedVersion`] for a newer
    /// format, and [`Error::MessageTooLarge`] for a blob over [`crate::storage::MAX_STATE_LEN`].
    /// [`Error::UnsupportedVersion`] also for a post-quantum session in a build without
    /// `experimental-spqr`.
    pub fn import_encrypted<R: CryptoRng + ?Sized>(key: &StorageKey, bytes: &[u8], rng: &mut R) -> Result<Self> {
        let state = storage::open(key, storage::Kind::Session, bytes)?;
        let mut r = Reader::new(&state);
        let mut version = r.u8()?;
        let padding = if version == STATE_VERSION_PADDED {
            version = r.u8()?;
            let tag = r.u8()?;
            Some(Padding::from_state_bytes(tag, r.u32()?)?)
        } else {
            None
        };
        #[cfg(feature = "experimental-spqr")]
        let (known, pq) = match version {
            STATE_VERSION | STATE_VERSION_V2 => (true, false),
            STATE_VERSION_PQ | STATE_VERSION_V2_PQ => (true, true),
            _ => (false, false),
        };
        #[cfg(not(feature = "experimental-spqr"))]
        let (known, pq) = (version == STATE_VERSION || version == STATE_VERSION_V2, false);
        if !known {
            return Err(Error::UnsupportedVersion);
        }
        let v2 = version >= STATE_VERSION_V2;
        let wire_version = if v2 { wire::VERSION_2 } else { wire::VERSION_1 };
        let initiator = r.flag()?;
        let (initiator_signed, local, remote) = if v2 {
            let signed = r.flag()?;
            let local = IdentityKey::from_bytes(r.bytes_u32(crate::keys::HYBRID_ENCODED_LEN)?)?;
            let remote = IdentityKey::from_bytes(r.bytes_u32(crate::keys::HYBRID_ENCODED_LEN)?)?;
            if handshake::protocol_version(&local, &remote) != 2 {
                return Err(Error::Malformed);
            }
            (signed, local, remote)
        } else {
            (false, IdentityKey::from_classic_bytes(&r.array()?)?, IdentityKey::from_classic_bytes(&r.array()?)?)
        };
        let handshake_id = r.array()?;
        let pending = if r.flag()? {
            let mut i = wire::decode_pending(r.bytes_u32(wire::MAX_PENDING_LEN)?, wire_version)?;
            if i.padded != padding.is_some() {
                return Err(Error::Malformed);
            }
            if v2 && i.triple_ratchet != pq {
                return Err(Error::Malformed);
            }
            if !v2 {
                if i.triple_ratchet {
                    return Err(Error::Malformed);
                }
                i.triple_ratchet = pq;
            }
            Some(i)
        } else {
            None
        };
        if pending.is_some() && !initiator {
            return Err(Error::Malformed);
        }
        #[cfg(feature = "experimental-spqr")]
        let ratchet = if pq {
            Engine::Triple(alloc::boxed::Box::new(TripleRatchet::from_state(&mut r)?))
        } else {
            Engine::Classic(DoubleRatchet::from_state(&mut r)?)
        };
        #[cfg(not(feature = "experimental-spqr"))]
        let ratchet = Engine::Classic(DoubleRatchet::from_state(&mut r)?);
        r.finish()?;
        let mut ratchet = ratchet;
        match &mut ratchet {
            Engine::Classic(r) => r.salt_after_restore(rng),
            #[cfg(feature = "experimental-spqr")]
            Engine::Triple(r) => r.salt_after_restore(rng),
        }
        Ok(Self {
            ratchet,
            local,
            remote,
            initiator,
            pending,
            handshake_id,
            version: wire_version,
            initiator_signed,
            identity_check: None,
            padding,
        })
    }
}
