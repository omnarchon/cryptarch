//! The versioned wire format: the exact bytes that travel between devices.
//!
//! Every encoding starts with two bytes, `version | kind`, followed by
//! fixed-size fields in a fixed order. Integers are big-endian. Parsing is
//! strict: wrong lengths, unknown kinds, unknown flag bits and trailing bytes
//! are all rejected with [`Error::Malformed`]; an unknown version with
//! [`Error::UnsupportedVersion`]. Parsers never panic and never allocate more
//! than the input size. Full byte layouts are in `docs/SPEC.md` §13.
//!
//! | kind | name | sent by |
//! |------|------|---------|
//! | `0x01` | [`PreKeyMessage`] | Alice, until her first reply arrives |
//! | `0x02` | ratchet [`Message`] | both sides |
//! | `0x03` | [`PreKeyBundle`] | Bob's server, to Alice |
//! | `0x04` | Triple Ratchet message (feature `experimental-spqr`) | both sides |
//! | `0x05` | [`IdentityUpgrade`] (v2 only) | a user who migrated to a hybrid identity |
//! | `0x06` | sealed-sender envelope (v2 only, [`crate::sealed`]) | anyone, to a recipient |
//! | `0x07` | sealed-sender [`crate::sealed::RecipientKey`] (v2 only) | a recipient's server, to senders |
//! | `0x08` | ratchet [`Message`] with a restore salt | a session restored from storage |
//! | `0x09` | Triple Ratchet message with a restore salt (feature `experimental-spqr`) | a session restored from storage |
//!
//! A session restored from storage salts its message keys until its next
//! ratchet step (`docs/SPEC.md` §30). Its messages carry the 32-byte salt
//! right after the ratchet header(s), as kinds `0x08` / `0x09`, or, in a
//! prekey message, with flag bit 4 (`0x10`) set. That bit is not part of
//! the handshake: [`handshake_id`] never covers it.
//!
//! With `experimental-spqr`, a prekey message whose flag bit 1 is set
//! starts a Triple Ratchet session and carries a Triple Ratchet message
//! body (`docs/SPEC.md` §21).
//!
//! The version and kind are also authenticated: [`crate::Session`] binds
//! the string `pqratchet_Session_v1` into every message's associated data.
//!
//! **Versions.** Version 1 is the 0.1 format, unchanged: it is used when
//! both identities are classic. Version 2 (SPEC §26.5) is used when either
//! identity is hybrid: identities are typed (`Enc(IK)`), signatures are
//! composite, and a prekey message may carry an initiator signature. A
//! session sends and accepts only its own version.
//!
//! Not wire-compatible with Signal.

use alloc::vec::Vec;

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::handshake::{
    FLAG_INITIATOR_SIG, FLAG_ONE_TIME, FLAG_PADDED, FLAG_PQ_RATCHET, InitialMessage, OneTimePreKey, PreKeyBundle,
    SEALED_INITIATOR_SIGNATURE_LEN, SignedKemPreKey, SignedPreKey,
};
use crate::keys::{IdentityKey, IdentityUpgrade};
#[cfg(feature = "experimental-spqr")]
use crate::pq_ratchet::{PQ_HEADER_MAX_LEN, PqHeader, TripleMessage};
use crate::primitives::aead::TAG_LEN;
use crate::primitives::kem::mlkem1024;
use crate::primitives::sign::SIGNATURE_LEN;
use crate::primitives::{composite, dh, hash};
use crate::ratchet::{HEADER_LEN, Header, Message, SALT_LEN};

/// The original wire format version (classic identities only).
pub const VERSION_1: u8 = 1;
/// Wire format version 2: hybrid identities (SPEC §26.5).
pub const VERSION_2: u8 = 2;
/// The newest wire format version.
pub const VERSION: u8 = VERSION_2;

/// Largest plaintext a message may carry (1 MiB). Larger payloads (files)
/// should be encrypted separately and their key sent in a message.
pub const MAX_PLAINTEXT_LEN: usize = 1 << 20;

/// Largest ciphertext accepted: the largest plaintext, plus the two bytes
/// of padding framing (SPEC §29.1), plus the 16-byte tag.
pub const MAX_CIPHERTEXT_LEN: usize = MAX_FRAMED_LEN + TAG_LEN;

/// Largest framed (padded) plaintext of a padded session: padding never
/// grows a message past this, so the largest plaintext still fits.
pub const MAX_FRAMED_LEN: usize = MAX_PLAINTEXT_LEN + crate::padding::FRAME_OVERHEAD;

#[cfg(feature = "experimental-spqr")]
const PQ_FLAGS: u8 = FLAG_PQ_RATCHET;
#[cfg(not(feature = "experimental-spqr"))]
const PQ_FLAGS: u8 = 0;

/// Prekey-message flag bit 4: the message body carries a restore salt
/// (SPEC §30). A property of this one message, not of the handshake, so it
/// is never part of an [`InitialMessage`] or of [`handshake_id`].
const FLAG_SALTED: u8 = 0x10;

/// The flags a prekey message of `version` may carry.
fn allowed_initial_flags(version: u8) -> u8 {
    let common = FLAG_ONE_TIME | PQ_FLAGS | FLAG_PADDED;
    if version == VERSION_1 { common } else { common | FLAG_INITIATOR_SIG }
}

/// The kind byte of an encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// [`PreKeyMessage`]: starts (or keeps offering) a session.
    PreKeyMessage = 0x01,
    /// A ratchet [`Message`] inside an established session.
    Message = 0x02,
    /// A [`PreKeyBundle`].
    PreKeyBundle = 0x03,
    /// A Triple Ratchet message inside an established post-quantum session.
    #[cfg(feature = "experimental-spqr")]
    PqMessage = 0x04,
    /// An [`IdentityUpgrade`] (version 2 only).
    IdentityUpgrade = 0x05,
    /// A sealed-sender envelope (version 2 only, [`crate::sealed`]).
    SealedEnvelope = 0x06,
    /// A sealed-sender recipient key (version 2 only).
    RecipientKey = 0x07,
    /// A ratchet [`Message`] with a restore salt (SPEC §30).
    SaltedMessage = 0x08,
    /// A Triple Ratchet message with a restore salt (SPEC §30).
    #[cfg(feature = "experimental-spqr")]
    SaltedPqMessage = 0x09,
}

/// Read the kind of an encoding (of either version) without parsing the rest.
///
/// # Errors
///
/// [`Error::Malformed`] for fewer than two bytes or an unknown kind, [`Error::UnsupportedVersion`]
/// for an unknown version.
pub fn kind(bytes: &[u8]) -> Result<Kind> {
    let mut r = Reader::new(bytes);
    read_prefix(&mut r).map(|(_, k)| k)
}

/// Read the version byte of an encoding: [`VERSION_1`] or [`VERSION_2`].
///
/// # Errors
///
/// As [`kind`].
pub fn version(bytes: &[u8]) -> Result<u8> {
    let mut r = Reader::new(bytes);
    read_prefix(&mut r).map(|(v, _)| v)
}

fn read_prefix(r: &mut Reader<'_>) -> Result<(u8, Kind)> {
    let version = r.u8()?;
    if version != VERSION_1 && version != VERSION_2 {
        return Err(Error::UnsupportedVersion);
    }
    let kind = match r.u8()? {
        0x01 => Kind::PreKeyMessage,
        0x02 => Kind::Message,
        0x03 => Kind::PreKeyBundle,
        #[cfg(feature = "experimental-spqr")]
        0x04 => Kind::PqMessage,
        0x05 if version == VERSION_2 => Kind::IdentityUpgrade,
        0x06 if version == VERSION_2 => Kind::SealedEnvelope,
        0x07 if version == VERSION_2 => Kind::RecipientKey,
        0x08 => Kind::SaltedMessage,
        #[cfg(feature = "experimental-spqr")]
        0x09 => Kind::SaltedPqMessage,
        _ => return Err(Error::Malformed),
    };
    Ok((version, kind))
}

pub(crate) fn expect(r: &mut Reader<'_>, want: Kind) -> Result<u8> {
    match read_prefix(r)? {
        (v, k) if k == want => Ok(v),
        _ => Err(Error::Malformed),
    }
}

/// Like [`expect`], for a kind that has a salted form: `Ok((version,
/// salted))`.
fn expect_either(r: &mut Reader<'_>, plain: Kind, salted: Kind) -> Result<(u8, bool)> {
    match read_prefix(r)? {
        (v, k) if k == plain => Ok((v, false)),
        (v, k) if k == salted => Ok((v, true)),
        _ => Err(Error::Malformed),
    }
}

fn check_version(version: u8) -> Result<()> {
    if version == VERSION_1 || version == VERSION_2 { Ok(()) } else { Err(Error::UnsupportedVersion) }
}

/// Alice's handshake data plus one ratchet message, in one packet.
///
/// Alice sends every message in this form until she has decrypted Bob's
/// first reply, so Bob can set up the session from whichever one arrives
/// first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyMessage {
    /// The PQXDH initial message.
    pub initial: InitialMessage,
    /// The encrypted ratchet message.
    pub message: Message,
}

/// A decoded incoming packet: what an application receives from a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming {
    /// A prekey message (new session, or Alice still waiting for a reply).
    PreKey(alloc::boxed::Box<PreKeyMessage>),
    /// A message in an established session.
    Message(Message),
    /// A prekey message that starts a post-quantum (Triple Ratchet) session.
    #[cfg(feature = "experimental-spqr")]
    PqPreKey(alloc::boxed::Box<PqPreKeyMessage>),
    /// A message in an established post-quantum session.
    #[cfg(feature = "experimental-spqr")]
    PqMessage(TripleMessage),
}

impl Incoming {
    /// The PQXDH initial message, if this is a prekey message of either
    /// kind. Its `identity` says who claims to be starting a session.
    pub fn initial(&self) -> Option<&InitialMessage> {
        match self {
            Incoming::PreKey(p) => Some(&p.initial),
            #[cfg(feature = "experimental-spqr")]
            Incoming::PqPreKey(p) => Some(&p.initial),
            _ => None,
        }
    }
}

/// Decode any kind of incoming message, of either version. Use
/// [`version`] to learn which one it was.
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key. [`Error::MessageTooLarge`] for a
/// ciphertext over [`MAX_CIPHERTEXT_LEN`].
pub fn decode_incoming(bytes: &[u8]) -> Result<Incoming> {
    match kind(bytes)? {
        Kind::PreKeyMessage => {
            #[cfg(feature = "experimental-spqr")]
            if prekey_flags(bytes)? & FLAG_PQ_RATCHET != 0 {
                return decode_pq_prekey_message(bytes).map(|p| Incoming::PqPreKey(alloc::boxed::Box::new(p)));
            }
            decode_prekey_message(bytes).map(|p| Incoming::PreKey(alloc::boxed::Box::new(p)))
        }
        Kind::Message | Kind::SaltedMessage => decode_message(bytes).map(Incoming::Message),
        #[cfg(feature = "experimental-spqr")]
        Kind::PqMessage | Kind::SaltedPqMessage => decode_pq_message(bytes).map(Incoming::PqMessage),
        Kind::PreKeyBundle | Kind::IdentityUpgrade | Kind::SealedEnvelope | Kind::RecipientKey => Err(Error::Malformed),
    }
}

/// The flags byte of a prekey message (same place in both versions).
#[cfg(feature = "experimental-spqr")]
fn prekey_flags(bytes: &[u8]) -> Result<u8> {
    bytes.get(2).copied().ok_or(Error::Malformed)
}

// ---------- ratchet messages ----------

fn put_message_body(out: &mut Vec<u8>, m: &Message) -> Result<()> {
    if m.ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(Error::MessageTooLarge);
    }
    out.extend_from_slice(&m.header.to_bytes());
    if let Some(salt) = &m.salt {
        out.extend_from_slice(salt);
    }
    codec::put_bytes_u32(out, &m.ciphertext)
}

fn read_message_body(r: &mut Reader<'_>, salted: bool) -> Result<Message> {
    let header = Header::from_bytes(r.take(HEADER_LEN)?)?;
    let salt = if salted { Some(r.array::<SALT_LEN>()?) } else { None };
    let ciphertext = r.bytes_u32(MAX_CIPHERTEXT_LEN)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Malformed);
    }
    Ok(Message { header, salt, ciphertext: ciphertext.to_vec() })
}

/// `01 | 02 | header (40) | ct_len u32 | ct` (version 1). A message with a
/// restore salt is `01 | 08 | header (40) | salt (32) | ct_len u32 | ct`.
///
/// # Errors
///
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`].
pub fn encode_message(m: &Message) -> Result<Vec<u8>> {
    encode_message_version(m, VERSION_1)
}

/// [`encode_message`] with an explicit version byte (the layout after it
/// is the same in both versions).
///
/// # Errors
///
/// As [`encode_message`], plus [`Error::UnsupportedVersion`] for an unknown version.
pub fn encode_message_version(m: &Message, version: u8) -> Result<Vec<u8>> {
    check_version(version)?;
    let kind = if m.salt.is_some() { Kind::SaltedMessage } else { Kind::Message };
    let mut out = Vec::with_capacity(2 + HEADER_LEN + SALT_LEN + 4 + m.ciphertext.len());
    out.extend_from_slice(&[version, kind as u8]);
    put_message_body(&mut out, m)?;
    Ok(out)
}

/// Strict inverse of [`encode_message`] / [`encode_message_version`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
pub fn decode_message(bytes: &[u8]) -> Result<Message> {
    let mut r = Reader::new(bytes);
    let (_, salted) = expect_either(&mut r, Kind::Message, Kind::SaltedMessage)?;
    let m = read_message_body(&mut r, salted)?;
    r.finish()?;
    Ok(m)
}

// ---------- prekey messages ----------

/// The PQXDH part of a prekey message. With `with_signature` false the
/// initiator signature is left out (but its flag bit stays): that form is
/// what [`handshake_id`] hashes.
fn put_initial(out: &mut Vec<u8>, i: &InitialMessage, version: u8, with_signature: bool) -> Result<()> {
    put_initial_flagged(out, i, version, with_signature, false)
}

/// [`put_initial`], setting [`FLAG_SALTED`] for a prekey message whose body
/// carries a restore salt.
fn put_initial_flagged(
    out: &mut Vec<u8>,
    i: &InitialMessage,
    version: u8,
    with_signature: bool,
    salted: bool,
) -> Result<()> {
    if i.kem_ciphertext.len() != mlkem1024::CIPHERTEXT_LEN {
        return Err(Error::InvalidCiphertext);
    }
    let flags = i.flags();
    if flags & !allowed_initial_flags(version) != 0 {
        return Err(Error::Malformed);
    }
    out.push(if salted { flags | FLAG_SALTED } else { flags });
    if version == VERSION_1 {
        if i.identity.is_hybrid() {
            return Err(Error::Malformed);
        }
        out.extend_from_slice(&i.identity.ed25519_bytes());
    } else {
        i.identity.write_to(out);
    }
    out.extend_from_slice(&i.ephemeral.to_bytes());
    codec::put_u32(out, i.signed_prekey_id);
    codec::put_u32(out, i.kem_prekey_id);
    if let Some(id) = i.one_time_prekey_id {
        codec::put_u32(out, id);
    }
    out.extend_from_slice(&i.kem_ciphertext);
    if let (true, Some(sealed)) = (with_signature, &i.initiator_signature) {
        if sealed.len() != SEALED_INITIATOR_SIGNATURE_LEN {
            return Err(Error::Malformed);
        }
        out.extend_from_slice(sealed);
    }
    Ok(())
}

/// Read an `Enc(IK)` from a version-2 encoding.
fn read_identity_v2(r: &mut Reader<'_>) -> Result<IdentityKey> {
    let len = match r.peek_u8()? {
        crate::keys::CLASSIC_TYPE => crate::keys::CLASSIC_ENCODED_LEN,
        crate::keys::HYBRID_TYPE => crate::keys::HYBRID_ENCODED_LEN,
        _ => return Err(Error::Malformed),
    };
    IdentityKey::from_bytes(r.take(len)?)
}

/// Reads the PQXDH part of either version.
fn read_initial(r: &mut Reader<'_>, version: u8) -> Result<InitialMessage> {
    read_initial_flagged(r, version, false).map(|(i, _)| i)
}

/// [`read_initial`] for a prekey message: [`FLAG_SALTED`] is allowed when
/// `allow_salted`, and returned separately (it is not part of the handshake).
fn read_initial_flagged(r: &mut Reader<'_>, version: u8, allow_salted: bool) -> Result<(InitialMessage, bool)> {
    let raw = r.u8()?;
    let salted = allow_salted && raw & FLAG_SALTED != 0;
    let flags = if salted { raw & !FLAG_SALTED } else { raw };
    if flags & !allowed_initial_flags(version) != 0 {
        return Err(Error::Malformed);
    }
    let identity =
        if version == VERSION_1 { IdentityKey::from_classic_bytes(&r.array()?)? } else { read_identity_v2(r)? };
    // Canonical only: X25519 ignores bit 255 and reduces mod p, and nothing
    // else authenticates these bytes, so an alias would be a second valid
    // encoding of the same handshake with a different `handshake_id`.
    let ephemeral = dh::PublicKey::from_canonical_bytes(r.array()?)?;
    let signed_prekey_id = r.u32()?;
    let kem_prekey_id = r.u32()?;
    let one_time_prekey_id = if flags & FLAG_ONE_TIME != 0 { Some(r.u32()?) } else { None };
    let kem_ciphertext = r.take(mlkem1024::CIPHERTEXT_LEN)?.to_vec();
    let initiator_signature = if flags & FLAG_INITIATOR_SIG != 0 {
        // Only a hybrid identity can make an initiator signature.
        if !identity.is_hybrid() {
            return Err(Error::Malformed);
        }
        Some(r.take(SEALED_INITIATOR_SIGNATURE_LEN)?.to_vec())
    } else {
        None
    };
    let initial = InitialMessage {
        identity,
        ephemeral,
        kem_ciphertext,
        signed_prekey_id,
        kem_prekey_id,
        one_time_prekey_id,
        triple_ratchet: flags & FLAG_PQ_RATCHET != 0,
        padded: flags & FLAG_PADDED != 0,
        initiator_signature,
    };
    Ok((initial, salted))
}

/// The wire version a prekey message with this initial message uses
/// toward `bob` (see [`crate::handshake::protocol_version`]).
fn initial_version(i: &InitialMessage, version_hint: u8) -> u8 {
    if i.identity.is_hybrid() || i.initiator_signature.is_some() { VERSION_2 } else { version_hint }
}

/// The canonical encoding of just the PQXDH part (flags through KEM
/// ciphertext, without an initiator signature), used for [`handshake_id`].
pub(crate) fn encode_initial(i: &InitialMessage) -> Result<Vec<u8>> {
    let version = initial_version(i, VERSION_1);
    let mut out = Vec::with_capacity(1 + i.identity.encoded_len() + 44 + mlkem1024::CIPHERTEXT_LEN);
    put_initial(&mut out, i, version, false)?;
    Ok(out)
}

/// The full PQXDH part (with the initiator signature) in `version`'s
/// layout, for a session's saved state.
pub(crate) fn encode_pending(i: &InitialMessage, version: u8) -> Result<Vec<u8>> {
    check_version(version)?;
    let mut out = Vec::with_capacity(prekey_message_capacity(i, 0));
    put_initial(&mut out, i, version, true)?;
    Ok(out)
}

/// Strict inverse of [`encode_pending`].
pub(crate) fn decode_pending(bytes: &[u8], version: u8) -> Result<InitialMessage> {
    check_version(version)?;
    let mut r = Reader::new(bytes);
    let i = read_initial(&mut r, version)?;
    r.finish()?;
    Ok(i)
}

/// Longest [`encode_pending`] output.
pub(crate) const MAX_PENDING_LEN: usize =
    1 + crate::keys::HYBRID_ENCODED_LEN + 32 + 12 + mlkem1024::CIPHERTEXT_LEN + SEALED_INITIATOR_SIGNATURE_LEN;

/// A 32-byte public identifier of a handshake: SHA-256 over
/// `"pqratchet_HandshakeId" || encoded initial message` (SPEC §15). For a
/// hybrid initiator the v2 layout is hashed, under the label
/// `"pqratchet_v2_HandshakeId"`; the initiator signature is not hashed (its
/// flag bit is).
///
/// Both sides of a session compute the same value. Applications can keep
/// the ids of accepted handshakes to refuse replays of initial messages
/// that used no one-time prekey (SPEC §8, §15).
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length.
pub fn handshake_id(i: &InitialMessage) -> Result<[u8; 32]> {
    let label: &[u8] =
        if initial_version(i, VERSION_1) == VERSION_1 { b"pqratchet_HandshakeId" } else { b"pqratchet_v2_HandshakeId" };
    Ok(hash::sha256(&[label, &encode_initial(i)?]))
}

/// [`handshake_id`] of a handshake that starts a post-quantum (Triple
/// Ratchet) session: the hash covers the flags byte with bit 1 set, so the
/// two kinds of session never share an id. Equal to [`handshake_id`] when
/// `i.triple_ratchet` is already set.
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length.
#[cfg(feature = "experimental-spqr")]
pub fn pq_handshake_id(i: &InitialMessage) -> Result<[u8; 32]> {
    if i.triple_ratchet {
        return handshake_id(i);
    }
    let mut pq = i.clone();
    pq.triple_ratchet = true;
    handshake_id(&pq)
}

fn prekey_message_capacity(i: &InitialMessage, body: usize) -> usize {
    2 + 1
        + i.identity.encoded_len()
        + 44
        + mlkem1024::CIPHERTEXT_LEN
        + i.initiator_signature.as_ref().map_or(0, |s| s.len())
        + body
}

/// Version 1: `01 | 01 | flags | IK_A (32) | EK_A (32) | SPK id u32 | KEM
/// id u32 | [OPK id u32] | KEM ct (1568) | header (40) | ct_len u32 | ct`.
///
/// Version 2 (SPEC §26.5): `02 | 01 | flags | Enc(IK_A) | EK_A | ids |
/// KEM ct | [sealed initiator signature (3389)] | header | ct_len | ct`.
///
/// If the message carries a restore salt (SPEC §30), flag bit 4 is set and
/// the 32-byte salt follows the header.
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length,
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`],
/// [`Error::Malformed`] if `version` cannot carry this initial message
/// (a hybrid identity or a signature in version 1), and
/// [`Error::UnsupportedVersion`] for an unknown version.
pub fn encode_prekey_message_version(p: &PreKeyMessage, version: u8) -> Result<Vec<u8>> {
    check_version(version)?;
    if p.initial.triple_ratchet {
        return Err(Error::Malformed);
    }
    let mut out =
        Vec::with_capacity(prekey_message_capacity(&p.initial, HEADER_LEN + SALT_LEN + 4 + p.message.ciphertext.len()));
    out.extend_from_slice(&[version, Kind::PreKeyMessage as u8]);
    put_initial_flagged(&mut out, &p.initial, version, true, p.message.salt.is_some())?;
    put_message_body(&mut out, &p.message)?;
    Ok(out)
}

/// [`encode_prekey_message_version`] in the lowest version that can carry
/// it: version 1 for a classic initiator without a signature, else 2.
/// (A session picks the version from both identities; prefer
/// [`crate::Session`].)
///
/// # Errors
///
/// As [`encode_prekey_message_version`].
pub fn encode_prekey_message(p: &PreKeyMessage) -> Result<Vec<u8>> {
    encode_prekey_message_version(p, initial_version(&p.initial, VERSION_1))
}

/// Strict inverse of [`encode_prekey_message_version`] (either version).
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
pub fn decode_prekey_message(bytes: &[u8]) -> Result<PreKeyMessage> {
    let mut r = Reader::new(bytes);
    let version = expect(&mut r, Kind::PreKeyMessage)?;
    let (initial, salted) = read_initial_flagged(&mut r, version, true)?;
    if initial.triple_ratchet {
        return Err(Error::Malformed);
    }
    let message = read_message_body(&mut r, salted)?;
    r.finish()?;
    Ok(PreKeyMessage { initial, message })
}

// ---------- post-quantum (Triple Ratchet) messages ----------

/// Alice's handshake data plus one Triple Ratchet message (feature
/// `experimental-spqr`): starts, or keeps offering, a post-quantum session.
#[cfg(feature = "experimental-spqr")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPreKeyMessage {
    /// The PQXDH initial message (`triple_ratchet` set).
    pub initial: InitialMessage,
    /// The encrypted Triple Ratchet message.
    pub message: TripleMessage,
}

#[cfg(feature = "experimental-spqr")]
fn put_pq_body(out: &mut Vec<u8>, m: &TripleMessage) -> Result<()> {
    if m.ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(Error::MessageTooLarge);
    }
    out.extend_from_slice(&m.header_bytes());
    codec::put_bytes_u32(out, &m.ciphertext)
}

#[cfg(feature = "experimental-spqr")]
fn read_pq_body(r: &mut Reader<'_>, salted: bool) -> Result<TripleMessage> {
    let header = Header::from_bytes(r.take(HEADER_LEN)?)?;
    let pq = PqHeader::read(r)?;
    let salt = if salted { Some(r.array::<SALT_LEN>()?) } else { None };
    let ciphertext = r.bytes_u32(MAX_CIPHERTEXT_LEN)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Malformed);
    }
    Ok(TripleMessage { header, pq, salt, ciphertext: ciphertext.to_vec() })
}

/// `01 | 04 | header (40) | pq header (13 or 51) | ct_len u32 | ct` (version 1).
/// With a restore salt: kind `09`, and the 32-byte salt after the pq header.
///
/// # Errors
///
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`].
#[cfg(feature = "experimental-spqr")]
pub fn encode_pq_message(m: &TripleMessage) -> Result<Vec<u8>> {
    encode_pq_message_version(m, VERSION_1)
}

/// [`encode_pq_message`] with an explicit version byte.
///
/// # Errors
///
/// As [`encode_pq_message`], plus [`Error::UnsupportedVersion`].
#[cfg(feature = "experimental-spqr")]
pub fn encode_pq_message_version(m: &TripleMessage, version: u8) -> Result<Vec<u8>> {
    check_version(version)?;
    let kind = if m.salt.is_some() { Kind::SaltedPqMessage } else { Kind::PqMessage };
    let mut out = Vec::with_capacity(2 + HEADER_LEN + PQ_HEADER_MAX_LEN + SALT_LEN + 4 + m.ciphertext.len());
    out.extend_from_slice(&[version, kind as u8]);
    put_pq_body(&mut out, m)?;
    Ok(out)
}

/// Strict inverse of [`encode_pq_message_version`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
#[cfg(feature = "experimental-spqr")]
pub fn decode_pq_message(bytes: &[u8]) -> Result<TripleMessage> {
    let mut r = Reader::new(bytes);
    let (_, salted) = expect_either(&mut r, Kind::PqMessage, Kind::SaltedPqMessage)?;
    let m = read_pq_body(&mut r, salted)?;
    r.finish()?;
    Ok(m)
}

/// Like [`encode_prekey_message_version`] with flag bit 1 set and a Triple
/// Ratchet message body.
///
/// # Errors
///
/// As [`encode_prekey_message_version`].
#[cfg(feature = "experimental-spqr")]
pub fn encode_pq_prekey_message_version(p: &PqPreKeyMessage, version: u8) -> Result<Vec<u8>> {
    check_version(version)?;
    let mut initial = p.initial.clone();
    initial.triple_ratchet = true;
    let mut out = Vec::with_capacity(prekey_message_capacity(
        &initial,
        HEADER_LEN + PQ_HEADER_MAX_LEN + SALT_LEN + 4 + p.message.ciphertext.len(),
    ));
    out.extend_from_slice(&[version, Kind::PreKeyMessage as u8]);
    put_initial_flagged(&mut out, &initial, version, true, p.message.salt.is_some())?;
    put_pq_body(&mut out, &p.message)?;
    Ok(out)
}

/// [`encode_pq_prekey_message_version`] in the lowest version that can carry it.
///
/// # Errors
///
/// As [`encode_prekey_message_version`].
#[cfg(feature = "experimental-spqr")]
pub fn encode_pq_prekey_message(p: &PqPreKeyMessage) -> Result<Vec<u8>> {
    encode_pq_prekey_message_version(p, initial_version(&p.initial, VERSION_1))
}

/// Strict inverse of [`encode_pq_prekey_message_version`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
#[cfg(feature = "experimental-spqr")]
pub fn decode_pq_prekey_message(bytes: &[u8]) -> Result<PqPreKeyMessage> {
    let mut r = Reader::new(bytes);
    let version = expect(&mut r, Kind::PreKeyMessage)?;
    let (initial, salted) = read_initial_flagged(&mut r, version, true)?;
    if !initial.triple_ratchet {
        return Err(Error::Malformed);
    }
    let message = read_pq_body(&mut r, salted)?;
    r.finish()?;
    Ok(PqPreKeyMessage { initial, message })
}

// ---------- prekey bundles ----------

/// Encode a bundle: version 1 for a classic identity (unchanged from 0.1),
/// version 2 for a hybrid one.
///
/// Version 1: `01 | 03 | flags | IK (32) | SPK id u32 | SPK (32) | SPK sig
/// (64) | KEM id u32 | KEM key (1568) | KEM sig (64) | [OPK id u32 | OPK (32)]`.
///
/// Version 2: `02 | 03 | flags | Enc(IK) (1985) | SPK id | SPK | sig (3373)
/// | KEM id | KEM key | sig (3373) | [OPK id | OPK]`.
///
/// Encoding does not check the signatures; [`crate::Session::initiate`] does.
pub fn encode_bundle(b: &PreKeyBundle) -> Vec<u8> {
    let hybrid = b.identity.is_hybrid();
    let mut out = Vec::with_capacity(bundle_len_for(hybrid, b.one_time_prekey.is_some()));
    out.extend_from_slice(&[if hybrid { VERSION_2 } else { VERSION_1 }, Kind::PreKeyBundle as u8]);
    out.push(if b.one_time_prekey.is_some() { FLAG_ONE_TIME } else { 0 });
    if hybrid {
        b.identity.write_to(&mut out);
    } else {
        out.extend_from_slice(&b.identity.ed25519_bytes());
    }
    codec::put_u32(&mut out, b.signed_prekey.id);
    out.extend_from_slice(&b.signed_prekey.public.to_bytes());
    b.signed_prekey.signature.write_to(&mut out);
    codec::put_u32(&mut out, b.kem_prekey.id);
    out.extend_from_slice(&b.kem_prekey.public.to_bytes());
    b.kem_prekey.signature.write_to(&mut out);
    if let Some(opk) = &b.one_time_prekey {
        codec::put_u32(&mut out, opk.id);
        out.extend_from_slice(&opk.public.to_bytes());
    }
    out
}

/// Strict inverse of [`encode_bundle`]. Does not check signatures. A
/// version-2 bundle must carry a hybrid identity.
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
pub fn decode_bundle(bytes: &[u8]) -> Result<PreKeyBundle> {
    let mut r = Reader::new(bytes);
    let version = expect(&mut r, Kind::PreKeyBundle)?;
    let flags = r.u8()?;
    if flags & !FLAG_ONE_TIME != 0 {
        return Err(Error::Malformed);
    }
    let identity = if version == VERSION_1 {
        IdentityKey::from_classic_bytes(&r.array()?)?
    } else {
        let id = read_identity_v2(&mut r)?;
        if !id.is_hybrid() {
            return Err(Error::Malformed);
        }
        id
    };
    let sig_len = identity.signature_len();
    let signed_prekey = SignedPreKey {
        id: r.u32()?,
        public: dh::PublicKey::from_bytes(r.array()?),
        signature: identity.signature_from_slice(r.take(sig_len)?)?,
    };
    let kem_prekey = SignedKemPreKey {
        id: r.u32()?,
        public: mlkem1024::EncapsulationKey::from_bytes(r.take(mlkem1024::ENCAPSULATION_KEY_LEN)?)?,
        signature: identity.signature_from_slice(r.take(sig_len)?)?,
    };
    let one_time_prekey = if flags & FLAG_ONE_TIME != 0 {
        Some(OneTimePreKey { id: r.u32()?, public: dh::PublicKey::from_bytes(r.array()?) })
    } else {
        None
    };
    r.finish()?;
    Ok(PreKeyBundle { identity, signed_prekey, kem_prekey, one_time_prekey })
}

/// Length of an encoded version-1 (classic) bundle with (`true`) or
/// without a one-time prekey.
pub const fn bundle_len(with_one_time_prekey: bool) -> usize {
    bundle_len_for(false, with_one_time_prekey)
}

/// Length of an encoded bundle for a classic (`hybrid = false`, version 1)
/// or hybrid (version 2) identity.
pub const fn bundle_len_for(hybrid: bool, with_one_time_prekey: bool) -> usize {
    let (ik, sig) =
        if hybrid { (crate::keys::HYBRID_ENCODED_LEN, composite::SIGNATURE_LEN) } else { (32, SIGNATURE_LEN) };
    3 + ik + (4 + 32 + sig) + (4 + mlkem1024::ENCAPSULATION_KEY_LEN + sig) + if with_one_time_prekey { 36 } else { 0 }
}

// ---------- identity upgrades ----------

/// `02 | 05 | Enc(IK_new) (1985) | composite signature (3373)` (SPEC §26.6).
///
/// # Errors
///
/// [`Error::Malformed`] if the new identity is not hybrid.
pub fn encode_identity_upgrade(u: &IdentityUpgrade) -> Result<Vec<u8>> {
    if !u.identity.is_hybrid() {
        return Err(Error::Malformed);
    }
    let mut out = Vec::with_capacity(2 + crate::keys::HYBRID_ENCODED_LEN + composite::SIGNATURE_LEN);
    out.extend_from_slice(&[VERSION_2, Kind::IdentityUpgrade as u8]);
    u.identity.write_to(&mut out);
    u.signature.write_to(&mut out);
    Ok(out)
}

/// Strict inverse of [`encode_identity_upgrade`]. Does not check the
/// signature; [`IdentityUpgrade::verify_from`] does.
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a classic identity, a bad length
/// or trailing bytes; [`Error::UnsupportedVersion`] for an unknown version.
pub fn decode_identity_upgrade(bytes: &[u8]) -> Result<IdentityUpgrade> {
    let mut r = Reader::new(bytes);
    expect(&mut r, Kind::IdentityUpgrade)?;
    let identity = read_identity_v2(&mut r)?;
    if !identity.is_hybrid() {
        return Err(Error::Malformed);
    }
    let signature = identity.signature_from_slice(r.take(composite::SIGNATURE_LEN)?)?;
    r.finish()?;
    Ok(IdentityUpgrade { identity, signature })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_never_panics_on_short_input() {
        for n in 0..64 {
            let junk = alloc::vec![0x01u8; n];
            let _ = decode_incoming(&junk);
            let _ = decode_bundle(&junk);
        }
        assert_eq!(kind(&[]), Err(Error::Malformed));
        assert_eq!(kind(&[3, 2]), Err(Error::UnsupportedVersion));
        assert_eq!(kind(&[1, 5]), Err(Error::Malformed));
        assert_eq!(kind(&[1, 0x0a]), Err(Error::Malformed));
    }
}
