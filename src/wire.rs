//! The versioned wire format: the exact bytes that travel between devices.
//!
//! Every encoding starts with two bytes, `version (= 1) | kind`, followed by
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
//!
//! With `experimental-spqr`, a prekey message whose flag bit 1 is set
//! starts a Triple Ratchet session and carries a Triple Ratchet message
//! body (`docs/SPEC.md` §21).
//!
//! The version and kind are also authenticated: [`crate::Session`] binds
//! the string `pqratchet_Session_v1` into every message's associated data.
//!
//! Not wire-compatible with Signal.

use alloc::vec::Vec;

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::handshake::{InitialMessage, OneTimePreKey, PreKeyBundle, SignedKemPreKey, SignedPreKey};
use crate::keys::IdentityKey;
#[cfg(feature = "experimental-spqr")]
use crate::pq_ratchet::{PQ_HEADER_MAX_LEN, PqHeader, TripleMessage};
use crate::primitives::aead::TAG_LEN;
use crate::primitives::kem::mlkem1024;
use crate::primitives::sign::{SIGNATURE_LEN, Signature};
use crate::primitives::{dh, hash};
use crate::ratchet::{HEADER_LEN, Header, Message};

/// Wire format version.
pub const VERSION: u8 = 1;

/// Largest plaintext a message may carry (1 MiB). Larger payloads (files)
/// should be encrypted separately and their key sent in a message.
pub const MAX_PLAINTEXT_LEN: usize = 1 << 20;

/// Largest ciphertext accepted (plaintext plus the 16-byte tag).
pub const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + TAG_LEN;

const FLAG_ONE_TIME: u8 = 0x01;
/// Prekey message flag: the session uses the post-quantum Triple Ratchet.
#[cfg(feature = "experimental-spqr")]
const FLAG_PQ_RATCHET: u8 = 0x02;
#[cfg(feature = "experimental-spqr")]
const INITIAL_FLAGS: u8 = FLAG_ONE_TIME | FLAG_PQ_RATCHET;
#[cfg(not(feature = "experimental-spqr"))]
const INITIAL_FLAGS: u8 = FLAG_ONE_TIME;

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
}

/// Read the version and kind of an encoding without parsing the rest.
///
/// # Errors
///
/// [`Error::Malformed`] for fewer than two bytes or an unknown kind, [`Error::UnsupportedVersion`]
/// for another version.
pub fn kind(bytes: &[u8]) -> Result<Kind> {
    let mut r = Reader::new(bytes);
    read_prefix(&mut r)
}

fn read_prefix(r: &mut Reader<'_>) -> Result<Kind> {
    if r.u8()? != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    match r.u8()? {
        0x01 => Ok(Kind::PreKeyMessage),
        0x02 => Ok(Kind::Message),
        0x03 => Ok(Kind::PreKeyBundle),
        #[cfg(feature = "experimental-spqr")]
        0x04 => Ok(Kind::PqMessage),
        _ => Err(Error::Malformed),
    }
}

fn expect(r: &mut Reader<'_>, want: Kind) -> Result<()> {
    if read_prefix(r)? == want { Ok(()) } else { Err(Error::Malformed) }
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

/// Decode any kind of incoming message.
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
        Kind::Message => decode_message(bytes).map(Incoming::Message),
        #[cfg(feature = "experimental-spqr")]
        Kind::PqMessage => decode_pq_message(bytes).map(Incoming::PqMessage),
        Kind::PreKeyBundle => Err(Error::Malformed),
    }
}

/// The flags byte of a prekey message.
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
    codec::put_bytes_u32(out, &m.ciphertext)
}

fn read_message_body(r: &mut Reader<'_>) -> Result<Message> {
    let header = Header::from_bytes(r.take(HEADER_LEN)?)?;
    let ciphertext = r.bytes_u32(MAX_CIPHERTEXT_LEN)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Malformed);
    }
    Ok(Message { header, ciphertext: ciphertext.to_vec() })
}

/// `01 | 02 | header (40) | ct_len u32 | ct`.
///
/// # Errors
///
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`].
pub fn encode_message(m: &Message) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + HEADER_LEN + 4 + m.ciphertext.len());
    out.extend_from_slice(&[VERSION, Kind::Message as u8]);
    put_message_body(&mut out, m)?;
    Ok(out)
}

/// Strict inverse of [`encode_message`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
pub fn decode_message(bytes: &[u8]) -> Result<Message> {
    let mut r = Reader::new(bytes);
    expect(&mut r, Kind::Message)?;
    let m = read_message_body(&mut r)?;
    r.finish()?;
    Ok(m)
}

// ---------- prekey messages ----------

fn put_initial(out: &mut Vec<u8>, i: &InitialMessage, extra_flags: u8) -> Result<()> {
    if i.kem_ciphertext.len() != mlkem1024::CIPHERTEXT_LEN {
        return Err(Error::InvalidCiphertext);
    }
    out.push(extra_flags | if i.one_time_prekey_id.is_some() { FLAG_ONE_TIME } else { 0 });
    out.extend_from_slice(&i.identity.to_bytes());
    out.extend_from_slice(&i.ephemeral.to_bytes());
    codec::put_u32(out, i.signed_prekey_id);
    codec::put_u32(out, i.kem_prekey_id);
    if let Some(id) = i.one_time_prekey_id {
        codec::put_u32(out, id);
    }
    out.extend_from_slice(&i.kem_ciphertext);
    Ok(())
}

/// Reads the PQXDH part; returns it with its flags byte.
fn read_initial(r: &mut Reader<'_>) -> Result<(InitialMessage, u8)> {
    let flags = r.u8()?;
    if flags & !INITIAL_FLAGS != 0 {
        return Err(Error::Malformed);
    }
    let identity = IdentityKey::from_bytes(&r.array()?)?;
    // Canonical only: X25519 ignores bit 255 and reduces mod p, and nothing
    // else authenticates these bytes, so an alias would be a second valid
    // encoding of the same handshake with a different `handshake_id`.
    let ephemeral = dh::PublicKey::from_canonical_bytes(r.array()?)?;
    let signed_prekey_id = r.u32()?;
    let kem_prekey_id = r.u32()?;
    let one_time_prekey_id = if flags & FLAG_ONE_TIME != 0 { Some(r.u32()?) } else { None };
    let kem_ciphertext = r.take(mlkem1024::CIPHERTEXT_LEN)?.to_vec();
    let i = InitialMessage { identity, ephemeral, kem_ciphertext, signed_prekey_id, kem_prekey_id, one_time_prekey_id };
    Ok((i, flags))
}

/// [`read_initial`] for a classic prekey message: the PQ flag is refused.
fn read_classic_initial(r: &mut Reader<'_>) -> Result<InitialMessage> {
    let (i, flags) = read_initial(r)?;
    if flags & !FLAG_ONE_TIME != 0 {
        return Err(Error::Malformed);
    }
    Ok(i)
}

/// The canonical encoding of just the PQXDH part (flags through KEM
/// ciphertext), used for [`handshake_id`].
pub(crate) fn encode_initial(i: &InitialMessage) -> Result<Vec<u8>> {
    encode_initial_with(i, 0)
}

fn encode_initial_with(i: &InitialMessage, extra_flags: u8) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + 64 + 12 + mlkem1024::CIPHERTEXT_LEN);
    put_initial(&mut out, i, extra_flags)?;
    Ok(out)
}

/// Strict inverse of [`encode_initial`].
pub(crate) fn decode_initial(bytes: &[u8]) -> Result<InitialMessage> {
    let mut r = Reader::new(bytes);
    let i = read_classic_initial(&mut r)?;
    r.finish()?;
    Ok(i)
}

/// A 32-byte public identifier of a handshake: SHA-256 over
/// `"pqratchet_HandshakeId" || encoded initial message`.
///
/// Both sides of a session compute the same value. Applications can keep
/// the ids of accepted handshakes to refuse replays of initial messages
/// that used no one-time prekey (SPEC §8, §15).
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length.
pub fn handshake_id(i: &InitialMessage) -> Result<[u8; 32]> {
    Ok(hash::sha256(&[b"pqratchet_HandshakeId", &encode_initial(i)?]))
}

/// [`handshake_id`] of a handshake that starts a post-quantum (Triple
/// Ratchet) session: the hash covers the flags byte with bit 1 set, so the
/// two kinds of session never share an id.
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length.
#[cfg(feature = "experimental-spqr")]
pub fn pq_handshake_id(i: &InitialMessage) -> Result<[u8; 32]> {
    Ok(hash::sha256(&[b"pqratchet_HandshakeId", &encode_initial_with(i, FLAG_PQ_RATCHET)?]))
}

/// `01 | 01 | flags | IK_A (32) | EK_A (32) | SPK id u32 | KEM id u32 |
/// [OPK id u32] | KEM ct (1568) | header (40) | ct_len u32 | ct`.
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length, and
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`].
pub fn encode_prekey_message(p: &PreKeyMessage) -> Result<Vec<u8>> {
    let mut out =
        Vec::with_capacity(2 + 1 + 64 + 12 + mlkem1024::CIPHERTEXT_LEN + HEADER_LEN + 4 + p.message.ciphertext.len());
    out.extend_from_slice(&[VERSION, Kind::PreKeyMessage as u8]);
    put_initial(&mut out, &p.initial, 0)?;
    put_message_body(&mut out, &p.message)?;
    Ok(out)
}

/// Strict inverse of [`encode_prekey_message`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
pub fn decode_prekey_message(bytes: &[u8]) -> Result<PreKeyMessage> {
    let mut r = Reader::new(bytes);
    expect(&mut r, Kind::PreKeyMessage)?;
    let initial = read_classic_initial(&mut r)?;
    let message = read_message_body(&mut r)?;
    r.finish()?;
    Ok(PreKeyMessage { initial, message })
}

// ---------- post-quantum (Triple Ratchet) messages ----------

/// Alice's handshake data plus one Triple Ratchet message (feature
/// `experimental-spqr`): starts, or keeps offering, a post-quantum session.
#[cfg(feature = "experimental-spqr")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPreKeyMessage {
    /// The PQXDH initial message.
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
fn read_pq_body(r: &mut Reader<'_>) -> Result<TripleMessage> {
    let header = Header::from_bytes(r.take(HEADER_LEN)?)?;
    let pq = PqHeader::read(r)?;
    let ciphertext = r.bytes_u32(MAX_CIPHERTEXT_LEN)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Malformed);
    }
    Ok(TripleMessage { header, pq, ciphertext: ciphertext.to_vec() })
}

/// `01 | 04 | header (40) | pq header (13 or 47) | ct_len u32 | ct`.
///
/// # Errors
///
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`].
#[cfg(feature = "experimental-spqr")]
pub fn encode_pq_message(m: &TripleMessage) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + HEADER_LEN + PQ_HEADER_MAX_LEN + 4 + m.ciphertext.len());
    out.extend_from_slice(&[VERSION, Kind::PqMessage as u8]);
    put_pq_body(&mut out, m)?;
    Ok(out)
}

/// Strict inverse of [`encode_pq_message`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
#[cfg(feature = "experimental-spqr")]
pub fn decode_pq_message(bytes: &[u8]) -> Result<TripleMessage> {
    let mut r = Reader::new(bytes);
    expect(&mut r, Kind::PqMessage)?;
    let m = read_pq_body(&mut r)?;
    r.finish()?;
    Ok(m)
}

/// Like [`encode_prekey_message`] with flag bit 1 set and a Triple Ratchet
/// message body.
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the ML-KEM ciphertext has the wrong length, and
/// [`Error::MessageTooLarge`] if the ciphertext is over [`MAX_CIPHERTEXT_LEN`].
#[cfg(feature = "experimental-spqr")]
pub fn encode_pq_prekey_message(p: &PqPreKeyMessage) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(
        2 + 1 + 64 + 12 + mlkem1024::CIPHERTEXT_LEN + HEADER_LEN + PQ_HEADER_MAX_LEN + 4 + p.message.ciphertext.len(),
    );
    out.extend_from_slice(&[VERSION, Kind::PreKeyMessage as u8]);
    put_initial(&mut out, &p.initial, FLAG_PQ_RATCHET)?;
    put_pq_body(&mut out, &p.message)?;
    Ok(out)
}

/// Strict inverse of [`encode_pq_prekey_message`].
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
#[cfg(feature = "experimental-spqr")]
pub fn decode_pq_prekey_message(bytes: &[u8]) -> Result<PqPreKeyMessage> {
    let mut r = Reader::new(bytes);
    expect(&mut r, Kind::PreKeyMessage)?;
    let (initial, flags) = read_initial(&mut r)?;
    if flags & FLAG_PQ_RATCHET == 0 {
        return Err(Error::Malformed);
    }
    let message = read_pq_body(&mut r)?;
    r.finish()?;
    Ok(PqPreKeyMessage { initial, message })
}

// ---------- prekey bundles ----------

/// `01 | 03 | flags | IK (32) | SPK id u32 | SPK (32) | SPK sig (64) |
/// KEM id u32 | KEM key (1568) | KEM sig (64) | [OPK id u32 | OPK (32)]`.
///
/// Encoding does not check the signatures; [`crate::Session::initiate`] does.
pub fn encode_bundle(b: &PreKeyBundle) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        3 + 32 + (4 + 32 + SIGNATURE_LEN) + (4 + mlkem1024::ENCAPSULATION_KEY_LEN + SIGNATURE_LEN) + 36,
    );
    out.extend_from_slice(&[VERSION, Kind::PreKeyBundle as u8]);
    out.push(if b.one_time_prekey.is_some() { FLAG_ONE_TIME } else { 0 });
    out.extend_from_slice(&b.identity.to_bytes());
    codec::put_u32(&mut out, b.signed_prekey.id);
    out.extend_from_slice(&b.signed_prekey.public.to_bytes());
    out.extend_from_slice(&b.signed_prekey.signature.to_bytes());
    codec::put_u32(&mut out, b.kem_prekey.id);
    out.extend_from_slice(&b.kem_prekey.public.to_bytes());
    out.extend_from_slice(&b.kem_prekey.signature.to_bytes());
    if let Some(opk) = &b.one_time_prekey {
        codec::put_u32(&mut out, opk.id);
        out.extend_from_slice(&opk.public.to_bytes());
    }
    out
}

/// Strict inverse of [`encode_bundle`]. Does not check signatures.
///
/// # Errors
///
/// [`Error::Malformed`] for a wrong kind, a bad length, unknown flag bits or trailing bytes;
/// [`Error::UnsupportedVersion`] for another format version; [`Error::InvalidKey`] /
/// [`Error::InvalidLength`] for a field that is not a valid key.
pub fn decode_bundle(bytes: &[u8]) -> Result<PreKeyBundle> {
    let mut r = Reader::new(bytes);
    expect(&mut r, Kind::PreKeyBundle)?;
    let flags = r.u8()?;
    if flags & !FLAG_ONE_TIME != 0 {
        return Err(Error::Malformed);
    }
    let identity = IdentityKey::from_bytes(&r.array()?)?;
    let signed_prekey = SignedPreKey {
        id: r.u32()?,
        public: dh::PublicKey::from_bytes(r.array()?),
        signature: Signature::from_bytes(&r.array()?),
    };
    let kem_prekey = SignedKemPreKey {
        id: r.u32()?,
        public: mlkem1024::EncapsulationKey::from_bytes(r.take(mlkem1024::ENCAPSULATION_KEY_LEN)?)?,
        signature: Signature::from_bytes(&r.array()?),
    };
    let one_time_prekey = if flags & FLAG_ONE_TIME != 0 {
        Some(OneTimePreKey { id: r.u32()?, public: dh::PublicKey::from_bytes(r.array()?) })
    } else {
        None
    };
    r.finish()?;
    Ok(PreKeyBundle { identity, signed_prekey, kem_prekey, one_time_prekey })
}

/// Length of an encoded bundle with (`true`) or without a one-time prekey.
pub const fn bundle_len(with_one_time_prekey: bool) -> usize {
    3 + 32
        + (4 + 32 + SIGNATURE_LEN)
        + (4 + mlkem1024::ENCAPSULATION_KEY_LEN + SIGNATURE_LEN)
        + if with_one_time_prekey { 36 } else { 0 }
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
        assert_eq!(kind(&[2, 2]), Err(Error::UnsupportedVersion));
        assert_eq!(kind(&[1, 9]), Err(Error::Malformed));
    }
}
