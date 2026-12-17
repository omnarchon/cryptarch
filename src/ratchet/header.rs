//! Message header and the encoding that goes into the associated data.
//!
//! [`Message::to_bytes`] is the bare, unversioned ratchet encoding
//! (`header (40 bytes) || ciphertext`), kept for low-level use and for the
//! M2 regression vectors. Applications should send the versioned format from
//! [`crate::wire`], which [`crate::Session`] produces.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::primitives::aead::TAG_LEN;
use crate::primitives::dh;

/// Length of an encoded [`Header`].
pub const HEADER_LEN: usize = 32 + 4 + 4;

/// Length of a restore salt ([`Message::salt`], SPEC §30).
pub const SALT_LEN: usize = 32;

/// The unencrypted header of a ratchet message [DR §3.1].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The sender's current ratchet public key (`dh`).
    pub dh: dh::PublicKey,
    /// Number of messages in the sender's previous sending chain (`pn`).
    pub pn: u32,
    /// This message's number in the current sending chain (`n`).
    pub n: u32,
}

impl Header {
    /// `dh (32) || pn (u32 big-endian) || n (u32 big-endian)`.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..32].copy_from_slice(&self.dh.to_bytes());
        out[32..36].copy_from_slice(&self.pn.to_be_bytes());
        out[36..].copy_from_slice(&self.n.to_be_bytes());
        out
    }

    /// Strict parse of exactly [`HEADER_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is exactly [`HEADER_LEN`] bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; HEADER_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&b[..32]);
        let mut pn = [0u8; 4];
        pn.copy_from_slice(&b[32..36]);
        let mut n = [0u8; 4];
        n.copy_from_slice(&b[36..]);
        Ok(Self { dh: dh::PublicKey::from_bytes(dh), pn: u32::from_be_bytes(pn), n: u32::from_be_bytes(n) })
    }
}

/// One encrypted ratchet message: header plus AEAD ciphertext (with tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The header, authenticated but not encrypted.
    pub header: Header,
    /// The restore salt (SPEC §30): set on the messages a session sends
    /// after it was restored from storage, until its next ratchet step.
    /// The message key is salted with it, so a restored older state never
    /// reuses a message key. Authenticated with the header.
    pub salt: Option<[u8; SALT_LEN]>,
    /// The AEAD ciphertext with its 16-byte tag appended.
    pub ciphertext: Vec<u8>,
}

impl Message {
    /// Bare ratchet encoding: `header || ciphertext` (no version byte).
    /// For transport, prefer [`crate::wire`].
    ///
    /// The bare encoding has no room for a restore salt: it is left out,
    /// and [`Self::from_bytes`] always gives `salt: None`. A
    /// [`super::DoubleRatchet`] only salts messages when a
    /// [`crate::Session`] restored it, and sessions use [`crate::wire`].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.header.to_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Strict parse; rejects anything too short to hold a header and a tag.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is too short to hold a header and a tag.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::InvalidLength);
        }
        let header = Header::from_bytes(&bytes[..HEADER_LEN])?;
        Ok(Self { header, salt: None, ciphertext: bytes[HEADER_LEN..].to_vec() })
    }
}

/// `CONCAT(AD, header)` [DR §3.4]: `len(AD) as u32 BE || AD || header`,
/// with the restore salt (if any) after the header (SPEC §30).
/// The length prefix keeps the split unambiguous whatever AD the app uses.
pub(crate) fn concat(ad: &[u8], header: &Header, salt: Option<&[u8; SALT_LEN]>) -> Result<Vec<u8>> {
    match salt {
        None => concat_bytes(ad, &header.to_bytes()),
        Some(s) => {
            let mut h = [0u8; HEADER_LEN + SALT_LEN];
            h[..HEADER_LEN].copy_from_slice(&header.to_bytes());
            h[HEADER_LEN..].copy_from_slice(s);
            concat_bytes(ad, &h)
        }
    }
}

/// `CONCAT` for any encoded header (the Triple Ratchet's is longer).
pub(crate) fn concat_bytes(ad: &[u8], header: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(ad.len()).map_err(|_| Error::InvalidLength)?;
    let mut out = Vec::with_capacity(4 + ad.len() + header.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(ad);
    out.extend_from_slice(header);
    Ok(out)
}
