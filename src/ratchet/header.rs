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
    /// The AEAD ciphertext with its 16-byte tag appended.
    pub ciphertext: Vec<u8>,
}

impl Message {
    /// Bare ratchet encoding: `header || ciphertext` (no version byte).
    /// For transport, prefer [`crate::wire`].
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
        Ok(Self { header, ciphertext: bytes[HEADER_LEN..].to_vec() })
    }
}

/// `CONCAT(AD, header)` [DR §3.4]: `len(AD) as u32 BE || AD || header`.
/// The length prefix keeps the split unambiguous whatever AD the app uses.
pub(crate) fn concat(ad: &[u8], header: &Header) -> Result<Vec<u8>> {
    concat_bytes(ad, &header.to_bytes())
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
