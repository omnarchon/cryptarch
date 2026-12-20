//! Big-endian, length-prefixed encoding for log messages (SPEC §27.6).

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::hash::Hash;

/// Longest list of hashes accepted in one proof. A log tree of 2^64
/// entries needs at most 64 plus a few; a prefix proof at most 256.
const MAX_HASHES: usize = 300;

pub(crate) fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}
/// `u16` length, then the bytes. Every caller passes something far
/// shorter (labels <= 255 bytes, fixed-size keys and signatures); longer
/// input would be a bug, and is cut to a self-consistent prefix.
pub(crate) fn put_bytes16(out: &mut Vec<u8>, b: &[u8]) {
    debug_assert!(b.len() <= usize::from(u16::MAX));
    let n = b.len().min(usize::from(u16::MAX));
    put_u16(out, n as u16);
    out.extend_from_slice(&b[..n]);
}
/// `u16` count, then the hashes. Callers pass at most a few hundred.
pub(crate) fn put_hashes(out: &mut Vec<u8>, hs: &[Hash]) {
    debug_assert!(hs.len() <= MAX_HASHES);
    let n = hs.len().min(MAX_HASHES);
    put_u16(out, n as u16);
    for h in &hs[..n] {
        out.extend_from_slice(h);
    }
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
    /// A reader for an untrusted network message: input longer than `max`
    /// bytes is refused before anything is parsed or allocated.
    pub(crate) fn bounded(buf: &'a [u8], max: usize) -> Result<Self> {
        if buf.len() > max { Err(Error::Decode) } else { Ok(Self { buf }) }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Error::Decode);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(a))
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
    pub(crate) fn hash(&mut self) -> Result<Hash> {
        let mut a = [0u8; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(a)
    }
    pub(crate) fn bytes16(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
    pub(crate) fn hashes(&mut self) -> Result<Vec<Hash>> {
        let n = usize::from(self.u16()?);
        if n > MAX_HASHES {
            return Err(Error::Decode);
        }
        (0..n).map(|_| self.hash()).collect()
    }
    pub(crate) fn finish(self) -> Result<()> {
        if self.buf.is_empty() { Ok(()) } else { Err(Error::Decode) }
    }
}
