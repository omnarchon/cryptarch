//! Tiny strict encoder / decoder shared by the wire format and storage.
//!
//! Integers are big-endian. The reader never panics, never allocates more
//! than the input it was given, and [`Reader::finish`] rejects trailing bytes.

use alloc::vec::Vec;

use crate::error::{Error, Result};

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Error::Malformed);
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn peek_u8(&self) -> Result<u8> {
        self.buf.first().copied().ok_or(Error::Malformed)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A `0` / `1` presence flag; anything else is malformed.
    pub(crate) fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Malformed),
        }
    }

    /// A `u32` length followed by that many bytes, at most `max`.
    pub(crate) fn bytes_u32(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = usize::try_from(self.u32()?).map_err(|_| Error::Malformed)?;
        if len > max {
            return Err(Error::MessageTooLarge);
        }
        self.take(len)
    }

    /// A `u32` item count, checked against the bytes actually left so a
    /// forged count cannot make us allocate. `item_len` must be non-zero
    /// (a zero-length item would make any count pass), so 0 is refused.
    pub(crate) fn count(&mut self, item_len: usize) -> Result<usize> {
        if item_len == 0 {
            return Err(Error::Malformed);
        }
        let n = usize::try_from(self.u32()?).map_err(|_| Error::Malformed)?;
        if n.checked_mul(item_len).is_none_or(|total| total > self.buf.len()) {
            return Err(Error::Malformed);
        }
        Ok(n)
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.buf.is_empty() { Ok(()) } else { Err(Error::Malformed) }
    }
}

pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Length-prefixed bytes. Fails if longer than `u32::MAX`.
pub(crate) fn put_bytes_u32(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    put_u32(out, u32::try_from(b.len()).map_err(|_| Error::MessageTooLarge)?);
    out.extend_from_slice(b);
    Ok(())
}

pub(crate) fn len_u32(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| Error::MessageTooLarge)
}
