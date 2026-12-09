//! Splitting ML-KEM keys and ciphertexts into small chunks that ride along
//! with ordinary messages, using a Reed-Solomon erasure code over GF(2^16)
//! from the `reed-solomon-simd` crate (the code family the ML-KEM Braid
//! specification recommends). Erasure coding is not cryptography: it only
//! lets the receiver rebuild the payload from *any* `k` distinct chunks, so
//! lost or reordered messages do not stall a key exchange.
//!
//! A payload of `k × 32` bytes gets `4k` chunk indices: `0..k` are the
//! payload itself, `k..4k` are recovery chunks. The sender walks through
//! the indices in order and starts again after the last one.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::error::{Error, Result};

/// Bytes of payload carried by one chunk.
pub const CHUNK_LEN: usize = 32;
/// Recovery chunks per payload chunk.
const RECOVERY_FACTOR: usize = 3;

/// One erasure-coded piece of a key or ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// Position in the code (`0..4k`).
    pub index: u16,
    /// The chunk bytes.
    pub data: [u8; CHUNK_LEN],
}

/// Number of payload chunks for a payload of `len` bytes (always a whole
/// number: ML-KEM-768 keys are 37 chunks, ciphertexts 34).
pub(crate) const fn data_chunks(len: usize) -> usize {
    len / CHUNK_LEN
}

/// Total number of distinct chunk indices for a payload of `len` bytes.
pub(crate) const fn total_chunks(len: usize) -> usize {
    data_chunks(len) * (1 + RECOVERY_FACTOR)
}

/// Sends a payload chunk by chunk. Holds only the payload (public data) and
/// the next index, so it is cheap to save.
#[derive(Clone, Debug)]
pub(crate) struct Encoder {
    payload: Vec<u8>,
    next: u16,
}

impl Encoder {
    pub(crate) fn new(payload: Vec<u8>) -> Self {
        debug_assert!(payload.len().is_multiple_of(CHUNK_LEN) && !payload.is_empty());
        Self { payload, next: 0 }
    }

    /// Restore from saved state; `next` must be a valid index.
    pub(crate) fn from_parts(payload: Vec<u8>, next: u16) -> Result<Self> {
        if usize::from(next) >= total_chunks(payload.len()) {
            return Err(Error::Malformed);
        }
        Ok(Self { payload, next })
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub(crate) fn next_index(&self) -> u16 {
        self.next
    }

    /// The next chunk to send.
    pub(crate) fn next_chunk(&mut self) -> Result<Chunk> {
        let k = data_chunks(self.payload.len());
        let total = total_chunks(self.payload.len());
        let index = usize::from(self.next);
        let mut data = [0u8; CHUNK_LEN];
        if index < k {
            data.copy_from_slice(&self.payload[index * CHUNK_LEN..(index + 1) * CHUNK_LEN]);
        } else {
            let recovery = reed_solomon_simd::encode(k, k * RECOVERY_FACTOR, self.payload.chunks(CHUNK_LEN))
                .map_err(|_| Error::Encrypt)?;
            data.copy_from_slice(recovery.get(index - k).ok_or(Error::Encrypt)?);
        }
        let chunk = Chunk { index: self.next, data };
        self.next = u16::try_from((index + 1) % total).map_err(|_| Error::Encrypt)?;
        Ok(chunk)
    }
}

/// Collects chunks until any `k` distinct ones have arrived, then rebuilds
/// the payload.
#[derive(Clone, Debug)]
pub(crate) struct Decoder {
    len: usize,
    chunks: BTreeMap<u16, [u8; CHUNK_LEN]>,
}

impl Decoder {
    pub(crate) fn new(len: usize) -> Self {
        Self { len, chunks: BTreeMap::new() }
    }

    pub(crate) fn chunks(&self) -> impl Iterator<Item = (&u16, &[u8; CHUNK_LEN])> {
        self.chunks.iter()
    }

    pub(crate) fn received(&self) -> usize {
        self.chunks.len()
    }

    /// Add a chunk. An index outside the code is [`Error::Malformed`];
    /// duplicates and chunks beyond the `k` needed are ignored.
    pub(crate) fn add(&mut self, chunk: &Chunk) -> Result<()> {
        if usize::from(chunk.index) >= total_chunks(self.len) {
            return Err(Error::Malformed);
        }
        if self.chunks.len() < data_chunks(self.len) {
            self.chunks.entry(chunk.index).or_insert(chunk.data);
        }
        Ok(())
    }

    /// The payload, once enough chunks have arrived.
    pub(crate) fn finish(&self) -> Result<Option<Vec<u8>>> {
        let k = data_chunks(self.len);
        if self.chunks.len() < k {
            return Ok(None);
        }
        let mut out = alloc::vec![0u8; self.len];
        let mut have = alloc::vec![false; k];
        for (&i, data) in &self.chunks {
            let i = usize::from(i);
            if i < k {
                out[i * CHUNK_LEN..(i + 1) * CHUNK_LEN].copy_from_slice(data);
                have[i] = true;
            }
        }
        if have.iter().any(|h| !h) {
            let original = self.chunks.iter().filter(|(i, _)| usize::from(**i) < k).map(|(i, d)| (usize::from(*i), d));
            let recovery =
                self.chunks.iter().filter(|(i, _)| usize::from(**i) >= k).map(|(i, d)| (usize::from(*i) - k, d));
            let restored =
                reed_solomon_simd::decode(k, k * RECOVERY_FACTOR, original, recovery).map_err(|_| Error::Malformed)?;
            for (i, data) in restored {
                if i >= k || data.len() != CHUNK_LEN {
                    return Err(Error::Malformed);
                }
                out[i * CHUNK_LEN..(i + 1) * CHUNK_LEN].copy_from_slice(&data);
                have[i] = true;
            }
            if have.iter().any(|h| !h) {
                return Err(Error::Malformed);
            }
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + 3) as u8).collect()
    }

    #[test]
    fn any_k_distinct_chunks_rebuild_the_payload() {
        let p = payload(1184);
        let k = data_chunks(p.len());
        let mut enc = Encoder::new(p.clone());
        let all: Vec<Chunk> = (0..total_chunks(p.len())).map(|_| enc.next_chunk().expect("chunk")).collect();
        assert_eq!(enc.next_chunk().expect("wraps").index, 0, "indices start again after the last");
        // Only recovery chunks; every other chunk; the last k.
        for pick in
            [all[k..2 * k].to_vec(), all.iter().step_by(2).take(k).copied().collect(), all[all.len() - k..].to_vec()]
        {
            let mut dec = Decoder::new(p.len());
            for (n, c) in pick.iter().enumerate() {
                assert_eq!(dec.finish().expect("finish").is_some(), n >= k);
                dec.add(c).expect("add");
            }
            assert_eq!(dec.finish().expect("finish").as_deref(), Some(p.as_slice()));
        }
    }

    #[test]
    fn duplicates_do_not_count_and_bad_indices_are_rejected() {
        let p = payload(1088);
        let mut enc = Encoder::new(p.clone());
        let c = enc.next_chunk().expect("chunk");
        let mut dec = Decoder::new(p.len());
        for _ in 0..100 {
            dec.add(&c).expect("add");
        }
        assert_eq!(dec.received(), 1);
        assert_eq!(dec.finish(), Ok(None));
        let bad = Chunk { index: total_chunks(p.len()) as u16, data: [0; CHUNK_LEN] };
        assert_eq!(dec.add(&bad), Err(Error::Malformed));
    }
}
