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
/// Bytes of the payload tag every chunk carries (SPEC §30.6).
pub const CHUNK_TAG_LEN: usize = 4;

/// The tag of a payload: the first [`CHUNK_TAG_LEN`] bytes of
/// `SHA-256("cryptarch_SCKA_ChunkTag" || payload)`. Not a MAC (the AEAD
/// authenticates the header): it only tells chunks of different payloads
/// apart, so a receiver never rebuilds a payload from a mix of two. That
/// happens when a peer is restored from an older save and makes a new key
/// or ciphertext for an epoch it had already started sending.
pub(crate) fn payload_tag(payload: &[u8]) -> [u8; CHUNK_TAG_LEN] {
    let h = crate::primitives::hash::sha256(&[b"cryptarch_SCKA_ChunkTag", payload]);
    let mut t = [0u8; CHUNK_TAG_LEN];
    t.copy_from_slice(&h[..CHUNK_TAG_LEN]);
    t
}

/// One erasure-coded piece of a key or ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// Position in the code (`0..4k`).
    pub index: u16,
    /// Tag of the payload this chunk belongs to: the first 4 bytes of
    /// `SHA-256("cryptarch_SCKA_ChunkTag" || payload)` (SPEC §30.6).
    pub tag: [u8; CHUNK_TAG_LEN],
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
    tag: [u8; CHUNK_TAG_LEN],
    next: u16,
}

impl Encoder {
    pub(crate) fn new(payload: Vec<u8>) -> Self {
        debug_assert!(payload.len().is_multiple_of(CHUNK_LEN) && !payload.is_empty());
        let tag = payload_tag(&payload);
        Self { payload, tag, next: 0 }
    }

    /// Restore from saved state; `next` must be a valid index.
    pub(crate) fn from_parts(payload: Vec<u8>, next: u16) -> Result<Self> {
        if usize::from(next) >= total_chunks(payload.len()) {
            return Err(Error::Malformed);
        }
        let tag = payload_tag(&payload);
        Ok(Self { payload, tag, next })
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
        let chunk = Chunk { index: self.next, tag: self.tag, data };
        self.next = u16::try_from((index + 1) % total).map_err(|_| Error::Encrypt)?;
        Ok(chunk)
    }
}

/// Collects chunks until any `k` distinct ones have arrived, then rebuilds
/// the payload.
#[derive(Clone, Debug)]
pub(crate) struct Decoder {
    len: usize,
    /// The tag of the payload being collected; `None` until the first
    /// chunk (or for chunks loaded from a save made before tags).
    tag: Option<[u8; CHUNK_TAG_LEN]>,
    chunks: BTreeMap<u16, [u8; CHUNK_LEN]>,
}

impl Decoder {
    pub(crate) fn new(len: usize) -> Self {
        Self { len, tag: None, chunks: BTreeMap::new() }
    }

    /// The tag of the payload being collected, if known.
    pub(crate) fn tag(&self) -> Option<[u8; CHUNK_TAG_LEN]> {
        self.tag
    }

    /// Forget the tag (chunks loaded from a save made before tags).
    pub(crate) fn clear_tag(&mut self) {
        self.tag = None;
    }

    /// Restore the tag from saved state.
    pub(crate) fn set_tag(&mut self, tag: [u8; CHUNK_TAG_LEN]) {
        self.tag = Some(tag);
    }

    pub(crate) fn chunks(&self) -> impl Iterator<Item = (&u16, &[u8; CHUNK_LEN])> {
        self.chunks.iter()
    }

    pub(crate) fn received(&self) -> usize {
        self.chunks.len()
    }

    /// Add a chunk. An index outside the code is [`Error::Malformed`];
    /// duplicates and chunks beyond the `k` needed are ignored.
    ///
    /// A chunk with another payload's tag means the sender was restored
    /// from an older save and made a new key or ciphertext (SPEC §30.6).
    /// Everything held so far is dropped, so two payloads are never mixed.
    /// Nothing orders two payloads, so the last one to arrive wins: a late
    /// chunk of the replaced payload wipes the new one's progress (SPEC
    /// §30.6, rule 3).
    pub(crate) fn add(&mut self, chunk: &Chunk) -> Result<()> {
        if usize::from(chunk.index) >= total_chunks(self.len) {
            return Err(Error::Malformed);
        }
        let other_payload =
            self.tag.is_some_and(|t| t != chunk.tag) || self.chunks.get(&chunk.index).is_some_and(|d| *d != chunk.data);
        if other_payload {
            self.chunks.clear();
        }
        self.tag = Some(chunk.tag);
        if self.chunks.len() < data_chunks(self.len) {
            self.chunks.entry(chunk.index).or_insert(chunk.data);
        }
        Ok(())
    }

    /// The payload, once enough chunks have arrived and it matches its tag.
    /// A payload that does not match (chunks of two payloads were mixed, or
    /// a save from before tags held some) is dropped, and collecting starts
    /// again.
    pub(crate) fn finish(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(out) = self.rebuild()? else { return Ok(None) };
        if self.tag.is_some_and(|t| t != payload_tag(&out)) {
            self.chunks.clear();
            return Ok(None);
        }
        Ok(Some(out))
    }

    fn rebuild(&self) -> Result<Option<Vec<u8>>> {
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

/// Drive a [`Decoder`] with attacker-shaped input: the first byte picks a
/// payload size (an ML-KEM-768 key or ciphertext), then each 38-byte record
/// is one chunk (index, tag, data). Must never panic, and a payload that
/// comes out must have the right length and match the tag it was collected
/// under. This is the code path that reaches `reed-solomon-simd` (SIMD
/// `unsafe`) with chunk bytes a peer chose; the cargo-fuzz target
/// `erasure_decode` calls it directly, since ordinary fuzzing of
/// `Session::decrypt` stops at message authentication.
#[cfg(any(fuzzing, test))]
#[doc(hidden)]
#[allow(unreachable_pub)] // re-exported from `pq_ratchet` under `cfg(fuzzing)`
pub fn fuzz_decoder(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else { return };
    let len = if sel & 1 == 0 { 1184 } else { 1088 };
    let mut decoder = Decoder::new(len);
    for rec in rest.as_chunks::<38>().0 {
        let index = u16::from_le_bytes([rec[0], rec[1]]);
        let mut tag = [0u8; CHUNK_TAG_LEN];
        tag.copy_from_slice(&rec[2..6]);
        let mut chunk_data = [0u8; CHUNK_LEN];
        chunk_data.copy_from_slice(&rec[6..]);
        if decoder.add(&Chunk { index, tag, data: chunk_data }).is_err() {
            continue;
        }
        if let Ok(Some(payload)) = decoder.finish() {
            assert_eq!(payload.len(), len);
            assert_eq!(decoder.tag(), Some(payload_tag(&payload)));
        }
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
        let bad = Chunk { index: total_chunks(p.len()) as u16, tag: [0; CHUNK_TAG_LEN], data: [0; CHUNK_LEN] };
        assert_eq!(dec.add(&bad), Err(Error::Malformed));
    }

    /// SPEC §30.6: a restored sender's new payload never mixes with the
    /// chunks of the one it replaced, even when the indices do not clash.
    #[test]
    fn a_new_payload_replaces_the_old_one() {
        let old = payload(1088);
        let new: Vec<u8> = old.iter().map(|b| b ^ 0x5a).collect();
        let k = data_chunks(old.len());
        let (mut eo, mut en) = (Encoder::new(old), Encoder::new(new.clone()));
        let old_chunks: Vec<Chunk> = (0..k).map(|_| eo.next_chunk().expect("chunk")).collect();
        let new_chunks: Vec<Chunk> = (0..total_chunks(new.len())).map(|_| en.next_chunk().expect("chunk")).collect();
        let mut dec = Decoder::new(new.len());
        for c in &old_chunks[..12] {
            dec.add(c).expect("add");
        }
        // The new payload's first 12 chunks are lost; the rest arrive.
        for c in &new_chunks[12..12 + k] {
            dec.add(c).expect("add");
        }
        assert_eq!(dec.finish().expect("finish").as_deref(), Some(new.as_slice()));
    }

    /// A mix that slipped in (chunks saved before tags existed) is caught
    /// when the payload is rebuilt, and collecting starts again.
    #[test]
    fn a_mixed_payload_is_dropped() {
        let a = payload(1088);
        let b: Vec<u8> = a.iter().map(|x| x ^ 1).collect();
        let k = data_chunks(a.len());
        let (mut ea, mut eb) = (Encoder::new(a), Encoder::new(b.clone()));
        let ca: Vec<Chunk> = (0..k).map(|_| ea.next_chunk().expect("chunk")).collect();
        let cb: Vec<Chunk> = (0..2 * k).map(|_| eb.next_chunk().expect("chunk")).collect();
        let mut dec = Decoder::new(b.len());
        for c in &ca[..10] {
            dec.add(&Chunk { tag: cb[0].tag, ..*c }).expect("add");
        }
        for c in &cb[10..k] {
            dec.add(c).expect("add");
        }
        assert_eq!(dec.finish(), Ok(None), "mixed payload refused");
        assert_eq!(dec.received(), 0);
        for c in &cb[k..2 * k] {
            dec.add(c).expect("add");
        }
        assert_eq!(dec.finish().expect("finish").as_deref(), Some(b.as_slice()));
    }

    #[test]
    fn decoder_survives_random_and_corrupted_chunk_streams() {
        use rand_core::{Rng as _, SeedableRng as _};
        let mut r = chacha20::ChaCha20Rng::from_seed([7; 32]);
        // Pure noise: indices mostly in range, a couple of tags so chunks accumulate.
        for _ in 0..400 {
            let n = 1 + (r.next_u32() % 160) as usize;
            let mut data = alloc::vec![0u8; 1 + n * 38];
            r.fill_bytes(&mut data);
            for rec in data[1..].chunks_mut(38) {
                if rec.len() == 38 {
                    let idx = (r.next_u32() % 160) as u16;
                    rec[..2].copy_from_slice(&idx.to_le_bytes());
                    rec[2..6].copy_from_slice(&[(r.next_u32() % 2) as u8, 0, 0, 0]);
                }
            }
            fuzz_decoder(&data);
        }
        // A real payload's chunks (so a rebuild really happens), a few of them flipped.
        for round in 0..60u32 {
            let len = if round % 2 == 0 { 1184 } else { 1088 };
            let mut payload = alloc::vec![0u8; len];
            r.fill_bytes(&mut payload);
            let mut enc = Encoder::new(payload);
            let mut data = alloc::vec![(round % 2) as u8];
            for _ in 0..data_chunks(len) + 6 {
                let c = enc.next_chunk().expect("chunk");
                let mut rec = [0u8; 38];
                rec[..2].copy_from_slice(&c.index.to_le_bytes());
                rec[2..6].copy_from_slice(&c.tag);
                rec[6..].copy_from_slice(&c.data);
                if r.next_u32() % 7 == 0 {
                    let at = (r.next_u32() % 38) as usize;
                    rec[at] ^= 1 << (r.next_u32() % 8);
                }
                data.extend_from_slice(&rec);
            }
            fuzz_decoder(&data);
        }
    }
}
