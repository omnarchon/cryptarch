//! The ML-KEM-768 key exchange that runs underneath the SPQR chains: a
//! Sparse Continuous Key Agreement (SCKA) following the structure of
//! Signal's ML-KEM Braid <https://signal.org/docs/specifications/mlkembraid/>.
//!
//! Each epoch is one ML-KEM exchange. In odd epochs Alice sends a fresh
//! encapsulation key and Bob answers with a ciphertext; in even epochs the
//! roles swap. Keys and ciphertexts travel in 32-byte erasure-coded chunks,
//! one per ordinary message ([`super::chunk`]).
//!
//! **Deviation D6** (see `docs/SPEC.md` §19): the braid uses an
//! *incremental* ML-KEM interface (header / vector / ct1 / ct2) that the
//! RustCrypto `ml-kem` crate does not offer, and that we will not write
//! ourselves. We exchange whole FIPS 203 keys and ciphertexts instead, so
//! the states are a reduced version of the braid's:
//!
//! | state | role | sends | waits for |
//! |-------|------|-------|-----------|
//! | `EkSending(e)` | key owner | `Ek` chunks | first `Ct` chunk of `e` |
//! | `CtReceiving(e)` | key owner | `Ek` chunks (SPEC §30.6) | enough `Ct` chunks of `e` → decapsulate, output key `e`, go to `WaitingForEk(e+1)` |
//! | `WaitingForEk(e)` | encapsulator | `None` | enough `Ek` chunks of `e` → encapsulate, output key `e`, go to `CtSending(e)` |
//! | `CtSending(e)` | encapsulator | `Ct` chunks | any message of epoch `e+1` → new key pair, go to `EkSending(e+1)` |
//!
//! As in the braid, every message is labelled with the state's epoch `e`
//! and is protected with the key of epoch `e − 1`, the newest key the other
//! side is certain to have.
//!
//! **Deviation D7**: the braid's internal authenticator (MACs on the
//! header and ciphertext) is left out, as the braid spec allows when a
//! higher layer authenticates messages [Braid §3.3]: every chunk is inside
//! a Triple Ratchet message whose AEAD key depends on the previous
//! post-quantum epoch, and chunks are only kept once that message decrypts.

use alloc::vec::Vec;
use rand_core::CryptoRng;

use super::chunk::{self, Chunk, Decoder, Encoder};
use super::kdf;
use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::primitives::SharedSecret;
use crate::primitives::kem::mlkem768;

const EK_LEN: usize = mlkem768::ENCAPSULATION_KEY_LEN;
const CT_LEN: usize = mlkem768::CIPHERTEXT_LEN;

/// What an SCKA message carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SckaKind {
    /// Nothing (the sender is waiting for the other side).
    None = 0,
    /// A chunk of an ML-KEM-768 encapsulation key.
    Ek = 1,
    /// A chunk of an ML-KEM-768 ciphertext.
    Ct = 2,
}

/// The post-quantum part of a message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SckaMessage {
    /// The sender's current epoch. The message's key is from epoch − 1.
    pub epoch: u64,
    /// What `chunk` holds.
    pub kind: SckaKind,
    /// Present exactly when `kind` is not [`SckaKind::None`].
    pub chunk: Option<Chunk>,
}

impl SckaMessage {
    /// Checks that `chunk` is present exactly when it should be.
    pub(crate) fn check(&self) -> Result<()> {
        match (self.kind, &self.chunk) {
            (SckaKind::None, None) | (SckaKind::Ek | SckaKind::Ct, Some(_)) => {}
            _ => return Err(Error::Malformed),
        }
        if self.epoch == 0 { Err(Error::Malformed) } else { Ok(()) }
    }
}

enum State {
    EkSending {
        epoch: u64,
        dk: mlkem768::DecapsulationKey,
        ek: Encoder,
    },
    /// `ek` keeps sending the key (SPEC §30.6): a peer restored from an
    /// older save may still be waiting for it.
    CtReceiving {
        epoch: u64,
        dk: mlkem768::DecapsulationKey,
        ek: Encoder,
        ct: Decoder,
    },
    WaitingForEk {
        epoch: u64,
        ek: Decoder,
    },
    CtSending {
        epoch: u64,
        ct: Encoder,
    },
}

/// One side's SCKA state. Not `Clone`; the decapsulation key wipes itself.
pub(crate) struct Scka {
    state: State,
}

fn ek_sending<R: CryptoRng + ?Sized>(epoch: u64, rng: &mut R) -> State {
    let dk = mlkem768::DecapsulationKey::generate(rng);
    let ek = Encoder::new(dk.encapsulation_key().to_bytes());
    State::EkSending { epoch, dk, ek }
}

fn next_epoch(e: u64) -> Result<u64> {
    e.checked_add(1).ok_or(Error::CounterExhausted)
}

impl Scka {
    /// Alice starts epoch 1 as the key owner; her key pair is made now,
    /// while a random number generator is at hand.
    pub(crate) fn init_alice<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self { state: ek_sending(1, rng) }
    }

    /// Bob starts epoch 1 waiting for Alice's key.
    pub(crate) fn init_bob() -> Self {
        Self { state: State::WaitingForEk { epoch: 1, ek: Decoder::new(EK_LEN) } }
    }

    /// The state's epoch `e` (messages sent now use the key of `e − 1`).
    pub(crate) fn epoch(&self) -> u64 {
        match &self.state {
            State::EkSending { epoch, .. }
            | State::CtReceiving { epoch, .. }
            | State::WaitingForEk { epoch, .. }
            | State::CtSending { epoch, .. } => *epoch,
        }
    }

    /// The next message to attach. Never outputs a key, and never needs
    /// randomness (key pairs are made on state changes, in `receive`).
    pub(crate) fn send(&mut self) -> Result<SckaMessage> {
        let epoch = self.epoch();
        let (kind, chunk) = match &mut self.state {
            State::EkSending { ek, .. } => (SckaKind::Ek, Some(ek.next_chunk()?)),
            State::CtSending { ct, .. } => (SckaKind::Ct, Some(ct.next_chunk()?)),
            State::CtReceiving { ek, .. } => (SckaKind::Ek, Some(ek.next_chunk()?)),
            State::WaitingForEk { .. } => (SckaKind::None, None),
        };
        Ok(SckaMessage { epoch, kind, chunk })
    }

    /// Process the SCKA part of an incoming message. Returns `(epoch, key)`
    /// when this message completes an exchange. Messages for other epochs or
    /// of an unexpected kind are ignored, as in the braid.
    pub(crate) fn receive<R: CryptoRng + ?Sized>(
        &mut self,
        msg: &SckaMessage,
        rng: &mut R,
    ) -> Result<Option<(u64, SharedSecret)>> {
        msg.check()?;
        let chunk = msg.chunk.as_ref();
        match (&mut self.state, msg.kind, chunk) {
            (State::EkSending { epoch, dk, ek }, SckaKind::Ct, Some(c)) if msg.epoch == *epoch => {
                let mut ct = Decoder::new(CT_LEN);
                ct.add(c)?;
                let (epoch, dk, ek) = (*epoch, dk.duplicate(), ek.clone());
                self.state = State::CtReceiving { epoch, dk, ek, ct };
                self.try_decapsulate()
            }
            (State::CtReceiving { epoch, ct, .. }, SckaKind::Ct, Some(c)) if msg.epoch == *epoch => {
                ct.add(c)?;
                self.try_decapsulate()
            }
            (State::WaitingForEk { epoch, ek }, SckaKind::Ek, Some(c)) if msg.epoch == *epoch => {
                ek.add(c)?;
                let Some(ek_bytes) = ek.finish()? else { return Ok(None) };
                let epoch = *epoch;
                // A restored peer may have made a new key pair for this
                // epoch, and its chunks mixed with the old key's: such a mix
                // is almost never a valid key. Start collecting again rather
                // than failing every message from now on (SPEC §30.6).
                let Ok(ek) = mlkem768::EncapsulationKey::from_bytes(&ek_bytes) else {
                    *ek = Decoder::new(EK_LEN);
                    return Ok(None);
                };
                let (ct, ss) = ek.encapsulate(rng);
                let key = kdf::braid_key(&ss, epoch)?;
                self.state = State::CtSending { epoch, ct: Encoder::new(ct) };
                Ok(Some((epoch, key)))
            }
            (State::CtSending { epoch, .. }, _, _) if Some(msg.epoch) == epoch.checked_add(1) => {
                self.state = ek_sending(msg.epoch, rng);
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn try_decapsulate(&mut self) -> Result<Option<(u64, SharedSecret)>> {
        let State::CtReceiving { epoch, dk, ct, .. } = &mut self.state else { return Ok(None) };
        let Some(ct_bytes) = ct.finish()? else { return Ok(None) };
        let epoch = *epoch;
        let ss = dk.decapsulate(&ct_bytes)?;
        let key = kdf::braid_key(&ss, epoch)?;
        self.state = State::WaitingForEk { epoch: next_epoch(epoch)?, ek: Decoder::new(EK_LEN) };
        Ok(Some((epoch, key)))
    }

    /// An independent copy, for all-or-nothing processing.
    pub(crate) fn duplicate(&self) -> Self {
        let state = match &self.state {
            State::EkSending { epoch, dk, ek } => {
                State::EkSending { epoch: *epoch, dk: dk.duplicate(), ek: ek.clone() }
            }
            State::CtReceiving { epoch, dk, ek, ct } => {
                State::CtReceiving { epoch: *epoch, dk: dk.duplicate(), ek: ek.clone(), ct: ct.clone() }
            }
            State::WaitingForEk { epoch, ek } => State::WaitingForEk { epoch: *epoch, ek: ek.clone() },
            State::CtSending { epoch, ct } => State::CtSending { epoch: *epoch, ct: ct.clone() },
        };
        Self { state }
    }

    /// Short name of the state, for `Debug`.
    pub(crate) fn state_name(&self) -> &'static str {
        match &self.state {
            State::EkSending { .. } => "EkSending",
            State::CtReceiving { .. } => "CtReceiving",
            State::WaitingForEk { .. } => "WaitingForEk",
            State::CtSending { .. } => "CtSending",
        }
    }

    /// Exact length of [`Self::write_state`]'s output.
    pub(crate) fn state_len(&self) -> usize {
        let chunks =
            |d: &Decoder| d.tag().map_or(0, |_| chunk::CHUNK_TAG_LEN) + 2 + d.received() * (2 + chunk::CHUNK_LEN);
        1 + 8
            + match &self.state {
                State::EkSending { .. } => mlkem768::SEED_LEN + 2,
                State::CtReceiving { ct, .. } => mlkem768::SEED_LEN + chunks(ct),
                State::WaitingForEk { ek, .. } => chunks(ek),
                State::CtSending { ct, .. } => ct.payload().len() + 2,
            }
    }

    /// `tag u8 | epoch u64 | fields`:
    /// * 1 `EkSending`: `dk seed (64) | next u16`
    /// * 2 `CtReceiving`: `dk seed (64) | chunks` (the key's chunk index is
    ///   not saved: after a load it starts again from 0)
    /// * 3 `WaitingForEk`: `chunks`
    /// * 4 `CtSending`: `ct (1088) | next u16`
    /// * 5 `CtReceiving` and 6 `WaitingForEk` once the payload's tag is
    ///   known (SPEC §30.6): as 2 and 3, with `tag (4)` before `chunks`
    ///
    /// where `chunks = count u16 | count × (index u16 | data 32)`.
    pub(crate) fn write_state(&self, out: &mut Vec<u8>) -> Result<()> {
        let put_chunks = |out: &mut Vec<u8>, d: &Decoder| -> Result<()> {
            out.extend_from_slice(&u16::try_from(d.received()).map_err(|_| Error::Malformed)?.to_be_bytes());
            for (i, data) in d.chunks() {
                out.extend_from_slice(&i.to_be_bytes());
                out.extend_from_slice(data);
            }
            Ok(())
        };
        let put_tagged_chunks = |out: &mut Vec<u8>, d: &Decoder| -> Result<()> {
            if let Some(t) = d.tag() {
                out.extend_from_slice(&t);
            }
            put_chunks(out, d)
        };
        match &self.state {
            State::EkSending { epoch, dk, ek } => {
                out.push(1);
                codec::put_u64(out, *epoch);
                out.extend_from_slice(dk.to_seed().as_ref());
                out.extend_from_slice(&ek.next_index().to_be_bytes());
            }
            State::CtReceiving { epoch, dk, ct, .. } => {
                out.push(if ct.tag().is_some() { 5 } else { 2 });
                codec::put_u64(out, *epoch);
                out.extend_from_slice(dk.to_seed().as_ref());
                put_tagged_chunks(out, ct)?;
            }
            State::WaitingForEk { epoch, ek } => {
                out.push(if ek.tag().is_some() { 6 } else { 3 });
                codec::put_u64(out, *epoch);
                put_tagged_chunks(out, ek)?;
            }
            State::CtSending { epoch, ct } => {
                out.push(4);
                codec::put_u64(out, *epoch);
                out.extend_from_slice(ct.payload());
                out.extend_from_slice(&ct.next_index().to_be_bytes());
            }
        }
        Ok(())
    }

    /// Strict inverse of [`Self::write_state`].
    pub(crate) fn read_state(r: &mut Reader<'_>) -> Result<Self> {
        fn read_chunks(r: &mut Reader<'_>, len: usize, tagged: bool) -> Result<Decoder> {
            let tag: Option<[u8; chunk::CHUNK_TAG_LEN]> = if tagged { Some(r.array()?) } else { None };
            let n = u16::from_be_bytes(r.array()?);
            if usize::from(n) > chunk::data_chunks(len) {
                return Err(Error::Malformed);
            }
            let mut d = Decoder::new(len);
            for _ in 0..n {
                let index = u16::from_be_bytes(r.array()?);
                // Chunks saved before tags get the tag of the first chunk
                // that arrives later; `Decoder::finish` drops a mix.
                d.add(&Chunk { index, tag: tag.unwrap_or_default(), data: r.array()? })?;
            }
            match tag {
                Some(t) => d.set_tag(t),
                None => d.clear_tag(),
            }
            if d.received() != usize::from(n) {
                return Err(Error::Malformed); // duplicate index
            }
            Ok(d)
        }
        let tag = r.u8()?;
        let epoch = r.u64()?;
        if epoch == 0 {
            return Err(Error::Malformed);
        }
        let state = match tag {
            1 => {
                let dk = mlkem768::DecapsulationKey::from_seed(&r.array()?);
                let ek = Encoder::from_parts(dk.encapsulation_key().to_bytes(), u16::from_be_bytes(r.array()?))?;
                State::EkSending { epoch, dk, ek }
            }
            2 | 5 => {
                let dk = mlkem768::DecapsulationKey::from_seed(&r.array()?);
                let ek = Encoder::new(dk.encapsulation_key().to_bytes());
                State::CtReceiving { epoch, dk, ek, ct: read_chunks(r, CT_LEN, tag == 5)? }
            }
            3 | 6 => State::WaitingForEk { epoch, ek: read_chunks(r, EK_LEN, tag == 6)? },
            4 => {
                let ct = r.take(CT_LEN)?.to_vec();
                State::CtSending { epoch, ct: Encoder::from_parts(ct, u16::from_be_bytes(r.array()?))? }
            }
            _ => return Err(Error::Malformed),
        };
        Ok(Self { state })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
        rand_core::UnwrapErr(getrandom::SysRng)
    }

    /// Ping-pong with no losses: each side outputs the same key for the
    /// same epoch, epochs alternate roles and keep increasing.
    #[test]
    fn both_sides_agree_on_every_epoch_key() {
        let mut r = rng();
        let (mut a, mut b) = (Scka::init_alice(&mut r), Scka::init_bob());
        let (mut ka, mut kb) = (Vec::new(), Vec::new());
        for _ in 0..400 {
            let m = a.send().expect("send");
            if let Some(k) = b.receive(&m, &mut r).expect("recv") {
                kb.push(k);
            }
            let m = b.send().expect("send");
            if let Some(k) = a.receive(&m, &mut r).expect("recv") {
                ka.push(k);
            }
        }
        assert!(ka.len() >= 4, "several epochs complete in 400 round trips, got {}", ka.len());
        let n = ka.len().min(kb.len());
        for i in 0..n {
            assert_eq!(ka[i].0, i as u64 + 1);
            assert_eq!(kb[i].0, i as u64 + 1);
            assert_eq!(ka[i].1, kb[i].1, "epoch {} key", i + 1);
        }
        assert_ne!(ka[0].1, ka[1].1);
    }

    #[test]
    fn state_roundtrips_through_bytes() {
        let mut r = rng();
        let (mut a, mut b) = (Scka::init_alice(&mut r), Scka::init_bob());
        for step in 0..200 {
            for s in [&mut a, &mut b] {
                let mut bytes = Vec::new();
                s.write_state(&mut bytes).expect("write");
                let mut rd = Reader::new(&bytes);
                let back = Scka::read_state(&mut rd).expect("read");
                rd.finish().expect("no trailing bytes");
                let mut again = Vec::new();
                back.write_state(&mut again).expect("write");
                assert_eq!(bytes, again, "step {step}");
                *s = back;
            }
            let m = a.send().expect("send");
            b.receive(&m, &mut r).expect("recv");
            let m = b.send().expect("send");
            a.receive(&m, &mut r).expect("recv");
        }
    }

    /// SPEC §30.6 (4): a rebuilt key that fails the FIPS 203 check is
    /// dropped and collecting starts again, instead of failing this and
    /// every later message; a valid key afterwards completes the exchange.
    #[test]
    fn an_invalid_key_is_dropped_and_collecting_starts_again() {
        let mut r = rng();
        let mut b = Scka::init_bob();
        // 0xff bytes encode coefficients 4095 >= q: not a valid ML-KEM key.
        let bad_bytes = alloc::vec![0xff; EK_LEN];
        assert!(mlkem768::EncapsulationKey::from_bytes(&bad_bytes).is_err());
        let mut bad = Encoder::new(bad_bytes);
        for _ in 0..chunk::data_chunks(EK_LEN) {
            let m = SckaMessage { epoch: 1, kind: SckaKind::Ek, chunk: Some(bad.next_chunk().expect("chunk")) };
            assert_eq!(b.receive(&m, &mut r).expect("an invalid key is not an error").map(|k| k.0), None);
        }
        let State::WaitingForEk { epoch: 1, ek } = &b.state else { panic!("still waiting for epoch 1") };
        assert_eq!((ek.received(), ek.tag()), (0, None), "collecting starts again");
        let mut a = Scka::init_alice(&mut r);
        let mut done = None;
        for _ in 0..chunk::data_chunks(EK_LEN) {
            done = b.receive(&a.send().expect("send"), &mut r).expect("recv");
        }
        assert_eq!(done.map(|k| k.0), Some(1), "a valid key then completes epoch 1");
    }

    /// A decoder that dropped a mixed payload keeps its tag and holds no
    /// chunks; that state (5 or 6 with a count of 0) saves and loads, and
    /// `state_len` matches what is written.
    #[test]
    fn a_tagged_decoder_with_no_chunks_roundtrips() {
        let mut r = rng();
        let mut d = Decoder::new(EK_LEN);
        d.set_tag([1, 2, 3, 4]);
        let dk = mlkem768::DecapsulationKey::generate(&mut r);
        let ek = Encoder::new(dk.encapsulation_key().to_bytes());
        let mut ct = Decoder::new(CT_LEN);
        ct.set_tag([5, 6, 7, 8]);
        for state in [State::WaitingForEk { epoch: 3, ek: d }, State::CtReceiving { epoch: 4, dk, ek, ct }] {
            let s = Scka { state };
            let mut bytes = Vec::new();
            s.write_state(&mut bytes).expect("write");
            assert_eq!(bytes.len(), s.state_len());
            assert!(matches!(bytes[0], 5 | 6));
            let mut rd = Reader::new(&bytes);
            let back = Scka::read_state(&mut rd).expect("read");
            rd.finish().expect("no trailing bytes");
            let mut again = Vec::new();
            back.write_state(&mut again).expect("write");
            assert_eq!(bytes, again);
        }
    }
}
