//! The Sparse Post-Quantum Ratchet (SPQR) [DR §5]: symmetric KDF chains
//! keyed by the SCKA's epoch secrets.
//!
//! * `KDF_SCKA_INIT(SK_scka)` gives the root key and the two chains of
//!   epoch 0 (one per direction).
//! * Each new SCKA epoch key is mixed into the root key, which gives the
//!   two chains of that epoch [DR §5.5, `KDF_SCKA_RK`].
//! * Each message moves the sender's chain of its epoch one step, giving a
//!   post-quantum message key `pq_mk` [DR §5.5, `KDF_SCKA_CK`]. Counters
//!   start at 1.
//! * Chains of the two newest epochs are kept [DR §5.7]; skipped keys are
//!   kept for late messages, capped like the Double Ratchet's.

extern crate std;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use rand_core::CryptoRng;

use super::braid::{Scka, SckaMessage};
use super::kdf;
use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::primitives::SharedSecret;
use crate::ratchet::{RatchetConfig, SkippedSecret};

/// Epochs whose chains are kept.
const KEPT_EPOCHS: usize = 2;

struct Chain {
    ck: SharedSecret,
    n: u32,
}

struct EpochChains {
    epoch: u64,
    send: Chain,
    recv: Chain,
}

pub(crate) struct Skipped {
    epoch: u64,
    n: u32,
    /// Boxed so the key never moves when a container grows (review F2).
    mk: SkippedSecret,
}

impl SkippedDelta {
    /// No change (a sent message).
    pub(crate) fn none() -> Self {
        Self { used: None, added: Vec::new() }
    }
}

/// What one received message changes in the skipped-key cache. Kept apart
/// from the cache itself, so that processing a message (before it is
/// authenticated) needs no copy of the whole cache (review F3).
pub(crate) struct SkippedDelta {
    /// Index of the cached key this message used, if any.
    used: Option<usize>,
    /// Keys passed over on the way to this message.
    added: Vec<Skipped>,
}

/// SPQR header data: which epoch's chain and which step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqHeader {
    /// The SCKA message (its `epoch − 1` names the key epoch).
    pub scka: SckaMessage,
    /// The message's number in the sender's chain of that epoch (from 1).
    pub n: u32,
}

pub(crate) struct Spqr {
    alice: bool,
    rk: SharedSecret,
    /// Oldest first; at most [`KEPT_EPOCHS`], consecutive epochs.
    chains: VecDeque<EpochChains>,
    skipped: VecDeque<Skipped>,
    scka: Scka,
}

impl Spqr {
    fn chains_for(alice: bool, epoch: u64, [a2b, b2a]: [SharedSecret; 2]) -> EpochChains {
        let (send, recv) = if alice { (a2b, b2a) } else { (b2a, a2b) };
        EpochChains { epoch, send: Chain { ck: send, n: 0 }, recv: Chain { ck: recv, n: 0 } }
    }

    /// `RatchetInitAliceSCKA` / `RatchetInitBobSCKA` [DR §5.4]. Note the
    /// swapped chains on Bob's side.
    pub(crate) fn init<R: CryptoRng + ?Sized>(sk_scka: &SharedSecret, alice: bool, rng: &mut R) -> Result<Self> {
        let [rk, a2b, b2a] = kdf::scka_init(sk_scka)?;
        let mut chains = VecDeque::with_capacity(KEPT_EPOCHS + 1);
        chains.push_back(Self::chains_for(alice, 0, [a2b, b2a]));
        let scka = if alice { Scka::init_alice(rng) } else { Scka::init_bob() };
        Ok(Self { alice, rk, chains, skipped: VecDeque::new(), scka })
    }

    /// Newest epoch with chains.
    pub(crate) fn epoch(&self) -> u64 {
        self.chains.back().map_or(0, |c| c.epoch)
    }

    pub(crate) fn scka_state(&self) -> &'static str {
        self.scka.state_name()
    }

    pub(crate) fn skipped_key_count(&self) -> usize {
        self.skipped.len()
    }

    fn add_epoch(&mut self, epoch: u64, key: &SharedSecret) -> Result<()> {
        if Some(epoch) != self.epoch().checked_add(1) {
            return Err(Error::Malformed);
        }
        let [rk, a2b, b2a] = kdf::scka_rk(&self.rk, key, epoch)?;
        self.rk = rk;
        self.chains.push_back(Self::chains_for(self.alice, epoch, [a2b, b2a]));
        while self.chains.len() > KEPT_EPOCHS {
            drop(self.chains.pop_front());
        }
        Ok(())
    }

    /// `SCKARatchetSendKey` [DR §5.5]: the SCKA message to attach, the
    /// message number, and `pq_mk`.
    pub(crate) fn send_key(&mut self) -> Result<(PqHeader, SharedSecret)> {
        let scka = self.scka.send()?;
        let key_epoch = scka.epoch - 1;
        let chain = &mut self.chains.iter_mut().find(|c| c.epoch == key_epoch).ok_or(Error::Malformed)?.send;
        let n = chain.n.checked_add(1).ok_or(Error::CounterExhausted)?;
        let (next, mk) = kdf::scka_ck(&chain.ck, n)?;
        chain.ck = next;
        chain.n = n;
        Ok((PqHeader { scka, n }, mk))
    }

    /// `SCKARatchetReceiveKey` [DR §5.6]: `pq_mk` for an incoming header,
    /// then the SCKA step. Changes `self` even on error: callers work on a
    /// [`Self::duplicate_without_skipped`] of the live state, pass the live
    /// skipped-key cache in `skipped` (read only), and on success hand the
    /// returned [`SkippedDelta`] to [`Self::commit_skipped`].
    pub(crate) fn receive_key<R: CryptoRng + ?Sized>(
        &mut self,
        header: &PqHeader,
        skipped: &VecDeque<Skipped>,
        config: &RatchetConfig,
        rng: &mut R,
    ) -> Result<(SharedSecret, SkippedDelta)> {
        header.scka.check()?;
        let key_epoch = header.scka.epoch - 1;
        let n = header.n;
        if n == 0 || n == u32::MAX {
            return Err(Error::Malformed);
        }
        let mut delta = SkippedDelta { used: None, added: Vec::new() };
        let mk = if let Some(i) = skipped.iter().position(|k| k.epoch == key_epoch && k.n == n) {
            delta.used = Some(i);
            skipped[i].mk.duplicate()
        } else {
            // A key epoch past our newest is never a duplicate: the peer
            // finished an exchange this state has not, so it was restored
            // from a save the peer has moved past (SPEC §30.3).
            let newest = self.epoch();
            let Some(chains) = self.chains.iter_mut().find(|c| c.epoch == key_epoch) else {
                return Err(if key_epoch > newest { Error::SessionBehind } else { Error::DuplicateMessage });
            };
            let chain = &mut chains.recv;
            if n <= chain.n {
                return Err(Error::DuplicateMessage);
            }
            let gap = n - chain.n - 1;
            // This counter runs across Diffie-Hellman steps (it is per SCKA
            // epoch, not per DH chain), so one gap can span the end of the old
            // DH chain and the start of the new one: up to 2 x max_skip, the
            // most the Double Ratchet itself accepts across one DH step
            // (`max_skip` for each chain). With `max_skip` alone, losing more
            // than `max_skip` messages in total across a DH step killed the
            // session in that direction for good.
            if gap > config.max_skip.saturating_mul(2) {
                return Err(Error::TooManySkippedMessages);
            }
            delta.added = Vec::with_capacity(usize::try_from(gap).map_err(|_| Error::TooManySkippedMessages)?);
            loop {
                let step = chain.n + 1;
                let (next, mk) = kdf::scka_ck(&chain.ck, step)?;
                chain.ck = next;
                chain.n = step;
                if step == n {
                    break mk;
                }
                delta.added.push(Skipped { epoch: key_epoch, n: step, mk: Box::new(mk) });
            }
        };
        if let Some((epoch, key)) = self.scka.receive(&header.scka, rng)? {
            self.add_epoch(epoch, &key)?;
        }
        Ok((mk, delta))
    }

    /// Apply a successful message's [`SkippedDelta`] to the live cache
    /// `skipped` and install the result in `self` (the processed copy).
    /// Same order as before: delete the used key, add the new ones, cap the
    /// count, then drop keys from retired epochs.
    pub(crate) fn commit_skipped(
        &mut self,
        mut skipped: VecDeque<Skipped>,
        delta: SkippedDelta,
        config: &RatchetConfig,
    ) {
        if let Some(i) = delta.used {
            drop(skipped.remove(i));
        }
        skipped.extend(delta.added);
        while skipped.len() > config.max_skipped_keys {
            drop(skipped.pop_front());
        }
        let oldest = self.chains.front().map_or(0, |c| c.epoch);
        skipped.retain(|k| k.epoch >= oldest);
        self.skipped = skipped;
    }

    /// Move the skipped-key cache out (the live state keeps an empty one).
    pub(crate) fn take_skipped(&mut self) -> VecDeque<Skipped> {
        core::mem::take(&mut self.skipped)
    }

    /// The live skipped-key cache, for [`Self::receive_key`].
    pub(crate) fn skipped(&self) -> &VecDeque<Skipped> {
        &self.skipped
    }

    /// An independent copy of everything except the skipped-key cache
    /// (which is left empty), for all-or-nothing processing. Copying the
    /// cache on every message cost up to `max_skipped_keys` key copies.
    pub(crate) fn duplicate_without_skipped(&self) -> Self {
        let dup = |c: &Chain| Chain { ck: c.ck.duplicate(), n: c.n };
        Self {
            alice: self.alice,
            rk: self.rk.duplicate(),
            chains: self
                .chains
                .iter()
                .map(|c| EpochChains { epoch: c.epoch, send: dup(&c.send), recv: dup(&c.recv) })
                .collect(),
            skipped: VecDeque::new(),
            scka: self.scka.duplicate(),
        }
    }

    /// Exact length of [`Self::write_state`]'s output, so callers can size
    /// their buffer once (a growing buffer leaves secrets in freed memory).
    pub(crate) fn state_len(&self) -> usize {
        1 + 32
            + 1
            + self.chains.len() * (8 + 32 + 4 + 32 + 4)
            + 4
            + self.skipped.len() * (8 + 4 + 32)
            + self.scka.state_len()
    }

    /// `alice u8 | RK 32 | chain count u8 | count × (epoch u64 | CKs 32 |
    /// Ns u32 | CKr 32 | Nr u32) | skipped count u32 | count × (epoch u64 |
    /// n u32 | mk 32) | SCKA state`.
    pub(crate) fn write_state(&self, out: &mut Vec<u8>) -> Result<()> {
        out.push(u8::from(self.alice));
        out.extend_from_slice(self.rk.as_bytes());
        out.push(u8::try_from(self.chains.len()).map_err(|_| Error::Malformed)?);
        for c in &self.chains {
            codec::put_u64(out, c.epoch);
            out.extend_from_slice(c.send.ck.as_bytes());
            codec::put_u32(out, c.send.n);
            out.extend_from_slice(c.recv.ck.as_bytes());
            codec::put_u32(out, c.recv.n);
        }
        codec::put_u32(out, codec::len_u32(self.skipped.len())?);
        for k in &self.skipped {
            codec::put_u64(out, k.epoch);
            codec::put_u32(out, k.n);
            out.extend_from_slice(k.mk.as_bytes());
        }
        self.scka.write_state(out)
    }

    /// Strict inverse of [`Self::write_state`].
    pub(crate) fn read_state(r: &mut Reader<'_>, config: &RatchetConfig) -> Result<Self> {
        let alice = r.flag()?;
        let rk = SharedSecret::from_bytes(r.array()?);
        let count = usize::from(r.u8()?);
        if count == 0 || count > KEPT_EPOCHS {
            return Err(Error::Malformed);
        }
        let mut chains = VecDeque::with_capacity(KEPT_EPOCHS + 1);
        for _ in 0..count {
            let epoch = r.u64()?;
            let send = Chain { ck: SharedSecret::from_bytes(r.array()?), n: r.u32()? };
            let recv = Chain { ck: SharedSecret::from_bytes(r.array()?), n: r.u32()? };
            if chains.back().is_some_and(|p: &EpochChains| p.epoch.checked_add(1) != Some(epoch)) {
                return Err(Error::Malformed);
            }
            chains.push_back(EpochChains { epoch, send, recv });
        }
        let oldest = chains.front().map_or(0, |c| c.epoch);
        let newest = chains.back().map_or(0, |c| c.epoch);
        let n = r.count(44)?;
        if n > config.max_skipped_keys {
            return Err(Error::Malformed);
        }
        let mut skipped = VecDeque::with_capacity(n);
        for _ in 0..n {
            let (epoch, n) = (r.u64()?, r.u32()?);
            if epoch < oldest || epoch > newest {
                return Err(Error::Malformed);
            }
            skipped.push_back(Skipped { epoch, n, mk: Box::new(SharedSecret::from_bytes(r.array()?)) });
        }
        let scka = Scka::read_state(r)?;
        // The SCKA is at epoch `newest + 1` (still exchanging) or, on the
        // encapsulating side right after encapsulating, at `newest`.
        let e = scka.epoch();
        if e != newest && Some(e) != newest.checked_add(1) {
            return Err(Error::Malformed);
        }
        Ok(Self { alice, rk, chains, skipped, scka })
    }

    /// Test-only: does any secret currently held equal `secret`?
    #[cfg(test)]
    pub(crate) fn holds(&self, secret: &SharedSecret) -> bool {
        self.rk == *secret
            || self.chains.iter().any(|c| c.send.ck == *secret || c.recv.ck == *secret)
            || self.skipped.iter().any(|k| *k.mk == *secret)
    }
}

#[cfg(test)]
impl Spqr {
    pub(crate) fn duplicate_rk_for_test(&self) -> SharedSecret {
        self.rk.duplicate()
    }
}
