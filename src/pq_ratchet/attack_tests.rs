//! Adversarial tests for the post-quantum ratchet. Two layers:
//!
//! 1. The key-exchange state machine (`Scka`) fed *arbitrary* messages in
//!    every state: any epoch, kind, chunk index, tag and bytes, and
//!    coherent chunk streams of attacker-chosen payloads (valid and invalid
//!    ML-KEM keys, ciphertext-sized junk) that reach the rebuild, encapsulate
//!    and decapsulate steps.
//! 2. A Triple Ratchet receiver talking to a *malicious peer* that holds the
//!    session keys (so every message authenticates) and lies in the
//!    post-quantum header.
//!
//! What must hold whatever the peer does: no panic; a failed `decrypt`
//! changes nothing; the saved state always reads back (a hostile peer cannot
//! make a session impossible to restore); the skipped-key caches stay
//! capped; epochs never move backwards.
//!
//! `ATTACK_ITERS=<n>` (default 40) runs n seeded conversations per test.

extern crate std;

use alloc::vec::Vec;
use rand_core::SeedableRng;

use super::braid::Scka;
use super::chunk::{self, CHUNK_LEN, CHUNK_TAG_LEN, Chunk, Encoder};
use super::*;
use crate::primitives::kem::mlkem768;

type TestRng = chacha20::ChaCha20Rng;

fn iters() -> u64 {
    std::env::var("ATTACK_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(40)
}

struct Pick(u64);
impl Pick {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        for x in &mut a {
            *x = self.next() as u8;
        }
        a
    }
}

/// An attacker's source of chunks: a payload of the right size (a real
/// ML-KEM key, a random key-sized blob, or ciphertext-sized junk) that it
/// feeds out one erasure-coded chunk at a time, with a correct tag.
struct Stream {
    enc: Encoder,
}
impl Stream {
    fn new(p: &mut Pick, r: &mut TestRng) -> Self {
        let payload = match p.below(4) {
            0 => mlkem768::DecapsulationKey::generate(r).encapsulation_key().to_bytes(),
            1 => p.bytes(mlkem768::ENCAPSULATION_KEY_LEN),
            2 => p.bytes(mlkem768::CIPHERTEXT_LEN),
            _ => alloc::vec![0u8; mlkem768::ENCAPSULATION_KEY_LEN],
        };
        Self { enc: Encoder::new(payload) }
    }
}

/// A random chunk: wild index, tag and bytes.
fn wild_chunk(p: &mut Pick) -> Chunk {
    let index = match p.below(4) {
        0 => p.below(200) as u16,
        1 => u16::MAX,
        2 => (4 * 37 + p.below(4) as usize) as u16, // just past the end of a key's code
        _ => p.next() as u16,
    };
    Chunk { index, tag: p.array::<CHUNK_TAG_LEN>(), data: p.array::<CHUNK_LEN>() }
}

fn kind_of(p: &mut Pick) -> SckaKind {
    match p.below(3) {
        0 => SckaKind::None,
        1 => SckaKind::Ek,
        _ => SckaKind::Ct,
    }
}

/// Whatever the peer sent, the SCKA state must write, read back and write
/// the same bytes.
fn scka_bytes(s: &Scka) -> Vec<u8> {
    let mut out = Vec::new();
    s.write_state(&mut out).expect("write_state");
    assert_eq!(out.len(), s.state_len(), "state_len must match");
    let back = Scka::read_state(&mut Reader::new(&out)).expect("a state we wrote must read back");
    let mut again = Vec::new();
    back.write_state(&mut again).expect("rewrite");
    assert_eq!(again, out, "SCKA state round trip");
    out
}

#[test]
fn scka_survives_arbitrary_messages_in_every_state() {
    let mut keys_out = 0u64;
    for seed in 1..=iters() {
        let mut r = TestRng::from_seed([seed as u8; 32]);
        let mut p = Pick(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (mut a, mut b) = (Scka::init_alice(&mut r), Scka::init_bob());
        let mut stream: Option<Stream> = None;
        let mut states = alloc::collections::BTreeSet::new();
        for _ in 0..260 {
            let to_a = p.below(2) == 0;
            let (target, other) = if to_a { (&mut a, &mut b) } else { (&mut b, &mut a) };
            let e = target.epoch();
            let msg = match p.below(6) {
                // honest progress, so the states keep changing
                0..=2 => other.send().expect("send"),
                // honest message, wrong epoch
                3 => {
                    let mut m = other.send().expect("send");
                    m.epoch = match p.below(4) {
                        0 => e.saturating_sub(1).max(1),
                        1 => e + 1,
                        2 => e + 2,
                        _ => u64::MAX,
                    };
                    m
                }
                // a coherent attacker payload, one chunk at a time, in this state's epoch
                4 => {
                    if stream.is_none() || p.below(25) == 0 {
                        stream = Some(Stream::new(&mut p, &mut r));
                    }
                    let c = stream.as_mut().expect("stream").enc.next_chunk().expect("chunk");
                    let kind = if p.below(2) == 0 { SckaKind::Ek } else { SckaKind::Ct };
                    SckaMessage { epoch: e, kind, chunk: Some(c) }
                }
                // pure noise
                _ => {
                    let kind = kind_of(&mut p);
                    let chunk = if kind == SckaKind::None { None } else { Some(wild_chunk(&mut p)) };
                    SckaMessage { epoch: [e, e + 1, 0, 1, u64::MAX][p.below(5) as usize], kind, chunk }
                }
            };
            states.insert(target.state_name());
            scka_bytes(target);
            let result = target.receive(&msg, &mut r);
            scka_bytes(target);
            assert!(target.epoch() >= e, "epoch went backwards");
            if let Ok(Some((out_epoch, _key))) = result {
                keys_out += 1;
                assert_eq!(out_epoch, e, "a key is output for the epoch the state was in");
            }
        }
        assert!(states.len() >= 3, "seed {seed}: the run should visit several states, saw {states:?}");
    }
    assert!(keys_out > 0, "some exchanges must complete");
}

// ---------- a malicious peer inside the Triple Ratchet ----------

fn pair(config: RatchetConfig, seed: u8) -> (TripleRatchet, TripleRatchet, TestRng) {
    let mut r = TestRng::from_seed([seed; 32]);
    let sk = SharedSecret::from_bytes([seed; 32]);
    let bob_key = dh::PrivateKey::generate(&mut r);
    let ad = alloc::vec![seed; 64];
    let a = TripleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), config, &mut r).expect("alice");
    let b = TripleRatchet::init_bob(&sk, ad, bob_key, config, &mut r).expect("bob");
    (a, b, r)
}

/// `TripleRatchet::encrypt` with the post-quantum header rewritten by `tweak`
/// after its key is derived: authentic (the AEAD covers the lie) but hostile.
fn forge(a: &mut TripleRatchet, pt: &[u8], tweak: impl FnOnce(&mut PqHeader)) -> Result<TripleMessage> {
    if !a.ec.can_send() {
        return Err(Error::NoSendingChain);
    }
    let mut pq = a.pq.duplicate_without_skipped();
    let (mut pq_header, pq_mk) = pq.send_key()?;
    tweak(&mut pq_header);
    let msg = a.ec.encrypt_with(|ec_mk, header, salt, ad| {
        let mut m = TripleMessage { header: *header, pq: pq_header, salt: salt.copied(), ciphertext: Vec::new() };
        let k = kdf::hybrid(ec_mk, &pq_mk)?;
        m.ciphertext = ChaCha20Poly1305::seal(&k.key, &k.nonce, &concat_bytes(ad, &m.header_bytes())?, pt)?;
        Ok(m)
    })?;
    pq.commit_skipped(a.pq.take_skipped(), spqr::SkippedDelta::none(), a.ec.config());
    a.pq = pq;
    Ok(msg)
}

fn check_state(t: &TripleRatchet) {
    let bytes = t.to_state_bytes().expect("export");
    let mut rd = Reader::new(&bytes);
    let back = TripleRatchet::from_state(&mut rd).expect("a state we wrote must read back");
    assert_eq!(*back.to_state_bytes().expect("re-export"), *bytes, "state round trip");
    assert!(t.skipped_key_count() <= 2 * t.config().max_skipped_keys, "skipped-key caps (one per ratchet)");
}

#[allow(clippy::panic_in_result_fn)] // a test helper: it checks invariants, then passes the result through
fn deliver(b: &mut TripleRatchet, m: &TripleMessage, r: &mut TestRng) -> Result<Vec<u8>> {
    let before = b.to_state_bytes().expect("export");
    let epoch = b.pq_epoch();
    let res = b.decrypt(m, r);
    if res.is_err() {
        assert_eq!(*b.to_state_bytes().expect("export"), *before, "failed decrypt changed the state: {res:?}");
    }
    assert!(b.pq_epoch() >= epoch, "epoch went backwards");
    check_state(b);
    res
}

#[test]
fn malicious_peer_with_lying_pq_headers_cannot_corrupt_or_brick() {
    let cfg = RatchetConfig { max_skip: 20, max_skipped_keys: 30, max_chain_age: 3 };
    let (mut accepted, mut refused, mut epochs) = (0u64, 0u64, 0u64);
    for seed in 1..=iters() {
        let (mut a, mut b, mut r) = pair(cfg, (seed % 250) as u8 + 1);
        let mut p = Pick(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut stream: Option<Stream> = None;
        let mut log: Vec<TripleMessage> = Vec::new();
        // An honest start: a few ML-KEM exchanges complete (about 40 messages
        // each way for the first), so the hostile phase begins mid-conversation.
        for _ in 0..(60 + p.below(60)) {
            let m = a.encrypt(b"w").expect("enc");
            b.decrypt(&m, &mut r).expect("dec");
            let m = b.encrypt(b"w").expect("enc");
            a.decrypt(&m, &mut r).expect("dec");
        }
        assert!(b.pq_epoch() >= 1, "the warm-up must complete an exchange");
        for _ in 0..220 {
            let m = match p.below(10) {
                // honest, so exchanges keep completing and epochs advance
                0..=2 => a.encrypt(b"honest").ok(),
                3 => {
                    if let Ok(reply) = b.encrypt(b"reply") {
                        let _ = a.decrypt(&reply, &mut r);
                    }
                    None
                }
                // authentic message with a rewritten SCKA kind and chunk
                4..=6 => {
                    if stream.is_none() || p.below(30) == 0 {
                        stream = Some(Stream::new(&mut p, &mut r));
                    }
                    let kind = kind_of(&mut p);
                    let coherent = p.below(2) == 0;
                    let wild = wild_chunk(&mut p);
                    let next = stream.as_mut().expect("stream").enc.next_chunk().expect("chunk");
                    let ahead = p.below(u64::from(cfg.max_skip) + 3);
                    for _ in 0..ahead {
                        let _ = a.encrypt(b"");
                    }
                    forge(&mut a, b"lie", |h| {
                        h.scka.kind = kind;
                        h.scka.chunk =
                            if kind == SckaKind::None { None } else { Some(if coherent { next } else { wild }) };
                    })
                    .ok()
                }
                // replay
                7 if !log.is_empty() => Some(log[p.below(log.len() as u64) as usize].clone()),
                // tamper with the PQ counters of an old message
                8 if !log.is_empty() => {
                    let mut m = log[p.below(log.len() as u64) as usize].clone();
                    match p.below(4) {
                        0 => m.pq.n = p.next() as u32,
                        1 => m.pq.n = u32::MAX,
                        2 => m.pq.scka.epoch = p.next(),
                        _ => m.header.n = p.next() as u32,
                    }
                    Some(m)
                }
                // save and restore the victim
                9 => {
                    let bytes = b.to_state_bytes().expect("export");
                    b = TripleRatchet::from_state(&mut Reader::new(&bytes)).expect("restore");
                    b.salt_after_restore(&mut r);
                    None
                }
                _ => None,
            };
            if let Some(m) = m {
                match deliver(&mut b, &m, &mut r) {
                    Ok(_) => {
                        accepted += 1;
                        log.push(m);
                    }
                    Err(_) => refused += 1,
                }
            }
        }
        epochs += b.pq_epoch();
    }
    assert!(accepted > 0 && refused > 0, "both outcomes must occur ({accepted} ok, {refused} refused)");
    assert!(epochs > 0, "post-quantum exchanges must complete during the run");
}

/// Sanity check of the chunk helpers the tests rely on.
#[test]
fn stream_chunks_rebuild_their_payload() {
    let mut r = TestRng::from_seed([1; 32]);
    let mut p = Pick(7);
    let mut s = Stream::new(&mut p, &mut r);
    let len = s.enc.payload().len();
    let mut d = chunk::Decoder::new(len);
    for _ in 0..chunk::total_chunks(len) {
        d.add(&s.enc.next_chunk().expect("chunk")).expect("add");
    }
    assert_eq!(d.finish().expect("finish").as_deref(), Some(s.enc.payload()));
}
