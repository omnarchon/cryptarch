//! **Experimental** post-quantum ratchet (feature `experimental-spqr`):
//! the Triple Ratchet, which runs a Sparse Post-Quantum Ratchet (SPQR)
//! alongside the Double Ratchet and mixes both message keys together.
//!
//! Follows Signal's Double Ratchet specification, revision 4 (2025-11-04),
//! §5 (SPQR), §6 (Triple Ratchet) and §7, and the structure of the ML-KEM
//! Braid <https://signal.org/docs/specifications/mlkembraid/>. Deviations
//! and the details the specs leave open are in `docs/SPEC.md` §19–§22.
//!
//! In plain words:
//!
//! * PQXDH protects the *start* of a conversation against a future quantum
//!   computer. The Double Ratchet's later X25519 steps do not: an attacker
//!   who records traffic and one day breaks X25519 could follow the
//!   conversation from any key they steal.
//! * So the two sides also run a slow ML-KEM-768 exchange. One side's
//!   encapsulation key (1184 bytes) and the other side's ciphertext
//!   (1088 bytes) are cut into 32-byte erasure-coded chunks, and one chunk
//!   rides along with every ordinary message. About 71 messages complete an
//!   exchange (an *epoch*), even if some messages are lost.
//! * Each finished exchange feeds a fresh secret into a separate
//!   post-quantum key chain. Every message key is
//!   `KDF_HYBRID(Double Ratchet key, post-quantum key)`, so reading a message
//!   needs both: breaking X25519 alone is not enough.
//!
//! Every decryption is all-or-nothing, as in the Double Ratchet.
//!
//! ```
//! use pqratchet::IdentityKeyPair;
//! use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
//! use pqratchet::pq_ratchet::TripleRatchet;
//! use pqratchet::ratchet::RatchetConfig;
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//!
//! let alice_id = IdentityKeyPair::generate(&mut rng);
//! let bob_id = IdentityKeyPair::generate(&mut rng);
//! let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
//! let bundle = server.next_bundle();
//!
//! let (mut alice, initial, first) =
//!     TripleRatchet::initiate(&alice_id, &bundle, b"hi Bob", RatchetConfig::default(), &mut rng)?;
//! let (mut bob, text) =
//!     TripleRatchet::accept(&bob_id, &mut bob_prekeys, &initial, &first, RatchetConfig::default(), &mut rng)?;
//! assert_eq!(text, b"hi Bob");
//!
//! // Chat for a while: ML-KEM exchanges complete in the background.
//! for _ in 0..100 {
//!     let m = bob.encrypt(b"ping")?;
//!     alice.decrypt(&m, &mut rng)?;
//!     let m = alice.encrypt(b"pong")?;
//!     bob.decrypt(&m, &mut rng)?;
//! }
//! assert!(alice.pq_epoch() >= 1 && alice.pq_epoch() == bob.pq_epoch());
//! # Ok::<(), pqratchet::Error>(())
//! ```

mod braid;
mod chunk;
pub(crate) mod kdf;
mod spqr;

pub use braid::{SckaKind, SckaMessage};
#[cfg(fuzzing)]
#[doc(hidden)]
pub use chunk::fuzz_decoder;
pub use chunk::{CHUNK_LEN, CHUNK_TAG_LEN, Chunk};
pub use spqr::PqHeader;

use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::handshake::{self, InitialMessage, PreKeyBundle, PreKeySecrets};
use crate::keys::IdentityKeyPair;
use crate::primitives::aead::{Aead, ChaCha20Poly1305};
use crate::primitives::{SharedSecret, dh};
use crate::ratchet::{DoubleRatchet, HEADER_LEN, Header, RatchetConfig, SALT_LEN, concat_bytes};
use spqr::Spqr;

/// Length of an encoded [`PqHeader`] without a chunk (`epoch | n | kind`).
pub const PQ_HEADER_MIN_LEN: usize = 8 + 4 + 1;
/// Length of an encoded [`PqHeader`] with a chunk.
pub const PQ_HEADER_MAX_LEN: usize = PQ_HEADER_MIN_LEN + 2 + CHUNK_TAG_LEN + CHUNK_LEN;

impl PqHeader {
    /// `epoch u64 | n u32 | kind u8 | [chunk index u16 | payload tag 4 |
    /// chunk 32]` (the tag since SPEC §30.6).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_HEADER_MAX_LEN);
        codec::put_u64(&mut out, self.scka.epoch);
        codec::put_u32(&mut out, self.n);
        out.push(self.scka.kind as u8);
        if let Some(c) = &self.scka.chunk {
            out.extend_from_slice(&c.index.to_be_bytes());
            out.extend_from_slice(&c.tag);
            out.extend_from_slice(&c.data);
        }
        out
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let epoch = r.u64()?;
        let n = r.u32()?;
        let kind = match r.u8()? {
            0 => SckaKind::None,
            1 => SckaKind::Ek,
            2 => SckaKind::Ct,
            _ => return Err(Error::Malformed),
        };
        let chunk = match kind {
            SckaKind::None => None,
            _ => Some(Chunk { index: u16::from_be_bytes(r.array()?), tag: r.array()?, data: r.array()? }),
        };
        let h = Self { scka: SckaMessage { epoch, kind, chunk }, n };
        h.scka.check()?;
        if n == 0 || n == u32::MAX {
            return Err(Error::Malformed);
        }
        Ok(h)
    }
}

/// One Triple Ratchet message: both headers plus the AEAD ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleMessage {
    /// The Double Ratchet header.
    pub header: Header,
    /// The post-quantum header (SCKA message and chain position).
    pub pq: PqHeader,
    /// The restore salt, as [`crate::ratchet::Message::salt`] (SPEC §30).
    pub salt: Option<[u8; SALT_LEN]>,
    /// AEAD ciphertext with its 16-byte tag.
    pub ciphertext: Vec<u8>,
}

impl TripleMessage {
    /// `ec_header (40) || pq_header (13 or 51) [|| salt (32)]`: what
    /// `CONCAT` binds.
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + PQ_HEADER_MAX_LEN + SALT_LEN);
        out.extend_from_slice(&self.header.to_bytes());
        out.extend_from_slice(&self.pq.to_bytes());
        if let Some(salt) = &self.salt {
            out.extend_from_slice(salt);
        }
        out
    }
}

/// One side of a Triple Ratchet conversation [DR §6].
///
/// Not `Clone`; every secret wipes itself on drop; `Debug` shows only
/// counters and the post-quantum epoch.
pub struct TripleRatchet {
    ec: DoubleRatchet,
    pq: Spqr,
}

impl ZeroizeOnDrop for TripleRatchet {}

impl fmt::Debug for TripleRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TripleRatchet")
            .field("ec", &self.ec)
            .field("pq_epoch", &self.pq.epoch())
            .field("pq_exchange", &self.pq.scka_state())
            .field("pq_skipped_keys", &self.pq.skipped_key_count())
            .finish_non_exhaustive()
    }
}

impl TripleRatchet {
    /// `TripleRatchetInitAlice` [DR §6.4, §7.1]: `shared_secret` is the
    /// PQXDH output, split into `SK_ec` and `SK_scka`.
    ///
    /// # Errors
    ///
    /// [`Error::KdfOutputLength`] only if a KDF is misused (not expected), and
    /// [`Error::NonContributoryDh`] if Bob's ratchet key is a low-order point.
    pub fn init_alice<R: CryptoRng + ?Sized>(
        shared_secret: &SharedSecret,
        associated_data: Vec<u8>,
        bob_ratchet_key: &dh::PublicKey,
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<Self> {
        let (sk_ec, sk_scka) = kdf::split(shared_secret)?;
        let ec = DoubleRatchet::init_alice(&sk_ec, associated_data, bob_ratchet_key, config, rng)?;
        Ok(Self { ec, pq: Spqr::init(&sk_scka, true, rng)? })
    }

    /// `TripleRatchetInitBob` [DR §6.4, §7.1].
    ///
    /// # Errors
    ///
    /// [`Error::KdfOutputLength`] only if a KDF is misused (not expected).
    pub fn init_bob<R: CryptoRng + ?Sized>(
        shared_secret: &SharedSecret,
        associated_data: Vec<u8>,
        ratchet_key: dh::PrivateKey,
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<Self> {
        let (sk_ec, sk_scka) = kdf::split(shared_secret)?;
        let ec = DoubleRatchet::init_bob(&sk_ec, associated_data, ratchet_key, config);
        Ok(Self { ec, pq: Spqr::init(&sk_scka, false, rng)? })
    }

    /// Alice: run PQXDH against `bundle`, start both ratchets and encrypt
    /// the first message.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if a prekey signature in the bundle is bad,
    /// [`Error::NonContributoryDh`] or [`Error::InvalidKey`] for a weak or invalid key in it, and
    /// [`Error::Encrypt`] if encryption fails. Nothing is sent and no state is kept on error.
    pub fn initiate<R: CryptoRng + ?Sized>(
        alice: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Self, InitialMessage, TripleMessage)> {
        let (out, initial) = handshake::initiate(alice, bundle, rng)?;
        let mut ratchet =
            Self::init_alice(&out.shared_secret, out.associated_data, &bundle.signed_prekey.public, config, rng)?;
        let first = ratchet.encrypt(first_plaintext)?;
        Ok((ratchet, initial, first))
    }

    /// Bob: complete PQXDH, start both ratchets and decrypt Alice's first
    /// message. One-time prekeys are deleted only if it decrypts.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownPreKey`] if the message names a prekey we no longer hold (for example a
    /// one-time prekey that was already used), [`Error::InvalidCiphertext`] for a bad ML-KEM
    /// ciphertext, [`Error::NonContributoryDh`] for a low-order key, and [`Error::Decrypt`] if the
    /// first message does not authenticate. On any error `prekeys` is unchanged.
    pub fn accept<R: CryptoRng + ?Sized>(
        bob: &IdentityKeyPair,
        prekeys: &mut PreKeySecrets,
        initial: &InitialMessage,
        first: &TripleMessage,
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        let spk = prekeys.signed(initial.signed_prekey_id)?.duplicate();
        let (_, done) = handshake::accept_with(bob, prekeys, initial, |out| {
            let mut ratchet = Self::init_bob(&out.shared_secret, out.associated_data.clone(), spk, config, rng)?;
            let plaintext = ratchet.decrypt(first, rng)?;
            Ok((ratchet, plaintext))
        })?;
        Ok(done)
    }

    /// `TripleRatchetEncrypt` [DR §6.5]. Fails like
    /// [`DoubleRatchet::encrypt`]; nothing changes on failure.
    ///
    /// # Errors
    ///
    /// [`Error::NoSendingChain`] if this is Bob and he has not received anything yet,
    /// [`Error::CounterExhausted`] after 2^32 - 1 messages on one chain, and [`Error::Encrypt`] if
    /// the AEAD fails.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<TripleMessage> {
        if !self.ec.can_send() {
            return Err(Error::NoSendingChain);
        }
        let mut pq = self.pq.duplicate_without_skipped();
        let (pq_header, pq_mk) = pq.send_key()?;
        let msg = self.ec.encrypt_with(|ec_mk, header, salt, ad| {
            let mut m = TripleMessage { header: *header, pq: pq_header, salt: salt.copied(), ciphertext: Vec::new() };
            let k = kdf::hybrid(ec_mk, &pq_mk)?;
            m.ciphertext = ChaCha20Poly1305::seal(&k.key, &k.nonce, &concat_bytes(ad, &m.header_bytes())?, plaintext)?;
            Ok(m)
        })?;
        // Sending never touches the skipped-key cache: carry it over.
        pq.commit_skipped(self.pq.take_skipped(), spqr::SkippedDelta::none(), self.ec.config());
        self.pq = pq;
        Ok(msg)
    }

    /// `TripleRatchetDecrypt` [DR §6.6]. All-or-nothing: on any error both
    /// ratchets are unchanged. `rng` is used for ML-KEM key generation and
    /// encapsulation when this message moves the key exchange on.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] if the message does not authenticate (tampered, or not for this session),
    /// [`Error::DuplicateMessage`] if it repeats or is older than a message already decrypted on
    /// the current receiving chain, or belongs to a retired post-quantum epoch,
    /// [`Error::SessionBehind`] if it uses a post-quantum epoch this side has not reached (it
    /// was restored from a save the peer has moved past, SPEC §30.3),
    /// [`Error::TooManySkippedMessages`] if it would skip more than `max_skip` messages, and
    /// [`Error::Malformed`] for an inconsistent header. The state is unchanged on any error.
    ///
    /// As in the Double Ratchet, a message from a Diffie-Hellman chain that has been replaced
    /// fails as [`Error::Decrypt`], not [`Error::DuplicateMessage`] (SPEC §10).
    pub fn decrypt<R: CryptoRng + ?Sized>(&mut self, message: &TripleMessage, rng: &mut R) -> Result<Vec<u8>> {
        self.decrypt_checked(message, |p| Ok(p.to_vec()), rng)
    }

    /// [`Self::decrypt`], with `check` run on the plaintext before anything
    /// is committed (SPEC §29.1): if it fails, the state is unchanged.
    pub(crate) fn decrypt_checked<T, R: CryptoRng + ?Sized>(
        &mut self,
        message: &TripleMessage,
        check: impl FnOnce(&[u8]) -> Result<T>,
        rng: &mut R,
    ) -> Result<T> {
        let mut pq = self.pq.duplicate_without_skipped();
        let (pq_mk, delta) = pq.receive_key(&message.pq, self.pq.skipped(), self.ec.config(), rng)?;
        let header_bytes = message.header_bytes();
        let plaintext = self.ec.decrypt_with(
            &message.header,
            message.salt.as_ref(),
            |ec_mk, ad| {
                let k = kdf::hybrid(ec_mk, &pq_mk)?;
                let plaintext = zeroize::Zeroizing::new(ChaCha20Poly1305::open(
                    &k.key,
                    &k.nonce,
                    &concat_bytes(ad, &header_bytes)?,
                    &message.ciphertext,
                )?);
                check(&plaintext)
            },
            rng,
        )?;
        let config = *self.ec.config();
        pq.commit_skipped(self.pq.take_skipped(), delta, &config);
        self.pq = pq;
        Ok(plaintext)
    }

    /// Whether [`Self::encrypt`] can be called.
    pub fn can_send(&self) -> bool {
        self.ec.can_send()
    }

    /// See [`DoubleRatchet::salt_after_restore`]. The post-quantum key is
    /// rolled back with the rest of the state, but every message key is
    /// `KDF_HYBRID(salted ec key, pq key)`, so salting the Double Ratchet
    /// key is enough.
    pub(crate) fn salt_after_restore<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        self.ec.salt_after_restore(rng);
    }

    pub(crate) fn is_salted(&self) -> bool {
        self.ec.is_salted()
    }

    /// The newest post-quantum epoch (0 until the first ML-KEM exchange
    /// completes). Grows by one per completed exchange.
    pub fn pq_epoch(&self) -> u64 {
        self.pq.epoch()
    }

    /// Skipped-message keys held by both ratchets together.
    pub fn skipped_key_count(&self) -> usize {
        self.ec.skipped_key_count() + self.pq.skipped_key_count()
    }

    /// The limits in force.
    pub fn config(&self) -> &RatchetConfig {
        self.ec.config()
    }

    /// The associated data bound to every message.
    pub fn associated_data(&self) -> &[u8] {
        self.ec.associated_data()
    }

    /// Double Ratchet state, then SPQR state (see `docs/SPEC.md` §22).
    pub(crate) fn to_state_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let ec = self.ec.to_state_bytes()?;
        // Sized exactly: if `out` had to grow, the freed first buffer would
        // still hold the Double Ratchet state in clear (review F2).
        let len = ec.len() + self.pq.state_len();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(&ec);
        self.pq.write_state(&mut out)?;
        debug_assert_eq!(out.len(), len);
        debug_assert_eq!(out.capacity(), len);
        Ok(out)
    }

    pub(crate) fn from_state(r: &mut Reader<'_>) -> Result<Self> {
        let ec = DoubleRatchet::from_state(r)?;
        let pq = Spqr::read_state(r, ec.config())?;
        Ok(Self { ec, pq })
    }

    #[cfg(test)]
    fn holds(&self, secret: &SharedSecret) -> bool {
        self.pq.holds(secret)
    }
}

#[cfg(test)]
mod attack_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
        rand_core::UnwrapErr(getrandom::SysRng)
    }

    fn pair() -> (TripleRatchet, TripleRatchet) {
        let mut r = rng();
        let sk = SharedSecret::from_bytes([9; 32]);
        let bob_key = dh::PrivateKey::generate(&mut r);
        let ad = alloc::vec![2u8; 64];
        let a = TripleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), RatchetConfig::default(), &mut r)
            .expect("alice");
        let b = TripleRatchet::init_bob(&sk, ad, bob_key, RatchetConfig::default(), &mut r).expect("bob");
        (a, b)
    }

    /// Old post-quantum root keys and chain keys are gone after epochs move on.
    #[test]
    fn old_pq_keys_are_deleted() {
        let (mut a, mut b) = pair();
        let mut r = rng();
        let rk0 = a.pq.duplicate_rk_for_test();
        for i in 0..300 {
            let m = a.encrypt(b"a").expect("enc");
            b.decrypt(&m, &mut r).expect("dec");
            let m = b.encrypt(b"b").expect("enc");
            a.decrypt(&m, &mut r).expect("dec");
            if i == 0 {
                assert!(a.holds(&rk0));
            }
        }
        assert!(a.pq_epoch() >= 3);
        assert!(!a.holds(&rk0) && !b.holds(&rk0));
    }

    /// Reading a message needs *both* keys: with the right Double Ratchet
    /// state but a different post-quantum secret, decryption fails.
    #[test]
    fn both_message_keys_are_needed() {
        let mut r = rng();
        let bob_key = dh::PrivateKey::generate(&mut r);
        let bob_copy = dh::PrivateKey::from_bytes(*bob_key.to_bytes());
        let ad = alloc::vec![2u8; 64];
        let sk = SharedSecret::from_bytes([9; 32]);
        let (sk_ec, sk_pq) = kdf::split(&sk).expect("split");
        let mut a = TripleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), RatchetConfig::default(), &mut r)
            .expect("alice");
        // Same Double Ratchet secret, wrong post-quantum secret.
        let mut wrong_pq = TripleRatchet {
            ec: DoubleRatchet::init_bob(&sk_ec, ad.clone(), bob_key, RatchetConfig::default()),
            pq: Spqr::init(&SharedSecret::from_bytes([1; 32]), false, &mut r).expect("pq"),
        };
        // Same post-quantum secret, wrong Double Ratchet secret.
        let mut wrong_ec = TripleRatchet {
            ec: DoubleRatchet::init_bob(
                &SharedSecret::from_bytes([1; 32]),
                ad.clone(),
                bob_copy,
                RatchetConfig::default(),
            ),
            pq: Spqr::init(&sk_pq, false, &mut r).expect("pq"),
        };
        let m = a.encrypt(b"secret").expect("enc");
        assert_eq!(wrong_pq.decrypt(&m, &mut r), Err(Error::Decrypt));
        assert_eq!(wrong_ec.decrypt(&m, &mut r), Err(Error::Decrypt));
    }

    #[test]
    fn debug_hides_secrets() {
        let (a, _) = pair();
        let s = alloc::format!("{a:?}");
        assert!(s.starts_with("TripleRatchet {") && s.contains("pq_epoch: 0"));
        assert!(!s.contains("rk:") && !s.contains("ck:") && !s.contains("mk"));
    }
}
