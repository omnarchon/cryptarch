//! The Double Ratchet: a fresh key for every message.
//!
//! Follows Signal's specification, revision 4 (2025-11-04):
//! <https://signal.org/docs/specifications/doubleratchet/>, sections 3 and
//! 7.1 (integration with PQXDH). Parameters and deviations are in
//! `docs/SPEC.md` §9–§12.
//!
//! In plain words:
//!
//! * The handshake secret seeds a **root key**.
//! * Each side has a **sending chain** and a **receiving chain**. Every
//!   message moves its chain one step with HMAC, which gives that message's
//!   key; the old chain key is overwritten. Knowing today's chain key does
//!   not reveal yesterday's message keys (forward secrecy).
//! * Every time the conversation changes direction, the sender puts a new
//!   X25519 public key in the header, and both sides mix a new
//!   Diffie-Hellman result into the root key. A thief who copied the state
//!   loses access once this happens (post-compromise security).
//! * Messages may arrive late or out of order. Keys for messages that were
//!   skipped are kept in a small, capped cache and deleted as soon as they
//!   are used, or when they get too old.
//!
//! Every decryption is all-or-nothing: if a message fails to decrypt for any
//! reason, the state is exactly as it was before.
//!
//! ```
//! use cryptarch::IdentityKeyPair;
//! use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
//! use cryptarch::ratchet::{DoubleRatchet, RatchetConfig};
//! # let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
//!
//! let alice_id = IdentityKeyPair::generate(&mut rng);
//! let bob_id = IdentityKeyPair::generate(&mut rng);
//! let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);
//! let bundle = server.next_bundle();
//!
//! // Alice runs PQXDH and encrypts her first message in one step.
//! let (mut alice, initial, first) =
//!     DoubleRatchet::initiate(&alice_id, &bundle, b"hi Bob", RatchetConfig::default(), &mut rng)?;
//!
//! // Bob completes PQXDH. One-time prekeys are deleted only if `first` decrypts.
//! let (mut bob, text) =
//!     DoubleRatchet::accept(&bob_id, &mut bob_prekeys, &initial, &first, RatchetConfig::default(), &mut rng)?;
//! assert_eq!(text, b"hi Bob");
//!
//! let reply = bob.encrypt(b"hi Alice")?;
//! assert_eq!(alice.decrypt(&reply, &mut rng)?, b"hi Alice");
//! # Ok::<(), cryptarch::Error>(())
//! ```

mod header;
pub(crate) mod kdf;

#[cfg(feature = "experimental-spqr")]
pub(crate) use header::concat_bytes;
pub use header::{HEADER_LEN, Header, Message, SALT_LEN};
#[cfg(feature = "experimental-spqr")]
pub(crate) use kdf::AeadKey;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::codec;
use crate::error::{Error, Result};
use crate::handshake::{self, InitialMessage, PreKeyBundle, PreKeySecrets};
use crate::keys::IdentityKeyPair;
use crate::primitives::aead::{Aead, ChaCha20Poly1305};
use crate::primitives::{SharedSecret, dh};

/// Limits on how many skipped-message keys are kept, and for how long.
///
/// Skipped keys let late messages be read, but each one is a key that a
/// device thief could use, and a malicious sender could try to make us
/// store or compute very many of them [DR §8.4]. The defaults suit a chat
/// app; all three limits are deterministic (counts of events, not timers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatchetConfig {
    /// Most message keys one message may make us skip *per chain*
    /// (`MAX_SKIP` in the spec). A message over the limit is rejected with
    /// [`Error::TooManySkippedMessages`] and nothing is changed.
    pub max_skip: u32,
    /// Most skipped keys stored by one ratchet. When the cache is full, the
    /// oldest keys are deleted first.
    ///
    /// The Triple Ratchet (feature `experimental-spqr`) keeps a second cache
    /// for its post-quantum chains under the same limit, so a post-quantum
    /// [`Session`](crate::Session) holds at most **twice** this many keys
    /// (SPEC §20); [`Session::skipped_key_count`](crate::Session::skipped_key_count)
    /// counts both.
    pub max_skipped_keys: usize,
    /// Skipped keys from a receiving chain are kept while at most this many
    /// newer receiving chains have started, and deleted when one more starts
    /// (a chain that is `max_chain_age` changes of direction by the other side
    /// old still has its keys; at `max_chain_age + 1` they are gone).
    pub max_chain_age: u32,
}

// Saved state lowers `max_skip` and `max_skipped_keys` to 2^20 on import (SPEC §20).

impl Default for RatchetConfig {
    fn default() -> Self {
        Self { max_skip: 1000, max_skipped_keys: 2000, max_chain_age: 5 }
    }
}

/// A key kept for a message that has not arrived yet.
struct SkippedKey {
    dh: [u8; 32],
    n: u32,
    /// Which receiving chain it belongs to (see `DoubleRatchet::epoch`).
    epoch: u64,
    /// Boxed so the key bytes never move: when the cache (or a temporary
    /// `Vec`) grows, only the pointer is copied, and the one heap copy of
    /// the key is wiped when it is dropped. Unboxed keys left stale copies
    /// in freed buffers (security review F2).
    mk: SkippedSecret,
}

/// A secret that stays at one heap address for its whole life.
pub(crate) type SkippedSecret = alloc::boxed::Box<SharedSecret>;

/// The state of one side of a Double Ratchet conversation.
///
/// Every secret inside wipes itself on drop. Not `Clone`: two copies of a
/// ratchet would reuse message keys. `Debug` shows only counters.
pub struct DoubleRatchet {
    config: RatchetConfig,
    /// `AD` from the handshake: authenticated with every message.
    ad: Vec<u8>,
    /// `DHs`: our current ratchet key pair.
    dhs: dh::PrivateKey,
    dhs_public: dh::PublicKey,
    /// `DHr`: the other side's current ratchet public key.
    dhr: Option<dh::PublicKey>,
    /// `RK`.
    rk: SharedSecret,
    /// `CKs`, `CKr`.
    cks: Option<SharedSecret>,
    ckr: Option<SharedSecret>,
    /// `Ns`, `Nr`, `PN`.
    ns: u32,
    nr: u32,
    pn: u32,
    /// Number of receiving chains started so far.
    epoch: u64,
    /// `MKSKIPPED`, oldest first.
    skipped: VecDeque<SkippedKey>,
    /// The restore salt (SPEC §30): drawn fresh each time a session is
    /// restored from storage, mixed into every message key of the current
    /// sending chain, and dropped when the next DH ratchet step starts a
    /// new one. Never saved, so every restore draws a new one.
    send_salt: Option<[u8; SALT_LEN]>,
}

impl ZeroizeOnDrop for DoubleRatchet {}

impl fmt::Debug for DoubleRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoubleRatchet")
            .field("ratchet_key", &self.dhs_public)
            .field("ns", &self.ns)
            .field("nr", &self.nr)
            .field("pn", &self.pn)
            .field("skipped_keys", &self.skipped.len())
            .finish_non_exhaustive()
    }
}

impl DoubleRatchet {
    /// `RatchetInitAlice` [DR §3.3]: start as the side that ran
    /// `handshake::initiate`. `bob_ratchet_key` is Bob's signed prekey
    /// [DR §7.1]. Alice can send at once.
    ///
    /// # Errors
    ///
    /// [`Error::NonContributoryDh`] if `bob_ratchet_key` is a low-order point;
    /// [`Error::KdfOutputLength`] only if a KDF is misused (not expected).
    pub fn init_alice<R: CryptoRng + ?Sized>(
        shared_secret: &SharedSecret,
        associated_data: Vec<u8>,
        bob_ratchet_key: &dh::PublicKey,
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<Self> {
        let dhs = dh::PrivateKey::generate(rng);
        let dh_out = dhs.diffie_hellman(bob_ratchet_key)?;
        let (rk, cks) = kdf::kdf_rk(shared_secret, &dh_out)?;
        Ok(Self {
            config,
            ad: associated_data,
            dhs_public: dhs.public_key(),
            dhs,
            dhr: Some(*bob_ratchet_key),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            epoch: 0,
            skipped: VecDeque::new(),
            send_salt: None,
        })
    }

    /// `RatchetInitBob` [DR §3.3]: start as the side that ran
    /// `handshake::accept`. `ratchet_key` is (a copy of) Bob's signed prekey
    /// private key. Bob cannot send until he has decrypted a message.
    pub fn init_bob(
        shared_secret: &SharedSecret,
        associated_data: Vec<u8>,
        ratchet_key: dh::PrivateKey,
        config: RatchetConfig,
    ) -> Self {
        Self {
            config,
            ad: associated_data,
            dhs_public: ratchet_key.public_key(),
            dhs: ratchet_key,
            dhr: None,
            rk: shared_secret.duplicate(),
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            epoch: 0,
            skipped: VecDeque::new(),
            send_salt: None,
        }
    }

    /// Alice: run PQXDH against `bundle`, start the ratchet and encrypt the
    /// first message. Send Bob both the [`InitialMessage`] and the
    /// [`Message`].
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
    ) -> Result<(Self, InitialMessage, Message)> {
        let (out, initial) = handshake::initiate(alice, bundle, rng)?;
        let mut ratchet =
            Self::init_alice(&out.shared_secret, out.associated_data, &bundle.signed_prekey.public, config, rng)?;
        let first = ratchet.encrypt(first_plaintext)?;
        Ok((ratchet, initial, first))
    }

    /// Bob: complete PQXDH, start the ratchet and decrypt Alice's first
    /// message. One-time prekeys are deleted **only if** that message
    /// decrypts (PQXDH §3.4); on any error nothing in `prekeys` changes.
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
        first: &Message,
        config: RatchetConfig,
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        let spk = prekeys.signed(initial.signed_prekey_id)?.duplicate();
        let (_, done) = handshake::accept_with(bob, prekeys, initial, |out| {
            let mut ratchet = Self::init_bob(&out.shared_secret, out.associated_data.clone(), spk, config);
            let plaintext = ratchet.decrypt(first, rng)?;
            Ok((ratchet, plaintext))
        })?;
        Ok(done)
    }

    /// `RatchetEncrypt` [DR §3.4]. Fails with [`Error::NoSendingChain`] if
    /// this is Bob and he has not received anything yet.
    ///
    /// # Errors
    ///
    /// [`Error::NoSendingChain`] if this is Bob and he has not received anything yet,
    /// [`Error::CounterExhausted`] after 2^32 - 1 messages on one chain, and [`Error::Encrypt`] if
    /// the AEAD fails.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Message> {
        self.encrypt_with(|mk, header, salt, ad| {
            let ciphertext = seal(mk, ad, header, salt, plaintext)?;
            Ok(Message { header: *header, salt: salt.copied(), ciphertext })
        })
    }

    /// The sending half of `RatchetEncrypt`: `seal` gets the message key
    /// (already salted if this chain has a restore salt), the header, the
    /// salt to send with it and `AD`, and the chain moves on only if it
    /// succeeds. The Triple Ratchet uses this to mix in its post-quantum key.
    pub(crate) fn encrypt_with<T>(
        &mut self,
        seal: impl FnOnce(&SharedSecret, &Header, Option<&[u8; SALT_LEN]>, &[u8]) -> Result<T>,
    ) -> Result<T> {
        let ck = self.cks.as_ref().ok_or(Error::NoSendingChain)?;
        if self.ns == u32::MAX {
            return Err(Error::CounterExhausted);
        }
        let (next_ck, mk) = kdf::kdf_ck(ck);
        let mk = match &self.send_salt {
            Some(salt) => kdf::salted(&mk, salt)?,
            None => mk,
        };
        let header = Header { dh: self.dhs_public, pn: self.pn, n: self.ns };
        let out = seal(&mk, &header, self.send_salt.as_ref(), &self.ad)?;
        // Commit: the old chain key and `mk` are wiped as they drop.
        self.cks = Some(next_ck);
        self.ns += 1;
        Ok(out)
    }

    /// `RatchetDecrypt` [DR §3.5]. All-or-nothing: on any error the state
    /// is unchanged. `rng` is used only when the message starts a new
    /// receiving chain and has already been authenticated.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] if the message does not authenticate (tampered, or not for this session),
    /// [`Error::DuplicateMessage`] if it is a repeat of, or older than, a message already decrypted
    /// on the *current* receiving chain (this includes a skipped key already used),
    /// [`Error::TooManySkippedMessages`] if it would skip more than `max_skip` messages, and
    /// [`Error::Malformed`] for an inconsistent header. The state is unchanged on any error.
    ///
    /// A message from a receiving chain that has since been replaced (its skipped key was used,
    /// or it expired by `max_chain_age` or the cache cap) carries a ratchet key we no longer know,
    /// so it is indistinguishable from a forgery and fails as [`Error::Decrypt`], not
    /// [`Error::DuplicateMessage`] (SPEC §10).
    pub fn decrypt<R: CryptoRng + ?Sized>(&mut self, message: &Message, rng: &mut R) -> Result<Vec<u8>> {
        let salt = message.salt.as_ref();
        self.decrypt_with(&message.header, salt, |mk, ad| open(mk, ad, &message.header, salt, &message.ciphertext), rng)
    }

    /// [`Self::decrypt`], with `check` run on the plaintext before anything
    /// is committed: if it fails, the state is unchanged. The session layer
    /// uses this to strip padding (SPEC §29.1) all-or-nothing.
    pub(crate) fn decrypt_checked<T, R: CryptoRng + ?Sized>(
        &mut self,
        message: &Message,
        check: impl FnOnce(&[u8]) -> Result<T>,
        rng: &mut R,
    ) -> Result<T> {
        let salt = message.salt.as_ref();
        self.decrypt_with(
            &message.header,
            salt,
            |mk, ad| {
                let plaintext = zeroize::Zeroizing::new(open(mk, ad, &message.header, salt, &message.ciphertext)?);
                check(&plaintext)
            },
            rng,
        )
    }

    /// The receiving half of `RatchetDecrypt`: works out the message key
    /// for `header` (salted with the message's restore `salt`, if it has
    /// one), hands it (and `AD`) to `open`, and commits the new state only
    /// if `open` succeeds.
    pub(crate) fn decrypt_with<T, R: CryptoRng + ?Sized>(
        &mut self,
        header: &Header,
        salt: Option<&[u8; SALT_LEN]>,
        open: impl FnOnce(&SharedSecret, &[u8]) -> Result<T>,
        rng: &mut R,
    ) -> Result<T> {
        if header.n == u32::MAX {
            return Err(Error::CounterExhausted);
        }
        let open = |mk: &SharedSecret, ad: &[u8]| match salt {
            Some(s) => open(&kdf::salted(mk, s)?, ad),
            None => open(mk, ad),
        };

        // 1. A message we skipped earlier.
        let dh_bytes = header.dh.to_bytes();
        if let Some(i) = self.skipped.iter().position(|k| k.n == header.n && k.dh == dh_bytes) {
            let plaintext = open(&self.skipped[i].mk, &self.ad)?;
            // Delete the key now that it has been used.
            drop(self.skipped.remove(i));
            return Ok(plaintext);
        }

        // 2. The next message(s) on the current receiving chain.
        if self.dhr == Some(header.dh) {
            let ckr = self.ckr.as_ref().ok_or(Error::DuplicateMessage)?;
            if header.n < self.nr {
                return Err(Error::DuplicateMessage);
            }
            let (skipped, ck_at_n) = self.derive_range(ckr, self.nr, header.n)?;
            let (next_ck, mk) = kdf::kdf_ck(&ck_at_n);
            let plaintext = open(&mk, &self.ad)?;

            self.store_skipped(header.dh, self.epoch, skipped);
            self.ckr = Some(next_ck);
            self.nr = header.n + 1;
            self.prune();
            return Ok(plaintext);
        }

        // 3. A new ratchet key: the other side changed direction.
        //    Work out everything first, commit only after decryption succeeds.
        //    The keys left on the old receiving chain are not needed to read
        //    this message, so only the limit is checked now and they are
        //    derived after it authenticates: a forgery costs at most one
        //    chain walk, not two (security review F3).
        let old_chain_to = match (&self.ckr, self.dhr) {
            (Some(_), Some(_)) if header.pn > self.nr => {
                if header.pn - self.nr > self.config.max_skip {
                    return Err(Error::TooManySkippedMessages);
                }
                Some(header.pn)
            }
            _ => None,
        };
        let dh_recv = self.dhs.diffie_hellman(&header.dh)?;
        let (rk_mid, new_ckr) = kdf::kdf_rk(&self.rk, &dh_recv)?;
        let (skipped_new, ck_at_n) = self.derive_range(&new_ckr, 0, header.n)?;
        let (next_ckr, mk) = kdf::kdf_ck(&ck_at_n);
        let plaintext = open(&mk, &self.ad)?;

        // Authenticated: now make our next sending ratchet key.
        let new_dhs = dh::PrivateKey::generate(rng);
        let dh_send = new_dhs.diffie_hellman(&header.dh)?;
        let (new_rk, new_cks) = kdf::kdf_rk(&rk_mid, &dh_send)?;

        let old_chain = match (old_chain_to, &self.ckr, self.dhr) {
            (Some(to), Some(ckr), Some(old_dh)) => Some((old_dh, self.derive_range(ckr, self.nr, to)?.0)),
            _ => None,
        };

        // The chain count must not overflow (a saved state can carry any
        // value): refuse before anything is committed, never wrap or panic.
        let next_epoch = self.epoch.checked_add(1).ok_or(Error::CounterExhausted)?;

        // Commit. Every replaced secret is wiped as it drops.
        if let Some((old_dh, keys)) = old_chain {
            self.store_skipped(old_dh, self.epoch, keys);
        }
        self.epoch = next_epoch;
        self.store_skipped(header.dh, self.epoch, skipped_new);
        self.pn = self.ns;
        self.ns = 0;
        self.nr = header.n + 1;
        self.dhr = Some(header.dh);
        self.dhs_public = new_dhs.public_key();
        self.dhs = new_dhs;
        self.rk = new_rk;
        self.cks = Some(new_cks);
        // The new sending chain comes from a fresh DH key: no salt needed.
        self.send_salt = None;
        self.ckr = Some(next_ckr);
        self.prune();
        Ok(plaintext)
    }

    /// Called when a session is restored from storage (SPEC §30): draw a
    /// fresh restore salt for the current sending chain. The saved state
    /// may be older than what was already sent (a backup restore, or a
    /// crash between sending and saving); without the salt, the next
    /// message would reuse a message key and nonce already used for a
    /// different plaintext.
    pub(crate) fn salt_after_restore<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        if self.cks.is_none() {
            // Nothing to send on yet; the first sending chain will come from
            // a fresh DH key.
            self.send_salt = None;
            return;
        }
        let mut salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut salt);
        self.send_salt = Some(salt);
    }

    /// Whether messages sent now carry a restore salt (SPEC §30).
    pub(crate) fn is_salted(&self) -> bool {
        self.send_salt.is_some()
    }

    /// Whether [`Self::encrypt`] can be called.
    pub fn can_send(&self) -> bool {
        self.cks.is_some()
    }

    /// Our current ratchet public key (what the next header will carry).
    pub fn ratchet_public_key(&self) -> &dh::PublicKey {
        &self.dhs_public
    }

    /// The associated data bound to every message (`AD` from the handshake).
    pub fn associated_data(&self) -> &[u8] {
        &self.ad
    }

    /// How many skipped-message keys are currently stored.
    pub fn skipped_key_count(&self) -> usize {
        self.skipped.len()
    }

    /// The limits in force.
    pub fn config(&self) -> &RatchetConfig {
        &self.config
    }

    /// `SkipMessageKeys` without side effects: the message keys for numbers
    /// `from..to` and the chain key at `to`. Enforces `max_skip`.
    fn derive_range(&self, ck: &SharedSecret, from: u32, to: u32) -> Result<(Vec<(u32, SkippedSecret)>, SharedSecret)> {
        let count = to.saturating_sub(from);
        if count > self.config.max_skip {
            return Err(Error::TooManySkippedMessages);
        }
        let mut keys = Vec::with_capacity(usize::try_from(count).map_err(|_| Error::TooManySkippedMessages)?);
        let mut cur = ck.duplicate();
        for n in from..to {
            let (next, mk) = kdf::kdf_ck(&cur);
            keys.push((n, Box::new(mk)));
            cur = next;
        }
        Ok((keys, cur))
    }

    fn store_skipped(&mut self, dh: dh::PublicKey, epoch: u64, keys: Vec<(u32, SkippedSecret)>) {
        let dh = dh.to_bytes();
        for (n, mk) in keys {
            self.skipped.push_back(SkippedKey { dh, n, epoch, mk });
        }
    }

    /// Delete skipped keys that are too old, then the oldest while over the cap.
    fn prune(&mut self) {
        let (now, age) = (self.epoch, u64::from(self.config.max_chain_age));
        self.skipped.retain(|k| now - k.epoch <= age);
        while self.skipped.len() > self.config.max_skipped_keys {
            drop(self.skipped.pop_front());
        }
    }

    /// Serialise the whole state for [`crate::Session`] export. The buffer
    /// is sized up front (no reallocation copies) and wiped on drop.
    ///
    /// Layout (big-endian): `max_skip u32 | max_skipped_keys u64 |
    /// max_chain_age u32 | len(AD) u32 | AD | DHs 32 | has_DHr u8 [| DHr 32]
    /// | RK 32 | has_CKs u8 [| CKs 32] | has_CKr u8 [| CKr 32] | Ns u32 |
    /// Nr u32 | PN u32 | epoch u64 | count u32 | count × (dh 32 | n u32 |
    /// epoch u64 | mk 32)`.
    pub(crate) fn to_state_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let opt = |present: bool| if present { 33 } else { 1 };
        let len = 4
            + 8
            + 4
            + 4
            + self.ad.len()
            + 32
            + opt(self.dhr.is_some())
            + 32
            + opt(self.cks.is_some())
            + opt(self.ckr.is_some())
            + 12
            + 8
            + 4
            + self.skipped.len() * 76;
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        codec::put_u32(&mut out, self.config.max_skip);
        codec::put_u64(&mut out, self.config.max_skipped_keys as u64);
        codec::put_u32(&mut out, self.config.max_chain_age);
        codec::put_bytes_u32(&mut out, &self.ad)?;
        out.extend_from_slice(self.dhs.to_bytes().as_ref());
        put_opt(&mut out, self.dhr.map(|k| k.to_bytes()).as_ref());
        out.extend_from_slice(self.rk.as_bytes());
        put_opt(&mut out, self.cks.as_ref().map(|k| k.as_bytes()));
        put_opt(&mut out, self.ckr.as_ref().map(|k| k.as_bytes()));
        codec::put_u32(&mut out, self.ns);
        codec::put_u32(&mut out, self.nr);
        codec::put_u32(&mut out, self.pn);
        codec::put_u64(&mut out, self.epoch);
        codec::put_u32(&mut out, codec::len_u32(self.skipped.len())?);
        for k in &self.skipped {
            out.extend_from_slice(&k.dh);
            codec::put_u32(&mut out, k.n);
            codec::put_u64(&mut out, k.epoch);
            out.extend_from_slice(k.mk.as_bytes());
        }
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    /// Strict inverse of [`Self::to_state_bytes`], reading from `r`.
    pub(crate) fn from_state(r: &mut codec::Reader<'_>) -> Result<Self> {
        // The blob is authenticated, but it may come from a build with other
        // limits, from a backup, or from a bug. Limits above these ceilings
        // are lowered, not trusted: `max_skip` is the work one forged message
        // can demand (about 0.25 s at the ceiling) and `max_skipped_keys` the
        // memory a cache may reach. Lowering is the safe direction: later
        // messages that need more are refused, nothing else changes.
        let max_skip = r.u32()?.min(MAX_RESTORED_SKIP);
        let max_skipped_keys = usize::try_from(r.u64()?).map_err(|_| Error::Malformed)?.min(MAX_RESTORED_SKIPPED_KEYS);
        let max_chain_age = r.u32()?;
        let config = RatchetConfig { max_skip, max_skipped_keys, max_chain_age };
        let ad = r.bytes_u32(MAX_AD_LEN)?.to_vec();
        let dhs = dh::PrivateKey::from_bytes(r.array()?);
        let dhr = if r.flag()? { Some(dh::PublicKey::from_bytes(r.array()?)) } else { None };
        let rk = SharedSecret::from_bytes(r.array()?);
        let cks = if r.flag()? { Some(SharedSecret::from_bytes(r.array()?)) } else { None };
        let ckr = if r.flag()? { Some(SharedSecret::from_bytes(r.array()?)) } else { None };
        let (ns, nr, pn, epoch) = (r.u32()?, r.u32()?, r.u32()?, r.u64()?);
        let count = r.count(76)?;
        if count > config.max_skipped_keys {
            return Err(Error::Malformed);
        }
        let mut skipped = VecDeque::with_capacity(count);
        for _ in 0..count {
            let (dh, n, key_epoch) = (r.array()?, r.u32()?, r.u64()?);
            let mk = Box::new(SharedSecret::from_bytes(r.array()?));
            if key_epoch > epoch {
                return Err(Error::Malformed);
            }
            skipped.push_back(SkippedKey { dh, n, epoch: key_epoch, mk });
        }
        Ok(Self {
            config,
            ad,
            dhs_public: dhs.public_key(),
            dhs,
            dhr,
            rk,
            cks,
            ckr,
            ns,
            nr,
            pn,
            epoch,
            skipped,
            send_salt: None,
        })
    }

    /// Test-only: does any secret currently held equal `secret`?
    #[cfg(test)]
    fn holds(&self, secret: &SharedSecret) -> bool {
        self.rk == *secret
            || self.cks.as_ref() == Some(secret)
            || self.ckr.as_ref() == Some(secret)
            || self.skipped.iter().any(|k| *k.mk == *secret)
    }
}

/// Upper bound on the associated data accepted from saved state.
const MAX_AD_LEN: usize = 4096;
/// Ceiling for `max_skip` read from saved state (1000 times the default).
const MAX_RESTORED_SKIP: u32 = 1 << 20;
/// Ceiling for `max_skipped_keys` read from saved state.
const MAX_RESTORED_SKIPPED_KEYS: usize = 1 << 20;

fn put_opt(out: &mut Vec<u8>, v: Option<&[u8; 32]>) {
    match v {
        Some(b) => {
            out.push(1);
            out.extend_from_slice(b);
        }
        None => out.push(0),
    }
}

fn seal(
    mk: &SharedSecret,
    ad: &[u8],
    header: &Header,
    salt: Option<&[u8; SALT_LEN]>,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let k = kdf::message_keys(mk)?;
    ChaCha20Poly1305::seal(&k.key, &k.nonce, &header::concat(ad, header, salt)?, plaintext)
}

fn open(
    mk: &SharedSecret,
    ad: &[u8],
    header: &Header,
    salt: Option<&[u8; SALT_LEN]>,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let k = kdf::message_keys(mk)?;
    ChaCha20Poly1305::open(&k.key, &k.nonce, &header::concat(ad, header, salt)?, ciphertext)
}

#[cfg(test)]
mod attack_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
        rand_core::UnwrapErr(getrandom::SysRng)
    }

    fn pair() -> (DoubleRatchet, DoubleRatchet) {
        let mut r = rng();
        let sk = SharedSecret::from_bytes([7; 32]);
        let bob_key = dh::PrivateKey::generate(&mut r);
        let ad = alloc::vec![1u8; 64];
        let a = DoubleRatchet::init_alice(&sk, ad.clone(), &bob_key.public_key(), RatchetConfig::default(), &mut r)
            .expect("alice");
        let b = DoubleRatchet::init_bob(&sk, ad, bob_key, RatchetConfig::default());
        (a, b)
    }

    /// The key that encrypted a message is gone from both sides once it
    /// has been used, and so is the chain key it came from.
    #[test]
    fn used_message_keys_and_old_chain_keys_are_deleted() {
        let (mut a, mut b) = pair();
        let mut r = rng();
        let m0 = a.encrypt(b"zero").expect("enc");
        let m1 = a.encrypt(b"one").expect("enc");

        // Bob reads m1 first: m0's key is stored as skipped.
        assert_eq!(b.decrypt(&m1, &mut r).expect("dec"), b"one");
        assert_eq!(b.skipped_key_count(), 1);
        let mk0 = b.skipped[0].mk.duplicate();
        assert_eq!(b.decrypt(&m0, &mut r).expect("dec"), b"zero");
        assert_eq!(b.skipped_key_count(), 0);
        assert!(!b.holds(&mk0), "skipped key must be deleted after use");
        assert_eq!(b.decrypt(&m0, &mut r), Err(Error::DuplicateMessage));
    }

    /// After a round trip, nothing in either state can produce an earlier
    /// message key: the chain keys that made them were overwritten.
    #[test]
    fn forward_secrecy_of_chain_keys() {
        let (mut a, mut b) = pair();
        let mut r = rng();
        let ck0 = a.cks.as_ref().expect("cks").duplicate();
        let (ck1, mk0) = kdf::kdf_ck(&ck0);
        let m0 = a.encrypt(b"hello").expect("enc");
        assert!(!a.holds(&ck0) && !a.holds(&mk0));
        assert!(a.holds(&ck1));
        b.decrypt(&m0, &mut r).expect("dec");
        assert!(!b.holds(&ck0) && !b.holds(&mk0));
        let rk_before = b.rk.duplicate();
        let reply = b.encrypt(b"hi").expect("enc");
        a.decrypt(&reply, &mut r).expect("dec");
        let m1 = a.encrypt(b"again").expect("enc");
        b.decrypt(&m1, &mut r).expect("dec");
        // Root keys move on too.
        assert!(!a.holds(&rk_before) && !b.holds(&rk_before));
        assert!(!a.holds(&ck1) && !b.holds(&ck1));
    }

    #[test]
    fn debug_hides_secrets() {
        let (a, _) = pair();
        let s = alloc::format!("{a:?}");
        assert!(s.starts_with("DoubleRatchet {"));
        assert!(!s.contains("rk:") && !s.contains("cks:") && !s.contains("mk"));
    }

    fn _assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    #[test]
    fn secret_types_zeroize_on_drop() {
        _assert_zeroize_on_drop::<DoubleRatchet>();
        _assert_zeroize_on_drop::<SharedSecret>();
        _assert_zeroize_on_drop::<dh::PrivateKey>();
    }
}
