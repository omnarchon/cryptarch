//! The log's signing keys, their ids, and how a log rotates to a new key
//! (SPEC §27.5, §27.12).
//!
//! A log key is its own type, [`LogSigningKey`], not a user identity: it
//! can only sign tree heads and key transitions, it has no Diffie-Hellman
//! use, and its stored secret cannot be loaded as an `IdentityKeyPair`.
//! Every tree head names the key that signed it ([`LogKeyId`]), and a
//! client holds the log's key history as a [`LogKeys`]: which key signs
//! heads from which tree size on.

use alloc::vec::Vec;
use core::fmt;

use pqratchet::keys::{IdentitySignature, Purpose};
use pqratchet::{IdentityKey, IdentityKeyPair};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::codec::{Reader, put_bytes16, put_u16, put_u64};
use crate::error::{Error, Result};
use crate::hash::{Hash, sha256};
use crate::types::{CIPHERSUITE, TreeHead, WIRE_VERSION, read_identity, read_version};

/// A log key's id: `SHA-256("pqratchet_kt_v2_LogKeyId" || Enc(log key))`.
pub type LogKeyId = Hash;

const KEY_ID_LABEL: &[u8] = b"pqratchet_kt_v2_LogKeyId";
const TRANSITION_LABEL: &[u8] = b"pqratchet_kt_v2_KeyTransition";
/// Prefix of a stored [`LogSigningKey`] secret. It makes the encoding 72
/// bytes, which `IdentityKeyPair::from_secret_bytes` refuses, so a log key
/// cannot be restored as a user identity by mistake.
const SECRET_MAGIC: &[u8; 8] = b"PQKTLOG1";
/// Most keys a [`LogKeys`] holds (the initial key and its successors).
pub const MAX_LOG_KEYS: usize = 64;
/// Most transitions a [`GossipHead`] carries: a full key history.
pub const MAX_GOSSIP_TRANSITIONS: usize = MAX_LOG_KEYS - 1;

/// A log's public signing key: a hybrid Ed25519 + ML-DSA-65 key (SPEC
/// §26.1). Ship it with the app.
#[derive(Clone, PartialEq, Eq)]
pub struct LogPublicKey {
    key: IdentityKey,
    id: LogKeyId,
}

impl fmt::Debug for LogPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogPublicKey").field("id", &Short(&self.id)).finish()
    }
}

struct Short<'a>(&'a Hash);
impl fmt::Debug for Short<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…")
    }
}

impl LogPublicKey {
    /// Wrap a hybrid public key as a log key.
    ///
    /// # Errors
    ///
    /// [`Error::ClassicLogKey`] if `key` is not hybrid.
    pub fn new(key: IdentityKey) -> Result<Self> {
        if !key.is_hybrid() {
            return Err(Error::ClassicLogKey);
        }
        let id = sha256(&[KEY_ID_LABEL, &key.to_bytes()]);
        Ok(Self { key, id })
    }

    /// The key's id, as tree heads carry it.
    pub fn id(&self) -> &LogKeyId {
        &self.id
    }

    /// The underlying hybrid public key.
    pub fn as_identity_key(&self) -> &IdentityKey {
        &self.key
    }

    /// Encode: `Enc(log key)`, the typed identity encoding (SPEC §26.2).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.key.to_bytes()
    }

    /// Decode [`LogPublicKey::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Decode`], or [`Error::ClassicLogKey`] for a classic key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let key = IdentityKey::from_bytes(bytes).map_err(|_| Error::Decode)?;
        if key.to_bytes() != bytes {
            return Err(Error::Decode);
        }
        Self::new(key)
    }

    pub(crate) fn verify(&self, body: &[u8], signature: &IdentitySignature) -> Result<()> {
        self.key.verify(Purpose::TransparencyTreeHead, body, signature).map_err(|_| Error::BadSignature)
    }

    pub(crate) fn read_signature(&self, bytes: &[u8]) -> Result<IdentitySignature> {
        self.key.signature_from_slice(bytes).map_err(|_| Error::Decode)
    }
}

/// A log's private signing key. Only signs tree heads and key transitions.
pub struct LogSigningKey {
    pair: IdentityKeyPair,
    public: LogPublicKey,
}

impl fmt::Debug for LogSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogSigningKey").field("public", &self.public).finish_non_exhaustive()
    }
}

impl LogSigningKey {
    /// A new random hybrid log key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self::from_pair(IdentityKeyPair::generate(rng)).unwrap_or_else(|_| unreachable!("generate makes hybrid keys"))
    }

    fn from_pair(pair: IdentityKeyPair) -> Result<Self> {
        let public = LogPublicKey::new(pair.public().clone())?;
        Ok(Self { pair, public })
    }

    /// The public key, for clients' [`LogKeys`].
    pub fn public(&self) -> &LogPublicKey {
        &self.public
    }

    /// The secret, for the log operator to store encrypted (an HSM is
    /// better). `"PQKTLOG1" || seed_ml || seed_ed`, 72 bytes.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let inner = self.pair.to_secret_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_MAGIC.len() + inner.len()));
        out.extend_from_slice(SECRET_MAGIC);
        out.extend_from_slice(&inner);
        out
    }

    /// Restore a key from [`LogSigningKey::to_secret_bytes`]. A user
    /// identity's secret is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] for anything else.
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self> {
        let inner = secret.strip_prefix(SECRET_MAGIC.as_slice()).ok_or(Error::Decode)?;
        let pair = IdentityKeyPair::from_secret_bytes(inner).map_err(|_| Error::Decode)?;
        Self::from_pair(pair).map_err(|_| Error::Decode)
    }

    fn sign<R: CryptoRng + ?Sized>(&self, body: &[u8], rng: &mut R) -> Result<IdentitySignature> {
        self.pair.sign_tree_head(body, rng).map_err(|_| Error::BadSignature)
    }

    /// Sign the tree head for `tree_size` entries with log root `root`.
    ///
    /// # Errors
    ///
    /// Signing errors from `pqratchet` (none in practice).
    pub fn sign_head<R: CryptoRng + ?Sized>(&self, tree_size: u64, root: &Hash, rng: &mut R) -> Result<TreeHead> {
        let key_id = *self.public.id();
        let signature = self.sign(&TreeHead::tbs(tree_size, root, &key_id), rng)?;
        Ok(TreeHead { tree_size, root: *root, key_id, signature })
    }

    /// Hand the log over to `next`: heads of `start_size` entries or more
    /// are signed by `next`, smaller ones by this key. Both keys sign the
    /// statement. Stop signing heads with this key at `start_size`, and
    /// serve the transition to every client that names this key.
    ///
    /// # Errors
    ///
    /// [`Error::BadTransition`] if `start_size` is 0 or `next` is this key.
    pub fn transition_to<R: CryptoRng + ?Sized>(
        &self,
        next: &LogSigningKey,
        start_size: u64,
        rng: &mut R,
    ) -> Result<KeyTransition> {
        if start_size == 0 || next.public.id == self.public.id {
            return Err(Error::BadTransition);
        }
        let body = KeyTransition::tbs(&self.public.id, start_size, &next.public);
        Ok(KeyTransition {
            from: self.public.id,
            start_size,
            to: next.public.clone(),
            old_signature: self.sign(&body, rng)?,
            new_signature: next.sign(&body, rng)?,
        })
    }
}

/// A log's signed statement that it moves to a new key: "heads of
/// `start_size` entries or more are signed by `to`, not by `from`".
/// Signed by both keys (SPEC §27.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTransition {
    /// The retiring key.
    pub from: LogKeyId,
    /// First tree size whose head the new key signs.
    pub start_size: u64,
    /// The new key.
    pub to: LogPublicKey,
    /// Signature by the retiring key over [`KeyTransition::tbs`].
    pub old_signature: IdentitySignature,
    /// Signature by the new key over the same body.
    pub new_signature: IdentitySignature,
}

impl KeyTransition {
    /// The signed body:
    /// `"pqratchet_kt_v2_KeyTransition" || u16 ciphersuite || from[32] || u64 start_size || bytes16 Enc(to)`.
    pub fn tbs(from: &LogKeyId, start_size: u64, to: &LogPublicKey) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(TRANSITION_LABEL);
        put_u16(&mut m, CIPHERSUITE);
        m.extend_from_slice(from);
        put_u64(&mut m, start_size);
        put_bytes16(&mut m, &to.to_bytes());
        m
    }

    fn verify(&self, from: &LogPublicKey) -> Result<()> {
        let body = Self::tbs(&self.from, self.start_size, &self.to);
        from.verify(&body, &self.old_signature)?;
        self.to.verify(&body, &self.new_signature)
    }

    /// Encode:
    /// `0x02 || from[32] || u64 start_size || bytes16 Enc(to) || bytes16 old_signature || bytes16 new_signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        out.extend_from_slice(&self.from);
        put_u64(&mut out, self.start_size);
        put_bytes16(&mut out, &self.to.to_bytes());
        put_bytes16(&mut out, &self.old_signature.to_bytes());
        put_bytes16(&mut out, &self.new_signature.to_bytes());
        out
    }

    /// Decode (the signatures are not checked).
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        read_version(&mut r)?;
        let from = r.hash()?;
        let start_size = r.u64()?;
        let to = LogPublicKey::new(read_identity(&mut r)?).map_err(|_| Error::Decode)?;
        let old_signature = to.read_signature(r.bytes16()?)?;
        let new_signature = to.read_signature(r.bytes16()?)?;
        r.finish()?;
        Ok(Self { from, start_size, to, old_signature, new_signature })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyEntry {
    start_size: u64,
    key: LogPublicKey,
    /// How the client learned this key: `None` for the initial key and for
    /// keys pinned in the app.
    via: Option<KeyTransition>,
}

/// A log's key history as a client knows it: which key signs heads from
/// which tree size on (SPEC §27.12). Starts with the key shipped with the
/// app; grows by signed [`KeyTransition`]s from the log
/// ([`LogKeys::apply`]) or by keys pinned in an app update
/// ([`LogKeys::pin`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogKeys {
    entries: Vec<KeyEntry>,
}

impl LogKeys {
    /// A history with one key, signing every head.
    pub fn new(initial: LogPublicKey) -> Self {
        Self { entries: alloc::vec![KeyEntry { start_size: 1, key: initial, via: None }] }
    }

    /// The newest key: the one the log should be signing with now.
    pub fn current(&self) -> &LogPublicKey {
        &self.last().key
    }

    fn last(&self) -> &KeyEntry {
        self.entries.last().unwrap_or_else(|| unreachable!("LogKeys always holds a key"))
    }

    /// The key that signs heads of `tree_size` entries.
    pub fn key_for(&self, tree_size: u64) -> &LogPublicKey {
        let i = self.entries.partition_point(|e| e.start_size <= tree_size);
        &self.entries[i.saturating_sub(1)].key
    }

    /// The transitions applied so far, oldest first. Persist them in the
    /// same record as the verifier's head and rebuild with
    /// [`LogKeys::restore`] after a restart. Their signatures check
    /// themselves, but storage must still stop them being dropped: a client
    /// sent back to the shipped key can be handed a different successor by
    /// anyone holding that (retired) key.
    pub fn transitions(&self) -> impl Iterator<Item = &KeyTransition> {
        self.entries.iter().filter_map(|e| e.via.as_ref())
    }

    /// Whether `id` names a key in this history.
    pub fn knows(&self, id: &LogKeyId) -> bool {
        self.entries.iter().any(|e| e.key.id == *id)
    }

    fn check_new(&self, start_size: u64, key: &LogPublicKey) -> Result<()> {
        if self.entries.len() >= MAX_LOG_KEYS || start_size <= self.last().start_size || self.knows(&key.id) {
            return Err(Error::BadTransition);
        }
        Ok(())
    }

    /// Add a key the app was told about out of band (an app update after
    /// the log lost its key, or replaced a compromised one): heads of
    /// `start_size` entries or more must be signed by `key`.
    ///
    /// Keys this history learned from transitions starting at
    /// `start_size` or later are dropped first: a pin comes from the app's
    /// own code, so it overrides what the log (or a thief holding a log
    /// key) said about those sizes. Their transitions are then refused
    /// ([`Error::BadTransition`]), and heads they signed no longer verify.
    ///
    /// # Errors
    ///
    /// [`Error::BadTransition`] if `start_size` is not above the start of
    /// the shipped key or of an earlier pin, the key is already in the
    /// (remaining) history, or the history is full ([`MAX_LOG_KEYS`]).
    /// Nothing changes on error.
    pub fn pin(&mut self, start_size: u64, key: LogPublicKey) -> Result<()> {
        let keep = self.entries.partition_point(|e| e.start_size < start_size);
        if self.entries[keep..].iter().any(|e| e.via.is_none()) {
            return Err(Error::BadTransition);
        }
        let mut next = Self { entries: self.entries[..keep].to_vec() };
        next.check_new(start_size, &key)?;
        next.entries.push(KeyEntry { start_size, key, via: None });
        *self = next;
        Ok(())
    }

    /// Rebuild a history after a restart: the key shipped with the app,
    /// the keys the app pins (from its own code, never from storage), and
    /// the transitions stored from [`LogKeys::transitions`]. Pins and
    /// transitions are applied in order of their start, pins first on a
    /// tie, so a pin lands in the same place as before. A stored
    /// transition that a pin has since replaced is skipped.
    ///
    /// # Errors
    ///
    /// As [`LogKeys::pin`] and [`LogKeys::apply`].
    pub fn restore(initial: LogPublicKey, pins: &[(u64, LogPublicKey)], transitions: &[KeyTransition]) -> Result<Self> {
        enum Step<'a> {
            Pin(u64, &'a LogPublicKey),
            Apply(&'a KeyTransition),
        }
        let mut steps: Vec<Step<'_>> = pins.iter().map(|(s, k)| Step::Pin(*s, k)).collect();
        steps.extend(transitions.iter().map(Step::Apply));
        // Stable sort: pins (listed first) stay ahead of transitions with the same start.
        steps.sort_by_key(|s| match s {
            Step::Pin(start, _) => *start,
            Step::Apply(t) => t.start_size,
        });
        let mut keys = Self::new(initial);
        let mut pinned = false;
        for step in steps {
            match step {
                Step::Pin(start, key) => {
                    keys.pin(start, key.clone())?;
                    pinned = true;
                }
                Step::Apply(t) => match keys.apply(t) {
                    Ok(()) => {}
                    Err(Error::BadTransition | Error::UnknownLogKey) if pinned => {}
                    Err(e) => return Err(e),
                },
            }
        }
        Ok(keys)
    }

    /// This history with the transitions another client or auditor holds
    /// added, to check a head they saw (gossip, SPEC §27.12). Gossip must
    /// carry the transitions that lead to the head's key: a log that hands
    /// different successors of one key to different clients is only
    /// caught when the two transitions meet.
    ///
    /// # Errors
    ///
    /// As [`LogKeys::apply`]; [`Error::ConflictingTransition`] is evidence
    /// that the log forked its key history.
    pub fn with_peer_transitions(&self, peer: &[KeyTransition]) -> Result<Self> {
        let mut keys = self.clone();
        for t in peer {
            keys.apply(t)?;
        }
        Ok(keys)
    }

    /// Apply a transition from the log. Applying one that is already in
    /// the history does nothing.
    ///
    /// # Errors
    ///
    /// * [`Error::UnknownLogKey`]: `from` is not a key in this history.
    ///   Apply the transitions before it first.
    /// * [`Error::ConflictingTransition`]: a transition signed by the same
    ///   retiring key, already applied, names another key or start. Both
    ///   are signed by that key: keep them as evidence that the key is
    ///   compromised or the log equivocated.
    /// * [`Error::BadTransition`]: `from` is not the newest key while an
    ///   app-pinned key follows it; or the start is not above the
    ///   retiring key's start; or the history is full.
    /// * [`Error::BadSignature`]: either signature is invalid.
    pub fn apply(&mut self, t: &KeyTransition) -> Result<()> {
        let pos = self.entries.iter().position(|e| e.key.id == t.from).ok_or(Error::UnknownLogKey)?;
        t.verify(&self.entries[pos].key)?;
        if let Some(next) = self.entries.get(pos + 1) {
            return match &next.via {
                Some(seen) if seen == t => Ok(()),
                Some(seen) if seen.start_size == t.start_size && seen.to == t.to => Ok(()),
                Some(_) => Err(Error::ConflictingTransition),
                None => Err(Error::BadTransition),
            };
        }
        self.check_new(t.start_size, &t.to)?;
        self.entries.push(KeyEntry { start_size: t.start_size, key: t.to.clone(), via: Some(t.clone()) });
        Ok(())
    }

    /// Check that `head` is signed by the key for its size.
    ///
    /// # Errors
    ///
    /// * [`Error::UnknownLogKey`]: the head names a key not in this
    ///   history (yet). Fetch the transitions from the newest known key
    ///   ([`LogKeys::current`]), apply them, and check again.
    /// * [`Error::RetiredLogKey`]: the head names a known key that does
    ///   not sign heads of its size (a retired key still signing, or a new
    ///   key signing before its start).
    /// * [`Error::BadSignature`].
    pub fn verify_head(&self, head: &TreeHead) -> Result<()> {
        if head.tree_size == 0 {
            return Err(Error::BadSignature);
        }
        let key = self.key_for(head.tree_size);
        if key.id != head.key_id {
            return Err(if self.knows(&head.key_id) { Error::RetiredLogKey } else { Error::UnknownLogKey });
        }
        key.verify(&TreeHead::tbs(head.tree_size, &head.root, &head.key_id), &head.signature)
    }

    /// Any key, to parse signatures with: every log key is hybrid, so all
    /// signatures have the same format.
    pub(crate) fn any(&self) -> &LogPublicKey {
        &self.entries[0].key
    }
}

/// A tree head as clients and auditors gossip it: the head and the
/// sender's key transitions, so a receiver that does not know the head's
/// key can still check it, and a log that forked its key history is
/// caught (SPEC §27.12). Check it with [`crate::Verifier::check_gossip`]
/// or [`crate::Auditor::vouch_gossip`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipHead {
    /// The head.
    pub head: TreeHead,
    /// The sender's transitions, oldest first ([`LogKeys::transitions`]).
    pub transitions: Vec<KeyTransition>,
}

impl GossipHead {
    /// `head` with every transition in `keys`, the sender's history.
    pub fn new(head: TreeHead, keys: &LogKeys) -> Self {
        Self { head, transitions: keys.transitions().cloned().collect() }
    }

    /// Encode:
    /// `0x02 || TreeHead || u8 n || n × bytes16 Enc(KeyTransition)`, with
    /// `n` at most [`MAX_GOSSIP_TRANSITIONS`].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![WIRE_VERSION];
        self.head.write(&mut out);
        let n = self.transitions.len().min(MAX_GOSSIP_TRANSITIONS);
        out.push(n as u8);
        for t in &self.transitions[..n] {
            put_bytes16(&mut out, &t.to_bytes());
        }
        out
    }

    /// Decode a gossiped head of the log with key history `keys` (no
    /// signature is checked).
    ///
    /// # Errors
    ///
    /// [`Error::Decode`], also for more than [`MAX_GOSSIP_TRANSITIONS`]
    /// transitions.
    pub fn from_bytes(bytes: &[u8], keys: &LogKeys) -> Result<Self> {
        let mut r = Reader::new(bytes);
        read_version(&mut r)?;
        let head = TreeHead::read(&mut r, keys)?;
        let n = usize::from(r.u8()?);
        if n > MAX_GOSSIP_TRANSITIONS {
            return Err(Error::Decode);
        }
        let mut transitions = Vec::with_capacity(n);
        for _ in 0..n {
            transitions.push(KeyTransition::from_bytes(r.bytes16()?)?);
        }
        r.finish()?;
        Ok(Self { head, transitions })
    }
}
