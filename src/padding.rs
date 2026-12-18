//! Message padding and cover messages (v2 roadmap Phase 6, SPEC §29).
//!
//! AEAD ciphertexts are exactly as long as their plaintexts, so without
//! padding anyone who sees the traffic (the server, the network) learns how
//! long every message is, which often says what it is ("ok", a link, a
//! voice note). Padding rounds every message up to one of a small number of
//! sizes ("buckets") before it is encrypted.
//!
//! **Framing.** A padded session encrypts, instead of the plaintext,
//!
//! ```text
//! type (1) || content || 0x80 || 0x00 ... 0x00
//! ```
//!
//! `type` is `0x00` for a real message and `0x01` for a cover message
//! ([`crate::Session::encrypt_cover`]). The `0x80 00..` tail is the
//! ISO/IEC 7816-4 padding Signal also uses: the receiver strips it by
//! finding the last non-zero byte, so it never needs to know the sender's
//! [`Padding`] policy. Each side picks its own policy; only *whether* a
//! session is framed is agreed in the handshake (flag bit 3, SPEC §29.2).
//!
//! **Buckets.** The default, [`Padding::Padme`] with a 256-byte floor, uses
//! Padmé (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files
//! and Communication with PURBs", PETS 2019): a length `L` is rounded up so
//! that only its top `⌊log2 ⌊log2 L⌋⌋ + 1` bits remain, which costs at most
//! about 12 % (and under 6 % above 4 KiB) and leaves `O(log log L)` bits of
//! length information. Every message of up to 254 bytes of content has the
//! same size. [`Padding::Block`] rounds up to a fixed multiple instead.
//!
//! Padding hides *lengths within a bucket*, nothing else: see
//! `docs/METADATA.md` for what stays visible.

use alloc::vec::Vec;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Bytes framing adds to the content before any padding: the type byte and
/// the `0x80` marker.
pub const FRAME_OVERHEAD: usize = 2;

/// The default [`Padding::Padme`] floor: every framed message is at least
/// this long, so all short chat messages look alike.
pub const DEFAULT_MIN_LEN: u32 = 256;

/// The marker that ends the content.
const MARKER: u8 = 0x80;

/// How a sender rounds up message lengths (SPEC §29.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Padding {
    /// No padding. For [`crate::session::SessionOptions::padding`] on the
    /// initiator's side, also *no framing*: the session is a 0.1-format
    /// session that a peer running 0.1.0-alpha can read, and it cannot
    /// send cover messages. On the responder's side, or for a framed
    /// session, it means framing with no extra bytes.
    Off,
    /// Round the framed length up to a multiple of this many bytes
    /// (0 and 1 mean no rounding).
    Block(u32),
    /// Padmé rounding (see the module docs), after first raising the
    /// framed length to at least `min_len`.
    Padme {
        /// The smallest framed length sent.
        min_len: u32,
    },
}

impl Default for Padding {
    /// `Padme { min_len: 256 }`.
    fn default() -> Self {
        Padding::Padme { min_len: DEFAULT_MIN_LEN }
    }
}

impl Padding {
    /// Whether this is [`Padding::Off`].
    pub fn is_off(&self) -> bool {
        matches!(self, Padding::Off)
    }

    /// Whether this policy never adds a byte: [`Padding::Off`], or
    /// [`Padding::Block`] of 0 or 1. Messages sent with it show their exact
    /// length, so `SessionOptions::require_padding` refuses it as this
    /// side's own policy too.
    pub fn is_exact(&self) -> bool {
        matches!(self, Padding::Off | Padding::Block(0 | 1))
    }

    /// The length a framed message with `content_len` bytes of content is
    /// padded to under this policy (before the AEAD tag), capped at
    /// `content_len + FRAME_OVERHEAD` or `cap`, whichever is larger.
    pub fn padded_len(&self, content_len: usize, cap: usize) -> usize {
        let framed = content_len.saturating_add(FRAME_OVERHEAD);
        let target = match *self {
            Padding::Off => framed,
            Padding::Block(n) => {
                let n = (n as usize).max(1);
                framed.div_ceil(n).saturating_mul(n)
            }
            Padding::Padme { min_len } => padme(framed.max(min_len as usize)),
        };
        target.min(cap).max(framed)
    }

    /// Encoding in saved session state: a tag byte and a 4-byte parameter.
    pub(crate) fn to_state_bytes(self) -> [u8; 5] {
        let (tag, p) = match self {
            Padding::Off => (0u8, 0u32),
            Padding::Block(n) => (1, n),
            Padding::Padme { min_len } => (2, min_len),
        };
        let b = p.to_be_bytes();
        [tag, b[0], b[1], b[2], b[3]]
    }

    pub(crate) fn from_state_bytes(tag: u8, p: u32) -> Result<Self> {
        match (tag, p) {
            (0, 0) => Ok(Padding::Off),
            (1, n) => Ok(Padding::Block(n)),
            (2, min_len) => Ok(Padding::Padme { min_len }),
            _ => Err(Error::Malformed),
        }
    }
}

/// Padmé: round `len` up so that only its top `⌊log2 E⌋ + 1` bits can be
/// non-zero, where `E = ⌊log2 len⌋` (PURBs paper, Algorithm 1).
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros();
    let s = (u32::BITS - 1 - e.leading_zeros()) + 1;
    let last_bits = e - s;
    let mask = (1usize << last_bits) - 1;
    len.saturating_add(mask) & !mask
}

/// What a framed plaintext carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ContentType {
    /// A real message.
    Message = 0x00,
    /// A cover message: its content is meaningless and is thrown away.
    Cover = 0x01,
}

/// `type || content || 0x80 || 0x00*`, padded to `policy.padded_len`.
pub(crate) fn frame(ty: ContentType, content: &[u8], policy: Padding, cap: usize) -> Zeroizing<Vec<u8>> {
    let len = policy.padded_len(content.len(), cap);
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.push(ty as u8);
    out.extend_from_slice(content);
    out.push(MARKER);
    out.resize(len, 0);
    out
}

/// A framed cover message of `content_len` zero bytes, padded like a real
/// one of that length.
pub(crate) fn frame_cover(content_len: usize, policy: Padding, cap: usize) -> Zeroizing<Vec<u8>> {
    let len = policy.padded_len(content_len, cap);
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.push(ContentType::Cover as u8);
    out.resize(1 + content_len, 0);
    out.push(MARKER);
    out.resize(len, 0);
    out
}

/// Strict inverse of [`frame`]: the type and the content.
///
/// The marker is found without a data-dependent early exit, so the time
/// taken depends on the padded length only (the content length is about
/// to be handed to the caller anyway).
///
/// # Errors
///
/// [`Error::Malformed`] for an unknown type, a missing `0x80` marker, or a
/// non-zero byte after it.
pub(crate) fn unframe(framed: &[u8]) -> Result<(ContentType, Vec<u8>)> {
    if framed.len() < FRAME_OVERHEAD {
        return Err(Error::Malformed);
    }
    let mut last = 0u64;
    for (i, &b) in framed.iter().enumerate() {
        let nonzero = !b.ct_eq(&0);
        last.conditional_assign(&(i as u64), nonzero);
    }
    let last = last as usize;
    if last == 0 || framed[last] != MARKER {
        return Err(Error::Malformed);
    }
    let ty = match framed[0] {
        0x00 => ContentType::Message,
        0x01 => ContentType::Cover,
        _ => return Err(Error::Malformed),
    };
    Ok((ty, framed[1..last].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Algorithm 1 of the PURBs paper, written out literally.
    fn padme_reference(l: usize) -> usize {
        let e = l.ilog2();
        let s = e.ilog2() + 1;
        let last_bits = e - s;
        let mask = (1usize << last_bits) - 1;
        (l + mask) & !mask
    }

    #[test]
    fn padme_matches_reference_and_bounds_overhead() {
        for l in (2..70_000).chain([1 << 20, (1 << 20) + 1, 3_000_001]) {
            let p = padme(l);
            assert_eq!(p, padme_reference(l), "L = {l}");
            assert!(p >= l);
            assert!((p - l) * 100 <= l * 12 + 100, "overhead at {l}");
        }
        assert_eq!(padme(256), 256);
        assert_eq!(padme(257), 272);
    }

    #[test]
    fn frame_round_trips_and_pads() {
        let policy = Padding::default();
        for len in [0usize, 1, 100, 254, 255, 1000, 5000] {
            let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let f = frame(ContentType::Message, &content, policy, usize::MAX);
            assert_eq!(f.len(), policy.padded_len(len, usize::MAX));
            assert_eq!(unframe(&f).expect("unframe"), (ContentType::Message, content));
        }
        // Content ending in zeros and in 0x80 bytes survives.
        let tricky = [0x80, 0, 0, 0x80, 0];
        let f = frame(ContentType::Message, &tricky, policy, usize::MAX);
        assert_eq!(unframe(&f).expect("unframe").1, tricky);
        // Everything up to 254 bytes of content is one bucket.
        assert_eq!(policy.padded_len(0, usize::MAX), 256);
        assert_eq!(policy.padded_len(254, usize::MAX), 256);
        assert!(policy.padded_len(255, usize::MAX) > 256);
    }

    #[test]
    fn cover_frames_like_a_message() {
        let policy = Padding::default();
        let c = frame_cover(40, policy, usize::MAX);
        let m = frame(ContentType::Message, &[7u8; 40], policy, usize::MAX);
        assert_eq!(c.len(), m.len());
        assert_eq!(unframe(&c).expect("unframe"), (ContentType::Cover, alloc::vec![0u8; 40]));
    }

    #[test]
    fn unframe_rejects_bad_framing() {
        assert_eq!(unframe(&[]), Err(Error::Malformed));
        assert_eq!(unframe(&[0]), Err(Error::Malformed));
        assert_eq!(unframe(&[0, 0, 0]), Err(Error::Malformed)); // no marker
        assert_eq!(unframe(&[0x80, 0]), Err(Error::Malformed)); // marker at type position
        assert_eq!(unframe(&[0, 1, 2, 0x81, 0]), Err(Error::Malformed)); // wrong marker
        assert_eq!(unframe(&[2, 0x80]), Err(Error::Malformed)); // unknown type
        assert_eq!(unframe(&[0, 0x80, 0]), Ok((ContentType::Message, Vec::new())));
    }

    #[test]
    fn policies_and_cap() {
        assert_eq!(Padding::Off.padded_len(10, usize::MAX), 12);
        assert_eq!(Padding::Block(160).padded_len(10, usize::MAX), 160);
        assert_eq!(Padding::Block(160).padded_len(158, usize::MAX), 160);
        assert_eq!(Padding::Block(160).padded_len(159, usize::MAX), 320);
        assert_eq!(Padding::Block(0).padded_len(10, usize::MAX), 12);
        // The cap never cuts content.
        assert_eq!(Padding::Block(1000).padded_len(10, 100), 100);
        assert_eq!(Padding::Block(1000).padded_len(500, 100), 502);
        for p in [Padding::Off, Padding::Block(9), Padding::Padme { min_len: 3 }] {
            let b = p.to_state_bytes();
            let n = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
            assert_eq!(Padding::from_state_bytes(b[0], n), Ok(p));
        }
        assert_eq!(Padding::from_state_bytes(0, 1), Err(Error::Malformed));
        assert_eq!(Padding::from_state_bytes(3, 0), Err(Error::Malformed));
    }
}
