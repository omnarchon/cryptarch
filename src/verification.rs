//! Kani proof harnesses for the parsing and encoding core (roadmap Phase 2).
//!
//! Run with `cargo kani` (results and scope in `formal/README.md`). Each harness is a
//! bounded model-checking proof: Kani explores every value of the symbolic
//! inputs (every byte string up to the stated length) and proves that no
//! panic, overflow or out-of-bounds access can happen and that the stated
//! assertions hold. Outside `cfg(kani)` this module is not compiled.

use alloc::vec::Vec;

use crate::codec::Reader;
use crate::error::Error;
use crate::primitives::aead::TAG_LEN;
use crate::primitives::dh;
use crate::ratchet::{HEADER_LEN, Header, Message};
use crate::wire;

/// A symbolic byte string of length `0..=N`.
fn any_bytes<const N: usize>() -> ([u8; N], usize) {
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    (buf, len)
}

// ---------- codec::Reader ----------

/// `take(n)` succeeds exactly when `n` bytes are left, returns those bytes,
/// and consumes exactly them. Never panics, for any `n`.
#[kani::proof]
#[kani::unwind(12)]
fn reader_take_is_exact() {
    let (buf, len) = any_bytes::<8>();
    let input = &buf[..len];
    let n: usize = kani::any();
    let mut r = Reader::new(input);
    match r.take(n) {
        Ok(head) => {
            assert!(n <= len);
            assert!(head == &input[..n]);
            // What is left is exactly the rest of the input.
            let rest = r.take(len - n).ok();
            assert!(rest == Some(&input[n..]));
            assert!(r.finish().is_ok());
        }
        Err(e) => {
            assert!(n > len);
            assert!(e == Error::Malformed);
        }
    }
}

/// Integer reads are big-endian and consume exactly their width.
#[kani::proof]
#[kani::unwind(12)]
fn reader_integers_are_big_endian() {
    let (buf, len) = any_bytes::<12>();
    let input = &buf[..len];
    let mut r = Reader::new(input);
    match (r.u32(), len >= 4) {
        (Ok(v), true) => {
            assert!(v == u32::from_be_bytes([input[0], input[1], input[2], input[3]]));
            match (r.u64(), len >= 12) {
                (Ok(w), true) => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&input[4..12]);
                    assert!(w == u64::from_be_bytes(b));
                    assert!(r.finish().is_ok());
                }
                (Err(_), false) => {}
                _ => panic!("u64 accepted the wrong length"),
            }
        }
        (Err(_), false) => {}
        _ => panic!("u32 accepted the wrong length"),
    }
}

/// `flag` accepts only 0 and 1.
#[kani::proof]
#[kani::unwind(12)]
fn reader_flag_is_strict() {
    let b: u8 = kani::any();
    let input = [b];
    let mut r = Reader::new(&input);
    match r.flag() {
        Ok(f) => assert!(u8::from(f) == b),
        Err(_) => assert!(b > 1),
    }
}

/// `bytes_u32(max)` never returns more than `max` bytes, and returns
/// exactly the bytes its length prefix announces.
#[kani::proof]
#[kani::unwind(12)]
fn reader_bytes_u32_respects_prefix_and_max() {
    let (buf, len) = any_bytes::<10>();
    let input = &buf[..len];
    let max: usize = kani::any();
    let mut r = Reader::new(input);
    if let Ok(b) = r.bytes_u32(max) {
        assert!(len >= 4);
        let announced = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
        assert!(b.len() == announced);
        assert!(b.len() <= max);
        assert!(b == &input[4..4 + announced]);
    }
}

/// A forged item count cannot exceed what the remaining bytes can hold, so
/// `Vec::with_capacity(count)` never allocates more than the input. This
/// holds for every `item_len`, including 0, which `count` refuses.
#[kani::proof]
#[kani::unwind(12)]
fn reader_count_is_bounded_by_input() {
    let (buf, len) = any_bytes::<8>();
    let input = &buf[..len];
    let item_len: usize = kani::any();
    let mut r = Reader::new(input);
    if let Ok(n) = r.count(item_len) {
        let left = len - 4;
        assert!(item_len > 0);
        assert!(n <= left);
        assert!(n.checked_mul(item_len).is_some_and(|t| t <= left));
    }
}

// ---------- X25519 canonical encoding (security review F1) ----------

/// Reference: the little-endian 256-bit value is below p = 2^255 - 19.
fn below_p(u: &[u8; 32]) -> bool {
    // p, little-endian.
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    for i in (0..32).rev() {
        if u[i] != p[i] {
            return u[i] < p[i];
        }
    }
    false
}

/// `is_canonical` accepts exactly the encodings below p, so every X25519
/// public key has one accepted encoding, and keys encode back to the same
/// bytes (no malleable re-encoding of EK_A by changing bit 255 or adding p).
/// `from_canonical_bytes` also requires the point to be in the prime-order
/// subgroup (a curve computation Kani does not model; it can only make
/// acceptance stricter, never wider than this proof).
#[kani::proof]
#[kani::unwind(45)]
fn x25519_canonical_is_exactly_below_p() {
    let u: [u8; 32] = kani::any();
    let pk = dh::PublicKey::from_bytes(u);
    assert!(pk.is_canonical() == below_p(&u));
    assert!(pk.to_bytes() == u);
    if dh::PublicKey::from_canonical_bytes(u).is_ok() {
        assert!(below_p(&u));
    }
}

// ---------- ratchet header and message ----------

/// Every 40-byte string is one header, and it encodes back to itself.
#[kani::proof]
#[kani::unwind(45)]
fn header_parse_then_encode_is_identity() {
    let b: [u8; HEADER_LEN] = kani::any();
    let h = Header::from_bytes(&b);
    assert!(h.is_ok_and(|h| h.to_bytes() == b));
}

/// Encoding then parsing a header gives the same header.
#[kani::proof]
#[kani::unwind(45)]
fn header_encode_then_parse_is_identity() {
    let h = Header { dh: dh::PublicKey::from_bytes(kani::any()), pn: kani::any(), n: kani::any() };
    assert!(Header::from_bytes(&h.to_bytes()) == Ok(h));
}

/// `Header::from_bytes` rejects every other length without panicking.
#[kani::proof]
#[kani::unwind(12)]
fn header_rejects_wrong_length() {
    let (buf, len) = any_bytes::<{ HEADER_LEN + 2 }>();
    let r = Header::from_bytes(&buf[..len]);
    assert!(r.is_ok() == (len == HEADER_LEN));
}

// ---------- wire format ----------

/// `wire::kind` / `wire::version` never panic and only accept versions 1
/// and 2.
#[kani::proof]
#[kani::unwind(12)]
fn wire_prefix_is_strict() {
    let (buf, len) = any_bytes::<4>();
    let input = &buf[..len];
    if let Ok(v) = wire::version(input) {
        kani::cover!(true, "wire::version accepts some input");
        assert!(v == wire::VERSION_1 || v == wire::VERSION_2);
        assert!(len >= 2 && input[0] == v);
    }
    let _ = wire::kind(input);
}

/// Longest input the message harnesses explore: prefix (2), header (40),
/// length (4) and a ciphertext of up to 20 bytes (a tag plus 4 bytes).
const MSG_MAX: usize = 2 + HEADER_LEN + 4 + TAG_LEN + 4;

/// The ratchet-message decoder is the strict inverse of the encoder: any
/// byte string it accepts is exactly the encoding of what it returns, in
/// that version. So a message has one encoding, and no flipped bit, extra
/// byte or alternative length can pose as the same message. Never panics.
#[kani::proof]
#[kani::unwind(70)]
fn wire_message_decode_is_canonical() {
    let (buf, len) = any_bytes::<MSG_MAX>();
    let input = &buf[..len];
    if let Ok(m) = wire::decode_message(input) {
        // The accepting branch is reachable (checked in CI), so the
        // assertions below are not vacuous.
        kani::cover!(true, "decode_message accepts some input");
        kani::cover!(len == MSG_MAX, "decode_message accepts a full-length input");
        assert!(m.ciphertext.len() >= TAG_LEN);
        let again = wire::encode_message_version(&m, input[0]);
        assert!(again.is_ok_and(|e| e.as_slice() == input));
    }
}

/// Encoding then decoding a ratchet message gives it back, in both
/// versions, for a ciphertext of exactly one tag (every byte symbolic). The
/// header key is fixed here; header encoding is proven above for every key.
#[kani::proof]
#[kani::unwind(70)]
fn wire_message_roundtrip() {
    let ct: [u8; TAG_LEN] = kani::any();
    let salt: Option<[u8; 32]> = if kani::any() { Some(kani::any()) } else { None };
    let m = Message {
        header: Header { dh: dh::PublicKey::from_bytes([9; 32]), pn: kani::any(), n: kani::any() },
        salt,
        ciphertext: ct.to_vec(),
    };
    let version = if kani::any() { wire::VERSION_1 } else { wire::VERSION_2 };
    let enc: Vec<u8> = wire::encode_message_version(&m, version).expect("small message encodes");
    let salt_len = if salt.is_some() { 32 } else { 0 };
    assert!(enc.len() == 2 + HEADER_LEN + salt_len + 4 + TAG_LEN);
    assert!(wire::decode_message(&enc) == Ok(m));
}

/// The bare (unversioned) ratchet encoding: same two properties.
#[kani::proof]
#[kani::unwind(70)]
fn bare_message_decode_is_canonical() {
    let (buf, len) = any_bytes::<{ HEADER_LEN + TAG_LEN + 4 }>();
    let input = &buf[..len];
    if let Ok(m) = Message::from_bytes(input) {
        kani::cover!(true, "Message::from_bytes accepts some input");
        assert!(m.to_bytes().as_slice() == input);
    }
}
