//! Safety numbers: a 60-digit code two people compare (in person, or over
//! a call) to make sure no one is in the middle of their conversation.
//!
//! Modelled on the format Signal describes publicly (60 digits, 30 from
//! each person, the same on both phones), with our own domain separation,
//! so the digits are **not** comparable with Signal's.
//!
//! For each identity key `IK` (32-byte Ed25519 public key):
//!
//! ```text
//! h = SHA-512(0x00 0x01 || "cryptarch_SafetyNumber" || IK)
//! repeat 5199 times: h = SHA-512(h || IK)
//! digits = for each 5-byte chunk c of h[0..30]: (big-endian c) mod 100000, as 5 digits
//! ```
//!
//! A hybrid identity (SPEC §26.7) uses version `0x00 0x02` and its full
//! encoding `Enc(IK)` (ML-DSA-65 and Ed25519 keys, 1985 bytes) in place of
//! the 32-byte key, so its digits change if either half changes. A
//! classic key's digits are the same as in 0.1.
//!
//! The 5200 iterations make it costlier to search for a different key that
//! gives the same 30 digits. The two 30-digit halves are put in ascending
//! order, so both people see the same 60 digits.

use core::fmt;

use crate::keys::IdentityKey;
use crate::primitives::hash;

/// Format version, hashed in first: classic identity keys.
const VERSION: [u8; 2] = [0x00, 0x01];
/// Format version for hybrid identity keys.
const VERSION_HYBRID: [u8; 2] = [0x00, 0x02];
const LABEL: &[u8] = b"cryptarch_SafetyNumber";
/// Number of SHA-512 invocations per identity.
pub const ITERATIONS: usize = 5200;

/// A 60-digit safety number. `Display` shows 12 groups of 5 digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SafetyNumber([u8; 60]);

impl SafetyNumber {
    /// Compute the safety number for a conversation between `a` and `b`.
    /// The order of the arguments does not matter.
    pub fn new(a: &IdentityKey, b: &IdentityKey) -> Self {
        let (x, y) = (half(a), half(b));
        let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
        let mut out = [0u8; 60];
        out[..30].copy_from_slice(&lo);
        out[30..].copy_from_slice(&hi);
        Self(out)
    }

    /// The 60 ASCII digits with no spaces.
    pub fn as_str(&self) -> &str {
        // Only ASCII digits are ever written.
        core::str::from_utf8(&self.0).unwrap_or("")
    }

    /// The 30 digits that belong to `key` (each person can read out "theirs").
    pub fn digits_for(key: &IdentityKey) -> [u8; 30] {
        half(key)
    }
}

fn half(key: &IdentityKey) -> [u8; 30] {
    let (version, ik) =
        if key.is_hybrid() { (VERSION_HYBRID, key.to_bytes()) } else { (VERSION, key.ed25519_bytes().to_vec()) };
    let mut h = hash::sha512(&[&version, LABEL, &ik]);
    for _ in 1..ITERATIONS {
        h = hash::sha512(&[&h, &ik]);
    }
    let mut out = [0u8; 30];
    for (i, chunk) in h[..30].as_chunks::<5>().0.iter().enumerate() {
        let mut v = 0u64;
        for b in chunk {
            v = (v << 8) | u64::from(*b);
        }
        let mut n = v % 100_000;
        for j in (0..5).rev() {
            out[i * 5 + j] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    out
}

impl fmt::Display for SafetyNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, group) in self.as_str().as_bytes().chunks(5).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            f.write_str(core::str::from_utf8(group).unwrap_or(""))?;
        }
        Ok(())
    }
}

impl fmt::Debug for SafetyNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SafetyNumber({self})")
    }
}
