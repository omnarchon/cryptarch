//! Composite ML-DSA-65 + Ed25519 signatures, RFC 10073
//! (`id-MLDSA65-Ed25519-SHA512`, OID 1.3.6.1.5.5.7.6.48).
//!
//! A composite signature is valid only if **both** the ML-DSA-65 and the
//! Ed25519 signature verify, so a forger has to break both algorithms.
//!
//! ```text
//! M'  = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//! sig = ML-DSA-65.Sign(sk_ml, M', ctx = Label) || Ed25519.Sign(sk_ed, M')
//! ```
//!
//! cryptarch puts its own domain-separation strings in `ctx`, never in
//! `Label` (SPEC §26.1).

use alloc::vec::Vec;
use core::fmt;
use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};

use crate::error::{Error, Result};
use crate::primitives::{hash, mldsa, sign};

/// RFC 10073 prefix: ASCII `"CompositeAlgorithmSignatures2025"`.
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for `id-MLDSA65-Ed25519-SHA512`.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Encoded public key: `pk_ml || pk_ed`.
pub const PUBLIC_KEY_LEN: usize = mldsa::PUBLIC_KEY_LEN + 32;
/// Encoded private key: `seed_ml || seed_ed`.
pub const PRIVATE_KEY_LEN: usize = mldsa::SEED_LEN + 32;
/// Encoded signature: `sig_ml || sig_ed`.
pub const SIGNATURE_LEN: usize = mldsa::SIGNATURE_LEN + sign::SIGNATURE_LEN;

/// The RFC 10073 message representative `M'`.
///
/// # Errors
///
/// [`Error::InvalidLength`] if `ctx` is longer than 255 bytes.
pub fn message_representative(ctx: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength)?;
    let ph = hash::sha512(&[message]);
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + ph.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&ph);
    Ok(out)
}

/// Sign `message` under `ctx` with both private keys.
///
/// # Errors
///
/// [`Error::InvalidLength`] if `ctx` is longer than 255 bytes.
pub fn sign<R: CryptoRng + ?Sized>(
    ml: &mldsa::SigningKey,
    ed: &sign::SigningKey,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Signature> {
    let m = message_representative(ctx, message)?;
    let ml_sig = ml.sign(&m, LABEL, rng)?;
    let ed_sig = ed.sign(&m);
    Ok(Signature { ml: ml_sig, ed: ed_sig })
}

/// Verify a composite signature. Both halves are always checked before
/// the results are combined.
///
/// # Errors
///
/// [`Error::InvalidSignature`] unless both halves verify;
/// [`Error::InvalidLength`] if `ctx` is longer than 255 bytes.
pub fn verify(
    ml: &mldsa::VerifyingKey,
    ed: &sign::VerifyingKey,
    ctx: &[u8],
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    let m = message_representative(ctx, message)?;
    let ml_ok = Choice::from(u8::from(ml.verify(&m, LABEL, &signature.ml)));
    let ed_ok = Choice::from(u8::from(ed.verify(&m, &signature.ed).is_ok()));
    if bool::from(ml_ok & ed_ok) { Ok(()) } else { Err(Error::InvalidSignature) }
}

/// A composite signature: an ML-DSA-65 and an Ed25519 signature over the
/// same `M'`.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    ml: mldsa::Signature,
    ed: sign::Signature,
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompositeSignature(MLDSA65-Ed25519)")
    }
}

impl Signature {
    /// Parse `sig_ml (3309) || sig_ed (64)`. Validity is checked by [`verify`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is exactly [`SIGNATURE_LEN`] long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(Error::InvalidLength);
        }
        let (ml, ed) = bytes.split_at(mldsa::SIGNATURE_LEN);
        Ok(Self { ml: mldsa::Signature::from_slice(ml)?, ed: sign::Signature::from_slice(ed)? })
    }

    /// `sig_ml || sig_ed`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(self.ml.as_bytes());
        out.extend_from_slice(&self.ed.to_bytes());
        out
    }

    /// Append `sig_ml || sig_ed` to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.ml.as_bytes());
        out.extend_from_slice(&self.ed.to_bytes());
    }
}

/// Compare two encoded public keys in constant time.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
