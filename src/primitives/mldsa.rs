//! ML-DSA-65 signatures (FIPS 204).
//!
//! Used only as one half of the hybrid identity signature
//! ([`super::composite`]). Private keys are kept as their 32-byte FIPS 204
//! seed `ξ` and expanded with `ML-DSA.KeyGen_internal(ξ)`; signing is hedged
//! (fresh randomness per signature, the FIPS 204 default).
//!
//! The backend is RustCrypto `ml-dsa` by default, matching the other
//! RustCrypto primitives in this crate. The `libcrux-ml-dsa` cargo feature
//! switches to Cryspen's `libcrux-ml-dsa`, whose field arithmetic, NTT and
//! serialisation are formally verified, at the cost of an Apache-2.0-only
//! licence and extra build-time dependencies (SPEC §26.1). Both give
//! byte-identical keys and verify each other's signatures; the tests
//! cross-check them when the feature is on. Swapping the backend only
//! touches the `backend` module below.

use alloc::boxed::Box;
use core::fmt;
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// Length of an encoded public key.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Length of a signature.
pub const SIGNATURE_LEN: usize = 3309;
/// Length of a private-key seed `ξ`.
pub const SEED_LEN: usize = 32;
/// Largest context string FIPS 204 allows.
pub const MAX_CONTEXT_LEN: usize = 255;

/// How often to retry a signature if the backend's bounded rejection-sampling
/// loop gives up (probability far below 2^-100 per attempt in practice).
const SIGN_ATTEMPTS: usize = 4;

/// An ML-DSA-65 private key. Wiped on drop; not `Clone`; redacted `Debug`.
pub struct SigningKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    // Boxed so the 4 KB expanded key keeps one heap address and is wiped there.
    expanded: Box<backend::Expanded>,
    public: VerifyingKey,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        backend::wipe(&mut self.expanded);
    }
}
impl ZeroizeOnDrop for SigningKey {}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ML-DSA-65 SigningKey(<redacted>)")
    }
}

impl SigningKey {
    /// Generate a new random key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        rng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    /// Rebuild from the 32-byte seed `ξ` (FIPS 204 `KeyGen_internal`).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let (expanded, public) = backend::expand(seed);
        Self { seed: Zeroizing::new(*seed), expanded, public: VerifyingKey(public) }
    }

    /// The 32-byte seed, for storage. Treat as highly sensitive.
    pub fn to_seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        self.seed.clone()
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// Hedged ML-DSA.Sign(sk, `message`, `ctx`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` is longer than 255 bytes. Never
    /// fails otherwise in practice (see `SIGN_ATTEMPTS`).
    pub fn sign<R: CryptoRng + ?Sized>(&self, message: &[u8], ctx: &[u8], rng: &mut R) -> Result<Signature> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(Error::InvalidLength);
        }
        for _ in 0..SIGN_ATTEMPTS {
            if let Some(sig) = backend::sign(&self.expanded, message, ctx, rng) {
                return Ok(Signature(sig));
            }
        }
        Err(Error::InvalidSignature)
    }
}

/// An ML-DSA-65 public key (1952 bytes). Every 1952-byte string is a valid
/// encoding (FIPS 204 `pkDecode` has no invalid inputs).
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ML-DSA-65 VerifyingKey(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("..)")
    }
}

impl VerifyingKey {
    /// Wrap an encoded public key.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Self {
        Self(Box::new(*bytes))
    }

    /// Like [`Self::from_bytes`] from a slice.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is exactly [`PUBLIC_KEY_LEN`] long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: &[u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_bytes(arr))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// ML-DSA.Verify(pk, `message`, `signature`, `ctx`). Returns a plain
    /// `bool` so [`super::composite`] can evaluate both halves before
    /// combining them.
    pub fn verify(&self, message: &[u8], ctx: &[u8], signature: &Signature) -> bool {
        if ctx.len() > MAX_CONTEXT_LEN {
            return false;
        }
        backend::verify(&self.0, message, ctx, &signature.0)
    }
}

/// An ML-DSA-65 signature (3309 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ML-DSA-65 Signature(..)")
    }
}

impl Signature {
    /// Wrap 3309 bytes. Validity is checked by [`VerifyingKey::verify`].
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        Self(Box::new(*bytes))
    }

    /// Like [`Self::from_bytes`] from a slice.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is exactly [`SIGNATURE_LEN`] long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: &[u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_bytes(arr))
    }

    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

/// RustCrypto `ml-dsa` (default).
#[cfg(not(feature = "libcrux-ml-dsa"))]
mod backend {
    use super::{PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN};
    use alloc::boxed::Box;
    use ml_dsa::{MlDsa65, SigningKey};
    use rand_core::CryptoRng;

    /// Wiped by its own `Drop` (the `zeroize` feature of `ml-dsa`).
    pub(super) type Expanded = ml_dsa::ExpandedSigningKey<MlDsa65>;

    pub(super) fn expand(seed: &[u8; SEED_LEN]) -> (Box<Expanded>, Box<[u8; PUBLIC_KEY_LEN]>) {
        let key = SigningKey::<MlDsa65>::from_seed(&(*seed).into());
        let public = Box::new(key.expanded_key().verifying_key().encode().into());
        // Cloned once into its final heap home; `key` (seed and its own
        // expanded copy) is wiped when it drops here.
        (Box::new(key.expanded_key().clone()), public)
    }

    pub(super) fn wipe(_: &mut Expanded) {
        // Nothing extra: `ExpandedSigningKey` zeroizes itself on drop.
    }

    /// Hedged: `sign_randomized` draws the 32-byte `rnd` from `rng`.
    pub(super) fn sign<R: CryptoRng + ?Sized>(
        key: &Expanded,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Option<Box<[u8; SIGNATURE_LEN]>> {
        let sig = key.sign_randomized(msg, ctx, rng).ok()?;
        Some(Box::new(sig.encode().into()))
    }

    pub(super) fn verify(pk: &[u8; PUBLIC_KEY_LEN], msg: &[u8], ctx: &[u8], sig: &[u8; SIGNATURE_LEN]) -> bool {
        let Some(sig) = ml_dsa::Signature::<MlDsa65>::decode(&(*sig).into()) else {
            return false;
        };
        ml_dsa::VerifyingKey::<MlDsa65>::decode(&(*pk).into()).verify_with_context(msg, ctx, &sig)
    }
}

// With the libcrux backend selected, RustCrypto `ml-dsa` is still a
// dependency (the tests cross-check the two) but unused by the library.
#[cfg(feature = "libcrux-ml-dsa")]
use ml_dsa as _;

/// Cryspen `libcrux-ml-dsa` (feature `libcrux-ml-dsa`).
#[cfg(feature = "libcrux-ml-dsa")]
mod backend {
    use super::{PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN};
    use alloc::boxed::Box;
    use libcrux_ml_dsa::ml_dsa_65 as inner;
    use rand_core::CryptoRng;
    use zeroize::{Zeroize, Zeroizing};

    pub(super) type Expanded = inner::MLDSA65SigningKey;

    pub(super) fn expand(seed: &[u8; SEED_LEN]) -> (Box<Expanded>, Box<[u8; PUBLIC_KEY_LEN]>) {
        let mut pair = inner::portable::generate_key_pair(*seed);
        let expanded = Box::new(inner::MLDSA65SigningKey::new(*pair.signing_key.as_ref()));
        pair.signing_key.as_mut_slice().zeroize();
        (expanded, Box::new(*pair.verification_key.as_ref()))
    }

    pub(super) fn wipe(key: &mut Expanded) {
        key.as_mut_slice().zeroize();
    }

    /// Hedged: a fresh 32-byte `rnd` from `rng` per call.
    pub(super) fn sign<R: CryptoRng + ?Sized>(
        key: &Expanded,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Option<Box<[u8; SIGNATURE_LEN]>> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(rnd.as_mut());
        let sig = inner::portable::sign(key, msg, ctx, *rnd).ok()?;
        Some(Box::new(*sig.as_ref()))
    }

    pub(super) fn verify(pk: &[u8; PUBLIC_KEY_LEN], msg: &[u8], ctx: &[u8], sig: &[u8; SIGNATURE_LEN]) -> bool {
        let pk = inner::MLDSA65VerificationKey::new(*pk);
        let sig = inner::MLDSA65Signature::new(*sig);
        inner::portable::verify(&pk, msg, ctx, &sig).is_ok()
    }
}
