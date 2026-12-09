//! ML-KEM (FIPS 203), the post-quantum key exchange, from the `ml-kem` crate.
//!
//! A KEM ("key encapsulation mechanism") works like a locked mailbox: Bob
//! publishes an *encapsulation key*; anyone can use it to make a fresh random
//! secret plus a *ciphertext* that only Bob's *decapsulation key* can open.
//!
//! * [`mlkem1024`] is used by the PQXDH handshake (as Signal's spec recommends).
//! * [`mlkem768`] is used by the post-quantum ratchet (milestone M4).
//!
//! Private keys are stored as their 64-byte FIPS 203 seed `d || z`, which is
//! the compact, recommended format.

macro_rules! ml_kem_module {
    ($modname:ident, $inner:ident, $name:literal, $id:literal, $ek_len:literal, $ct_len:literal) => {
        #[doc = concat!("ML-KEM parameter set ", $name, ".")]
        pub mod $modname {
            use alloc::vec::Vec;
            use core::fmt;
            use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
            use ml_kem::$inner as inner;
            use rand_core::CryptoRng;
            use zeroize::{Zeroize, ZeroizeOnDrop};

            use crate::error::{Error, Result};
            use crate::primitives::SharedSecret;

            /// Human-readable algorithm name, used in KDF info strings.
            pub const NAME: &str = $name;
            /// One-byte type identifier used when encoding this key for signing
            /// (PQXDH `EncodeKEM`). Our own value; not Signal's wire format.
            pub const KEY_TYPE_ID: u8 = $id;
            /// Length of an encoded encapsulation (public) key in bytes.
            pub const ENCAPSULATION_KEY_LEN: usize = $ek_len;
            /// Length of a ciphertext in bytes.
            pub const CIPHERTEXT_LEN: usize = $ct_len;
            /// Length of a private-key seed in bytes.
            pub const SEED_LEN: usize = 64;

            /// Private key. Wiped on drop; `Debug` never shows it; not `Clone`.
            pub struct DecapsulationKey {
                inner: inner::DecapsulationKey,
                seed: [u8; SEED_LEN],
            }

            impl Drop for DecapsulationKey {
                fn drop(&mut self) {
                    self.seed.zeroize();
                    // `inner` zeroizes itself on drop (ml-kem `zeroize` feature).
                }
            }
            impl ZeroizeOnDrop for DecapsulationKey {}

            impl fmt::Debug for DecapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!($name, "::DecapsulationKey(<redacted>)"))
                }
            }

            impl DecapsulationKey {
                /// Generate a new random key pair.
                pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
                    let mut seed = [0u8; SEED_LEN];
                    rng.fill_bytes(&mut seed);
                    let key = Self::from_seed(&seed);
                    seed.zeroize();
                    key
                }

                /// Rebuild a key from its 64-byte seed `d || z` (FIPS 203 `KeyGen_internal`).
                pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
                    let arr = ml_kem::Seed::from(*seed);
                    Self { inner: inner::DecapsulationKey::from_seed(arr), seed: *seed }
                }

                /// Like [`Self::from_seed`] but checks the length of a slice first.
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] unless `seed` is exactly `SEED_LEN` bytes long.
                pub fn from_seed_slice(seed: &[u8]) -> Result<Self> {
                    let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| Error::InvalidLength)?;
                    Ok(Self::from_seed(seed))
                }

                /// An independent copy (crate-internal, like `SharedSecret::duplicate`).
                #[allow(dead_code)]
                ///
                /// Clones the expanded key instead of re-running key
                /// generation from the seed (about 60 µs for ML-KEM-768).
                /// Both copies wipe themselves on drop.
                pub(crate) fn duplicate(&self) -> Self {
                    Self { inner: self.inner.clone(), seed: self.seed }
                }

                /// The 64-byte seed, for storage. Treat as highly sensitive.
                pub fn to_seed(&self) -> zeroize::Zeroizing<[u8; SEED_LEN]> {
                    zeroize::Zeroizing::new(self.seed)
                }

                /// The matching public key.
                pub fn encapsulation_key(&self) -> EncapsulationKey {
                    EncapsulationKey(self.inner.encapsulation_key().clone())
                }

                /// Open a ciphertext and recover the shared secret.
                ///
                /// A wrong-length ciphertext is an error. A *corrupted* ciphertext of
                /// the right length does not fail: ML-KEM's "implicit rejection"
                /// returns an unrelated random-looking secret instead, so later
                /// authenticated decryption fails without revealing why.
                ///
                /// # Errors
                ///
                /// [`Error::InvalidCiphertext`] if `ciphertext` has the wrong length. A corrupted
                /// ciphertext of the right length is not an error (see above).
                pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
                    let mut k = self.inner.decapsulate_slice(ciphertext).map_err(|_| Error::InvalidCiphertext)?;
                    let out = SharedSecret::from_bytes(k.into());
                    k.zeroize();
                    Ok(out)
                }
            }

            /// Public key.
            #[derive(Clone, PartialEq, Eq)]
            pub struct EncapsulationKey(inner::EncapsulationKey);

            impl fmt::Debug for EncapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!($name, "::EncapsulationKey(..)"))
                }
            }

            impl EncapsulationKey {
                /// Parse and validate an encoded public key (FIPS 203 input checks).
                ///
                /// # Errors
                ///
                /// [`Error::InvalidKey`] if the encoding has the wrong length or fails the FIPS 203
                /// modulus check.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    inner::EncapsulationKey::new_from_slice(bytes).map(Self).map_err(|_| Error::InvalidKey)
                }

                /// Encode the public key.
                pub fn to_bytes(&self) -> Vec<u8> {
                    self.0.to_bytes().to_vec()
                }

                /// Make a fresh shared secret and the ciphertext that carries it.
                pub fn encapsulate<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> (Vec<u8>, SharedSecret) {
                    let (ct, mut k) = self.0.encapsulate_with_rng(rng);
                    let out = SharedSecret::from_bytes(k.into());
                    k.zeroize();
                    (ct.to_vec(), out)
                }
            }
        }
    };
}

ml_kem_module!(mlkem768, ml_kem_768, "ML-KEM-768", 0x20, 1184, 1088);
ml_kem_module!(mlkem1024, ml_kem_1024, "ML-KEM-1024", 0x21, 1568, 1568);
