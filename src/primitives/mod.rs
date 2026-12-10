//! Thin wrappers around vetted crates. **No cryptographic math lives here.**
//!
//! Each wrapper pins one algorithm and one way of calling it, so the rest of
//! the crate cannot pick a wrong mode, forget a check, or leak a secret through
//! `Debug`. Swapping a backend (for example `ml-kem` for `libcrux-ml-kem`)
//! should only touch these files.
//!
//! | Module   | Job                       | Backend crate        |
//! |----------|---------------------------|----------------------|
//! | [`kem`]  | ML-KEM-768 / ML-KEM-1024  | `ml-kem`             |
//! | [`dh`]   | X25519                    | `x25519-dalek`       |
//! | [`aead`] | ChaCha20-Poly1305 (+AES-GCM) | `chacha20poly1305`, `aes-gcm` |
//! | [`kdf`]  | HKDF-SHA-256 / SHA-512    | `hkdf` + `sha2`      |
//! | [`mac`]  | HMAC-SHA-256              | `hmac` + `sha2`      |
//! | [`hash`] | SHA-256 / SHA-512         | `sha2`               |
//! | [`sign`] | Ed25519 (strict verify)   | `ed25519-dalek`      |
//! | [`mldsa`] | ML-DSA-65                | `ml-dsa` (or `libcrux-ml-dsa`, feature) |
//! | [`composite`] | ML-DSA-65 + Ed25519, RFC 10073 | the two above |

pub mod aead;
pub mod composite;
pub mod dh;
pub mod hash;
pub mod kdf;
pub mod kem;
pub mod mac;
pub mod mldsa;
pub mod sign;

mod secret;
pub use secret::SharedSecret;
