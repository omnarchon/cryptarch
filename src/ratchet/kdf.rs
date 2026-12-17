//! The three KDFs of the Double Ratchet [DR §5.2], with our parameters.
//!
//! * `KDF_RK`: HKDF-SHA-256, salt = root key, input = DH output, 64 bytes
//!   out, split into the next root key and a new chain key.
//! * `KDF_CK`: HMAC-SHA-256 keyed by the chain key; input `0x01` gives the
//!   message key, input `0x02` gives the next chain key.
//! * Message key expansion: HKDF-SHA-256, zero salt, input = message key,
//!   44 bytes out, split into a 32-byte AEAD key and a 12-byte nonce.

use zeroize::Zeroizing;

use crate::error::Result;
use crate::primitives::aead::{KEY_LEN, NONCE_LEN};
use crate::primitives::{SharedSecret, kdf, mac};

/// Hash used everywhere in the Double Ratchet.
pub(crate) const HASH: kdf::Hash = kdf::Hash::Sha256;
/// HKDF info for `KDF_RK`.
pub(crate) const INFO_ROOT: &[u8] = b"pqratchet_DoubleRatchet_RootKey";
/// HKDF info for the message-key expansion.
pub(crate) const INFO_MESSAGE: &[u8] = b"pqratchet_DoubleRatchet_MessageKey";
/// HKDF info for salting a message key after a restore (SPEC §30).
pub(crate) const INFO_RESTORE_SALT: &[u8] = b"pqratchet_DoubleRatchet_RestoreSalt";

const MESSAGE_KEY_INPUT: [u8; 1] = [0x01];
const CHAIN_KEY_INPUT: [u8; 1] = [0x02];

/// `KDF_RK(rk, dh_out) -> (rk', ck)`.
pub(crate) fn kdf_rk(rk: &SharedSecret, dh_out: &SharedSecret) -> Result<(SharedSecret, SharedSecret)> {
    let mut out = Zeroizing::new([0u8; 64]);
    kdf::hkdf(HASH, Some(rk.as_bytes()), dh_out.as_bytes(), INFO_ROOT, out.as_mut())?;
    Ok((secret_from(&out[..32]), secret_from(&out[32..])))
}

/// `KDF_CK(ck) -> (ck', mk)`.
pub(crate) fn kdf_ck(ck: &SharedSecret) -> (SharedSecret, SharedSecret) {
    let mk = mac::hmac_sha256(ck.as_bytes(), &MESSAGE_KEY_INPUT);
    let next = mac::hmac_sha256(ck.as_bytes(), &CHAIN_KEY_INPUT);
    (SharedSecret::from_bytes(*next), SharedSecret::from_bytes(*mk))
}

/// `mk' = HKDF-SHA-256(salt = restore salt, input = mk)` (SPEC §30): the
/// message key a sender uses after its state was restored from storage.
/// A fresh random salt per restore means that a restored (possibly older)
/// state never encrypts under a message key it already used, while the
/// receiver, who knows `mk` and sees the salt, derives the same `mk'`.
pub(crate) fn salted(mk: &SharedSecret, salt: &[u8; 32]) -> Result<SharedSecret> {
    let mut out = Zeroizing::new([0u8; 32]);
    kdf::hkdf(HASH, Some(salt), mk.as_bytes(), INFO_RESTORE_SALT, out.as_mut())?;
    Ok(SharedSecret::from_bytes(*out))
}

/// AEAD key and nonce for one message, wiped on drop.
pub(crate) struct AeadKey {
    pub(crate) key: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) nonce: [u8; NONCE_LEN],
}

/// Expand a message key into an AEAD key and nonce.
///
/// Each message key is used for exactly one message, so the derived
/// (key, nonce) pair is never reused.
pub(crate) fn message_keys(mk: &SharedSecret) -> Result<AeadKey> {
    let mut out = Zeroizing::new([0u8; KEY_LEN + NONCE_LEN]);
    kdf::hkdf(HASH, None, mk.as_bytes(), INFO_MESSAGE, out.as_mut())?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&out[..KEY_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&out[KEY_LEN..]);
    Ok(AeadKey { key, nonce })
}

fn secret_from(bytes: &[u8]) -> SharedSecret {
    let mut b = Zeroizing::new([0u8; 32]);
    b.copy_from_slice(bytes);
    SharedSecret::from_bytes(*b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: u8) -> SharedSecret {
        SharedSecret::from_bytes([b; 32])
    }

    /// Checked against Python's `hmac` / `hashlib` (see docs/SPEC.md §9).
    #[test]
    fn kdfs_match_independent_computation() {
        let (rk, ck) = kdf_rk(&s(1), &s(2)).expect("kdf_rk");
        let (ck2, mk) = kdf_ck(&s(3));
        let k = message_keys(&s(4)).expect("mk");
        let hex = |b: &[u8]| b.iter().map(|x| alloc::format!("{x:02x}")).collect::<alloc::string::String>();
        assert_eq!(hex(rk.as_bytes()), include_str!("kdf_vectors/rk.txt").trim());
        assert_eq!(hex(ck.as_bytes()), include_str!("kdf_vectors/ck.txt").trim());
        assert_eq!(hex(ck2.as_bytes()), include_str!("kdf_vectors/ck2.txt").trim());
        assert_eq!(hex(mk.as_bytes()), include_str!("kdf_vectors/mk.txt").trim());
        assert_eq!(hex(k.key.as_ref()), include_str!("kdf_vectors/aead_key.txt").trim());
        assert_eq!(hex(&k.nonce), include_str!("kdf_vectors/nonce.txt").trim());
    }
}
