//! The KDFs of the Sparse Post-Quantum Ratchet and the Triple Ratchet.
//!
//! All are HKDF-SHA-256 (as in our Double Ratchet). Signal's specs name
//! these functions but leave several details to the implementer; our
//! choices are listed in `docs/SPEC.md` §19.

use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::primitives::aead::{KEY_LEN, NONCE_LEN};
use crate::primitives::{SharedSecret, kdf};
use crate::ratchet::AeadKey;

const HASH: kdf::Hash = kdf::Hash::Sha256;

/// `SPQR_PROTOCOL_INFO` [DR §7.2].
pub(crate) const SPQR_INFO: &[u8] = b"cryptarch_SPQR_v1_ML-KEM-768_SHA-256";
/// `PROTOCOL_INFO` of the ML-KEM braid [Braid §2].
pub(crate) const BRAID_INFO: &[u8] = b"cryptarch_MLKEM768_SHA-256";
/// `TR_PROTOCOL_INFO` [DR §7.2].
pub(crate) const TR_INFO: &[u8] = b"cryptarch_TripleRatchet_v1";
/// Splits the PQXDH secret into `SK_ec` and `SK_scka` [DR §7.1].
pub(crate) const SPLIT_INFO: &[u8] = b"cryptarch_TripleRatchet_v1_SplitSecret";

fn info(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn secret_at(out: &[u8], i: usize) -> SharedSecret {
    let mut b = Zeroizing::new([0u8; 32]);
    b.copy_from_slice(&out[i * 32..(i + 1) * 32]);
    SharedSecret::from_bytes(*b)
}

/// `SK -> (SK_ec, SK_scka)`: HKDF, zero salt, 64 bytes.
pub(crate) fn split(sk: &SharedSecret) -> Result<(SharedSecret, SharedSecret)> {
    let mut out = Zeroizing::new([0u8; 64]);
    kdf::hkdf(HASH, None, sk.as_bytes(), SPLIT_INFO, out.as_mut())?;
    Ok((secret_at(&*out, 0), secret_at(&*out, 1)))
}

/// `KDF_SCKA_INIT(SK_scka) -> (RK, CK_A→B, CK_B→A)`.
pub(crate) fn scka_init(sk: &SharedSecret) -> Result<[SharedSecret; 3]> {
    let mut out = Zeroizing::new([0u8; 96]);
    kdf::hkdf(HASH, None, sk.as_bytes(), &info(&[SPQR_INFO, b":Chain Start"]), out.as_mut())?;
    Ok([secret_at(&*out, 0), secret_at(&*out, 1), secret_at(&*out, 2)])
}

/// `KDF_SCKA_RK(RK, key, epoch) -> (RK', CK_A→B, CK_B→A)`.
pub(crate) fn scka_rk(rk: &SharedSecret, key: &SharedSecret, epoch: u64) -> Result<[SharedSecret; 3]> {
    let mut out = Zeroizing::new([0u8; 96]);
    let info = info(&[SPQR_INFO, b":Chain Add Epoch", &epoch.to_be_bytes()]);
    kdf::hkdf(HASH, Some(rk.as_bytes()), key.as_bytes(), &info, out.as_mut())?;
    Ok([secret_at(&*out, 0), secret_at(&*out, 1), secret_at(&*out, 2)])
}

/// `KDF_SCKA_CK(CK, n) -> (CK', mk)`.
pub(crate) fn scka_ck(ck: &SharedSecret, n: u32) -> Result<(SharedSecret, SharedSecret)> {
    let mut out = Zeroizing::new([0u8; 64]);
    let info = info(&[SPQR_INFO, b":Chain Next", &n.to_be_bytes()]);
    kdf::hkdf(HASH, None, ck.as_bytes(), &info, out.as_mut())?;
    Ok((secret_at(&*out, 0), secret_at(&*out, 1)))
}

/// `KDF_OK(ss, epoch)`: the braid's epoch secret from an ML-KEM secret.
pub(crate) fn braid_key(ss: &SharedSecret, epoch: u64) -> Result<SharedSecret> {
    let mut out = Zeroizing::new([0u8; 32]);
    let info = info(&[BRAID_INFO, b":SCKA Key", &epoch.to_be_bytes()]);
    kdf::hkdf(HASH, None, ss.as_bytes(), &info, out.as_mut())?;
    Ok(secret_at(&*out, 0))
}

/// `KDF_HYBRID(ec_mk, pq_mk)`: HKDF, salt = `pq_mk`, IKM = `ec_mk`,
/// expanded straight to the AEAD key and nonce.
pub(crate) fn hybrid(ec_mk: &SharedSecret, pq_mk: &SharedSecret) -> Result<AeadKey> {
    let mut out = Zeroizing::new([0u8; KEY_LEN + NONCE_LEN]);
    kdf::hkdf(HASH, Some(pq_mk.as_bytes()), ec_mk.as_bytes(), TR_INFO, out.as_mut())?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&out[..KEY_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&out[KEY_LEN..]);
    Ok(AeadKey { key, nonce })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: u8) -> SharedSecret {
        SharedSecret::from_bytes([b; 32])
    }

    fn hex(parts: &[&[u8]]) -> alloc::string::String {
        parts.concat().iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    /// Checked against Python's `hmac` / `hashlib`
    /// (`tests/vectors/gen_pq_kdf.py`).
    #[test]
    fn kdfs_match_independent_computation() {
        let (a, b) = split(&s(1)).expect("split");
        assert_eq!(hex(&[a.as_bytes(), b.as_bytes()]), include_str!("kdf_vectors/split.txt").trim());
        let [x, y, z] = scka_init(&s(2)).expect("init");
        assert_eq!(hex(&[x.as_bytes(), y.as_bytes(), z.as_bytes()]), include_str!("kdf_vectors/scka_init.txt").trim());
        let [x, y, z] = scka_rk(&s(3), &s(4), 7).expect("rk");
        assert_eq!(hex(&[x.as_bytes(), y.as_bytes(), z.as_bytes()]), include_str!("kdf_vectors/scka_rk.txt").trim());
        let (ck, mk) = scka_ck(&s(5), 9).expect("ck");
        assert_eq!(hex(&[ck.as_bytes(), mk.as_bytes()]), include_str!("kdf_vectors/scka_ck.txt").trim());
        let k = braid_key(&s(6), 3).expect("ok");
        assert_eq!(hex(&[k.as_bytes()]), include_str!("kdf_vectors/braid_key.txt").trim());
        let h = hybrid(&s(7), &s(8)).expect("hybrid");
        assert_eq!(hex(&[h.key.as_ref(), &h.nonce]), include_str!("kdf_vectors/hybrid.txt").trim());
    }
}
