//! Differential tests: cryptarch's ML-KEM and X25519 wrappers against
//! independent implementations.
//!
//! * ML-KEM-768 / ML-KEM-1024: Cryspen `libcrux-ml-kem` (formally verified,
//!   unrelated code base to RustCrypto `ml-kem`). Key generation from seeds,
//!   encapsulation with the same randomness, decapsulation of valid and of
//!   corrupted ciphertexts (the implicit-rejection value must match too),
//!   and encapsulation-key validation (the FIPS 203 modulus check).
//! * X25519: `libcrux-curve25519` (HACL*) on random and hostile inputs, and
//!   OpenSSL results stored in `vectors/x25519_openssl.json`.
//!
//! `cd cross-checks && cargo test --release`

use chacha20::ChaCha20Rng;
use cryptarch::primitives::dh;
use cryptarch::primitives::kem::{mlkem768, mlkem1024};
use rand_core::{Rng, SeedableRng};

const ROUNDS: usize = 2000;

macro_rules! kem_diff {
    ($name:ident, $ours:ident, $theirs:ident, $pk:ty, $ct:ty) => {
        #[test]
        fn $name() {
            use libcrux_ml_kem::$theirs as lx;
            let mut rng = ChaCha20Rng::from_seed([0x4b; 32]);
            for round in 0..ROUNDS {
                // Key generation from the 64-byte seed d || z.
                let mut seed = [0u8; 64];
                rng.fill_bytes(&mut seed);
                let dk = $ours::DecapsulationKey::from_seed(&seed);
                let kp = lx::generate_key_pair(seed);
                let ek_bytes = dk.encapsulation_key().to_bytes();
                assert_eq!(ek_bytes.as_slice(), kp.pk().as_slice(), "ek differs, round {round}");

                // Encapsulation: our wrapper draws m from the RNG; give
                // libcrux the same 32 bytes.
                let ek = $ours::EncapsulationKey::from_bytes(&ek_bytes).expect("ek");
                let mut enc_seed = [0u8; 32];
                rng.fill_bytes(&mut enc_seed);
                let mut m = [0u8; 32];
                ChaCha20Rng::from_seed(enc_seed).fill_bytes(&mut m);
                let (ct, ss) = ek.encapsulate(&mut ChaCha20Rng::from_seed(enc_seed));
                let (lct, lss) = lx::encapsulate(kp.public_key(), m);
                assert_eq!(ct.as_slice(), lct.as_slice(), "ct differs, round {round}");
                assert_eq!(ss.as_bytes(), &lss, "ss differs, round {round}");

                // Decapsulation of the valid ciphertext.
                assert_eq!(dk.decapsulate(&ct).expect("decap").as_bytes(), &lss);

                // Corrupted ciphertexts: implicit rejection must give the
                // same pseudo-random key in both implementations.
                let mut bad = ct.clone();
                let i = (rng.next_u32() as usize) % bad.len();
                bad[i] ^= 1 << (rng.next_u32() % 8);
                if round % 8 == 0 {
                    rng.fill_bytes(&mut bad); // or completely random
                }
                let arr: [u8; <$ct>::len()] = bad.as_slice().try_into().expect("len");
                let lbad = lx::decapsulate(kp.private_key(), &<$ct>::from(arr));
                let ours = dk.decapsulate(&bad).expect("decap of corrupted ct");
                assert_eq!(ours.as_bytes(), &lbad, "implicit rejection differs, round {round}");
                assert_ne!(ours.as_bytes(), &lss);

                // Wrong-length ciphertexts are refused, not truncated/padded.
                assert!(dk.decapsulate(&ct[..ct.len() - 1]).is_err());
                let mut long = ct.clone();
                long.push(0);
                assert!(dk.decapsulate(&long).is_err());
            }
        }
    };
}

kem_diff!(
    mlkem768_matches_libcrux,
    mlkem768,
    mlkem768,
    lx::MlKem768PublicKey,
    libcrux_ml_kem::mlkem768::MlKem768Ciphertext
);
kem_diff!(
    mlkem1024_matches_libcrux,
    mlkem1024,
    mlkem1024,
    lx::MlKem1024PublicKey,
    libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext
);

/// FIPS 203 §7.2 input check: an encapsulation key whose coefficients are
/// not all below q must be refused. Compare acceptance with libcrux on
/// valid keys with one coefficient pushed to q..4095.
macro_rules! ek_check {
    ($name:ident, $ours:ident, $theirs:ident, $pk:ty, $len:expr) => {
        #[test]
        fn $name() {
            use libcrux_ml_kem::$theirs as lx;
            let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
            let (mut accepted, mut refused) = (0, 0);
            for _ in 0..ROUNDS {
                let mut seed = [0u8; 64];
                rng.fill_bytes(&mut seed);
                let mut ek = lx::generate_key_pair(seed).pk().to_vec();
                if rng.next_u32() % 2 == 0 {
                    // Overwrite one 12-bit coefficient (the t part, before rho).
                    let coeffs = ($len - 32) * 2 / 3;
                    let c = (rng.next_u32() as usize) % coeffs;
                    let v = 3329 + (rng.next_u32() % (4096 - 3329)) as u16;
                    let (byte, hi) = (c / 2 * 3, c % 2 == 1);
                    if hi {
                        ek[byte + 1] = (ek[byte + 1] & 0x0f) | ((v << 4) as u8);
                        ek[byte + 2] = (v >> 4) as u8;
                    } else {
                        ek[byte] = v as u8;
                        ek[byte + 1] = (ek[byte + 1] & 0xf0) | ((v >> 8) as u8);
                    }
                }
                let arr: [u8; $len] = ek.as_slice().try_into().expect("len");
                let theirs = lx::validate_public_key(&<$pk>::from(arr));
                let ours = $ours::EncapsulationKey::from_bytes(&ek).is_ok();
                assert_eq!(ours, theirs, "ek validation differs");
                if ours { accepted += 1 } else { refused += 1 }
            }
            assert!(accepted > 100 && refused > 100, "{accepted} / {refused}");
        }
    };
}

ek_check!(
    mlkem768_ek_validation_matches_libcrux,
    mlkem768,
    mlkem768,
    libcrux_ml_kem::mlkem768::MlKem768PublicKey,
    1184
);
ek_check!(
    mlkem1024_ek_validation_matches_libcrux,
    mlkem1024,
    mlkem1024,
    libcrux_ml_kem::mlkem1024::MlKem1024PublicKey,
    1568
);

fn x25519_ours(sk: [u8; 32], u: [u8; 32]) -> Option<[u8; 32]> {
    let k = dh::PrivateKey::from_bytes(sk);
    k.diffie_hellman(&dh::PublicKey::from_bytes(u)).ok().map(|s| *s.as_bytes())
}

fn x25519_libcrux(sk: [u8; 32], u: [u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    libcrux_curve25519::ecdh(&mut out, &u, &sk).ok().map(|_| out)
}

#[test]
fn x25519_matches_libcrux_on_random_and_hostile_inputs() {
    let mut rng = ChaCha20Rng::from_seed([0x25; 32]);
    let p_minus = |d: u8| {
        let mut b = [0xffu8; 32];
        b[31] = 0x7f;
        b[0] = 0xed - d;
        b
    };
    let mut specials: Vec<[u8; 32]> = vec![[0; 32], [0xff; 32], p_minus(0), p_minus(1)];
    let mut one = [0u8; 32];
    one[0] = 1;
    specials.push(one);
    for round in 0..(ROUNDS * 5) {
        let mut sk = [0u8; 32];
        rng.fill_bytes(&mut sk);
        let mut u = [0u8; 32];
        rng.fill_bytes(&mut u);
        if round < specials.len() * 10 {
            u = specials[round % specials.len()];
        }
        assert_eq!(x25519_ours(sk, u), x25519_libcrux(sk, u), "round {round}");
        // Public key derivation.
        let mut pk = [0u8; 32];
        libcrux_curve25519::secret_to_public(&mut pk, &sk);
        assert_eq!(dh::PrivateKey::from_bytes(sk).public_key().to_bytes(), pk);
    }
}

#[test]
fn x25519_matches_openssl_vectors() {
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string("vectors/x25519_openssl.json").expect("vectors")).expect("json");
    let h = |s: &serde_json::Value| -> [u8; 32] {
        hex::decode(s.as_str().expect("hex")).expect("hex").try_into().expect("32")
    };
    let mut n = 0;
    for c in v["cases"].as_array().expect("cases") {
        let sk = h(&c["sk"]);
        assert_eq!(dh::PrivateKey::from_bytes(sk).public_key().to_bytes(), h(&c["pk"]));
        let want = if c["shared"].is_null() { None } else { Some(h(&c["shared"])) };
        assert_eq!(x25519_ours(sk, h(&c["u"])), want, "case {n}");
        n += 1;
    }
    assert_eq!(n, 3000);
}

/// RFC 7748 §5.2 iterated test: 1 and 1,000 iterations (the 1,000,000
/// iteration value is checked by the ignored test below).
fn iterate(n: usize) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    for _ in 0..n {
        let out = x25519_ours(k, u).expect("dh");
        u = k;
        k = out;
    }
    k
}

#[test]
fn x25519_rfc7748_iterated_1_and_1000() {
    assert_eq!(hex::encode(iterate(1)), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    assert_eq!(hex::encode(iterate(1000)), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
}

#[test]
#[ignore = "about a minute in release; run with --ignored"]
fn x25519_rfc7748_iterated_1000000() {
    assert_eq!(hex::encode(iterate(1_000_000)), "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424");
}
