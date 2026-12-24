//! Known-answer tests for every primitive wrapper (milestone M0).
//!
//! Sources: RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8439
//! (ChaCha20-Poly1305), RFC 5869 (HKDF), NIST ACVP (ML-KEM, FIPS 203) and
//! Google/C2SP Wycheproof edge cases. Vector files live in `tests/vectors/`.

use cryptarch::Error;
use cryptarch::primitives::aead::{Aead, ChaCha20Poly1305};
use cryptarch::primitives::kem::{mlkem768, mlkem1024};
use cryptarch::primitives::{dh, kdf, sign};
use serde_json::Value;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}
fn h32(s: &str) -> [u8; 32] {
    h(s).try_into().expect("32 bytes")
}
fn load(path: &str) -> Value {
    let full = format!("{}/tests/vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(full).expect("read vectors")).expect("json")
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}
fn tests_of(file: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    file["testGroups"]
        .as_array()
        .expect("groups")
        .iter()
        .flat_map(|g| g["tests"].as_array().expect("tests").iter().map(move |t| (g, t)))
}

// ---------- X25519 ----------

#[test]
fn x25519_rfc7748_section_5_2() {
    let k = dh::PrivateKey::from_bytes(h32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"));
    let u = dh::PublicKey::from_bytes(h32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
    let out = k.diffie_hellman(&u).expect("dh");
    assert_eq!(out.as_bytes(), &h32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
}

#[test]
fn x25519_rfc7748_section_6_1() {
    let a = dh::PrivateKey::from_bytes(h32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
    let b = dh::PrivateKey::from_bytes(h32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
    assert_eq!(a.public_key().to_bytes(), h32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    assert_eq!(b.public_key().to_bytes(), h32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    let k = h32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(a.diffie_hellman(&b.public_key()).expect("dh").as_bytes(), &k);
    assert_eq!(b.diffie_hellman(&a.public_key()).expect("dh").as_bytes(), &k);
}

#[test]
fn x25519_wycheproof() {
    let file = load("wycheproof/x25519_test.json");
    let mut n = 0;
    for (_, t) in tests_of(&file) {
        let sk = dh::PrivateKey::from_bytes(h32(s(t, "private")));
        let pk = dh::PublicKey::from_slice(&h(s(t, "public"))).expect("len");
        let expected = h32(s(t, "shared"));
        let got = sk.diffie_hellman(&pk);
        if expected == [0u8; 32] {
            // Low-order public key: our wrapper must refuse.
            assert_eq!(got.err(), Some(Error::NonContributoryDh), "tc {}", t["tcId"]);
        } else {
            assert_ne!(s(t, "result"), "invalid");
            assert_eq!(got.expect("dh").as_bytes(), &expected, "tc {}", t["tcId"]);
        }
        n += 1;
    }
    assert!(n > 500);
}

// ---------- Ed25519 ----------

#[test]
fn ed25519_rfc8032_test_1() {
    let sk = sign::SigningKey::from_bytes(&h32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    let vk = sk.verifying_key();
    assert_eq!(vk.to_bytes(), h32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
    let sig = sk.sign(b"");
    assert_eq!(
        sig.to_bytes().to_vec(),
        h(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    );
    vk.verify(b"", &sig).expect("verify");
    assert_eq!(vk.verify(b"x", &sig), Err(Error::InvalidSignature));
}

#[test]
fn ed25519_wycheproof() {
    let file = load("wycheproof/ed25519_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (g, t) in tests_of(&file) {
        let result = s(t, "result");
        let pk_bytes = h(s(&g["publicKey"], "pk"));
        let sig = h(s(t, "sig"));
        let outcome = (|| {
            let vk =
                sign::VerifyingKey::from_bytes(&pk_bytes.as_slice().try_into().map_err(|_| Error::InvalidLength)?)?;
            vk.verify(&h(s(t, "msg")), &sign::Signature::from_slice(&sig)?)
        })();
        match result {
            "valid" => {
                assert!(outcome.is_ok(), "tc {} should verify", t["tcId"]);
                valid += 1;
            }
            "invalid" => {
                assert!(outcome.is_err(), "tc {} should fail", t["tcId"]);
                invalid += 1;
            }
            _ => {} // "acceptable": implementation-defined, no assertion.
        }
    }
    assert!(valid > 100 && invalid > 50);
}

#[test]
fn ed25519_to_x25519_conversion_is_consistent() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let a = sign::SigningKey::generate(&mut rng);
    let b = sign::SigningKey::generate(&mut rng);
    let ab = a.to_x25519().diffie_hellman(&b.verifying_key().to_x25519()).expect("dh");
    let ba = b.to_x25519().diffie_hellman(&a.verifying_key().to_x25519()).expect("dh");
    assert_eq!(ab, ba);
    assert_eq!(a.to_x25519().public_key(), a.verifying_key().to_x25519());
}

// ---------- ChaCha20-Poly1305 ----------

#[test]
fn chacha20poly1305_rfc8439_section_2_8_2() {
    let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let nonce: [u8; 12] = h("070000004041424344454647").try_into().expect("nonce");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let mut expected = h(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
    );
    expected.extend(h("1ae10b594f09e26a7e902ecbd0600691"));
    let ct = ChaCha20Poly1305::seal(&key, &nonce, &aad, pt).expect("seal");
    assert_eq!(ct, expected);
    assert_eq!(ChaCha20Poly1305::open(&key, &nonce, &aad, &ct).expect("open"), pt);
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_eq!(ChaCha20Poly1305::open(&key, &nonce, &aad, &bad), Err(Error::Decrypt));
    assert_eq!(ChaCha20Poly1305::open(&key, &nonce, b"other", &ct), Err(Error::Decrypt));
}

fn aead_wycheproof<A: Aead>(path: &str) {
    let file = load(path);
    let mut n = 0;
    for (g, t) in tests_of(&file) {
        if g["ivSize"] != 96 || g["keySize"] != 256 || g["tagSize"] != 128 {
            continue;
        }
        let key: [u8; 32] = h(s(t, "key")).try_into().expect("key");
        let nonce: [u8; 12] = h(s(t, "iv")).try_into().expect("iv");
        let aad = h(s(t, "aad"));
        let mut ct = h(s(t, "ct"));
        ct.extend(h(s(t, "tag")));
        let opened = A::open(&key, &nonce, &aad, &ct);
        if s(t, "result") == "invalid" {
            assert_eq!(opened, Err(Error::Decrypt), "tc {}", t["tcId"]);
        } else {
            let msg = h(s(t, "msg"));
            assert_eq!(opened.expect("open"), msg, "tc {}", t["tcId"]);
            assert_eq!(A::seal(&key, &nonce, &aad, &msg).expect("seal"), ct, "tc {}", t["tcId"]);
        }
        n += 1;
    }
    assert!(n > 100);
}

#[test]
fn chacha20poly1305_wycheproof() {
    aead_wycheproof::<ChaCha20Poly1305>("wycheproof/chacha20_poly1305_test.json");
}

#[cfg(feature = "aes-gcm")]
#[test]
fn aes256gcm_roundtrip() {
    use cryptarch::primitives::aead::Aes256Gcm;
    let ct = Aes256Gcm::seal(&[7; 32], &[1; 12], b"ad", b"hello").expect("seal");
    assert_eq!(Aes256Gcm::open(&[7; 32], &[1; 12], b"ad", &ct).expect("open"), b"hello");
    assert_eq!(Aes256Gcm::open(&[7; 32], &[2; 12], b"ad", &ct), Err(Error::Decrypt));
}

// ---------- HKDF ----------

#[test]
fn hkdf_sha256_rfc5869_case_1_and_3() {
    let mut okm = [0u8; 42];
    kdf::hkdf(
        kdf::Hash::Sha256,
        Some(&h("000102030405060708090a0b0c")),
        &[0x0b; 22],
        &h("f0f1f2f3f4f5f6f7f8f9"),
        &mut okm,
    )
    .expect("hkdf");
    assert_eq!(okm.to_vec(), h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
    kdf::hkdf(kdf::Hash::Sha256, None, &[0x0b; 22], b"", &mut okm).expect("hkdf");
    assert_eq!(okm.to_vec(), h("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"));
}

fn hkdf_wycheproof(hash: kdf::Hash, path: &str) {
    let file = load(path);
    let mut n = 0;
    for (_, t) in tests_of(&file) {
        let size = t["size"].as_u64().expect("size") as usize;
        let mut okm = vec![0u8; size];
        let salt = h(s(t, "salt"));
        let r = kdf::hkdf(hash, Some(&salt), &h(s(t, "ikm")), &h(s(t, "info")), &mut okm);
        if s(t, "result") == "invalid" {
            assert_eq!(r, Err(Error::KdfOutputLength), "tc {}", t["tcId"]);
        } else {
            r.expect("hkdf");
            assert_eq!(okm, h(s(t, "okm")), "tc {}", t["tcId"]);
        }
        n += 1;
    }
    assert!(n > 50);
}

#[test]
fn hkdf_sha256_wycheproof() {
    hkdf_wycheproof(kdf::Hash::Sha256, "wycheproof/hkdf_sha256_test.json");
}

#[test]
fn hkdf_sha512_wycheproof() {
    hkdf_wycheproof(kdf::Hash::Sha512, "wycheproof/hkdf_sha512_test.json");
}

// ---------- ML-KEM ----------

macro_rules! mlkem_wycheproof {
    ($fn:ident, $m:ident, $path:literal) => {
        #[test]
        fn $fn() {
            let file = load($path);
            let mut n = 0;
            for (_, t) in tests_of(&file) {
                let outcome = (|| {
                    let dk = $m::DecapsulationKey::from_seed_slice(&h(s(t, "seed")))?;
                    assert_eq!(dk.encapsulation_key().to_bytes(), h(s(t, "ek")), "tc {}", t["tcId"]);
                    dk.decapsulate(&h(s(t, "c")))
                })();
                if s(t, "result") == "invalid" {
                    assert!(outcome.is_err(), "tc {}", t["tcId"]);
                } else {
                    assert_eq!(outcome.expect("decap").as_bytes().to_vec(), h(s(t, "K")), "tc {}", t["tcId"]);
                }
                n += 1;
            }
            assert!(n > 100);
        }
    };
}
mlkem_wycheproof!(mlkem1024_wycheproof_decaps, mlkem1024, "wycheproof/mlkem_1024_test.json");
mlkem_wycheproof!(mlkem768_wycheproof_decaps, mlkem768, "wycheproof/mlkem_768_test.json");

#[test]
fn mlkem1024_wycheproof_encaps() {
    // Encapsulation-key validation through our wrapper; deterministic
    // encapsulation (needs `m`) through the backend's hazmat API.
    use ml_kem::kem::TryKeyInit;
    let file = load("wycheproof/mlkem_1024_encaps_test.json");
    let mut n = 0;
    for (_, t) in tests_of(&file) {
        let ek_bytes = h(s(t, "ek"));
        let ours = mlkem1024::EncapsulationKey::from_bytes(&ek_bytes);
        if s(t, "result") == "invalid" {
            assert_eq!(ours.err(), Some(Error::InvalidKey), "tc {}", t["tcId"]);
        } else {
            assert_eq!(ours.expect("ek").to_bytes(), ek_bytes);
            let ek = ml_kem::ml_kem_1024::EncapsulationKey::new_from_slice(&ek_bytes).expect("ek");
            let m: [u8; 32] = h(s(t, "m")).try_into().expect("m");
            let (c, k) = ek.encapsulate_deterministic(&m.into());
            assert_eq!(c.to_vec(), h(s(t, "c")), "tc {}", t["tcId"]);
            assert_eq!(k.to_vec(), h(s(t, "K")), "tc {}", t["tcId"]);
        }
        n += 1;
    }
    assert!(n > 100);
}

#[test]
fn mlkem_nist_acvp_keygen() {
    let file = load("nist/mlkem_acvp.json");
    for t in file["keyGen"].as_array().expect("keyGen") {
        let mut seed = h(s(t, "d"));
        seed.extend(h(s(t, "z")));
        let ek = match s(t, "parameterSet") {
            "ML-KEM-768" => {
                mlkem768::DecapsulationKey::from_seed_slice(&seed).expect("seed").encapsulation_key().to_bytes()
            }
            "ML-KEM-1024" => {
                mlkem1024::DecapsulationKey::from_seed_slice(&seed).expect("seed").encapsulation_key().to_bytes()
            }
            p => panic!("{p}"),
        };
        assert_eq!(ek, h(s(t, "ek")).to_vec(), "keyGen tc {}", t["tcId"]);
    }
}

#[test]
fn mlkem_nist_acvp_encaps_decaps() {
    #[allow(deprecated)]
    use ml_kem::ExpandedKeyEncoding;
    use ml_kem::kem::{Decapsulate, TryKeyInit};
    let file = load("nist/mlkem_acvp.json");
    for t in file["encapsulation"].as_array().expect("enc") {
        let m: [u8; 32] = h(s(t, "m")).try_into().expect("m");
        let (c, k) = match s(t, "parameterSet") {
            "ML-KEM-768" => {
                let (c, k) = ml_kem::ml_kem_768::EncapsulationKey::new_from_slice(&h(s(t, "ek")))
                    .expect("ek")
                    .encapsulate_deterministic(&m.into());
                (c.to_vec(), k.to_vec())
            }
            _ => {
                let (c, k) = ml_kem::ml_kem_1024::EncapsulationKey::new_from_slice(&h(s(t, "ek")))
                    .expect("ek")
                    .encapsulate_deterministic(&m.into());
                (c.to_vec(), k.to_vec())
            }
        };
        assert_eq!(c, h(s(t, "c")), "encap tc {}", t["tcId"]);
        assert_eq!(k, h(s(t, "k")), "encap tc {}", t["tcId"]);
    }
    for t in file["decapsulation"].as_array().expect("dec") {
        let dk = h(s(t, "dk"));
        let c = h(s(t, "c"));
        #[allow(deprecated)]
        let k = match s(t, "parameterSet") {
            "ML-KEM-768" => {
                ml_kem::ml_kem_768::DecapsulationKey::from_expanded_bytes(dk.as_slice().try_into().expect("dk"))
                    .expect("dk")
                    .decapsulate_slice(&c)
                    .expect("ct")
                    .to_vec()
            }
            _ => ml_kem::ml_kem_1024::DecapsulationKey::from_expanded_bytes(dk.as_slice().try_into().expect("dk"))
                .expect("dk")
                .decapsulate_slice(&c)
                .expect("ct")
                .to_vec(),
        };
        assert_eq!(k, h(s(t, "k")), "decap tc {}", t["tcId"]);
    }
}

#[test]
fn mlkem_wrapper_roundtrip_and_lengths() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let dk = mlkem1024::DecapsulationKey::generate(&mut rng);
    let ek = dk.encapsulation_key();
    assert_eq!(ek.to_bytes().len(), mlkem1024::ENCAPSULATION_KEY_LEN);
    let (ct, k1) = ek.encapsulate(&mut rng);
    assert_eq!(ct.len(), mlkem1024::CIPHERTEXT_LEN);
    assert_eq!(dk.decapsulate(&ct).expect("decap"), k1);
    assert_eq!(dk.decapsulate(&ct[1..]).err(), Some(Error::InvalidCiphertext));
    let restored = mlkem1024::DecapsulationKey::from_seed(&dk.to_seed());
    assert_eq!(restored.encapsulation_key(), ek);
    assert_eq!(format!("{dk:?}"), "ML-KEM-1024::DecapsulationKey(<redacted>)");

    let dk = mlkem768::DecapsulationKey::generate(&mut rng);
    let (ct, k) = dk.encapsulation_key().encapsulate(&mut rng);
    assert_eq!(ct.len(), mlkem768::CIPHERTEXT_LEN);
    assert_eq!(dk.decapsulate(&ct).expect("decap"), k);
}
