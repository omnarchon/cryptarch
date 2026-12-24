//! Hybrid Ed25519 + ML-DSA-65 identities (roadmap Phase 1, SPEC §26).
//!
//! * Known answers: RFC 10073 composite vectors, NIST ACVP ML-DSA-65
//!   keyGen / sigVer, Wycheproof `mldsa_65_verify` and `mldsa_65_sign_seed`,
//!   and (with the `libcrux-ml-dsa` feature) a cross-check of libcrux
//!   against RustCrypto `ml-dsa`.
//! * Both signature halves are required everywhere; tampering with either
//!   is rejected; halves cannot be recombined across identities.
//! * v2 sessions (hybrid–hybrid, hybrid–classic both ways), the optional
//!   initiator signature, migration of a v1 identity by cross-signing,
//!   downgrade protection, wire format v2 and safety numbers.

use cryptarch::handshake::{self, PreKeyBundle, PreKeyOptions, PreKeySecrets, PreKeyUpload};
use cryptarch::keys::{IdentityCheck, IdentitySignature, IdentityUpgrade, Purpose, check_identity};
use cryptarch::primitives::{composite, mldsa, sign};
use cryptarch::session::SessionOptions;
use cryptarch::wire::{self, Kind};
use cryptarch::{Error, IdentityKey, IdentityKeyPair, Padding, SafetyNumber, Session, StorageKey};
use serde_json::Value;

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

#[allow(deprecated)]
fn classic() -> IdentityKeyPair {
    IdentityKeyPair::generate_classic(&mut rng())
}

fn hybrid() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut rng())
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}
fn load(path: &str) -> Value {
    let full = format!("{}/tests/vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(full).expect("read vectors")).expect("json")
}
fn st<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}
fn tests_of(file: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    file["testGroups"]
        .as_array()
        .expect("groups")
        .iter()
        .flat_map(|g| g["tests"].as_array().expect("tests").iter().map(move |t| (g, t)))
}

struct Bob {
    id: IdentityKeyPair,
    upload: PreKeyUpload,
    prekeys: PreKeySecrets,
}

fn bob_with(id: IdentityKeyPair) -> Bob {
    let (upload, prekeys) = PreKeySecrets::generate(&id, PreKeyOptions::default(), &mut rng());
    Bob { id, upload, prekeys }
}

// =====================================================================
// Known answers
// =====================================================================

/// RFC 10073 test vector for `id-MLDSA65-Ed25519-SHA512`: key derivation
/// from the 64-byte private key, verification of the published signatures
/// (with and without a context), and our own signatures verifying.
#[test]
fn rfc10073_composite_vector() {
    let v = load("rfc10073/mldsa65_ed25519.json");
    assert_eq!(st(&v, "tcId"), "id-MLDSA65-Ed25519-SHA512");
    let (m, ctx, pk, sk) = (h(st(&v, "m")), h(st(&v, "ctx")), h(st(&v, "pk")), h(st(&v, "sk")));
    assert_eq!(pk.len(), composite::PUBLIC_KEY_LEN);
    assert_eq!(sk.len(), composite::PRIVATE_KEY_LEN);

    // The private key is seed_ml || seed_ed, exactly our hybrid secret format.
    let id = IdentityKeyPair::from_secret_bytes(&sk).expect("secret");
    let mut enc = vec![cryptarch::keys::HYBRID_TYPE];
    enc.extend_from_slice(&pk);
    assert_eq!(id.public().to_bytes(), enc, "derived public key matches the RFC");
    let ik = IdentityKey::from_bytes(&enc).expect("parse");
    let (ml, ed) = (ik.mldsa().expect("hybrid"), ik.ed25519());

    for (sig, c) in [(h(st(&v, "s")), &[][..]), (h(st(&v, "sWithContext")), &ctx[..])] {
        let sig = composite::Signature::from_slice(&sig).expect("length");
        composite::verify(ml, ed, c, &m, &sig).expect("RFC signature verifies");
        // Wrong context, wrong message: rejected.
        assert_eq!(composite::verify(ml, ed, b"other", &m, &sig), Err(Error::InvalidSignature));
        assert_eq!(composite::verify(ml, ed, c, b"other", &sig), Err(Error::InvalidSignature));
    }
}

#[test]
fn acvp_mldsa65_keygen() {
    let file = load("nist/ML-DSA-65-keyGen.json");
    let mut n = 0;
    for (g, t) in tests_of(&file) {
        assert_eq!(st(g, "parameterSet"), "ML-DSA-65");
        let seed: [u8; 32] = h(st(t, "seed")).try_into().expect("32");
        let sk = mldsa::SigningKey::from_seed(&seed);
        assert_eq!(&sk.verifying_key().as_bytes()[..], &h(st(t, "pk"))[..], "tcId {}", t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn acvp_mldsa65_sigver_external_pure() {
    let file = load("nist/ML-DSA-65-sigVer.json");
    let (mut n, mut valid) = (0, 0);
    for (g, t) in tests_of(&file) {
        assert_eq!((st(g, "parameterSet"), st(g, "preHash")), ("ML-DSA-65", "pure"));
        let pk = mldsa::VerifyingKey::from_slice(&h(st(t, "pk"))).expect("pk");
        let ok = match mldsa::Signature::from_slice(&h(st(t, "signature"))) {
            Ok(sig) => pk.verify(&h(st(t, "message")), &h(st(t, "context")), &sig),
            Err(_) => false,
        };
        assert_eq!(ok, t["testPassed"].as_bool().expect("bool"), "tcId {}", t["tcId"]);
        n += 1;
        valid += usize::from(ok);
    }
    assert_eq!(n, 15);
    assert!(valid > 0 && valid < n, "both outcomes covered");
}

#[test]
fn wycheproof_mldsa65_verify() {
    let file = load("wycheproof/mldsa_65_verify_test.json");
    let mut n = 0;
    for (g, t) in tests_of(&file) {
        let ctx = t["ctx"].as_str().map(h).unwrap_or_default();
        let ok = match (
            mldsa::VerifyingKey::from_slice(&h(st(g, "publicKey"))),
            mldsa::Signature::from_slice(&h(st(t, "sig"))),
        ) {
            (Ok(pk), Ok(sig)) => pk.verify(&h(st(t, "msg")), &ctx, &sig),
            _ => false,
        };
        assert_eq!(ok, st(t, "result") == "valid", "tcId {} ({})", t["tcId"], st(t, "comment"));
        n += 1;
    }
    assert_eq!(n, 210);
}

/// Key generation from seed and verification of Wycheproof's signatures.
#[test]
fn wycheproof_mldsa65_sign_seed() {
    let file = load("wycheproof/mldsa_65_sign_seed_test.json");
    let (mut n, mut internal) = (0, 0);
    for (g, t) in tests_of(&file) {
        let seed = h(st(g, "privateSeed"));
        let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
            assert_eq!(st(t, "result"), "invalid", "a wrong-length seed is never valid");
            n += 1;
            continue;
        };
        let sk = mldsa::SigningKey::from_seed(&seed);
        assert_eq!(&sk.verifying_key().as_bytes()[..], &h(st(g, "publicKey"))[..]);
        // "Internal" cases give `mu` instead of a message (FIPS 204's
        // internal interface), which our wrapper does not expose.
        if t["flags"].as_array().expect("flags").iter().any(|f| f == "Internal") {
            assert!(t["msg"].is_null());
            internal += 1;
            continue;
        }
        let ctx = t["ctx"].as_str().map(h).unwrap_or_default();
        let msg = t["msg"].as_str().map(h).unwrap_or_default();
        let signed = sk.sign(&msg, &ctx, &mut rng());
        if st(t, "result") == "valid" {
            let sig = mldsa::Signature::from_slice(&h(st(t, "sig"))).expect("sig");
            assert!(sk.verifying_key().verify(&msg, &ctx, &sig), "tcId {}", t["tcId"]);
            // Our own (hedged) signature over the same input verifies too.
            assert!(sk.verifying_key().verify(&msg, &ctx, &signed.expect("sign")));
        } else {
            // The only invalid cases with a valid seed: a context over 255 bytes.
            assert!(ctx.len() > 255, "tcId {}", t["tcId"]);
            if ctx.len() > 255 {
                assert_eq!(signed.err(), Some(Error::InvalidLength));
            }
        }
        n += 1;
    }
    assert_eq!((n, internal), (88, 17));
}

/// With the `libcrux-ml-dsa` feature, libcrux (then the backend) and
/// RustCrypto `ml-dsa` agree on keys, and each verifies the other's
/// signatures. Run with `--all-features`.
#[cfg(feature = "libcrux-ml-dsa")]
#[test]
fn libcrux_and_rustcrypto_agree() {
    use ml_dsa::signature::Keypair;
    use rand_core::Rng;
    let mut r = rng();
    for i in 0..20 {
        let mut seed = [0u8; 32];
        r.fill_bytes(&mut seed);
        let ours = mldsa::SigningKey::from_seed(&seed);
        let theirs = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
        let their_vk = theirs.verifying_key();
        assert_eq!(&ours.verifying_key().as_bytes()[..], &their_vk.encode()[..]);

        let msg = vec![i as u8; i * 37];
        let ctx: &[u8] = if i % 2 == 0 { b"" } else { b"COMPSIG-MLDSA65-Ed25519-SHA512" };
        let our_sig = ours.sign(&msg, ctx, &mut r).expect("sign");
        let parsed = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(&our_sig.as_bytes()[..]).expect("decode");
        assert!(their_vk.verify_with_context(&msg, ctx, &parsed), "RustCrypto verifies libcrux");

        let their_sig = theirs.expanded_key().sign_deterministic(&msg, ctx).expect("sign");
        let their_sig = mldsa::Signature::from_slice(&their_sig.encode()).expect("length");
        assert!(ours.verifying_key().verify(&msg, ctx, &their_sig), "libcrux verifies RustCrypto");
        assert!(!ours.verifying_key().verify(&msg, b"x", &their_sig));
    }
}

// =====================================================================
// Both halves required
// =====================================================================

fn flip(bytes: &[u8], pos: usize) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[pos] ^= 0x01;
    b
}

/// Positions in a composite signature: inside the ML-DSA half and inside
/// the Ed25519 half.
const ML_POSITIONS: [usize; 3] = [0, 1000, mldsa::SIGNATURE_LEN - 1];
const ED_POSITIONS: [usize; 3] = [mldsa::SIGNATURE_LEN, mldsa::SIGNATURE_LEN + 40, composite::SIGNATURE_LEN - 1];

#[test]
fn tampering_with_either_half_is_rejected() {
    let id = hybrid();
    let (up, _) =
        PreKeySecrets::generate(&id, PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 }, &mut rng());
    let spk = up.signed_prekey.public.encode();
    let good = up.signed_prekey.signature.to_bytes();
    id.public().verify(Purpose::SignedPreKey, &spk, &up.signed_prekey.signature).expect("genuine verifies");
    for pos in ML_POSITIONS.into_iter().chain(ED_POSITIONS) {
        let bad = id.public().signature_from_slice(&flip(&good, pos)).expect("length");
        assert_eq!(
            id.public().verify(Purpose::SignedPreKey, &spk, &bad),
            Err(Error::InvalidSignature),
            "flipped byte {pos}"
        );
    }
    // Wrong purpose (context), wrong type of signature, wrong length.
    assert_eq!(id.public().verify(Purpose::KemPreKey, &spk, &up.signed_prekey.signature), Err(Error::InvalidSignature));
    let ed_only = IdentitySignature::Classic(sign::Signature::from_slice(&good[mldsa::SIGNATURE_LEN..]).expect("64"));
    assert_eq!(id.public().verify(Purpose::SignedPreKey, &spk, &ed_only), Err(Error::InvalidSignature));
    assert_eq!(id.public().signature_from_slice(&good[1..]).err(), Some(Error::InvalidLength));
}

/// A classic signature never verifies for a hybrid key and the reverse;
/// classic keys cannot sign the v2-only purposes.
#[test]
fn signature_types_do_not_cross() {
    let c = bob_with(classic());
    let hy = bob_with(hybrid());
    let cb = c.upload.signed_prekey.clone();
    let hb = hy.upload.signed_prekey.clone();
    assert!(matches!(cb.signature, IdentitySignature::Classic(_)));
    assert!(matches!(hb.signature, IdentitySignature::Hybrid(_)));
    assert_eq!(
        hy.id.public().verify(Purpose::SignedPreKey, &cb.public.encode(), &cb.signature),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        c.id.public().verify(Purpose::SignedPreKey, &hb.public.encode(), &hb.signature),
        Err(Error::InvalidSignature)
    );
    // A classic identity cannot upgrade-sign or initiator-sign.
    assert_eq!(c.id.public().verify(Purpose::Initiator, b"x", &cb.signature), Err(Error::InvalidSignature));
    assert!(hy.id.upgrade(&mut rng()).is_err(), "a hybrid identity cannot be upgraded again");
}

/// The attack SPEC §26.1 describes: keep Bob's Ed25519 half-signatures,
/// replace the ML-DSA key and half-signatures with the attacker's own.
/// Because `Enc(IK)` is inside the signed message, the recombined identity
/// does not verify.
#[test]
fn component_signatures_cannot_be_recombined_across_identities() {
    let bob = bob_with(hybrid());
    let mallory = hybrid();
    let genuine = bob.upload.clone().next_bundle();

    // Identity (pk_ml_mallory, pk_ed_bob).
    let mut enc = vec![cryptarch::keys::HYBRID_TYPE];
    enc.extend_from_slice(mallory.public().mldsa().expect("hybrid").as_bytes());
    enc.extend_from_slice(&bob.id.public().ed25519_bytes());
    let frankenstein = IdentityKey::from_bytes(&enc).expect("parse");

    // Mallory's ML-DSA half over the same prekey (she signs as herself; the
    // best she can do), combined with Bob's genuine Ed25519 half.
    let (mal_up, _) = PreKeySecrets::generate(&mallory, PreKeyOptions::default(), &mut rng());
    let splice = |mal: &IdentitySignature, bob_sig: &IdentitySignature| {
        let mut b = mal.to_bytes()[..mldsa::SIGNATURE_LEN].to_vec();
        b.extend_from_slice(&bob_sig.to_bytes()[mldsa::SIGNATURE_LEN..]);
        frankenstein.signature_from_slice(&b).expect("length")
    };
    let mut forged = genuine.clone();
    forged.identity = frankenstein.clone();
    forged.signed_prekey.signature = splice(&mal_up.signed_prekey.signature, &genuine.signed_prekey.signature);
    forged.kem_prekey.signature = splice(&mal_up.last_resort_kem_prekey.signature, &genuine.kem_prekey.signature);
    assert_eq!(forged.verify(), Err(Error::InvalidSignature));
    assert_eq!(Session::initiate(&hybrid(), &forged, b"x", &mut rng()).err(), Some(Error::InvalidSignature));
}

#[test]
fn bundle_with_either_half_tampered_is_refused_by_initiate() {
    let mut bob = bob_with(hybrid());
    let alice = hybrid();
    let bytes = wire::encode_bundle(&bob.upload.next_bundle());
    let spk_sig = 3 + cryptarch::keys::HYBRID_ENCODED_LEN + 4 + 32;
    let kem_sig = spk_sig + composite::SIGNATURE_LEN + 4 + 1568;
    for base in [spk_sig, kem_sig] {
        for off in ML_POSITIONS.into_iter().chain(ED_POSITIONS) {
            let b = wire::decode_bundle(&flip(&bytes, base + off)).expect("parses");
            assert_eq!(Session::initiate(&alice, &b, b"x", &mut rng()).err(), Some(Error::InvalidSignature));
        }
    }
    // Swapping either half of Bob's identity key breaks every signature.
    for pos in [3 + 1, 3 + 1 + 1000, 3 + 1 + mldsa::PUBLIC_KEY_LEN + 3] {
        if let Ok(b) = wire::decode_bundle(&flip(&bytes, pos)) {
            assert!(Session::initiate(&alice, &b, b"x", &mut rng()).is_err(), "identity byte {pos}");
        }
    }
}

// =====================================================================
// Sessions
// =====================================================================

fn talk(
    alice_id: &IdentityKeyPair,
    bob: &mut Bob,
    opts_a: &SessionOptions,
    opts_b: &SessionOptions,
) -> (Session, Session) {
    let bundle_bytes = wire::encode_bundle(&bob.upload.next_bundle());
    let bundle = wire::decode_bundle(&bundle_bytes).expect("bundle");
    let (mut a, first) =
        Session::initiate_with_options(alice_id, &bundle, b"hello", opts_a, &mut rng()).expect("initiate");
    let (mut b, text) =
        Session::accept_with_options(&bob.id, &mut bob.prekeys, &first, opts_b, &mut rng()).expect("accept");
    assert_eq!(text, b"hello");
    let reply = b.encrypt(b"hi").expect("enc");
    assert_eq!(a.decrypt(&reply, &mut rng()).expect("dec"), b"hi");
    for i in 0..5u8 {
        let m = a.encrypt(&[i]).expect("enc");
        assert_eq!(b.decrypt(&m, &mut rng()).expect("dec"), [i]);
        let m = b.encrypt(&[i, i]).expect("enc");
        assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), [i, i]);
    }
    assert_eq!(a.safety_number(), b.safety_number());
    assert_eq!(a.handshake_id(), b.handshake_id());
    (a, b)
}

#[test]
fn sessions_between_every_mix_of_identities() {
    let none = SessionOptions::default();
    for (alice_hybrid, bob_hybrid) in [(true, true), (true, false), (false, true), (false, false)] {
        let alice = if alice_hybrid { hybrid() } else { classic() };
        let mut bob = bob_with(if bob_hybrid { hybrid() } else { classic() });
        let (a, b) = talk(&alice, &mut bob, &none, &none);
        let want = if alice_hybrid || bob_hybrid { 2 } else { 1 };
        assert_eq!((a.version(), b.version()), (want, want));
        assert_eq!(b.remote_identity(), alice.public());
        assert_eq!(a.remote_identity(), bob.id.public());
        // Every message of the session carries its version byte.
        let mut a = a;
        assert_eq!(wire::version(&a.encrypt(b"v").expect("enc")), Ok(want));
    }
}

#[cfg(feature = "experimental-spqr")]
#[test]
fn triple_ratchet_sessions_with_hybrid_identities() {
    let opts = SessionOptions { triple_ratchet: true, sign_initiator: true, ..SessionOptions::default() };
    let mut bob = bob_with(hybrid());
    let (a, b) = talk(&hybrid(), &mut bob, &opts, &SessionOptions::default());
    assert!(a.has_pq_ratchet() && b.has_pq_ratchet());
    assert!(a.initiator_signed() && b.initiator_signed());
    assert_eq!(a.version(), 2);
}

#[test]
fn v2_sessions_survive_save_and_restore() {
    let key = StorageKey::generate(&mut rng());
    let alice = hybrid();
    let mut bob = bob_with(classic());
    let bundle = bob.upload.next_bundle();
    let opts = SessionOptions { sign_initiator: true, ..SessionOptions::default() };
    let (a, first) = Session::initiate_with_options(&alice, &bundle, b"one", &opts, &mut rng()).expect("init");
    // Alice saves while still waiting for a reply (the pending initial
    // message, with its signature, is in the blob).
    let mut a = Session::import_encrypted(&key, &a.export_encrypted(&key, &mut rng()).expect("export"), &mut rng())
        .expect("import");
    assert!(a.awaiting_reply() && a.initiator_signed() && a.version() == 2);
    let second = a.encrypt(b"two").expect("enc");
    assert_eq!(&second[..2], &first[..2], "same version and kind");
    // Restored, so the message carries a restore salt (SPEC §30): flag bit 4.
    assert_eq!(second[2], first[2] | 0x10, "same flags, plus the restore-salt bit");
    let (b, t) = Session::accept(&bob.id, &mut bob.prekeys, &second, &mut rng()).expect("accept");
    assert_eq!(t, b"two");
    let mut b = Session::import_encrypted(&key, &b.export_encrypted(&key, &mut rng()).expect("export"), &mut rng())
        .expect("import");
    assert_eq!(b.decrypt(&first, &mut rng()).expect("re-sent prekey message"), b"one");
    assert!(b.initiator_signed());
    let m = b.encrypt(b"three").expect("enc");
    assert_eq!(a.decrypt(&m, &mut rng()).expect("dec"), b"three");
    assert_eq!(a.remote_identity(), bob.id.public());
    assert_eq!(b.remote_identity(), alice.public());

    // Identities round-trip through encrypted storage (64-byte secret).
    let restored = IdentityKeyPair::import_encrypted(&key, &alice.export_encrypted(&key, &mut rng()).expect("export"))
        .expect("import");
    assert_eq!(restored.public(), alice.public());
    assert_eq!(alice.to_secret_bytes().len(), 64);
    assert_eq!(IdentityKeyPair::from_secret_bytes(&[0; 40]).err(), Some(Error::InvalidLength));
}

#[test]
fn messages_cannot_move_between_wire_versions() {
    let mut bob = bob_with(hybrid());
    let (mut a, mut b) = talk(&hybrid(), &mut bob, &SessionOptions::default(), &SessionOptions::default());
    let mut m = a.encrypt(b"x").expect("enc");
    m[0] = wire::VERSION_1;
    assert_eq!(b.decrypt(&m, &mut rng()), Err(Error::WrongSession));
    m[0] = wire::VERSION_2;
    assert_eq!(b.decrypt(&m, &mut rng()).expect("genuine"), b"x");
}

// =====================================================================
// Initiator signature
// =====================================================================

#[test]
fn initiator_signature_is_verified_and_optional() {
    let alice = hybrid();
    let mut bob = bob_with(hybrid());
    let signed = SessionOptions { sign_initiator: true, ..SessionOptions::default() };
    let require = SessionOptions { require_initiator_signature: true, ..SessionOptions::default() };

    let (a, b) = talk(&alice, &mut bob, &signed, &require);
    assert!(a.initiator_signed() && b.initiator_signed());
    let (a, b) = talk(&alice, &mut bob, &SessionOptions::default(), &SessionOptions::default());
    assert!(!a.initiator_signed() && !b.initiator_signed());

    // Without a signature, a responder that requires one refuses, and no
    // one-time prekey is used up.
    let bundle = bob.upload.next_bundle();
    let (_, first) = Session::initiate(&alice, &bundle, b"x", &mut rng()).expect("init");
    let before = bob.prekeys.one_time_prekey_count();
    assert_eq!(
        Session::accept_with_options(&bob.id, &mut bob.prekeys, &first, &require, &mut rng()).err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(bob.prekeys.one_time_prekey_count(), before);

    // A classic identity cannot sign.
    assert_eq!(
        Session::initiate_with_options(&classic(), &bob.upload.next_bundle(), b"x", &signed, &mut rng()).err(),
        Some(Error::InvalidKey)
    );
    let _ = (a, b);
}

#[test]
fn tampered_or_stripped_initiator_signature_is_refused() {
    let alice = hybrid();
    let mut bob = bob_with(hybrid());
    let signed = SessionOptions { sign_initiator: true, ..SessionOptions::default() };
    let bundle = bob.upload.next_bundle();
    let (_, first) = Session::initiate_with_options(&alice, &bundle, b"x", &signed, &mut rng()).expect("init");
    let p = wire::decode_prekey_message(&first).expect("decode");
    assert_eq!(first[2] & 0x04, 0x04, "flag bit 2 set");
    let sig_at = 3 + cryptarch::keys::HYBRID_ENCODED_LEN + 32 + 4 + 4 + 4 + 1568;
    let before = (bob.prekeys.one_time_prekey_count(), bob.prekeys.kem_one_time_prekey_count());
    for off in ML_POSITIONS.into_iter().chain(ED_POSITIONS) {
        let bad = flip(&first, sig_at + off);
        assert_eq!(
            Session::accept(&bob.id, &mut bob.prekeys, &bad, &mut rng()).err(),
            Some(Error::InvalidSignature),
            "offset {off}"
        );
    }
    // Strip the signature and clear the flag: it parses, but the flag is
    // in the transcript hash, so the first message no longer decrypts.
    let mut stripped = p.clone();
    stripped.initial.initiator_signature = None;
    let stripped = wire::encode_prekey_message_version(&stripped, 2).expect("encode");
    assert_eq!(stripped.len(), first.len() - cryptarch::handshake::SEALED_INITIATOR_SIGNATURE_LEN);
    assert_eq!(Session::accept(&bob.id, &mut bob.prekeys, &stripped, &mut rng()).err(), Some(Error::Decrypt));
    // A signature by someone else (Mallory signs her own transcript and
    // pastes it in) does not verify for Alice.
    let mut b2 = bob_with(hybrid());
    let (_, other) =
        Session::initiate_with_options(&hybrid(), &b2.upload.next_bundle(), b"x", &signed, &mut rng()).expect("init");
    let other = wire::decode_prekey_message(&other).expect("decode");
    let mut pasted = p.clone();
    pasted.initial.initiator_signature = other.initial.initiator_signature;
    let pasted = wire::encode_prekey_message_version(&pasted, 2).expect("encode");
    assert_eq!(Session::accept(&bob.id, &mut bob.prekeys, &pasted, &mut rng()).err(), Some(Error::InvalidSignature));
    assert_eq!((bob.prekeys.one_time_prekey_count(), bob.prekeys.kem_one_time_prekey_count()), before);
    // The genuine message still works.
    Session::accept(&bob.id, &mut bob.prekeys, &first, &mut rng()).expect("genuine");
    let _ = &mut b2;
}

// =====================================================================
// Migration from v1
// =====================================================================

#[test]
fn rotated_resign_ends_the_old_classic_bundle() {
    // No X25519 one-time prekeys: they carry over unsigned and would be
    // handed out by both the old and the new bundle, which a real server
    // prevents by deleting a prekey once it is used.
    let id = classic();
    let (upload, prekeys) =
        PreKeySecrets::generate(&id, PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 10 }, &mut rng());
    let mut bob = Bob { id, upload, prekeys };
    let (new_id, _upgrade) = bob.id.upgrade(&mut rng()).expect("upgrade");
    let old_signed = bob.upload.signed_prekey.id;
    let old_kem_count = bob.prekeys.kem_one_time_prekey_count();

    // Plain `resign` signs the same keys again: the classic bundle it
    // replaces is still good for those keys (the SPEC §26.6 caveat).
    let same = bob.prekeys.resign(&new_id, &mut rng()).expect("resign");
    assert_eq!(same.signed_prekey.id, old_signed);

    // `resign_rotated` signs new keys only.
    let (mut fresh, retired) = bob.prekeys.resign_rotated(&new_id, &mut rng()).expect("rotated");
    assert_ne!(fresh.signed_prekey.id, old_signed);
    assert_ne!(fresh.signed_prekey.public, bob.upload.signed_prekey.public);
    assert_ne!(fresh.last_resort_kem_prekey.id, bob.upload.last_resort_kem_prekey.id);
    assert_eq!(fresh.kem_one_time_prekeys.len(), old_kem_count);
    assert!(fresh.kem_one_time_prekeys.iter().all(|k| !retired.ids().contains(&k.id)));
    let bundle = fresh.next_bundle();
    bundle.verify().expect("the new bundle verifies");
    assert_eq!(wire::version(&wire::encode_bundle(&bundle)), Ok(2));

    // Grace period: a contact holding the old classic bundle still gets in
    // through the classic view of the key.
    let dave = classic();
    let (_, in_flight) = Session::initiate(&dave, &bob.upload.next_bundle(), b"old bundle", &mut rng()).expect("init");
    let (_, t) = Session::accept(&new_id.to_classic(), &mut bob.prekeys, &in_flight, &mut rng()).expect("grace");
    assert_eq!(t, b"old bundle");

    // The new bundle works for a hybrid contact.
    let erin = hybrid();
    let (_, first) = Session::initiate(&erin, &bundle, b"new bundle", &mut rng()).expect("init");
    let (_, t) = Session::accept(&new_id, &mut bob.prekeys, &first, &mut rng()).expect("accept");
    assert_eq!(t, b"new bundle");

    // The grace period ends: the old bundle is dead, and removing is idempotent.
    assert!(bob.prekeys.remove_retired(&retired) >= 2, "at least the signed and last-resort prekeys");
    assert_eq!(bob.prekeys.remove_retired(&retired), 0);
    let frank = classic();
    let (_, late) = Session::initiate(&frank, &bob.upload.next_bundle(), b"too late", &mut rng()).expect("init");
    assert_eq!(
        Session::accept(&new_id.to_classic(), &mut bob.prekeys, &late, &mut rng()).err(),
        Some(Error::UnknownPreKey)
    );
    // The new keys are untouched by the removal.
    let gina = hybrid();
    let (_, again) = Session::initiate(&gina, &fresh.next_bundle(), b"still fine", &mut rng()).expect("init");
    Session::accept(&new_id, &mut bob.prekeys, &again, &mut rng()).expect("new keys survive");
}

#[test]
fn v1_identity_migrates_by_cross_signing() {
    let key = StorageKey::generate(&mut rng());
    let old = classic();
    let mut bob = bob_with(old);
    let alice = hybrid();

    // A v1 session exists before the upgrade.
    let (mut a_old, mut b_old) = talk(&alice, &mut bob, &SessionOptions::default(), &SessionOptions::default());
    assert_eq!(a_old.version(), 2, "Alice is hybrid, so even this session is v2");
    let carol = classic();
    let (mut c_old, mut b_carol) = talk(&carol, &mut bob, &SessionOptions::default(), &SessionOptions::default());
    assert_eq!(c_old.version(), 1);
    // Dave fetched the old (v1) bundle and his first message is in flight.
    let dave = classic();
    let (_, in_flight) = Session::initiate(&dave, &bob.upload.next_bundle(), b"in flight", &mut rng()).expect("init");
    // Erin is hybrid and also used the old bundle: her message is v2, with
    // Bob's classic key in the transcript.
    let erin = hybrid();
    let (_, erin_flight) = Session::initiate(&erin, &bob.upload.next_bundle(), b"erin", &mut rng()).expect("init");

    // Bob upgrades. Same Ed25519 key, new ML-DSA key, cross-signature.
    let old_public = bob.id.public().clone();
    let (new_id, upgrade) = bob.id.upgrade(&mut rng()).expect("upgrade");
    assert!(new_id.is_hybrid());
    assert_eq!(new_id.public().ed25519_bytes(), old_public.ed25519_bytes());
    upgrade.verify_from(&old_public).expect("cross-signature verifies");
    let upgrade = wire::decode_identity_upgrade(&wire::encode_identity_upgrade(&upgrade).expect("enc")).expect("dec");
    assert_eq!(wire::kind(&wire::encode_identity_upgrade(&upgrade).expect("enc")), Ok(Kind::IdentityUpgrade));

    // Existing sessions keep working (they use the Ed25519/X25519 key only).
    let m = c_old.encrypt(b"still v1").expect("enc");
    assert_eq!(b_carol.decrypt(&m, &mut rng()).expect("dec"), b"still v1");
    let m = a_old.encrypt(b"still here").expect("enc");
    assert_eq!(b_old.decrypt(&m, &mut rng()).expect("dec"), b"still here");

    // The hybrid identity refuses Dave's v1 message, but the classic view of
    // the same key accepts it during the grace period.
    assert_eq!(Session::accept(&new_id, &mut bob.prekeys, &in_flight, &mut rng()).err(), Some(Error::Malformed));
    let (d_sess, t) = Session::accept(&new_id.to_classic(), &mut bob.prekeys, &in_flight, &mut rng()).expect("grace");
    assert_eq!((t.as_slice(), d_sess.version()), (&b"in flight"[..], 1));
    // Erin's v2 message parses, but the hybrid identity derives a different
    // transcript, so it fails as `Decrypt`; the classic view accepts it.
    assert_eq!(Session::accept(&new_id, &mut bob.prekeys, &erin_flight, &mut rng()).err(), Some(Error::Decrypt));
    let (e_sess, t) = Session::accept(&new_id.to_classic(), &mut bob.prekeys, &erin_flight, &mut rng()).expect("grace");
    assert_eq!((t.as_slice(), e_sess.version()), (&b"erin"[..], 2));

    // Bob re-signs his prekeys; the new bundles are v2 and verify.
    let upload = bob.prekeys.resign(&new_id, &mut rng()).expect("resign");
    let new_id =
        IdentityKeyPair::import_encrypted(&key, &new_id.export_encrypted(&key, &mut rng()).expect("e")).expect("i");
    let mut bob = Bob { id: new_id, upload, prekeys: bob.prekeys };
    let bundle = bob.upload.next_bundle();
    assert_eq!(wire::version(&wire::encode_bundle(&bundle)), Ok(2));
    bundle.verify().expect("re-signed bundle verifies");

    // Carol pinned the classic key: the upgrade is accepted silently.
    let opts = SessionOptions {
        pinned_peer: Some(old_public.clone()),
        peer_upgrade: Some(upgrade.clone()),
        ..SessionOptions::default()
    };
    let (c_new, _) = talk(&carol, &mut bob, &opts, &SessionOptions::default());
    assert_eq!(c_new.identity_check(), Some(IdentityCheck::Upgraded));
    assert_eq!(c_new.version(), 2);
    // Without the cross-signature it is a changed identity.
    let opts = SessionOptions { pinned_peer: Some(old_public.clone()), ..SessionOptions::default() };
    assert_eq!(
        Session::initiate_with_options(&carol, &bob.upload.next_bundle(), b"x", &opts, &mut rng()).err(),
        Some(Error::IdentityChanged)
    );
}

#[test]
fn forged_upgrades_are_rejected() {
    let old = classic();
    let (new, upgrade) = old.upgrade(&mut rng()).expect("upgrade");
    // Someone else's ML-DSA key glued onto the old Ed25519 key, with the
    // genuine upgrade signature: the signed message is Enc(IK_new), so no.
    let mallory = hybrid();
    let mut enc = vec![cryptarch::keys::HYBRID_TYPE];
    enc.extend_from_slice(mallory.public().mldsa().expect("hybrid").as_bytes());
    enc.extend_from_slice(&old.public().ed25519_bytes());
    let glued = IdentityUpgrade {
        identity: IdentityKey::from_bytes(&enc).expect("parse"),
        signature: upgrade.signature.clone(),
    };
    assert_eq!(glued.verify_from(old.public()), Err(Error::InvalidSignature));
    // A genuine upgrade of a different old key.
    let other = classic();
    assert_eq!(upgrade.verify_from(other.public()), Err(Error::InvalidSignature));
    // Mallory's own hybrid key "upgrading" Bob's classic key.
    let (_, mal_up) = classic().upgrade(&mut rng()).expect("upgrade");
    assert_eq!(mal_up.verify_from(old.public()), Err(Error::InvalidSignature));
    // Tampering with either half of the cross-signature.
    let bytes = upgrade.signature.to_bytes();
    for pos in ML_POSITIONS.into_iter().chain(ED_POSITIONS) {
        let u = IdentityUpgrade {
            identity: new.public().clone(),
            signature: new.public().signature_from_slice(&flip(&bytes, pos)).expect("len"),
        };
        assert_eq!(u.verify_from(old.public()), Err(Error::InvalidSignature));
    }
    assert_eq!(check_identity(old.public(), new.public(), Some(&glued)), Err(Error::IdentityChanged));
    assert_eq!(check_identity(old.public(), new.public(), Some(&upgrade)), Ok(IdentityCheck::Upgraded));
    // Holding a valid upgrade while the contact still presents the old
    // classic key is a downgrade (e.g. a server serving the old bundle);
    // a forged upgrade changes nothing.
    assert_eq!(check_identity(old.public(), old.public(), Some(&upgrade)), Err(Error::Downgrade));
    assert_eq!(check_identity(old.public(), old.public(), Some(&glued)), Ok(IdentityCheck::Same));
    assert_eq!(check_identity(old.public(), old.public(), None), Ok(IdentityCheck::Same));
    // A 32-byte pin stored by a 0.1 app (the old `to_bytes()`) still
    // parses as the same classic key.
    let legacy = IdentityKey::from_bytes(&old.public().ed25519_bytes()).expect("legacy pin");
    assert_eq!(&legacy, old.public());
    assert_eq!(check_identity(&legacy, new.public(), Some(&upgrade)), Ok(IdentityCheck::Upgraded));
    // An upgrade cannot be encoded for a classic identity.
    let bad = IdentityUpgrade { identity: other.public().clone(), signature: upgrade.signature.clone() };
    assert_eq!(wire::encode_identity_upgrade(&bad).err(), Some(Error::Malformed));
}

// =====================================================================
// Downgrade protection
// =====================================================================

#[test]
fn downgrade_to_classic_is_refused_once_pinned_hybrid() {
    let bob_hybrid = hybrid();
    let ed_seed = bob_hybrid.to_secret_bytes()[32..].to_vec();
    // The same Ed25519 key as a classic identity: what an attacker who can
    // forge Ed25519 would present.
    let bob_classic = IdentityKeyPair::from_secret_bytes(&ed_seed).expect("classic");
    assert_eq!(bob_classic.public().ed25519_bytes(), bob_hybrid.public().ed25519_bytes());
    let mut downgraded = bob_with(bob_classic);

    let pinned = SessionOptions { pinned_peer: Some(bob_hybrid.public().clone()), ..SessionOptions::default() };
    let alice = hybrid();
    assert_eq!(
        Session::initiate_with_options(&alice, &downgraded.upload.next_bundle(), b"x", &pinned, &mut rng()).err(),
        Some(Error::Downgrade)
    );
    assert_eq!(check_identity(bob_hybrid.public(), downgraded.id.public(), None), Err(Error::Downgrade));

    // Responder side: Bob pinned Alice as hybrid and receives a classic
    // prekey message claiming to be her.
    let alice_hybrid = hybrid();
    let alice_classic = IdentityKeyPair::from_secret_bytes(&alice_hybrid.to_secret_bytes()[32..]).expect("classic");
    let mut bob = bob_with(hybrid());
    let (_, first) = Session::initiate(&alice_classic, &bob.upload.next_bundle(), b"x", &mut rng()).expect("init");
    let pin_alice = SessionOptions { pinned_peer: Some(alice_hybrid.public().clone()), ..SessionOptions::default() };
    assert_eq!(
        Session::accept_with_options(&bob.id, &mut bob.prekeys, &first, &pin_alice, &mut rng()).err(),
        Some(Error::Downgrade)
    );
    // Bob still pins Alice's classic key but holds her valid upgrade: a
    // prekey message under the old classic key is refused, both ways.
    let alice_old = classic();
    let (alice_new, alice_up) = alice_old.upgrade(&mut rng()).expect("upgrade");
    let held = SessionOptions {
        pinned_peer: Some(alice_old.public().clone()),
        peer_upgrade: Some(alice_up.clone()),
        ..SessionOptions::default()
    };
    let (_, first) = Session::initiate(&alice_old, &bob.upload.next_bundle(), b"x", &mut rng()).expect("init");
    assert_eq!(
        Session::accept_with_options(&bob.id, &mut bob.prekeys, &first, &held, &mut rng()).err(),
        Some(Error::Downgrade)
    );
    let (_, first) = Session::initiate(&alice_new, &bob.upload.next_bundle(), b"x", &mut rng()).expect("init");
    let (s, _) = Session::accept_with_options(&bob.id, &mut bob.prekeys, &first, &held, &mut rng()).expect("accept");
    assert_eq!(s.identity_check(), Some(IdentityCheck::Upgraded));
    // The genuine hybrid Alice is accepted.
    let (_, first) = Session::initiate(&alice_hybrid, &bob.upload.next_bundle(), b"x", &mut rng()).expect("init");
    let (s, _) =
        Session::accept_with_options(&bob.id, &mut bob.prekeys, &first, &pin_alice, &mut rng()).expect("accept");
    assert_eq!(s.identity_check(), Some(IdentityCheck::Same));
}

/// Without forging Ed25519, a v2 bundle cannot be stripped into a v1 one:
/// the Ed25519 half-signatures are over the RFC 10073 `M'`, not the bare key.
#[test]
fn stripped_v2_bundle_does_not_verify_as_v1() {
    let mut bob = bob_with(hybrid());
    let b = bob.upload.next_bundle();
    let classic_view = IdentityKey::from_classic_bytes(&b.identity.ed25519_bytes()).expect("key");
    let half = |s: &IdentitySignature| {
        IdentitySignature::Classic(sign::Signature::from_slice(&s.to_bytes()[mldsa::SIGNATURE_LEN..]).expect("64"))
    };
    let stripped = PreKeyBundle {
        identity: classic_view,
        signed_prekey: cryptarch::handshake::SignedPreKey {
            signature: half(&b.signed_prekey.signature),
            ..b.signed_prekey.clone()
        },
        kem_prekey: cryptarch::handshake::SignedKemPreKey {
            signature: half(&b.kem_prekey.signature),
            ..b.kem_prekey.clone()
        },
        one_time_prekey: b.one_time_prekey.clone(),
    };
    assert_eq!(stripped.verify(), Err(Error::InvalidSignature));
    let bytes = wire::encode_bundle(&stripped);
    assert_eq!(wire::version(&bytes), Ok(1));
    let parsed = wire::decode_bundle(&bytes).expect("parses");
    assert_eq!(Session::initiate(&classic(), &parsed, b"x", &mut rng()).err(), Some(Error::InvalidSignature));
}

/// A hybrid Bob refuses a prekey message in the wrong wire version, and
/// version 2 cannot carry a classic bundle identity.
#[test]
fn wire_version_must_match_the_identities() {
    let mut bob = bob_with(hybrid());
    let alice = classic();
    let (_, first) = Session::initiate(&alice, &bob.upload.next_bundle(), b"x", &mut rng()).expect("init");
    assert_eq!(wire::version(&first), Ok(2), "classic Alice to hybrid Bob is v2");
    let p = wire::decode_prekey_message(&first).expect("decode");
    let as_v1 = wire::encode_prekey_message_version(&p, 1).expect("classic Alice fits v1");
    assert_eq!(Session::accept(&bob.id, &mut bob.prekeys, &as_v1, &mut rng()).err(), Some(Error::Malformed));
    Session::accept(&bob.id, &mut bob.prekeys, &first, &mut rng()).expect("genuine");

    // A hybrid identity cannot be put in a v1 prekey message.
    let mut cbob = bob_with(classic());
    let (_, first) = Session::initiate(&hybrid(), &cbob.upload.next_bundle(), b"x", &mut rng()).expect("init");
    let p = wire::decode_prekey_message(&first).expect("decode");
    assert_eq!(wire::encode_prekey_message_version(&p, 1).err(), Some(Error::Malformed));
    let _ = &mut cbob;

    // A v2 bundle with a classic identity is malformed.
    let classic_bundle = wire::encode_bundle(&bob_with(classic()).upload.next_bundle());
    let mut v2 = vec![2, 3, classic_bundle[2], cryptarch::keys::CLASSIC_TYPE];
    v2.extend_from_slice(&classic_bundle[3..]);
    assert_eq!(wire::decode_bundle(&v2), Err(Error::Malformed));
    // Kind 0x05 does not exist in version 1.
    assert_eq!(wire::kind(&[1, 5]), Err(Error::Malformed));
}

// =====================================================================
// Wire format v2
// =====================================================================

#[test]
fn v2_wire_layouts_and_strict_parsing() {
    let alice = hybrid();
    let mut bob = bob_with(hybrid());
    for has_opk in [true, false] {
        let bundle = if has_opk {
            bob.upload.next_bundle()
        } else {
            let mut up = bob.upload.clone();
            up.one_time_prekeys.clear();
            up.next_bundle()
        };
        let bytes = wire::encode_bundle(&bundle);
        assert_eq!(bytes.len(), wire::bundle_len_for(true, has_opk));
        assert_eq!(&bytes[..2], &[2, 3]);
        assert_eq!(&bytes[3..3 + cryptarch::keys::HYBRID_ENCODED_LEN], &bundle.identity.to_bytes()[..]);
        assert_eq!(wire::decode_bundle(&bytes).expect("decode"), bundle);
        let mut t = bytes.clone();
        t.push(0);
        assert_eq!(wire::decode_bundle(&t), Err(Error::Malformed));
        for n in (0..bytes.len()).step_by(97) {
            assert!(wire::decode_bundle(&bytes[..n]).is_err());
        }

        for sign_initiator in [false, true] {
            // Unpadded, so the body is exactly the 3-byte plaintext.
            let opts = SessionOptions { sign_initiator, padding: Some(Padding::Off), ..SessionOptions::default() };
            let (_, first) = Session::initiate_with_options(&alice, &bundle, b"abc", &opts, &mut rng()).expect("init");
            let fixed = 2
                + 1
                + cryptarch::keys::HYBRID_ENCODED_LEN
                + 32
                + 8
                + if has_opk { 4 } else { 0 }
                + 1568
                + if sign_initiator { cryptarch::handshake::SEALED_INITIATOR_SIGNATURE_LEN } else { 0 };
            assert_eq!(first.len(), fixed + 40 + 4 + 3 + 16);
            assert_eq!(first[2], u8::from(has_opk) | if sign_initiator { 4 } else { 0 });
            let p = wire::decode_prekey_message(&first).expect("decode");
            assert_eq!(wire::encode_prekey_message_version(&p, 2).expect("re-encode"), first);
            assert_eq!(wire::encode_prekey_message(&p).expect("lowest version"), first);
            for bit in [0x10, 0x80] {
                let mut f = first.clone();
                f[2] |= bit;
                assert_eq!(wire::decode_prekey_message(&f), Err(Error::Malformed));
            }
            // Unknown identity type byte.
            let mut f = first.clone();
            f[3] = 0x03;
            assert_eq!(wire::decode_prekey_message(&f), Err(Error::Malformed));
            // F1 for v2: the aliased ephemeral key is refused.
            let mut f = first.clone();
            f[3 + cryptarch::keys::HYBRID_ENCODED_LEN + 31] ^= 0x80;
            assert_eq!(wire::decode_prekey_message(&f).err(), Some(Error::InvalidKey));
            // The handshake id does not depend on the signature bytes.
            let mut q = p.clone();
            q.initial.initiator_signature = None;
            let id_without = wire::handshake_id(&q.initial).expect("id");
            assert_eq!(
                id_without == wire::handshake_id(&p.initial).expect("id"),
                !sign_initiator,
                "the flag bit is hashed, so stripping the signature changes the id"
            );
        }
    }
}

/// Measured sizes, recorded in SPEC §26.5.
#[test]
fn sizes() {
    assert_eq!(wire::bundle_len_for(false, true), 1807);
    assert_eq!(wire::bundle_len_for(true, true), 10378);
    let alice = hybrid();
    let mut bob = bob_with(hybrid());
    let mut cbob = bob_with(classic());
    let calice = classic();
    let len = |a: &IdentityKeyPair, b: &mut Bob, sign_initiator: bool| {
        let opts = SessionOptions { sign_initiator, padding: Some(Padding::Off), ..SessionOptions::default() };
        Session::initiate_with_options(a, &b.upload.next_bundle(), b"", &opts, &mut rng()).expect("init").1.len()
    };
    let v1 = len(&calice, &mut cbob, false);
    let v2 = len(&alice, &mut bob, false);
    let v2s = len(&alice, &mut bob, true);
    println!("prekey message with OPK, empty body: v1 {v1}, v2 {v2}, v2 signed {v2s}");
    assert_eq!((v1, v2, v2s), (1707, 3660, 7049));
    assert_eq!(composite::SIGNATURE_LEN, 3373);
    assert_eq!(cryptarch::keys::HYBRID_ENCODED_LEN, 1985);
}

// =====================================================================
// Safety numbers
// =====================================================================

#[test]
fn hybrid_safety_numbers_cover_both_halves() {
    let a = hybrid();
    let b = hybrid();
    let sn = SafetyNumber::new(a.public(), b.public());
    assert_eq!(sn, SafetyNumber::new(b.public(), a.public()));
    assert_eq!(sn.as_str().len(), 60);

    // Same Ed25519 half, different ML-DSA half: different digits.
    let (up, _) = IdentityKeyPair::from_secret_bytes(&a.to_secret_bytes()[32..])
        .expect("classic")
        .upgrade(&mut rng())
        .expect("up");
    assert_eq!(up.public().ed25519_bytes(), a.public().ed25519_bytes());
    assert_ne!(SafetyNumber::digits_for(up.public()), SafetyNumber::digits_for(a.public()));
    // A classic key's digits are unchanged by the upgrade machinery, and
    // differ from the hybrid key that shares its Ed25519 half.
    let c = IdentityKeyPair::from_secret_bytes(&a.to_secret_bytes()[32..]).expect("classic");
    assert_ne!(SafetyNumber::digits_for(c.public()), SafetyNumber::digits_for(a.public()));
    // Different ML-DSA seed, same Ed25519 seed: different digits.
    let mut s = a.to_secret_bytes().to_vec();
    s[0] ^= 1;
    let a2 = IdentityKeyPair::from_secret_bytes(&s).expect("hybrid");
    assert_ne!(SafetyNumber::digits_for(a2.public()), SafetyNumber::digits_for(a.public()));
}

/// Known answer for a hybrid key, computed independently with Python's
/// `hashlib` (`tests/vectors/gen_safety_number_v2.py`).
#[test]
fn hybrid_safety_number_known_answer() {
    let v = load("rfc10073/mldsa65_ed25519.json");
    let id = IdentityKeyPair::from_secret_bytes(&h(st(&v, "sk"))).expect("secret");
    let want = include_str!("vectors/safety_number_v2.txt").trim();
    assert_eq!(core::str::from_utf8(&SafetyNumber::digits_for(id.public())).expect("ascii"), want);
}

#[test]
fn handshake_layer_reports_version_and_signature() {
    let alice = hybrid();
    let mut bob = bob_with(hybrid());
    let bundle = bob.upload.next_bundle();
    let opts = handshake::HandshakeOptions { sign_initiator: true, ..Default::default() };
    let (a_out, msg) = handshake::initiate_with(&alice, &bundle, opts, &mut rng()).expect("initiate");
    let b_out = handshake::accept(&bob.id, &mut bob.prekeys, &msg).expect("accept");
    assert_eq!(a_out, b_out);
    assert_eq!((b_out.version, b_out.initiator_signed), (2, true));
    let mut ad = alice.public().to_bytes();
    ad.extend_from_slice(&bob.id.public().to_bytes());
    assert_eq!(b_out.associated_data, ad);
}

#[test]
fn group_credential_signature_is_its_own_purpose() {
    let id = IdentityKeyPair::generate(&mut rng());
    let body = b"\x09\x04leaf signature key";
    let sig = id.sign_group_credential(body, &mut rng()).expect("hybrid signs");
    id.public().verify(Purpose::GroupCredential, body, &sig).expect("verifies for its purpose");
    for other in [Purpose::SignedPreKey, Purpose::KemPreKey, Purpose::IdentityUpgrade, Purpose::Initiator] {
        assert_eq!(id.public().verify(other, body, &sig), Err(Error::InvalidSignature), "{other:?}");
    }
    #[allow(deprecated)]
    let classic = IdentityKeyPair::generate_classic(&mut rng());
    assert_eq!(classic.sign_group_credential(body, &mut rng()).err(), Some(Error::InvalidKey));
}

// ---------------------------------------------------------------------------
// Key-transparency tree-head signatures (SPEC §27.5)

#[test]
fn tree_head_signatures_are_hybrid_only_and_purpose_bound() {
    let log = hybrid();
    let sig = log.sign_tree_head(b"tbs", &mut rng()).expect("sign");
    assert_eq!(log.public().verify(Purpose::TransparencyTreeHead, b"tbs", &sig), Ok(()));
    assert_eq!(log.public().verify(Purpose::TransparencyTreeHead, b"tbx", &sig), Err(Error::InvalidSignature));
    assert_eq!(log.public().verify(Purpose::SignedPreKey, b"tbs", &sig), Err(Error::InvalidSignature));
    assert_eq!(classic().sign_tree_head(b"tbs", &mut rng()).err(), Some(Error::InvalidKey));
}

/// A connection-challenge signature proves key possession for that purpose
/// only: it never verifies as any other purpose (so a verifier who picks the
/// challenge cannot harvest, say, a handshake or group-credential signature),
/// is bound to its body, and classic identities cannot make it.
#[test]
fn connection_challenge_signature_is_domain_separated() {
    use cryptarch::keys::Purpose;
    let id = IdentityKeyPair::generate(&mut rng());
    let body = b"challenge || verifier || prover";
    let sig = id.sign_connection_challenge(body, &mut rng()).expect("sign");
    id.public().verify(Purpose::ConnectionChallenge, body, &sig).expect("verifies for its own purpose");
    for other in [
        Purpose::SignedPreKey,
        Purpose::KemPreKey,
        Purpose::IdentityUpgrade,
        Purpose::Initiator,
        Purpose::GroupCredential,
        Purpose::TransparencyTreeHead,
        Purpose::SealedSenderKey,
    ] {
        assert!(id.public().verify(other, body, &sig).is_err(), "must not verify as {other:?}");
    }
    assert!(id.public().verify(Purpose::ConnectionChallenge, b"other body", &sig).is_err());
    let other_id = IdentityKeyPair::generate(&mut rng());
    assert!(other_id.public().verify(Purpose::ConnectionChallenge, body, &sig).is_err());
    #[allow(deprecated)]
    let classic = IdentityKeyPair::generate_classic(&mut rng());
    assert_eq!(classic.sign_connection_challenge(body, &mut rng()).err(), Some(Error::InvalidKey));
}
