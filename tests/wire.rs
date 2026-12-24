//! Wire-format tests (milestone M3): exact layouts, strict parsing, and
//! no panics on hostile input.

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::primitives::dh;
use cryptarch::ratchet::{Header, Message};
use cryptarch::session::SessionOptions;
use cryptarch::wire::{self, Incoming, Kind};
use cryptarch::{Error, IdentityKeyPair, Padding, Session};
use rand_core::{Rng, SeedableRng};

/// A classic (v1, Ed25519-only) identity: the v1 wire layout and
/// regression vectors must stay byte-for-byte unchanged (SPEC §26.3).
#[allow(deprecated)]
fn classic<R: rand_core::CryptoRng + ?Sized>(r: &mut R) -> IdentityKeyPair {
    IdentityKeyPair::generate_classic(r)
}

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// The layout written out by hand, byte for byte (SPEC §13).
#[test]
fn message_layout_is_exactly_as_specified() {
    let m = Message {
        header: Header { dh: dh::PublicKey::from_bytes([0xAA; 32]), pn: 0x0102_0304, n: 5 },
        salt: None,
        ciphertext: vec![0xCC; 17],
    };
    let got = wire::encode_message(&m).expect("encode");
    let want = format!("0102{}{}{}{}{}", "aa".repeat(32), "01020304", "00000005", "00000011", "cc".repeat(17));
    assert_eq!(hex::encode(&got), want);
    assert_eq!(wire::decode_message(&got).expect("decode"), m);
    assert_eq!(wire::decode_incoming(&got).expect("incoming"), Incoming::Message(m));
}

/// A message with a restore salt (SPEC §30): kind `08`, salt after the header.
#[test]
fn salted_message_layout_is_exactly_as_specified() {
    let m = Message {
        header: Header { dh: dh::PublicKey::from_bytes([0xAA; 32]), pn: 0x0102_0304, n: 5 },
        salt: Some([0x5A; 32]),
        ciphertext: vec![0xCC; 17],
    };
    let got = wire::encode_message_version(&m, wire::VERSION_2).expect("encode");
    let want = format!(
        "0208{}{}{}{}{}{}",
        "aa".repeat(32),
        "01020304",
        "00000005",
        "5a".repeat(32),
        "00000011",
        "cc".repeat(17)
    );
    assert_eq!(hex::encode(&got), want);
    assert_eq!(wire::kind(&got), Ok(Kind::SaltedMessage));
    assert_eq!(wire::decode_message(&got).expect("decode"), m);
    assert_eq!(wire::decode_incoming(&got).expect("incoming"), Incoming::Message(m));
    // A salted kind with the salt missing does not parse.
    let mut short = got.clone();
    short.drain(42..74);
    assert!(wire::decode_message(&short).is_err());
}

#[test]
fn message_parsing_is_strict() {
    let m = Message {
        header: Header { dh: dh::PublicKey::from_bytes([1; 32]), pn: 0, n: 0 },
        salt: None,
        ciphertext: vec![0; 16],
    };
    let good = wire::encode_message(&m).expect("encode");
    // Too-short ciphertext (no room for the tag).
    let short = Message { ciphertext: vec![0; 15], ..m.clone() };
    assert_eq!(wire::decode_message(&wire::encode_message(&short).expect("enc")), Err(Error::Malformed));
    // Trailing byte, wrong kind, wrong version, length field lies.
    let mut t = good.clone();
    t.push(0);
    assert_eq!(wire::decode_message(&t), Err(Error::Malformed));
    let mut k = good.clone();
    k[1] = Kind::PreKeyBundle as u8;
    assert_eq!(wire::decode_message(&k), Err(Error::Malformed));
    assert_eq!(wire::decode_incoming(&k), Err(Error::Malformed));
    let mut v = good.clone();
    v[0] = 0;
    assert_eq!(wire::decode_message(&v), Err(Error::UnsupportedVersion));
    let mut l = good.clone();
    l[2 + 40 + 3] = 17;
    assert_eq!(wire::decode_message(&l), Err(Error::Malformed));
    let mut huge = good.clone();
    huge[2 + 40..2 + 44].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(wire::decode_message(&huge), Err(Error::MessageTooLarge));
    for n in 0..good.len() {
        assert!(wire::decode_message(&good[..n]).is_err());
    }
    // Over-long ciphertexts are refused on the way out too.
    let big = Message { ciphertext: vec![0; wire::MAX_CIPHERTEXT_LEN + 1], ..m };
    assert_eq!(wire::encode_message(&big), Err(Error::MessageTooLarge));
}

#[test]
fn bundle_roundtrip_with_and_without_one_time_prekey() {
    let bob = classic(&mut rng());
    let (mut up, _) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 0 }, &mut rng());
    let with = up.next_bundle();
    let without = up.next_bundle();
    assert!(with.one_time_prekey.is_some() && without.one_time_prekey.is_none());
    for (b, has) in [(with, true), (without, false)] {
        let bytes = wire::encode_bundle(&b);
        assert_eq!(bytes.len(), wire::bundle_len(has));
        assert_eq!(wire::kind(&bytes), Ok(Kind::PreKeyBundle));
        assert_eq!(bytes[2], u8::from(has));
        assert_eq!(wire::decode_bundle(&bytes).expect("decode"), b);
        let mut t = bytes.clone();
        t.push(0);
        assert_eq!(wire::decode_bundle(&t), Err(Error::Malformed));
        let mut f = bytes.clone();
        f[2] |= 0x02;
        assert_eq!(wire::decode_bundle(&f), Err(Error::Malformed));
        // Flipping the presence flag misaligns everything: refused.
        let mut f = bytes.clone();
        f[2] ^= 0x01;
        assert!(wire::decode_bundle(&f).is_err());
        for n in (0..bytes.len()).step_by(7) {
            assert!(wire::decode_bundle(&bytes[..n]).is_err());
        }
        assert_eq!(wire::decode_incoming(&bytes), Err(Error::Malformed));
    }
}

#[test]
fn tampered_bundle_signature_is_caught_by_initiate() {
    let bob = classic(&mut rng());
    let alice = classic(&mut rng());
    let (mut up, _) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut rng());
    let bytes = wire::encode_bundle(&up.next_bundle());
    // Signed prekey signature sits at 3 + 32 + 4 + 32; the KEM prekey
    // signature right after the 1568-byte KEM key. (Flipping a bit *inside*
    // the KEM key is not used here: about one time in ten it makes a
    // coefficient out of range, which `decode_bundle` already rejects as
    // `InvalidKey`, so the test was flaky. M4 fix.)
    for pos in [3 + 32 + 4 + 32, 3 + 32 + 4 + 32 + 64 + 4 + 1568 + 10, 3 + 32 + 4 + 5] {
        let mut bad = bytes.clone();
        bad[pos] ^= 1;
        let b = wire::decode_bundle(&bad).expect("still parses");
        assert!(bad != bytes);
        assert_eq!(Session::initiate(&alice, &b, b"x", &mut rng()).err(), Some(Error::InvalidSignature));
    }
}

#[test]
fn prekey_message_layout_and_flags() {
    let bob = classic(&mut rng());
    let alice = classic(&mut rng());
    let (mut up, _) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 }, &mut rng());
    // Unpadded (the 0.1 layout), so the body is exactly the 3-byte plaintext.
    let unpadded = SessionOptions { padding: Some(Padding::Off), ..SessionOptions::default() };
    for has_opk in [true, false] {
        let (_, bytes) =
            Session::initiate_with_options(&alice, &up.next_bundle(), b"abc", &unpadded, &mut rng()).expect("init");
        assert_eq!(&bytes[..2], &[1, 1]);
        assert_eq!(bytes[2], u8::from(has_opk));
        assert_eq!(&bytes[3..35], &alice.public().ed25519_bytes());
        let fixed = 2 + 1 + 32 + 32 + 4 + 4 + if has_opk { 4 } else { 0 } + 1568 + 40 + 4;
        assert_eq!(bytes.len(), fixed + 3 + 16);
        let p = wire::decode_prekey_message(&bytes).expect("decode");
        assert_eq!(p.initial.one_time_prekey_id.is_some(), has_opk);
        assert_eq!(wire::encode_prekey_message(&p).expect("re-encode"), bytes);
        let mut f = bytes.clone();
        f[2] |= 0x80;
        assert_eq!(wire::decode_prekey_message(&f), Err(Error::Malformed));
        let mut t = bytes.clone();
        t.push(0);
        assert_eq!(wire::decode_prekey_message(&t), Err(Error::Malformed));
        assert_eq!(wire::handshake_id(&p.initial).expect("id").len(), 32);
    }
}

/// Random garbage and random mutations of valid packets never panic.
#[test]
fn random_inputs_never_panic() {
    let mut r = ChaCha20Rng::from_seed([5; 32]);
    let bob = IdentityKeyPair::generate(&mut rng());
    let alice = IdentityKeyPair::generate(&mut rng());
    let (mut up, _) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut rng());
    let bundle = up.next_bundle();
    let (mut a, pk) = Session::initiate(&alice, &bundle, b"seed", &mut rng()).expect("init");
    let seeds = [pk, a.encrypt(b"x").expect("enc"), wire::encode_bundle(&bundle)];
    for i in 0..20_000u32 {
        let mut buf = if i % 4 == 0 {
            let n = (r.next_u32() % 300) as usize;
            let mut v = vec![0u8; n];
            r.fill_bytes(&mut v);
            if n >= 2 && i % 8 == 0 {
                v[0] = 1 + (i % 16 == 0) as u8;
                v[1] = (r.next_u32() % 6) as u8;
            }
            v
        } else {
            seeds[(i % 3) as usize].clone()
        };
        if !buf.is_empty() {
            for _ in 0..(1 + r.next_u32() % 4) {
                let p = (r.next_u32() as usize) % buf.len();
                buf[p] = r.next_u32() as u8;
            }
            if r.next_u32() % 5 == 0 {
                buf.truncate((r.next_u32() as usize) % buf.len());
            }
        }
        let _ = wire::kind(&buf);
        let _ = wire::decode_incoming(&buf);
        let _ = wire::decode_bundle(&buf);
    }
}
