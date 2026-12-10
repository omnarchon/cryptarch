//! Regression tests for the December 2026 adversarial security review.
//!
//! * F1: a prekey message had one malleable bit (bit 255 of `EK_A`, which
//!   X25519 ignores), giving a second valid encoding with a different
//!   `handshake_id` and so defeating the replay cache of SPEC §8 / §15.
//! * F3: the receiver did two chain walks before authenticating a message
//!   with a new ratchet key; the old chain is now walked only afterwards.
//!
//! F2 (secrets left in freed heap) needs a custom allocator and lives in
//! `leak-checks/`.

use pqratchet::handshake::{self, PreKeyBundle, PreKeyOptions, PreKeySecrets};
use pqratchet::primitives::dh;
use pqratchet::{Error, IdentityKeyPair, Session, wire};

/// A classic (v1, Ed25519-only) identity: the v1 wire layout and
/// regression vectors must stay byte-for-byte unchanged (SPEC §26.3).
#[allow(deprecated)]
fn classic<R: rand_core::CryptoRng + ?Sized>(r: &mut R) -> IdentityKeyPair {
    IdentityKeyPair::generate_classic(r)
}

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// `01 | 01 | flags | IK_A (32) | EK_A (32) ...`: bit 255 of `EK_A`.
const EK_TOP_BYTE: usize = 2 + 1 + 32 + 31;
/// Version, kind, flags, `IK_A`, `EK_A`, SPK id, KEM id (no OPK).
const INITIAL_FIELDS_LEN: usize = 2 + 1 + 32 + 32 + 4 + 4;

fn no_opk() -> (IdentityKeyPair, IdentityKeyPair, PreKeySecrets, PreKeyBundle) {
    let mut r = rng();
    let a = classic(&mut r);
    let b = classic(&mut r);
    let (mut server, pk) =
        PreKeySecrets::generate(&b, PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 }, &mut r);
    let bundle = server.next_bundle();
    (a, b, pk, bundle)
}

fn first_message(pq: bool) -> (IdentityKeyPair, PreKeySecrets, Vec<u8>) {
    let mut r = rng();
    let (a, b, pk, bundle) = no_opk();
    let first = if pq {
        #[cfg(feature = "experimental-spqr")]
        {
            Session::initiate_pq(&a, &bundle, b"hi", &mut r).expect("initiate").1
        }
        #[cfg(not(feature = "experimental-spqr"))]
        unreachable!()
    } else {
        Session::initiate(&a, &bundle, b"hi", &mut r).expect("initiate").1
    };
    (b, pk, first)
}

fn kinds() -> Vec<bool> {
    if cfg!(feature = "experimental-spqr") { vec![false, true] } else { vec![false] }
}

/// F1: the aliased encoding is refused, so it can neither start a second
/// session nor slip past a cache of accepted handshake ids.
#[test]
fn f1_aliased_ephemeral_key_is_refused() {
    let mut r = rng();
    for pq in kinds() {
        let (b, mut pk, first) = first_message(pq);
        let mut evil = first.clone();
        evil[EK_TOP_BYTE] ^= 0x80;
        assert_eq!(wire::decode_incoming(&evil).err(), Some(Error::InvalidKey));
        assert_eq!(Session::accept(&b, &mut pk, &evil, &mut r).err(), Some(Error::InvalidKey));
        // The genuine message still works, and a session refuses the alias too.
        let (mut bob, pt) = Session::accept(&b, &mut pk, &first, &mut r).expect("accept");
        assert_eq!(pt, b"hi");
        assert_eq!(bob.decrypt(&evil, &mut r).err(), Some(Error::InvalidKey));
    }
}

/// F1: no single-bit change to the handshake fields of a prekey message is
/// accepted (before the fix, exactly one was: byte 66, bit 7).
#[test]
fn f1_no_single_bit_flip_of_the_handshake_fields_is_accepted() {
    let mut r = rng();
    for pq in kinds() {
        let (b, mut pk, first) = first_message(pq);
        for i in 0..INITIAL_FIELDS_LEN {
            for bit in 0..8 {
                let mut m = first.clone();
                m[i] ^= 1 << bit;
                assert!(Session::accept(&b, &mut pk, &m, &mut r).is_err(), "flip of byte {i} bit {bit} accepted");
            }
        }
    }
}

/// F1, API level: `handshake::accept` refuses a non-canonical `EK_A` even
/// when the caller builds the `InitialMessage` itself.
#[test]
fn f1_handshake_accept_refuses_non_canonical_ephemeral() {
    let mut r = rng();
    let (a, b, mut pk, bundle) = no_opk();
    let (_, mut initial) = handshake::initiate(&a, &bundle, &mut r).expect("initiate");
    let mut ek = initial.ephemeral.to_bytes();
    ek[31] |= 0x80;
    initial.ephemeral = dh::PublicKey::from_bytes(ek);
    assert_eq!(handshake::accept(&b, &mut pk, &initial).err(), Some(Error::InvalidKey));
}

/// F3: a forgery whose `pn` would skip more than `max_skip` keys on the old
/// chain is still refused (now before any key is derived), and the state is
/// unchanged afterwards.
#[test]
fn f3_old_chain_limit_still_enforced() {
    let mut r = rng();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let (mut server, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let (mut alice, first) = Session::initiate(&a, &server.next_bundle(), b"0", &mut r).expect("initiate");
    let (mut bob, _) = Session::accept(&b, &mut pk, &first, &mut r).expect("accept");
    let m = bob.encrypt(b"r").expect("enc");
    alice.decrypt(&m, &mut r).expect("dec");
    let good = alice.encrypt(b"hello").expect("enc");
    bob.decrypt(&good, &mut r).expect("dec");
    let next = alice.encrypt(b"again").expect("enc");

    let mut forged = next.clone();
    forged[2..34].copy_from_slice(&dh::PrivateKey::generate(&mut r).public_key().to_bytes());
    forged[34..38].copy_from_slice(&5000u32.to_be_bytes()); // pn far beyond max_skip
    assert_eq!(bob.decrypt(&forged, &mut r), Err(Error::TooManySkippedMessages));
    forged[34..38].copy_from_slice(&1000u32.to_be_bytes()); // at the limit: needs auth
    forged[38..42].copy_from_slice(&1000u32.to_be_bytes());
    assert_eq!(bob.decrypt(&forged, &mut r), Err(Error::Decrypt));
    assert_eq!(bob.skipped_key_count(), 0);
    assert_eq!(bob.decrypt(&next, &mut r).expect("dec"), b"again");
}

/// F3 keeps behaviour: keys left on the old chain are still stored once a
/// message with a new ratchet key authenticates, and late messages decrypt.
#[test]
fn f3_old_chain_keys_still_stored_after_direction_change() {
    let mut r = rng();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let (mut server, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let (mut alice, first) = Session::initiate(&a, &server.next_bundle(), b"0", &mut r).expect("initiate");
    let (mut bob, _) = Session::accept(&b, &mut pk, &first, &mut r).expect("accept");
    let m = bob.encrypt(b"r").expect("enc");
    alice.decrypt(&m, &mut r).expect("dec");
    let late: Vec<Vec<u8>> = (0..5).map(|i| alice.encrypt(&[i]).expect("enc")).collect();
    // Bob replies without having read Alice's five, Alice answers on a new chain.
    let m = bob.encrypt(b"r2").expect("enc");
    alice.decrypt(&m, &mut r).expect("dec");
    let fresh = alice.encrypt(b"new chain").expect("enc");
    assert_eq!(bob.decrypt(&fresh, &mut r).expect("dec"), b"new chain");
    assert_eq!(bob.skipped_key_count(), 5);
    for (i, m) in late.iter().enumerate().rev() {
        assert_eq!(bob.decrypt(m, &mut r).expect("late"), [i as u8]);
    }
    assert_eq!(bob.skipped_key_count(), 0);
}
