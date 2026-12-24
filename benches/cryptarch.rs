//! Criterion benchmarks: `cargo bench --all-features`.
//!
//! Fixed seeds, so every run measures the same work. Results from one
//! machine are recorded in `docs/BENCHMARKS.md`.

#![allow(missing_docs, clippy::unwrap_used)]

use core::hint::black_box;

use chacha20::ChaCha20Rng;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use cryptarch::handshake::{self, PreKeyOptions, PreKeySecrets};
use cryptarch::primitives::aead::{Aead, ChaCha20Poly1305};
use cryptarch::primitives::kem::{mlkem768, mlkem1024};
use cryptarch::primitives::{dh, sign};
use cryptarch::{IdentityKeyPair, Session, StorageKey, wire};
use rand_core::SeedableRng;

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([7; 32])
}

fn primitives(c: &mut Criterion) {
    let mut r = rng();
    let mut g = c.benchmark_group("primitives");

    let a = dh::PrivateKey::generate(&mut r);
    let b = dh::PrivateKey::generate(&mut r).public_key();
    g.bench_function("x25519_dh", |bn| bn.iter(|| a.diffie_hellman(black_box(&b)).unwrap()));

    let sk = sign::SigningKey::generate(&mut r);
    let vk = sk.verifying_key();
    let sig = sk.sign(b"bench");
    g.bench_function("ed25519_verify", |bn| bn.iter(|| vk.verify(black_box(b"bench"), &sig).unwrap()));

    macro_rules! kem {
        ($m:ident, $name:literal) => {
            g.bench_function(concat!($name, "_keygen"), |bn| bn.iter(|| $m::DecapsulationKey::generate(&mut r)));
            let dk = $m::DecapsulationKey::generate(&mut r);
            let ek = dk.encapsulation_key();
            g.bench_function(concat!($name, "_encapsulate"), |bn| bn.iter(|| ek.encapsulate(&mut r)));
            let (ct, _) = ek.encapsulate(&mut r);
            g.bench_function(concat!($name, "_decapsulate"), |bn| bn.iter(|| dk.decapsulate(black_box(&ct)).unwrap()));
        };
    }
    kem!(mlkem768, "mlkem768");
    kem!(mlkem1024, "mlkem1024");

    let key = [1u8; 32];
    let nonce = [2u8; 12];
    for size in [64usize, 1024, 64 * 1024] {
        let pt = vec![0x42u8; size];
        let ct = ChaCha20Poly1305::seal(&key, &nonce, b"", &pt).unwrap();
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_with_input(BenchmarkId::new("chacha20poly1305_open", size), &ct, |bn, ct| {
            bn.iter(|| ChaCha20Poly1305::open(&key, &nonce, b"", black_box(ct)).unwrap())
        });
    }
    g.finish();
}

fn handshake(c: &mut Criterion) {
    let mut r = rng();
    let mut g = c.benchmark_group("handshake");
    let alice = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let opts = PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 };
    g.bench_function("prekeys_generate_1+1", |bn| bn.iter(|| PreKeySecrets::generate(&bob, opts, &mut r)));

    let (mut up, _) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
    let bundle = up.next_bundle();
    g.bench_function("pqxdh_initiate", |bn| {
        bn.iter(|| handshake::initiate(&alice, black_box(&bundle), &mut r).unwrap())
    });

    // Bob's side, with only last-resort prekeys so the same message can be
    // accepted again and again.
    let (mut up, mut pk) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 }, &mut r);
    let (_, initial) = handshake::initiate(&alice, &up.next_bundle(), &mut r).unwrap();
    g.bench_function("pqxdh_accept", |bn| bn.iter(|| handshake::accept(&bob, &mut pk, black_box(&initial)).unwrap()));

    let bytes = wire::encode_bundle(&bundle);
    g.bench_function("decode_bundle", |bn| bn.iter(|| wire::decode_bundle(black_box(&bytes)).unwrap()));
    g.bench_function("bundle_verify", |bn| bn.iter(|| black_box(&bundle).verify().unwrap()));
    g.finish();
}

fn pair(pq: bool) -> (Session, Session, ChaCha20Rng) {
    let mut r = rng();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let (mut up, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let bundle = up.next_bundle();
    let (mut alice, m0) = if pq {
        Session::initiate_pq(&a, &bundle, b"m0", &mut r).unwrap()
    } else {
        Session::initiate(&a, &bundle, b"m0", &mut r).unwrap()
    };
    let (mut bob, _) = Session::accept(&b, &mut pk, &m0, &mut r).unwrap();
    let m1 = bob.encrypt(b"m1").unwrap();
    alice.decrypt(&m1, &mut r).unwrap();
    (alice, bob, r)
}

fn session(c: &mut Criterion) {
    let mut g = c.benchmark_group("session");
    for (label, pq) in [("classic", false), ("pq", true)] {
        let mut r = rng();
        let a = IdentityKeyPair::generate(&mut r);
        let b = IdentityKeyPair::generate(&mut r);
        g.bench_function(BenchmarkId::new("initiate_and_accept", label), |bn| {
            bn.iter_batched(
                || {
                    PreKeySecrets::generate(
                        &b,
                        PreKeyOptions { one_time_prekeys: 1, kem_one_time_prekeys: 1 },
                        &mut rng(),
                    )
                },
                |(mut up, mut pk)| {
                    let mut r = rng();
                    let bundle = up.next_bundle();
                    let (_, m0) = if pq {
                        Session::initiate_pq(&a, &bundle, b"hi", &mut r).unwrap()
                    } else {
                        Session::initiate(&a, &bundle, b"hi", &mut r).unwrap()
                    };
                    Session::accept(&b, &mut pk, &m0, &mut r).unwrap()
                },
                criterion::BatchSize::SmallInput,
            )
        });

        // One message one way: encrypt on one side, decrypt on the other
        // (symmetric ratchet step only).
        for size in [64usize, 1024, 64 * 1024] {
            let (mut alice, mut bob, mut r) = pair(pq);
            let pt = vec![0x42u8; size];
            g.throughput(Throughput::Bytes(size as u64));
            g.bench_with_input(BenchmarkId::new(format!("{label}_send_receive"), size), &pt, |bn, pt| {
                bn.iter(|| {
                    let m = alice.encrypt(pt).unwrap();
                    bob.decrypt(&m, &mut r).unwrap()
                })
            });
        }
        g.throughput(Throughput::Elements(2));

        // A full round trip: every message turns the DH ratchet (and, for
        // post-quantum sessions, moves the ML-KEM exchange along).
        let (mut alice, mut bob, mut r) = pair(pq);
        g.bench_function(BenchmarkId::new("round_trip_64B", label), |bn| {
            bn.iter(|| {
                let m = alice.encrypt(&[0u8; 64]).unwrap();
                bob.decrypt(&m, &mut r).unwrap();
                let m = bob.encrypt(&[0u8; 64]).unwrap();
                alice.decrypt(&m, &mut r).unwrap()
            })
        });

        let (alice, _, mut r) = pair(pq);
        let key = StorageKey::generate(&mut r);
        g.throughput(Throughput::Elements(1));
        g.bench_function(BenchmarkId::new("export_encrypted", label), |bn| {
            bn.iter(|| alice.export_encrypted(&key, &mut r).unwrap())
        });
        let blob = alice.export_encrypted(&key, &mut r).unwrap();
        g.bench_function(BenchmarkId::new("import_encrypted", label), |bn| {
            bn.iter(|| Session::import_encrypted(&key, black_box(&blob), &mut rng()).unwrap())
        });
    }
    g.finish();
}

criterion_group!(benches, primitives, handshake, session);
criterion_main!(benches);
