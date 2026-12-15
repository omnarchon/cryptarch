//! dudect timing checks for pqratchet's glue code (docs/SPEC.md §24).
//!
//! Each check splits inputs into two classes that would take different
//! times if the code under test branched on, or indexed memory by, a secret.
//! dudect then runs Welch's t-test on the two timing distributions:
//! `|max t|` below 5 means no leak was found, above 10 is a near-certain
//! leak. A passing check is evidence, not proof.
//!
//! `leaky_control` is a deliberately non-constant-time comparison: it
//! *must* fail, which shows the harness can see a leak on this machine.
//!
//! ```sh
//! cd ct-checks && cargo run --release                 # all checks
//! cd ct-checks && cargo run --release -- --filter kdf # a subset
//! ```

use std::cell::RefCell;
use std::hint::black_box;

use chacha20::ChaCha20Rng;
use dudect_bencher::{BenchRng, Class, CtRunner, ctbench_main};
use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::primitives::kem::{mlkem768, mlkem1024};
use pqratchet::primitives::{SharedSecret, dh};
use pqratchet::{IdentityKeyPair, Session, StorageKey, ct_hooks};
use rand::RngExt;
use rand_core::SeedableRng;

const N: usize = 100_000;

fn bytes32(rng: &mut BenchRng) -> [u8; 32] {
    let mut b = [0u8; 32];
    rng.fill(&mut b);
    b
}

/// Left: all-zero secret input. Right: random. A KDF whose time depends on
/// the key's bits or zero bytes would show here.
fn classes<T>(rng: &mut BenchRng, n: usize, mut make: impl FnMut(Class, &mut BenchRng) -> T) -> Vec<(Class, T)> {
    (0..n)
        .map(|_| {
            let c = if rng.random::<bool>() { Class::Left } else { Class::Right };
            (c, make(c, rng))
        })
        .collect()
}

fn secret_for(c: Class, rng: &mut BenchRng) -> [u8; 32] {
    match c {
        Class::Left => [0u8; 32],
        Class::Right => bytes32(rng),
    }
}

/// Positive control: early-exit slice comparison. Must show a leak.
fn leaky_control(runner: &mut CtRunner, rng: &mut BenchRng) {
    let base = vec![0x5au8; 4096];
    let inputs = classes(rng, N, |c, _| {
        let mut v = base.clone();
        if matches!(c, Class::Right) {
            v[0] ^= 1;
        }
        v
    });
    for (c, v) in inputs {
        runner.run_one(c, || black_box(black_box(&v[..]) == black_box(&base[..])));
    }
}

/// `SharedSecret == SharedSecret` (subtle): equal vs. differing in byte 0.
fn shared_secret_eq(runner: &mut CtRunner, rng: &mut BenchRng) {
    let inputs = classes(rng, N, |c, rng| {
        let a = bytes32(rng);
        let mut b = a;
        if matches!(c, Class::Right) {
            b[0] ^= 1;
        }
        (SharedSecret::from_bytes(a), SharedSecret::from_bytes(b))
    });
    for (c, (a, b)) in inputs {
        runner.run_one(c, || black_box(black_box(&a) == black_box(&b)));
    }
}

/// Chain-key KDF (HMAC-SHA-256): all-zero vs. random chain key.
fn kdf_ck(runner: &mut CtRunner, rng: &mut BenchRng) {
    let inputs = classes(rng, N, secret_for);
    for (c, ck) in inputs {
        runner.run_one(c, || black_box(ct_hooks::kdf_ck(black_box(&ck))));
    }
}

/// Root-key KDF (HKDF-SHA-256): all-zero vs. random DH output.
fn kdf_rk(runner: &mut CtRunner, rng: &mut BenchRng) {
    let rk = bytes32(rng);
    let inputs = classes(rng, N, secret_for);
    for (c, dh) in inputs {
        runner.run_one(c, || black_box(ct_hooks::kdf_rk(black_box(&rk), black_box(&dh))));
    }
}

/// `KDF_HYBRID(ec_mk, pq_mk)`: all-zero vs. random post-quantum key.
fn kdf_hybrid(runner: &mut CtRunner, rng: &mut BenchRng) {
    let ec = bytes32(rng);
    let inputs = classes(rng, N, secret_for);
    for (c, pq) in inputs {
        runner.run_one(c, || black_box(ct_hooks::hybrid(black_box(&ec), black_box(&pq))));
    }
}

/// X25519 wrapper incl. the contributory check: a fixed private key with
/// a fixed peer key (Left) vs. random peer keys (Right).
fn x25519(runner: &mut CtRunner, rng: &mut BenchRng) {
    let mut r = ChaCha20Rng::from_seed(bytes32(rng));
    let sk = dh::PrivateKey::generate(&mut r);
    let fixed = dh::PrivateKey::generate(&mut r).public_key();
    let inputs = classes(rng, N / 4, |c, _| match c {
        Class::Left => fixed,
        Class::Right => dh::PrivateKey::generate(&mut r).public_key(),
    });
    for (c, pk) in inputs {
        runner.run_one(c, || black_box(sk.diffie_hellman(black_box(&pk)).is_ok()));
    }
}

/// ML-KEM decapsulation wrapper: valid ciphertext (Left) vs. one with a
/// flipped bit, which takes the implicit-rejection path (Right). Both must
/// take the same time, or the FO transform leaks.
macro_rules! kem_check {
    ($fn:ident, $m:ident) => {
        fn $fn(runner: &mut CtRunner, rng: &mut BenchRng) {
            let mut r = ChaCha20Rng::from_seed(bytes32(rng));
            let dk = $m::DecapsulationKey::generate(&mut r);
            let ek = dk.encapsulation_key();
            let (ct, _) = ek.encapsulate(&mut r);
            let mut bad = ct.clone();
            bad[10] ^= 0x01;
            let inputs = classes(rng, N / 3, |c, _| c);
            for (c, _) in inputs {
                let input = if matches!(c, Class::Left) { &ct } else { &bad };
                runner.run_one(c, || black_box(dk.decapsulate(black_box(input)).is_ok()));
            }
        }
    };
}
kem_check!(mlkem768_decapsulate, mlkem768);
kem_check!(mlkem1024_decapsulate, mlkem1024);

struct Pair {
    alice: Session,
    bob: Session,
}

fn pair(seed: [u8; 32], pq: bool) -> Pair {
    let mut r = ChaCha20Rng::from_seed(seed);
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let (mut up, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let bundle = up.next_bundle();
    let (mut alice, m0) = if pq {
        Session::initiate_pq(&a, &bundle, b"m0", &mut r).expect("initiate")
    } else {
        Session::initiate(&a, &bundle, b"m0", &mut r).expect("initiate")
    };
    let (mut bob, _) = Session::accept(&b, &mut pk, &m0, &mut r).expect("accept");
    let m1 = bob.encrypt(b"m1").expect("encrypt");
    alice.decrypt(&m1, &mut r).expect("decrypt");
    Pair { alice, bob }
}

/// `Session::decrypt` rejecting a forgery: a bit flipped in the first
/// ciphertext byte (Left) vs. in the last tag byte (Right). Both fail
/// authentication; an early-exit tag check would make them differ. The
/// session is unchanged on failure, so one session serves every sample.
fn session_reject(runner: &mut CtRunner, rng: &mut BenchRng, pq: bool) {
    let mut p = pair(bytes32(rng), pq);
    let msg = p.alice.encrypt(&[0x42; 64]).expect("encrypt");
    let tag_end = msg.len() - 1;
    let ct_start = msg.len() - 16 - 64;
    let mut left = msg.clone();
    left[ct_start] ^= 1;
    let mut right = msg;
    right[tag_end] ^= 1;
    // `run_one` takes `Fn`; decrypt needs `&mut`. Failed decrypts leave
    // the session unchanged, so sharing it through a RefCell is fine.
    let bob = RefCell::new(p.bob);
    let r = RefCell::new(ChaCha20Rng::from_seed([1; 32]));
    let inputs = classes(rng, N / 2, |c, _| c);
    for (c, _) in inputs {
        let input = if matches!(c, Class::Left) { &left } else { &right };
        runner.run_one(c, || black_box(bob.borrow_mut().decrypt(black_box(input), &mut *r.borrow_mut()).is_err()));
    }
}

fn session_reject_forgery(runner: &mut CtRunner, rng: &mut BenchRng) {
    session_reject(runner, rng, false);
}

fn pq_session_reject_forgery(runner: &mut CtRunner, rng: &mut BenchRng) {
    session_reject(runner, rng, true);
}

/// `Session::import_encrypted` with a blob tampered at its first
/// ciphertext byte (Left) vs. its last tag byte (Right).
fn storage_reject_tampered(runner: &mut CtRunner, rng: &mut BenchRng) {
    let p = pair(bytes32(rng), false);
    let mut r = ChaCha20Rng::from_seed([2; 32]);
    let key = StorageKey::from_bytes(bytes32(rng));
    let blob = p.alice.export_encrypted(&key, &mut r).expect("export");
    let mut left = blob.clone();
    left[38] ^= 1; // first byte after the 38-byte prefix
    let mut right = blob;
    let end = right.len() - 1;
    right[end] ^= 1;
    let inputs = classes(rng, N / 2, |c, _| c);
    for (c, _) in inputs {
        let input = if matches!(c, Class::Left) { &left } else { &right };
        runner.run_one(c, || {
            black_box(Session::import_encrypted(&key, black_box(input), &mut ChaCha20Rng::from_seed([3; 32])).is_err())
        });
    }
}

ctbench_main!(
    leaky_control,
    shared_secret_eq,
    kdf_ck,
    kdf_rk,
    kdf_hybrid,
    x25519,
    mlkem768_decapsulate,
    mlkem1024_decapsulate,
    session_reject_forgery,
    pq_session_reject_forgery,
    storage_reject_tampered
);
