//! What does it cost a receiver to reject one *unauthenticated* forgery?
//!
//! Message headers are plaintext, so a network attacker (or a server) can see
//! the current chain key, counters and post-quantum epoch and aim a forged
//! packet at the worst case: a counter `max_skip` ahead (the receiver walks
//! the chain before it can check the tag), a fresh ratchet key (one
//! Diffie-Hellman), or a post-quantum header that moves the key exchange
//! (ML-KEM key generation / encapsulation). Public API only.
//!
//! usage: forgery_cost [reps]

use std::time::{Duration, Instant};

use chacha20::ChaCha20Rng;
use pqratchet::pq_ratchet::{
    CHUNK_LEN, CHUNK_TAG_LEN, Chunk, PqHeader, SckaKind, SckaMessage, TripleMessage, TripleRatchet,
};
use pqratchet::primitives::{SharedSecret, dh};
use pqratchet::ratchet::{DoubleRatchet, Header, Message, RatchetConfig};
use rand_core::SeedableRng;

fn avg(f: &mut dyn FnMut(), reps: u32) -> Duration {
    let t = Instant::now();
    for _ in 0..reps {
        f();
    }
    t.elapsed() / reps
}

fn show(label: &str, d: Duration, honest: Duration) {
    let per_s = 1.0 / d.as_secs_f64();
    println!(
        "  {label:<58} {:>9.1} us   {:>9.0} forgeries/s/core   {:>5.1}x an honest decrypt",
        d.as_secs_f64() * 1e6,
        per_s,
        d.as_secs_f64() / honest.as_secs_f64()
    );
}

fn classic(reps: u32) {
    println!("Double Ratchet (default limits: max_skip = 1000)");
    let cfg = RatchetConfig::default();
    let mut r = ChaCha20Rng::from_seed([1; 32]);
    let sk = SharedSecret::from_bytes([5; 32]);
    let bob_key = dh::PrivateKey::generate(&mut r);
    let mut a = DoubleRatchet::init_alice(&sk, vec![1; 64], &bob_key.public_key(), cfg, &mut r).unwrap();
    let mut b = DoubleRatchet::init_bob(&sk, vec![1; 64], bob_key, cfg);
    for _ in 0..3 {
        let m = a.encrypt(b"w").unwrap();
        b.decrypt(&m, &mut r).unwrap();
        let m = b.encrypt(b"w").unwrap();
        a.decrypt(&m, &mut r).unwrap();
    }
    let seen = a.encrypt(b"seen").unwrap();
    b.decrypt(&seen, &mut r).unwrap();
    // honest baseline: encrypt+decrypt pairs on a clone-free path (time the decrypt only)
    let mut honest = Duration::ZERO;
    for _ in 0..200 {
        let m = a.encrypt(b"hello").unwrap();
        let t = Instant::now();
        b.decrypt(&m, &mut r).unwrap();
        honest += t.elapsed();
    }
    let honest = honest / 200;
    println!("  honest decrypt (same chain): {:.1} us", honest.as_secs_f64() * 1e6);

    let junk = vec![0xAB; 48];
    let latest = a.encrypt(b"x").unwrap(); // header template: current dh, current counters
    b.decrypt(&latest, &mut r).unwrap();
    let cases: Vec<(String, Message)> = vec![
        ("same chain, n = nr + 999 (walk 999 keys)".into(), {
            let mut m = latest.clone();
            m.header.n += 1000;
            m.ciphertext = junk.clone();
            m
        }),
        ("same chain, n = nr + 1001 (over the limit)".into(), {
            let mut m = latest.clone();
            m.header.n += 1002;
            m.ciphertext = junk.clone();
            m
        }),
        ("new ratchet key, n = 999 (one DH + 999 keys)".into(), Message {
            header: Header { dh: dh::PublicKey::from_bytes([9; 32]), pn: 0, n: 999 },
            salt: None,
            ciphertext: junk.clone(),
        }),
        ("new ratchet key, n = 0, pn = nr + 1000 (old-chain limit only)".into(), Message {
            header: Header { dh: dh::PublicKey::from_bytes([9; 32]), pn: latest.header.n + 1001, n: 0 },
            salt: None,
            ciphertext: junk.clone(),
        }),
    ];
    let before = b.skipped_key_count();
    for (label, m) in &cases {
        let d = avg(
            &mut || {
                assert!(b.decrypt(m, &mut ChaCha20Rng::from_seed([2; 32])).is_err());
            },
            reps,
        );
        show(label, d, honest);
    }
    assert_eq!(b.skipped_key_count(), before, "forgeries must not store keys");
    let next = a.encrypt(b"still fine").unwrap();
    assert_eq!(b.decrypt(&next, &mut r).unwrap(), b"still fine", "state intact after the flood");
}

fn triple(reps: u32) {
    println!("Triple Ratchet (post-quantum), headers aimed at each post-quantum state");
    let cfg = RatchetConfig::default();
    let mut r = ChaCha20Rng::from_seed([3; 32]);
    let sk = SharedSecret::from_bytes([6; 32]);
    let bob_key = dh::PrivateKey::generate(&mut r);
    let mut a = TripleRatchet::init_alice(&sk, vec![2; 64], &bob_key.public_key(), cfg, &mut r).unwrap();
    let mut b = TripleRatchet::init_bob(&sk, vec![2; 64], bob_key, cfg, &mut r).unwrap();
    let mut worst: Vec<(Duration, String)> = Vec::new();
    let mut honest = Duration::ZERO;
    let mut honest_n = 0u32;
    // Walk the session through several ML-KEM exchanges; at several points, aim forgeries at it.
    for round in 0..230u32 {
        let m = a.encrypt(b"w").unwrap();
        let t = Instant::now();
        b.decrypt(&m, &mut r).unwrap();
        honest += t.elapsed();
        honest_n += 1;
        let reply = b.encrypt(b"w").unwrap();
        a.decrypt(&reply, &mut r).unwrap();
        if round % 23 != 22 {
            continue;
        }
        let state = format!("{b:?}");
        let state_name = state.split("pq_exchange: \"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("?").to_string();
        let ep = b.pq_epoch();
        let last = m; // an authentic header template: current EC key and counters, current PQ epoch/n
        let chunk = Chunk { index: 3, tag: [7; CHUNK_TAG_LEN], data: [8; CHUNK_LEN] };
        let mut grid: Vec<(String, TripleMessage)> = Vec::new();
        for (depth, dlabel) in [(0u64, "same epoch"), (1, "epoch+1"), (2, "epoch+2")] {
            for kind in [SckaKind::None, SckaKind::Ek, SckaKind::Ct] {
                for gap in [1u32, 999] {
                    let mut f = last.clone();
                    f.pq = PqHeader {
                        scka: SckaMessage {
                            epoch: last.pq.scka.epoch + depth,
                            kind,
                            chunk: if kind == SckaKind::None { None } else { Some(chunk) },
                        },
                        n: last.pq.n + gap,
                    };
                    f.ciphertext = vec![0xCD; 48];
                    grid.push((format!("{dlabel}, {kind:?}, pq n+{gap}"), f));
                }
            }
        }
        // also a fresh EC key (one DH) on top of the nastiest pq header
        for (label, f) in grid {
            let before = b.skipped_key_count();
            let d = avg(
                &mut || {
                    let _ = b.decrypt(&f, &mut ChaCha20Rng::from_seed([4; 32]));
                },
                reps.max(5) / 5,
            );
            assert_eq!(b.skipped_key_count(), before, "forgery stored keys");
            worst.push((d, format!("[state {state_name}, epoch {ep}] {label}")));
        }
        let ok = a.encrypt(b"after flood").unwrap();
        assert_eq!(b.decrypt(&ok, &mut r).unwrap(), b"after flood", "state intact after forgeries");
        let reply = b.encrypt(b"w").unwrap();
        a.decrypt(&reply, &mut r).unwrap();
    }
    let honest = honest / honest_n;
    println!("  honest decrypt: {:.1} us", honest.as_secs_f64() * 1e6);
    worst.sort_by(|x, y| y.0.cmp(&x.0));
    println!("  five costliest forgeries seen (of {}):", worst.len());
    for (d, l) in worst.iter().take(5) {
        show(l, *d, honest);
    }
    let cheap = worst.last().unwrap();
    show(&format!("cheapest: {}", cheap.1), cheap.0, honest);
}

fn main() {
    let reps: u32 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(200);
    classic(reps);
    println!();
    triple(reps);
}
