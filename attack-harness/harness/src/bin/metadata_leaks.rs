//! Does the wire hide what the docs say it hides? Public API only.
//! 1. wire length vs plaintext length, per session type (padded hybrid, unpadded classic, PQ)
//! 2. cover messages vs real messages: same length? same wire shape?
//! 3. the first (prekey) message: does its length depend on the plaintext?
#![allow(deprecated)]
use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::{IdentityKeyPair, Session, wire};
use rand_core::SeedableRng;
use std::collections::BTreeMap;

fn sess(classic: bool, pq: bool, seed: u8) -> (Session, Session, ChaCha20Rng) {
    let mut r = ChaCha20Rng::from_seed([seed; 32]);
    let (a, b) = if classic { (IdentityKeyPair::generate_classic(&mut r), IdentityKeyPair::generate_classic(&mut r)) } else { (IdentityKeyPair::generate(&mut r), IdentityKeyPair::generate(&mut r)) };
    let (mut up, mut pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let (mut sa, m0) = if pq { Session::initiate_pq(&a, &up.next_bundle(), b"hi", &mut r).unwrap() } else { Session::initiate(&a, &up.next_bundle(), b"hi", &mut r).unwrap() };
    let (mut sb, _) = Session::accept(&b, &mut pk, &m0, &mut r).unwrap();
    let rep = sb.encrypt(b"r").unwrap();
    sa.decrypt(&rep, &mut r).unwrap();
    (sa, sb, r)
}

fn main() {
    for (label, classic, pq) in [("hybrid identity (padded by default)", false, false), ("hybrid + PQ ratchet", false, true), ("classic identity (unpadded, documented)", true, false)] {
        let (mut a, mut b, mut r) = sess(classic, pq, 1);
        let mut by_len: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for l in 0..=2500usize {
            let m = a.encrypt(&vec![7u8; l]).unwrap();
            by_len.entry(m.len()).or_default().push(l);
            b.decrypt(&m, &mut r).unwrap();
        }
        let distinct = by_len.len();
        let worst_bucket = by_len.values().map(|v| v.len()).max().unwrap();
        println!("{label}: plaintext 0..=2500 -> {distinct} distinct wire lengths; largest bucket hides {worst_bucket} plaintext sizes");
        let sizes: Vec<_> = by_len.keys().take(4).collect();
        println!("   first wire lengths: {sizes:?}");
        if !classic {
            // cover vs real at equal content length
            let mut diff = 0;
            for l in [0usize, 10, 100, 253, 254, 255, 700, 2000] {
                let real = a.encrypt(&vec![1u8; l]).unwrap();
                b.decrypt(&real, &mut r).unwrap();
                let cover = a.encrypt_cover(l).unwrap();
                let got = b.decrypt_received(&cover, &mut r).unwrap();
                assert!(got.is_cover());
                if real.len() != cover.len() { diff += 1; println!("   !! cover({l}) is {} bytes but real({l}) is {}", cover.len(), real.len()); }
                // shape: same kind byte / version byte
                if wire::kind(&real).unwrap() != wire::kind(&cover).unwrap() || wire::version(&real).unwrap() != wire::version(&cover).unwrap() { diff += 1; println!("   !! cover/real differ in header kind/version"); }
            }
            println!("   cover vs real: {} distinguishing differences in length/kind/version", diff);
        }
    }
    // first message length vs plaintext
    let mut r = ChaCha20Rng::from_seed([9; 32]);
    let a = IdentityKeyPair::generate(&mut r); let b = IdentityKeyPair::generate(&mut r);
    let (mut up, _pk) = PreKeySecrets::generate(&b, PreKeyOptions::default(), &mut r);
    let mut lens = BTreeMap::new();
    for l in [0usize, 1, 50, 200, 254, 255, 1000, 4000] {
        let (_, m0) = Session::initiate(&a, &up.next_bundle(), &vec![0u8; l], &mut r).unwrap();
        lens.insert(l, m0.len());
    }
    println!("first (prekey) message length by plaintext length: {lens:?}");
}
