//! Targeted logic attacks: tampered bundles, replay, reflection, cross-session injection,
//! skipped-message flood, identity downgrade, and a randomized lossy-network simulation.
#![allow(deprecated)]
use std::time::Instant;

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::session::SessionOptions;
use cryptarch::{Error, IdentityKeyPair, Session, StorageKey, wire};
use rand_core::SeedableRng;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}
fn ranges(v: &[usize]) -> String {
    let mut out = vec![];
    let mut i = 0;
    while i < v.len() {
        let s = v[i];
        let mut e = s;
        while i + 1 < v.len() && v[i + 1] == e + 1 {
            i += 1;
            e = v[i];
        }
        out.push(if s == e { format!("{s}") } else { format!("{s}-{e}") });
        i += 1;
    }
    out.join(", ")
}
fn hdr(s: &str) {
    println!("\n### {s}");
}

fn s1_bundle_tamper() {
    hdr("S1  every single-bit flip of a prekey bundle -> does Session::initiate still accept it?");
    let mut r = rng(1);
    let alice = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let (mut up, _pk) = PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 2, kem_one_time_prekeys: 2 }, &mut r);
    let bytes = wire::encode_bundle(&up.next_bundle());
    println!("bundle is {} bytes", bytes.len());
    for pq in [false, true] {
        let mut accepted = vec![];
        let mut decoded = 0usize;
        for i in 0..bytes.len() {
            let mut hit = false;
            for bit in 0..8 {
                let mut b = bytes.clone();
                b[i] ^= 1 << bit;
                if let Ok(bundle) = wire::decode_bundle(&b) {
                    decoded += 1;
                    let ok = if pq {
                        Session::initiate_pq(&alice, &bundle, b"x", &mut rng(9)).is_ok()
                    } else {
                        Session::initiate(&alice, &bundle, b"x", &mut rng(9)).is_ok()
                    };
                    hit |= ok;
                }
            }
            if hit {
                accepted.push(i);
            }
        }
        println!("  {}: {} flips parsed; byte offsets where a flip is STILL ACCEPTED by initiate: [{}]", if pq { "pq   " } else { "class" }, decoded, ranges(&accepted));
    }
}

fn s2_replay() {
    hdr("S2  replay of the first (prekey) message to Bob");
    for (label, opks) in [("with one-time prekeys", 2usize), ("WITHOUT one-time prekeys", 0)] {
        let mut r = rng(2);
        let alice = IdentityKeyPair::generate(&mut r);
        let bob = IdentityKeyPair::generate(&mut r);
        let (mut up, mut pk) = PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: opks, kem_one_time_prekeys: opks }, &mut r);
        let (mut a, m0) = Session::initiate(&alice, &up.next_bundle(), b"secret order: pay 100", &mut r).unwrap();
        let (mut b1, p1) = Session::accept(&bob, &mut pk, &m0, &mut r).unwrap();
        // Bob replies and they chat, so the first session has moved on
        let reply = b1.encrypt(b"ack").unwrap();
        a.decrypt(&reply, &mut r).unwrap();
        let again = Session::accept(&bob, &mut pk, &m0, &mut r);
        match again {
            Ok((mut b2, p2)) => {
                println!("  {label}: REPLAY ACCEPTED -> second independent session created; plaintext re-delivered = {}", p1 == p2);
                // can the replayed session talk to alice? (it should be a ghost session)
                let g = b2.encrypt(b"ghost");
                println!("     ghost session can encrypt: {:?}; same handshake_id: {}", g.is_ok(), b1.handshake_id() == b2.handshake_id());
            }
            Err(e) => println!("  {label}: replay refused with {e:?}"),
        }
    }
}

fn s3_reflection_cross_session() {
    hdr("S3  reflection and cross-session injection");
    let mut r = rng(3);
    let alice = IdentityKeyPair::generate(&mut r);
    let carol = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let (mut up, mut pk) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
    let (mut a, m0) = Session::initiate(&alice, &up.next_bundle(), b"hi", &mut r).unwrap();
    let (mut b, _) = Session::accept(&bob, &mut pk, &m0, &mut r).unwrap();
    let (mut c, m0c) = Session::initiate(&carol, &up.next_bundle(), b"hi", &mut r).unwrap();
    let (mut bc, _) = Session::accept(&bob, &mut pk, &m0c, &mut r).unwrap();
    let ma = a.encrypt(b"from alice").unwrap();
    let mb = b.encrypt(b"from bob").unwrap();
    let mc = c.encrypt(b"from carol").unwrap();
    println!("  alice decrypts her own message      -> {:?}", a.decrypt(&ma, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    println!("  bob decrypts his own message        -> {:?}", b.decrypt(&mb, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    println!("  carol's msg into bob<->alice session -> {:?}", b.decrypt(&mc, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    println!("  alice's msg into bob<->carol session -> {:?}", bc.decrypt(&ma, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    println!("  bob->alice msg into alice<->carol-ish: carol decrypts bob's msg for alice -> {:?}", c.decrypt(&mb, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    println!("  genuine still ok: {:?} {:?}", b.decrypt(&ma, &mut r).map(|p| String::from_utf8_lossy(&p).into_owned()), a.decrypt(&mb, &mut r).map(|p| String::from_utf8_lossy(&p).into_owned()));
}

fn s4_skip_flood() {
    hdr("S4  skipped-message flood / state-exhaustion");
    for pq in [false, true] {
        let mut r = rng(4);
        let alice = IdentityKeyPair::generate(&mut r);
        let bob = IdentityKeyPair::generate(&mut r);
        let (mut up, mut pk) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
        let (mut a, m0) =
            if pq { Session::initiate_pq(&alice, &up.next_bundle(), b"hi", &mut r).unwrap() } else { Session::initiate(&alice, &up.next_bundle(), b"hi", &mut r).unwrap() };
        let (mut b, _) = Session::accept(&bob, &mut pk, &m0, &mut r).unwrap();
        let msgs: Vec<Vec<u8>> = (0..5000).map(|i| a.encrypt(format!("m{i}").as_bytes()).unwrap()).collect();
        let t = Instant::now();
        let far = b.decrypt(&msgs[4000], &mut r);
        println!("  [{}] deliver msg #4000 first: {:?} in {:?}; skipped_keys={}", if pq { "pq" } else { "classic" }, far.as_ref().map(|_| "ok").map_err(|e| e), t.elapsed(), b.skipped_key_count());
        let t = Instant::now();
        let near = b.decrypt(&msgs[900], &mut r);
        println!("        deliver msg #900 after: {:?} in {:?}; skipped_keys={}", near.as_ref().map(|_| "ok").map_err(|e| e), t.elapsed(), b.skipped_key_count());
        // step through in jumps of 900 to try to pile up skipped keys
        let mut idx = 900;
        let mut worst = 0;
        while idx + 900 < msgs.len() {
            idx += 900;
            let _ = b.decrypt(&msgs[idx], &mut r);
            worst = worst.max(b.skipped_key_count());
        }
        println!("        leapfrog by 900s: max skipped_key_count seen = {worst} (cap should be 2000)");
        // can an attacker-proof state still read in-order messages?
        let ok = b.decrypt(&msgs[1], &mut r);
        println!("        early message #1 still readable: {:?}", ok.as_ref().map(|_| "ok").map_err(|e| e));
    }
}

fn s5_bundle_substitution_and_downgrade() {
    hdr("S5  malicious server: bundle substitution, identity pinning, PQ->classic downgrade");
    let mut r = rng(5);
    let alice = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let mallory = IdentityKeyPair::generate(&mut r);
    let (mut bup, _bpk) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
    let (mut mup, mut mpk) = PreKeySecrets::generate(&mallory, PreKeyOptions::default(), &mut r);
    // (a) server swaps Bob's bundle for Mallory's, no pin
    let (a1, m0) = Session::initiate(&alice, &mup.next_bundle(), b"to bob?", &mut r).unwrap();
    let (m_sess, pt) = Session::accept(&mallory, &mut mpk, &m0, &mut r).unwrap();
    println!("  (a) no pin: Alice talks to Mallory thinking it is Bob; Mallory reads {:?}", String::from_utf8_lossy(&pt));
    println!("      safety numbers equal to Bob's view? alice-vs-mallory sn == alice-vs-bob sn: {}", {
        let (a2, _) = Session::initiate(&alice, &bup.next_bundle(), b"x", &mut r).unwrap();
        a1.safety_number() == a2.safety_number()
    });
    let _ = m_sess;
    // (b) pinned to Bob: swapped bundle must be refused
    let opts = SessionOptions { pinned_peer: Some(bob.public().clone()), ..Default::default() };
    println!("  (b) pinned to Bob, bundle from Mallory -> {:?}", Session::initiate_with_options(&alice, &mup.next_bundle(), b"x", &opts, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    println!("      pinned to Bob, genuine bundle      -> {:?}", Session::initiate_with_options(&alice, &bup.next_bundle(), b"x", &opts, &mut r).map(|_| "ok").map_err(|e| e));
    // (c) downgrade: attacker presents classic identity with the SAME Ed25519 key as Bob's hybrid identity
    let secret = bob.to_secret_bytes();
    let classic_bob = IdentityKeyPair::from_secret_bytes(&secret[32..]).unwrap();
    let (mut cup, _cpk) = PreKeySecrets::generate(&classic_bob, PreKeyOptions::default(), &mut r);
    println!("  (c) pinned hybrid Bob, bundle from classic-only identity w/ same Ed25519 key -> {:?}", Session::initiate_with_options(&alice, &cup.next_bundle(), b"x", &opts, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    // (d) Bob's side: classic-initiated session accepted when Bob wants PQ
    let carol = IdentityKeyPair::generate(&mut r);
    let (mut up, mut pk) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
    let (_, mc) = Session::initiate(&carol, &up.next_bundle(), b"classic", &mut r).unwrap();
    let (bs, _) = Session::accept(&bob, &mut pk, &mc, &mut r).unwrap();
    println!("  (d) Bob accepts classic-ratchet initiation silently; has_pq_ratchet={} (documented: app must check)", bs.has_pq_ratchet());
    // (e) require_initiator_signature
    let ropts = SessionOptions { require_initiator_signature: true, ..Default::default() };
    let (_, mc2) = Session::initiate(&carol, &up.next_bundle(), b"unsigned", &mut r).unwrap();
    println!("  (e) Bob requires initiator signature, unsigned initiation -> {:?}", Session::accept_with_options(&bob, &mut pk, &mc2, &ropts, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
}

fn s6_rollback() {
    hdr("S6  rollback of saved session state (documented limitation) -> what does an attacker with an old blob get?");
    let mut r = rng(6);
    let key = StorageKey::from_bytes([3; 32]);
    let alice = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let (mut up, mut pk) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
    let (mut a, m0) = Session::initiate(&alice, &up.next_bundle(), b"hi", &mut r).unwrap();
    let (mut b, _) = Session::accept(&bob, &mut pk, &m0, &mut r).unwrap();
    let old = b.export_encrypted(&key, &mut r).unwrap();
    let m1 = a.encrypt(b"one").unwrap();
    let pt = b.decrypt(&m1, &mut r).unwrap();
    println!("  bob read {:?}, now rolls back to the old blob", String::from_utf8_lossy(&pt));
    let mut b_old = Session::import_encrypted(&key, &old, &mut r).unwrap();
    println!("  replay of already-read message into rolled-back bob -> {:?}  (accepting = replay window reopened)", b_old.decrypt(&m1, &mut r).map(|_| "ACCEPTED").map_err(|e| e));
    // two sends from rolled-back state: key reuse?
    let r1 = b.encrypt(b"bob says A").unwrap();
    let r2 = b_old.encrypt(b"bob says B").unwrap();
    println!("  bob (live) and bob (rolled back) each send a reply: ciphertext prefixes equal = {}", r1[..40.min(r1.len())] == r2[..40.min(r2.len())]);
    println!("  alice decrypts live reply: {:?}", a.decrypt(&r1, &mut r).map(|p| String::from_utf8_lossy(&p).into_owned()).map_err(|e| e));
    println!("  alice decrypts rolled-back reply after that: {:?}", a.decrypt(&r2, &mut r).map(|p| String::from_utf8_lossy(&p).into_owned()).map_err(|e| e));
}

// ------------- randomized lossy network -------------
struct Lcg(u64);
impl Lcg {
    fn n(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, k: u64) -> u64 {
        self.n() % k
    }
}

fn win() -> u64 { std::env::var("WINDOW").ok().and_then(|v| v.parse().ok()).unwrap_or(u64::MAX) }

fn s7_network_sim(convos: u64, steps: usize) {
    hdr(&format!("S7  randomized lossy network: {convos} conversations x {steps} steps (drop / delay / reorder / duplicate / restart)"));
    let key = StorageKey::from_bytes([9; 32]);
    let mut stats = std::collections::BTreeMap::<String, u64>::new();
    let mut bad = 0u64;
    for pq in [false, true] {
        for c in 0..convos {
            let mut l = Lcg(c * 7919 + if pq { 1 } else { 2 });
            let mut r = rng((c % 250) as u8 + 1);
            let alice = IdentityKeyPair::generate(&mut r);
            let bob = IdentityKeyPair::generate(&mut r);
            let (mut up, mut pk) = PreKeySecrets::generate(&bob, PreKeyOptions::default(), &mut r);
            let (mut a, m0) = if pq { Session::initiate_pq(&alice, &up.next_bundle(), b"hello", &mut r).unwrap() } else { Session::initiate(&alice, &up.next_bundle(), b"hello", &mut r).unwrap() };
            let (mut b, _) = Session::accept(&bob, &mut pk, &m0, &mut r).unwrap();
            // in-flight queues: (plaintext, bytes)
            let mut to_b: Vec<(String, Vec<u8>)> = vec![];
            let mut to_a: Vec<(String, Vec<u8>)> = vec![];
            let mut seen_a = std::collections::HashSet::new();
            let mut seen_b = std::collections::HashSet::new();
            let mut counter = 0u64;
            for _ in 0..steps {
                match l.below(10) {
                    0..=2 => {
                        counter += 1;
                        let pt = format!("a{counter}");
                        if let Ok(ct) = a.encrypt(pt.as_bytes()) { to_b.push((pt, ct)); }
                    }
                    3..=5 => {
                        counter += 1;
                        let pt = format!("b{counter}");
                        if b.can_send() {
                            if let Ok(ct) = b.encrypt(pt.as_bytes()) { to_a.push((pt, ct)); }
                        }
                    }
                    6 | 7 => {
                        // deliver one (random, so reordering) message to b
                        if !to_b.is_empty() {
                            let i = l.below((to_b.len() as u64).min(win())) as usize;
                            let (pt, ct) = if l.below(5) == 0 && std::env::var("NODUP").is_err() { to_b[i].clone() } else { to_b.remove(i) }; // 20%: duplicate (leave in queue)
                            let dup = seen_b.contains(&pt);
                            match b.decrypt(&ct, &mut r) {
                                Ok(got) => {
                                    if got != pt.as_bytes() { bad += 1; println!("  !! WRONG PLAINTEXT pq={pq} convo={c}: expected {pt} got {:?}", String::from_utf8_lossy(&got)); }
                                    if dup { bad += 1; println!("  !! DUPLICATE ACCEPTED pq={pq} convo={c}: {pt}"); }
                                    seen_b.insert(pt);
                                    *stats.entry(format!("pq={pq} deliver->b ok")).or_default() += 1;
                                }
                                Err(e) => { *stats.entry(format!("pq={pq} deliver->b {e:?}{}", if dup { " (dup)" } else { "" })).or_default() += 1; }
                            }
                        }
                    }
                    8 => {
                        if !to_a.is_empty() {
                            let i = l.below((to_a.len() as u64).min(win())) as usize;
                            let (pt, ct) = if l.below(5) == 0 && std::env::var("NODUP").is_err() { to_a[i].clone() } else { to_a.remove(i) };
                            let dup = seen_a.contains(&pt);
                            match a.decrypt(&ct, &mut r) {
                                Ok(got) => {
                                    if got != pt.as_bytes() { bad += 1; println!("  !! WRONG PLAINTEXT pq={pq} convo={c}: expected {pt} got {:?}", String::from_utf8_lossy(&got)); }
                                    if dup { bad += 1; println!("  !! DUPLICATE ACCEPTED pq={pq} convo={c}: {pt}"); }
                                    seen_a.insert(pt);
                                    *stats.entry(format!("pq={pq} deliver->a ok")).or_default() += 1;
                                }
                                Err(e) => { *stats.entry(format!("pq={pq} deliver->a {e:?}{}", if dup { " (dup)" } else { "" })).or_default() += 1; }
                            }
                        }
                    }
                    _ => {
                        // drop a random in-flight message, or restart one side from saved state
                        match l.below(3) {
                            0 if !to_b.is_empty() && std::env::var("NODROP").is_err() => { let i = l.below(to_b.len() as u64) as usize; to_b.remove(i); }
                            1 if !to_a.is_empty() && std::env::var("NODROP").is_err() => { let i = l.below(to_a.len() as u64) as usize; to_a.remove(i); }
                            _ if std::env::var("NORESTART").is_ok() => {}
                            _ => {
                                if l.below(2) == 0 {
                                    let blob = a.export_encrypted(&key, &mut r).unwrap();
                                    a = Session::import_encrypted(&key, &blob, &mut r).unwrap();
                                } else {
                                    let blob = b.export_encrypted(&key, &mut r).unwrap();
                                    b = Session::import_encrypted(&key, &blob, &mut r).unwrap();
                                }
                                *stats.entry(format!("pq={pq} restart")).or_default() += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    for (k, v) in &stats { println!("  {k:<48} {v}"); }
    println!("  integrity violations (wrong plaintext / duplicate accepted): {bad}");
}

fn main() {
    let which = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let want = |n: &str| which == "all" || which == n;
    if want("s1") { s1_bundle_tamper(); }
    if want("s2") { s2_replay(); }
    if want("s3") { s3_reflection_cross_session(); }
    if want("s4") { s4_skip_flood(); }
    if want("s5") { s5_bundle_substitution_and_downgrade(); }
    if want("s6") { s6_rollback(); }
    if want("s7") { s7_network_sim(150, 600); }
}
