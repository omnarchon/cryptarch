//! Stable-Rust structure-biased mutation harness for cryptarch.
//! Mirrors the invariants of the repo's cargo-fuzz targets, but mutates *valid*
//! seeds (so it gets past the AEAD / signature checks far more often than random
//! bytes would) and biases mutations toward the unauthenticated header region.
//!
//! usage: harness <target|all> <iterations> <seed>

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use chacha20::ChaCha20Rng;
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
use cryptarch::sealed::{self, Opened, RecipientKeyPair};
use cryptarch::{IdentityKeyPair, Padding, Session, StorageKey, wire};
use rand_core::SeedableRng;

const KEY: [u8; 32] = [7; 32];
const NOW: u64 = 1_800_000_000;

fn crng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([42; 32])
}

// ---------------- tiny deterministic PRNG for mutation choices ----------------
struct Mrng(u64);
impl Mrng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn pos(m: &mut Mrng, len: usize) -> usize {
    // 60% of the time aim at the unauthenticated header region.
    if len == 0 {
        return 0;
    }
    if m.below(10) < 6 { m.below(len.min(160)) } else { m.below(len) }
}

fn mutate(seed: &[u8], others: &[Vec<u8>], m: &mut Mrng) -> Vec<u8> {
    let mut b = seed.to_vec();
    let n_ops = 1 + m.below(3);
    for _ in 0..n_ops {
        match m.below(10) {
            0 if !b.is_empty() => {
                let p = pos(m, b.len());
                b[p] ^= 1 << m.below(8);
            }
            1 if !b.is_empty() => {
                let p = pos(m, b.len());
                b[p] = m.next() as u8;
            }
            2 => {
                let l = match m.below(4) {
                    0 => 0,
                    1 => b.len().saturating_sub(1),
                    2 => m.below(b.len() + 1),
                    _ => m.below(160.min(b.len() + 1)),
                };
                b.truncate(l);
            }
            3 => {
                let k = if m.below(8) == 0 { 1 + m.below(70_000) } else { 1 + m.below(64) };
                for _ in 0..k {
                    b.push(m.next() as u8);
                }
            }
            4 => {
                let p = m.below(b.len() + 1);
                let k = 1 + m.below(32);
                let ins: Vec<u8> = (0..k).map(|_| m.next() as u8).collect();
                b.splice(p..p, ins);
            }
            5 if b.len() > 1 => {
                let p = m.below(b.len());
                let k = 1 + m.below((b.len() - p).min(64));
                b.drain(p..p + k);
            }
            6 if !b.is_empty() => {
                // overwrite a 1/2/4/8-byte field with an interesting value (length / counter lies)
                let w = [1usize, 2, 4, 8][m.below(4)];
                let p = pos(m, b.len());
                let vals: [u64; 9] = [0, 1, 0x7f, 0x80, 0xff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, u64::MAX];
                let v = vals[m.below(vals.len())];
                let bytes = v.to_be_bytes();
                for i in 0..w {
                    if p + i < b.len() {
                        b[p + i] = bytes[8 - w + i];
                    }
                }
            }
            7 if !others.is_empty() && !b.is_empty() => {
                let o = &others[m.below(others.len())];
                if !o.is_empty() {
                    let p = m.below(b.len());
                    let q = m.below(o.len());
                    let k = 1 + m.below((o.len() - q).min(128));
                    b.truncate(p);
                    b.extend_from_slice(&o[q..q + k]);
                    // keep tail of the original sometimes
                    if m.below(2) == 0 {
                        let t = m.below(seed.len());
                        b.extend_from_slice(&seed[t..]);
                    }
                }
            }
            8 if b.len() > 2 => {
                let p = m.below(b.len());
                let k = 1 + m.below((b.len() - p).min(64));
                let chunk: Vec<u8> = b[p..p + k].to_vec();
                let at = m.below(b.len());
                b.splice(at..at, chunk);
            }
            9 if !b.is_empty() => {
                let p = pos(m, b.len());
                let k = 1 + m.below((b.len() - p).min(48));
                for x in &mut b[p..p + k] {
                    *x = 0;
                }
            }
            _ => {}
        }
    }
    b
}

// ---------------- fixtures ----------------
struct World {
    name: &'static str,
    bob_secret: Vec<u8>,
    prekeys: Vec<u8>,
    bob_session: Vec<u8>,
    prekey_message: Vec<u8>,
    message: Vec<u8>,
    bundle: Vec<u8>,
    pq_prekey_message: Vec<u8>,
    pq_bob_session: Vec<u8>,
    pq_message: Vec<u8>,
    pq_message_early: Vec<u8>, // genuine pq message for a fresh (epoch 0) session
    pq_bob_session_early: Vec<u8>,
    sealed_keys: RecipientKeyPair,
    envelope: Vec<u8>,
}

fn world(classic: bool) -> World {
    let mut r = crng();
    let key = StorageKey::from_bytes(KEY);
    let (alice, bob) = if classic {
        (IdentityKeyPair::generate_classic(&mut r), IdentityKeyPair::generate_classic(&mut r))
    } else {
        (IdentityKeyPair::generate(&mut r), IdentityKeyPair::generate(&mut r))
    };
    let (mut up, mut pk) =
        PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 4, kem_one_time_prekeys: 4 }, &mut r);
    let prekeys = pk.export_encrypted(&key, &mut r).expect("export");
    let bundle = wire::encode_bundle(&up.next_bundle());
    let (mut a, m0) = Session::initiate(&alice, &up.next_bundle(), b"m0", &mut r).expect("init");
    let (b, _) = Session::accept(&bob, &mut pk, &m0, &mut r).expect("accept");
    let message = a.encrypt(b"m1").expect("enc");
    let (mut pa, p0) = Session::initiate_pq(&alice, &up.next_bundle(), b"p0", &mut r).expect("init pq");
    let (mut pb, _) = Session::accept(&bob, &mut pk, &p0, &mut r).expect("accept pq");
    // early snapshot: fresh pq session, next genuine message
    let pq_message_early = pa.encrypt(b"e1").expect("enc");
    let pq_bob_session_early = pb.export_encrypted(&key, &mut r).expect("export");
    // restore fresh pa: advance in lockstep so both stay in sync
    pb.decrypt(&pq_message_early, &mut r).expect("dec");
    for _ in 0..55 {
        let m = pb.encrypt(b"x").expect("enc");
        pa.decrypt(&m, &mut r).expect("dec");
        let m = pa.encrypt(b"y").expect("enc");
        pb.decrypt(&m, &mut r).expect("dec");
    }
    let pq_message = pa.encrypt(b"m1").expect("enc");
    // sealed sender needs hybrid identities (a classic one gives InvalidKey), so use separate ones
    let s_bob = IdentityKeyPair::generate(&mut r);
    let s_alice = IdentityKeyPair::generate(&mut r);
    let (sealed_keys, public) = RecipientKeyPair::generate(&s_bob, 1, NOW + 3600, NOW, &mut r).expect("gen");
    let to = public.verify(s_bob.public(), NOW).expect("verify");
    let envelope = sealed::seal(&to, s_alice.public(), b"m", Padding::default(), NOW, &mut r).expect("seal");
    World {
        name: if classic { "classic-identity" } else { "hybrid-identity" },
        bob_secret: bob.to_secret_bytes().to_vec(),
        prekeys,
        bob_session: b.export_encrypted(&key, &mut r).expect("export"),
        prekey_message: m0,
        message,
        bundle,
        pq_prekey_message: p0,
        pq_bob_session: pb.export_encrypted(&key, &mut r).expect("export"),
        pq_message,
        pq_message_early,
        pq_bob_session_early,
        sealed_keys,
        envelope,
    }
}

// ---------------- reporting ----------------
#[derive(Default)]
struct Stats {
    iters: u64,
    ok: u64,
    err: u64,
    panics: u64,
    violations: u64,
    slowest: Duration,
    slowest_input: Vec<u8>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn save(tag: &str, n: u64, data: &[u8]) {
    let dir = std::env::var("HARNESS_FINDINGS").unwrap_or_else(|_| "findings".into());
    let dir = dir.as_str();
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(format!("{dir}/{tag}-{n}.bin"), data);
}

fn run<F: FnMut(&[u8]) -> Result<bool, String>>(
    label: &str,
    seeds: &[Vec<u8>],
    iters: u64,
    seed: u64,
    mut f: F,
) -> Stats {
    let mut m = Mrng(seed);
    let mut st = Stats::default();
    let mut shown = 0;
    for i in 0..iters {
        let base = &seeds[m.below(seeds.len())];
        let input = if i < seeds.len() as u64 { seeds[i as usize].clone() } else { mutate(base, seeds, &mut m) };
        let t = Instant::now();
        let res = catch_unwind(AssertUnwindSafe(|| f(&input)));
        let el = t.elapsed();
        if el > st.slowest {
            st.slowest = el;
            st.slowest_input = input.clone();
        }
        st.iters += 1;
        match res {
            Ok(Ok(true)) => st.ok += 1,
            Ok(Ok(false)) => st.err += 1,
            Ok(Err(msg)) => {
                st.violations += 1;
                save(&format!("{label}-violation"), st.violations, &input);
                if shown < 5 {
                    shown += 1;
                    println!("  VIOLATION [{label}] iter {i}: {msg}\n    input({} bytes) head: {}", input.len(), hex(&input[..input.len().min(48)]));
                }
            }
            Err(_) => {
                st.panics += 1;
                save(&format!("{label}-panic"), st.panics, &input);
                if shown < 5 {
                    shown += 1;
                    println!("  PANIC [{label}] iter {i}: input({} bytes) head: {}", input.len(), hex(&input[..input.len().min(48)]));
                }
            }
        }
    }
    println!(
        "  [{label}] iters={} accepted={} rejected={} PANICS={} VIOLATIONS={} slowest={:?} ({} bytes)",
        st.iters,
        st.ok,
        st.err,
        st.panics,
        st.violations,
        st.slowest,
        st.slowest_input.len()
    );
    if st.slowest > Duration::from_millis(500) {
        save(&format!("{label}-slow"), 0, &st.slowest_input);
    }
    st
}

// ---------------- targets ----------------
fn t_wire(w: &World, iters: u64, seed: u64) -> Stats {
    let seeds = vec![
        w.prekey_message.clone(),
        w.message.clone(),
        w.bundle.clone(),
        w.pq_prekey_message.clone(),
        w.pq_message.clone(),
        w.pq_message_early.clone(),
        w.envelope.clone(),
    ];
    run(&format!("{}/wire_decode", w.name), &seeds, iters, seed, |data| {
        let _ = wire::kind(data);
        let v = wire::version(data).ok();
        let mut any = false;
        macro_rules! canon {
            ($dec:expr, $enc:expr, $what:literal) => {
                if let Ok(x) = $dec {
                    any = true;
                    let Some(v) = v else { return Err(format!("{} parsed but version() failed", $what)) };
                    let re = $enc(&x, v).map_err(|e| format!("{} re-encode failed: {e:?}", $what))?;
                    if re != data {
                        return Err(format!("{} NOT canonical: decode→encode differs ({} vs {} bytes)", $what, re.len(), data.len()));
                    }
                }
            };
        }
        canon!(wire::decode_message(data), |x, v| wire::encode_message_version(x, v), "message");
        canon!(wire::decode_prekey_message(data), |x, v| wire::encode_prekey_message_version(x, v), "prekey_message");
        canon!(wire::decode_pq_message(data), |x, v| wire::encode_pq_message_version(x, v), "pq_message");
        canon!(wire::decode_pq_prekey_message(data), |x, v| wire::encode_pq_prekey_message_version(x, v), "pq_prekey_message");
        if let Ok(b) = wire::decode_bundle(data) {
            any = true;
            if wire::encode_bundle(&b) != data {
                return Err("bundle NOT canonical".into());
            }
        }
        if let Ok(u) = wire::decode_identity_upgrade(data) {
            any = true;
            if wire::encode_identity_upgrade(&u).map_err(|e| format!("{e:?}"))? != data {
                return Err("identity_upgrade NOT canonical".into());
            }
        }
        if let Ok(k) = sealed::RecipientKey::from_bytes(data) {
            if k.to_bytes() != data {
                return Err("recipient key NOT canonical".into());
            }
        }
        let _ = sealed::key_id(data);
        let _ = wire::decode_incoming(data);
        Ok(any)
    })
}

fn t_decrypt(w: &World, pq: bool, iters: u64, seed: u64) -> Stats {
    let key = StorageKey::from_bytes(KEY);
    let (session_blob, genuine, label) = if pq {
        (&w.pq_bob_session, &w.pq_message, "pq_decrypt")
    } else {
        (&w.bob_session, &w.message, "decrypt")
    };
    let mut seeds = vec![genuine.clone()];
    if pq {
        seeds.push(w.pq_message_early.clone());
    }
    seeds.push(w.message.clone());
    seeds.push(w.pq_message.clone());
    let genuine_pt: &[u8] = b"m1";
    run(&format!("{}/{label}", w.name), &seeds, iters, seed, |data| {
        let mut bob = Session::import_encrypted(&key, session_blob, &mut crng()).map_err(|e| format!("import {e:?}"))?;
        let mut r = crng();
        match bob.decrypt(data, &mut r) {
            Ok(pt) => {
                if data != genuine.as_slice() {
                    return Err(format!(
                        "ACCEPTED a message that is not byte-identical to the genuine one (len {} vs {}); plaintext len {}",
                        data.len(),
                        genuine.len(),
                        pt.len()
                    ));
                }
                Ok(true)
            }
            Err(_) => {
                // state must be unchanged: the genuine message still decrypts
                match bob.decrypt(genuine, &mut r) {
                    Ok(pt) if pt == genuine_pt => Ok(false),
                    Ok(_) => Err("genuine message decrypted to WRONG plaintext after failed decrypt".into()),
                    Err(e) => Err(format!("failed decrypt CORRUPTED session state: genuine now fails with {e:?}")),
                }
            }
        }
    })
}

fn t_accept(w: &World, iters: u64, seed: u64) -> Stats {
    let key = StorageKey::from_bytes(KEY);
    let seeds = vec![w.prekey_message.clone(), w.pq_prekey_message.clone(), w.message.clone()];
    run(&format!("{}/accept", w.name), &seeds, iters, seed, |data| {
        let bob = IdentityKeyPair::from_secret_bytes(&w.bob_secret).map_err(|e| format!("{e:?}"))?;
        let mut pk = PreKeySecrets::import_encrypted(&key, &w.prekeys).map_err(|e| format!("{e:?}"))?;
        let before = (pk.one_time_prekey_count(), pk.kem_one_time_prekey_count());
        match Session::accept(&bob, &mut pk, data, &mut crng()) {
            Ok(_) => {
                if data != w.prekey_message.as_slice() && data != w.pq_prekey_message.as_slice() && data != w.message.as_slice() {
                    return Err(format!("ACCEPTED a mutated handshake message ({} bytes)", data.len()));
                }
                Ok(true)
            }
            Err(_) => {
                let after = (pk.one_time_prekey_count(), pk.kem_one_time_prekey_count());
                if after != before {
                    return Err(format!("failed accept CONSUMED one-time prekeys {before:?} -> {after:?}"));
                }
                Ok(false)
            }
        }
    })
}

fn t_storage(w: &World, iters: u64, seed: u64) -> Stats {
    let key = StorageKey::from_bytes(KEY);
    let seeds = vec![w.bob_session.clone(), w.pq_bob_session.clone(), w.prekeys.clone()];
    run(&format!("{}/storage_import", w.name), &seeds, iters, seed, |data| {
        let a = Session::import_encrypted(&key, data, &mut crng());
        let b = PreKeySecrets::import_encrypted(&key, data);
        let c = IdentityKeyPair::import_encrypted(&key, data);
        let d = cryptarch::storage::fuzz_seal_and_import(&key, data);
        Ok(a.is_ok() || b.is_ok() || c.is_ok() || d)
    })
}

fn t_sealed(w: &World, iters: u64, seed: u64) -> Stats {
    let seeds = vec![w.envelope.clone()];
    run(&format!("{}/sealed_open", w.name), &seeds, iters, seed, |data| {
        let r = sealed::open(&w.sealed_keys, data, NOW);
        let ok = matches!(r, Ok(Opened::Message(_)));
        if ok && data != w.envelope.as_slice() {
            return Err("sealed::open ACCEPTED a mutated envelope".into());
        }
        if !matches!(sealed::open(&w.sealed_keys, &w.envelope, NOW), Ok(Opened::Message(_))) {
            return Err("genuine envelope stopped opening after a hostile one".into());
        }
        Ok(ok)
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target = args.get(1).map(String::as_str).unwrap_or("all");
    let iters: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let seed: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
    let worlds = [world(false), world(true)];
    std::panic::set_hook(Box::new(|_| {}));
    let mut total = (0u64, 0u64);
    let t0 = Instant::now();
    for w in worlds {
        println!("== world: {} ==", w.name);
        let mut all = vec![];
        let want = |n: &str| target == "all" || target == n;
        if want("wire") {
            all.push(t_wire(&w, iters * 5, seed));
        }
        if want("decrypt") {
            all.push(t_decrypt(&w, false, iters, seed));
        }
        if want("pq_decrypt") {
            all.push(t_decrypt(&w, true, iters, seed));
        }
        if want("accept") {
            all.push(t_accept(&w, iters, seed));
        }
        if want("storage") {
            all.push(t_storage(&w, iters, seed));
        }
        if want("sealed") {
            all.push(t_sealed(&w, iters, seed));
        }
        for s in all {
            total.0 += s.panics;
            total.1 += s.violations;
        }
    }
    println!("TOTAL panics={} violations={} elapsed={:?}", total.0, total.1, t0.elapsed());
}
