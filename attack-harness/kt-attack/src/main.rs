//! Attacks on cryptarch-kt's verifier logic. Public API only.
//!
//! Part 1: structural mutation batteries. Take an honest answer from the
//! reference log, apply every structural mutation we can think of (drop,
//! duplicate, reorder, bit-flip, off-by-one on every field), and require the
//! verifier to either reject the mutant or return exactly the honest result.
//! Anything else is reported: ACCEPTED-DIFFERENT is a break, ACCEPTED-SAME is
//! malleability (the verifier ignored attacker-controlled bytes).
//!
//! Part 2: semantic attacks (key substitution, split view, rollback,
//! equivocation, key-rotation boundaries, timestamp games, amplification).

use std::collections::BTreeMap;
use std::fmt::Debug;

use chacha20::ChaCha20Rng;
use cryptarch::{IdentityKey, IdentityKeyPair};
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{
    Auditor, AuditResponse, ContactMonitor, ContactResponse, Error, Hash, Ladder, LadderStep, LogConfig,
    LogEntry, LogSigningKey, Monitor, MonitorResponse, ProvenEntry, SearchResponse, Verifier,
};
use rand_core::SeedableRng;

pub const T0: u64 = 1_800_000_000_000;
pub const HOUR: u64 = 60 * 60 * 1000;
pub const DAY: u64 = 24 * HOUR;

// ---------------------------------------------------------------- reporting
#[derive(Default)]
pub struct Tally {
    pub name: String,
    pub tried: usize,
    pub rejected: usize,
    pub same: Vec<String>,
    pub different: Vec<String>,
}

impl Tally {
    pub fn print(&self) {
        println!(
            "  [{}] mutants={} rejected={} ACCEPTED-SAME(malleable)={} ACCEPTED-DIFFERENT(BREAK)={}",
            self.name,
            self.tried,
            self.rejected,
            self.same.len(),
            self.different.len()
        );
        for s in self.same.iter().take(12) {
            println!("      malleable: {s}");
        }
        for s in self.different.iter().take(12) {
            println!("      BREAK: {s}");
        }
    }
}

/// Run `verify` on every mutant. `verify` returns the *observable outcome* on
/// success (a Debug string of everything the client would act on), or an error.
pub fn battery<R: PartialEq>(name: &str, honest: &R, mutants: Vec<(String, R)>, verify: impl Fn(&R) -> Result<String, Error>) -> Tally {
    let want = verify(honest).unwrap_or_else(|e| panic!("[{name}] the honest answer must verify, got {e:?}"));
    let mut t = Tally { name: name.into(), ..Default::default() };
    for (label, m) in mutants {
        if &m == honest {
            continue; // a no-op mutant is not an attack
        }
        t.tried += 1;
        match verify(&m) {
            Err(_) => t.rejected += 1,
            Ok(got) if got == want => t.same.push(label),
            Ok(got) => t.different.push(format!("{label} -> {got}")),
        }
    }
    t
}

// ------------------------------------------------------------ list mutators
pub fn flip(h: &Hash) -> Hash {
    let mut x = *h;
    x[0] ^= 1;
    x[31] ^= 0x80;
    x
}

pub fn list_mutants<T: Clone>(name: &str, v: &[T], mk: impl Fn(&T) -> T, extra: Option<T>) -> Vec<(String, Vec<T>)> {
    let mut out = vec![("empty".to_string(), vec![])];
    for i in 0..v.len() {
        let mut a = v.to_vec();
        a.remove(i);
        out.push((format!("{name}: remove [{i}]"), a));
        let mut a = v.to_vec();
        a.insert(i, v[i].clone());
        out.push((format!("{name}: duplicate [{i}]"), a));
        let mut a = v.to_vec();
        a[i] = mk(&a[i]);
        out.push((format!("{name}: alter [{i}]"), a));
        if i + 1 < v.len() {
            let mut a = v.to_vec();
            a.swap(i, i + 1);
            out.push((format!("{name}: swap [{i}],[{}]", i + 1), a));
        }
    }
    if let Some(e) = extra {
        let mut a = v.to_vec();
        a.push(e.clone());
        out.push((format!("{name}: append"), a));
        let mut a = v.to_vec();
        a.insert(0, e);
        out.push((format!("{name}: prepend"), a));
    }
    if v.len() > 1 {
        let mut a = v.to_vec();
        a.reverse();
        out.push((format!("{name}: reverse"), a));
    }
    out
}

pub fn hashes(name: &str, v: &[Hash]) -> Vec<(String, Vec<Hash>)> {
    list_mutants(name, v, flip, Some([7u8; 32]))
}

// ---------------------------------------------------------- proof mutators
pub fn entry_mutants(name: &str, e: &ProvenEntry) -> Vec<(String, ProvenEntry)> {
    let mut out: Vec<(String, ProvenEntry)> = Vec::new();
    let mut add = |l: String, f: &dyn Fn(&mut ProvenEntry)| {
        let mut m = e.clone();
        f(&mut m);
        out.push((l, m));
    };
    add(format!("{name} index+1"), &|m| m.index += 1);
    if e.index > 0 {
        add(format!("{name} index-1"), &|m| m.index -= 1);
    }
    add(format!("{name} ts+1"), &|m| m.entry.timestamp_ms += 1);
    add(format!("{name} ts-1"), &|m| m.entry.timestamp_ms = m.entry.timestamp_ms.saturating_sub(1));
    add(format!("{name} ts=0"), &|m| m.entry.timestamp_ms = 0);
    add(format!("{name} ts=max"), &|m| m.entry.timestamp_ms = u64::MAX);
    add(format!("{name} prefix_root flip"), &|m| m.entry.prefix_root = flip(&m.entry.prefix_root));
    add(format!("{name} transition toggled"), &|m| {
        m.entry.transition = if m.entry.transition.is_some() { None } else { Some([3; 32]) }
    });
    for (l, h) in hashes(&format!("{name} inclusion"), &e.inclusion) {
        let mut m = e.clone();
        m.inclusion = h;
        out.push((l, m));
    }
    out
}

pub fn step_mutants(name: &str, s: &LadderStep) -> Vec<(String, LadderStep)> {
    let mut out: Vec<(String, LadderStep)> = Vec::new();
    let mut add = |l: String, f: &dyn Fn(&mut LadderStep)| {
        let mut m = s.clone();
        f(&mut m);
        out.push((l, m));
    };
    add(format!("{name} version+1"), &|m| m.version = m.version.wrapping_add(1));
    add(format!("{name} version=max"), &|m| m.version = u32::MAX);
    add(format!("{name} commitment toggled"), &|m| {
        m.commitment = match m.commitment {
            Some(_) => None,
            None => Some([9; 32]),
        }
    });
    add(format!("{name} commitment flip"), &|m| m.commitment = m.commitment.map(|c| flip(&c)));
    add(format!("{name} present bit0 flip"), &|m| m.proof.present[0] ^= 0x80);
    add(format!("{name} present bit255 flip"), &|m| m.proof.present[31] ^= 1);
    add(format!("{name} present all ones"), &|m| m.proof.present = [0xFF; 32]);
    add(format!("{name} present zero"), &|m| m.proof.present = [0; 32]);
    for (l, h) in hashes(&format!("{name} siblings"), &s.proof.siblings) {
        let mut m = s.clone();
        m.proof.siblings = h;
        out.push((l, m));
    }
    out
}

pub fn ladder_mutants(name: &str, l: &Ladder) -> Vec<(String, Ladder)> {
    let mut out: Vec<(String, Ladder)> = Vec::new();
    out.push((format!("{name} index+1"), Ladder { index: l.index + 1, ..l.clone() }));
    if l.index > 0 {
        out.push((format!("{name} index-1"), Ladder { index: l.index - 1, ..l.clone() }));
    }
    for k in 0..4u8 {
        if k != l.kind {
            out.push((format!("{name} kind {}->{k}", l.kind), Ladder { kind: k, ..l.clone() }));
        }
    }
    for (n2, steps) in list_mutants(&format!("{name} steps"), &l.steps, |s| step_mutants("x", s).remove(0).1, None) {
        out.push((n2, Ladder { steps, ..l.clone() }));
    }
    for (i, s) in l.steps.iter().enumerate() {
        for (n2, m) in step_mutants(&format!("{name} step[{i}]"), s) {
            let mut steps = l.steps.clone();
            steps[i] = m;
            out.push((n2, Ladder { steps, ..l.clone() }));
        }
    }
    out
}

pub fn proof_mutants(
    p: &cryptarch_kt::CombinedProof,
) -> Vec<(String, cryptarch_kt::CombinedProof)> {
    let mut out: Vec<(String, cryptarch_kt::CombinedProof)> = Vec::new();
    for (l, entries) in list_mutants("entries", &p.entries, |e| ProvenEntry { index: e.index + 1, ..e.clone() }, None) {
        out.push((l, cryptarch_kt::CombinedProof { entries, ladders: p.ladders.clone() }));
    }
    for (i, e) in p.entries.iter().enumerate() {
        for (l, m) in entry_mutants(&format!("entry[{i}]@{}", e.index), e) {
            let mut entries = p.entries.clone();
            entries[i] = m;
            out.push((l, cryptarch_kt::CombinedProof { entries, ladders: p.ladders.clone() }));
        }
    }
    for (l, ladders) in list_mutants("ladders", &p.ladders, |x| Ladder { index: x.index + 1, ..x.clone() }, None) {
        out.push((l, cryptarch_kt::CombinedProof { entries: p.entries.clone(), ladders }));
    }
    for (i, lad) in p.ladders.iter().enumerate() {
        for (l, m) in ladder_mutants(&format!("ladder[{i}]@{}k{}", lad.index, lad.kind), lad) {
            let mut ladders = p.ladders.clone();
            ladders[i] = m;
            out.push((l, cryptarch_kt::CombinedProof { entries: p.entries.clone(), ladders }));
        }
    }
    out
}

// ------------------------------------------------------------------ world
pub struct World {
    pub rng: ChaCha20Rng,
    pub log: ReferenceLog,
    pub keys: BTreeMap<&'static str, IdentityKey>,
}

impl World {
    pub fn new(seed: u8, rmw: u64) -> Self {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
        log.set_rmw_ms(rmw);
        let mut keys = BTreeMap::new();
        for n in ["alice", "alice2", "bob", "carol", "mallory"] {
            keys.insert(n, IdentityKeyPair::generate(&mut rng).public().clone());
        }
        World { rng, log, keys, }
    }
    pub fn cfg(&self, rmw: u64) -> LogConfig {
        let mut c = LogConfig::new(self.log.public_key().clone());
        c.rmw_ms = rmw;
        // KT_ATTACK_HEAD_LAG_MS=18446744073709551615 switches the backdating check off (the old behaviour).
        if let Some(v) = std::env::var("KT_ATTACK_HEAD_LAG_MS").ok().and_then(|v| v.parse().ok()) {
            c.max_head_lag_ms = v;
        }
        c
    }
    pub fn publish(&mut self, label: &str, who: &str) {
        let k = self.keys[who].clone();
        self.log.publish(label.as_bytes(), &k, &mut self.rng).expect("publish");
    }
    pub fn seal(&mut self, ts: u64) {
        self.log.seal(ts, &mut self.rng).expect("seal");
    }
}

/// A small history: 8 hourly epochs, alice rotates once, others join.
pub fn history(w: &mut World) -> u64 {
    let mut t = T0;
    w.publish("alice", "alice");
    w.publish("bob", "bob");
    w.seal(t);
    for e in 1..8u64 {
        t += HOUR;
        match e {
            2 => w.publish("carol", "carol"),
            4 => w.publish("alice", "alice2"),
            6 => w.publish("bob", "mallory"), // bob rotates too
            _ => {}
        }
        w.seal(t);
    }
    t
}

fn search_outcome(v: &mut Verifier, label: &[u8], r: &SearchResponse, now: u64) -> Result<String, Error> {
    v.search(label, r, now).map(|o| format!("{o:?} head={:?}", v.head().map(|h| (h.tree_size, h.root))))
}

fn search_battery(rmw: u64, known: u64, label: &str, label_in_answer: &str) -> Tally {
    let mut w = World::new(31, rmw);
    let t = history(&mut w);
    let now = t + 1;
    // pre-state: a verifier that already follows the log up to `known`
    let mut pre = Verifier::new(w.cfg(rmw));
    if known > 0 {
        let r = w.log.search(b"carol", 0).expect("s");
        // follow to `known` by asking the log for the head at that size: use head_at
        let _ = r;
        let head = w.log.head_at(known).expect("head").clone();
        pre.update_head(&cryptarch_kt::HeadUpdate { head, consistency: vec![] }).expect("first head");
    }
    let resp = w.log.search(label_in_answer.as_bytes(), pre.known_size()).expect("search");
    let l = label.to_string();
    let verify = move |r: &SearchResponse| {
        let mut v = pre.clone();
        search_outcome(&mut v, l.as_bytes(), r, now)
    };
    let mut mutants: Vec<(String, SearchResponse)> = Vec::new();
    for (n, c) in hashes("consistency", &resp.update.consistency) {
        let mut m = resp.clone();
        m.update.consistency = c;
        mutants.push((n, m));
    }
    {
        let mut m = resp.clone();
        m.update.head.root = flip(&m.update.head.root);
        mutants.push(("head root flip".into(), m));
        let mut m = resp.clone();
        m.update.head.tree_size += 1;
        mutants.push(("head size+1".into(), m));
        let mut m = resp.clone();
        m.update.head.key_id = flip(&m.update.head.key_id);
        mutants.push(("head key_id flip".into(), m));
    }
    mutants.push(("value dropped".into(), SearchResponse { value: None, ..resp.clone() }));
    if let Some(v) = &resp.value {
        let mut m = resp.clone();
        m.value.as_mut().unwrap().version += 1;
        mutants.push(("value version+1".into(), m));
        if v.version > 0 {
            let mut m = resp.clone();
            m.value.as_mut().unwrap().version -= 1;
            mutants.push(("value version-1".into(), m));
        }
        let mut m = resp.clone();
        m.value.as_mut().unwrap().identity = w.keys["mallory"].clone();
        mutants.push(("value identity swapped".into(), m));
        let mut m = resp.clone();
        m.value.as_mut().unwrap().opening[0] ^= 1;
        mutants.push(("value opening flip".into(), m));
    }
    for (n, p) in proof_mutants(&resp.proof) {
        let mut m = resp.clone();
        m.proof = p;
        mutants.push((n, m));
    }
    battery(&format!("search rmw={}h known={} label={}", rmw / HOUR, known, label), &resp, mutants, verify)
}

// ------------------------------------------------------------------- main
fn main() {
    let which = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let want = |n: &str| which == "all" || which == n;
    let mut breaks = 0usize;
    let mut tallies: Vec<Tally> = Vec::new();
    if want("sweep") {
        let mut bad = Vec::new();
        for seed in 0..=255u8 {
            let mut w = World::new(seed, 0);
            let t = history(&mut w);
            for label in ["alice", "bob", "carol", "nobody"] {
                let mut v = Verifier::new(w.cfg(0));
                let r = w.log.search(label.as_bytes(), 0).unwrap();
                if let Err(e) = v.search(label.as_bytes(), &r, t + 1) {
                    bad.push((seed, label, e));
                }
            }
        }
        println!("honest-answer failures over 256 seeds x 4 labels: {} {:?}", bad.len(), &bad[..bad.len().min(10)]);
    }
    if want("dbg2") {
        let mut w = World::new(31, 0);
        let t = history(&mut w);
        let r = w.log.search(b"alice", 0).unwrap();
        let mut v = Verifier::new(w.cfg(0));
        println!("direct: {:?}", v.search(b"alice", &r, t + 1).map(|o| o.map(|x| x.version)));
        let pre = Verifier::new(w.cfg(0));
        let mut v2 = pre.clone();
        println!("via clone: {:?}", v2.search(b"alice", &r, t + 1).map(|o| o.map(|x| x.version)));
        let mut v3 = pre.clone();
        println!("via helper: {:?}", search_outcome(&mut v3, b"alice", &r, t + 1));
        println!("resp head size {} entries {} ladders {}", r.update.head.tree_size, r.proof.entries.len(), r.proof.ladders.len());
    }
    if want("search") {
        println!("== Part 1a: search answers, every structural mutation");
        for (rmw, known) in [(0, 0), (0, 3), (HOUR * 3, 0), (HOUR * 3, 5), (DAY, 0)] {
            for label in ["alice", "bob", "carol", "nobody"] {
                tallies.push(search_battery(rmw, known, label, label));
            }
        }
        for t in &tallies {
            t.print();
            breaks += t.different.len();
        }
    }
    let rest = sem::run(&which);
    breaks += rest;
    println!("\nTOTAL BREAKS: {breaks}");
    let _ = (Auditor::new as fn(LogConfig) -> Auditor, std::any::type_name::<(AuditResponse, MonitorResponse, ContactResponse, ContactMonitor, Monitor, LogEntry)>());
}

mod sem;
