//! Part 1b/2: monitor, contact-monitor and auditor batteries, exhaustive
//! consistency proofs, and semantic attacks.

use std::panic::{AssertUnwindSafe, catch_unwind};

use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{
    AuditResponse, Auditor, ContactMonitor, ContactResponse, Error, HeadUpdate, KeyTransition, LogConfig, LogEntry,
    LogKeys, LogSigningKey, Monitor, MonitorResponse, SearchResponse, VersionUpdate, Verifier, compare_heads,
};

use crate::{DAY, HOUR, T0, Tally, World, battery, flip, hashes, history, list_mutants, proof_mutants};

fn hex(b: &[u8]) -> String {
    b.iter().take(16).map(|x| format!("{x:02x}")).collect::<String>() + &format!("..({}b)", b.len())
}

fn fold(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf29ce484222325u64, |h, x| (h ^ u64::from(*x)).wrapping_mul(0x100000001b3))
}

/// Everything observable about a verifier: the head it holds.
fn vstate(v: &Verifier) -> String {
    format!("{:?}", v.head().map(|h| (h.tree_size, h.root)))
}

// ------------------------------------------------------------ consistency
/// Every (old, new) pair up to 40: the honest proof is accepted; every
/// mutation of it, and every proof for another pair, is refused.
fn consistency_exhaustive() -> usize {
    println!("\n== Part 1b: RFC 9162 consistency proofs, all (old,new) up to 40");
    let mut w = World::new(9, 0);
    w.publish("alice", "alice");
    let mut t = T0;
    for _ in 0..40 {
        w.seal(t);
        t += HOUR;
    }
    let cfg = w.cfg(0);
    let head = |n: u64| w.log.head_at(n).expect("head").clone();
    let (mut honest_ok, mut honest_bad, mut mut_total, mut mut_acc, mut wrong_acc) = (0, 0, 0, 0, 0);
    let mut examples = Vec::new();
    for old in 1..=40u64 {
        let mut pre = Verifier::new(cfg.clone());
        pre.update_head(&HeadUpdate { head: head(old), consistency: vec![] }).expect("first head");
        for new in old..=40u64 {
            let proof = w.log.consistency(old, new);
            let upd = |c: Vec<[u8; 32]>| HeadUpdate { head: head(new), consistency: c };
            let try_it = |c: Vec<[u8; 32]>| pre.clone().update_head(&upd(c)).is_ok();
            if try_it(proof.clone()) {
                honest_ok += 1;
            } else {
                honest_bad += 1;
                examples.push(format!("honest proof REFUSED old={old} new={new}"));
            }
            for (name, m) in hashes("proof", &proof) {
                if m == proof {
                    continue;
                }
                mut_total += 1;
                if try_it(m) {
                    mut_acc += 1;
                    if examples.len() < 10 {
                        examples.push(format!("mutated proof ACCEPTED old={old} new={new}: {name}"));
                    }
                }
            }
            // a valid proof for a different pair
            for (o2, n2) in [(old, new + 1), (old + 1, new), (old.saturating_sub(1).max(1), new), (old, new.saturating_sub(1).max(old))] {
                if (o2, n2) == (old, new) || n2 > 40 || o2 > n2 {
                    continue;
                }
                let p2 = w.log.consistency(o2, n2);
                if p2 != proof {
                    mut_total += 1;
                    if try_it(p2) {
                        wrong_acc += 1;
                        examples.push(format!("proof for ({o2},{n2}) ACCEPTED for ({old},{new})"));
                    }
                }
            }
        }
    }
    println!(
        "  honest proofs accepted {honest_ok}, refused {honest_bad}; mutants tried {mut_total}: mutated-accepted {mut_acc}, wrong-pair-accepted {wrong_acc}"
    );
    for e in examples.iter().take(10) {
        println!("    {e}");
    }
    (honest_bad + mut_acc + wrong_acc) as usize
}

// ----------------------------------------------------------------- monitor
fn monitor_battery() -> Tally {
    let mut w = World::new(33, 3 * HOUR);
    let alice = w.keys["alice"].clone();
    let alice2 = w.keys["alice2"].clone();
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(alice);
    m.expect(alice2);
    let t = history(&mut w);
    let now = t + 1;
    let v0 = Verifier::new(w.cfg(3 * HOUR));
    let resp = w.log.monitor(&m.request(), 0, 100).expect("monitor");
    let mut mutants: Vec<(String, MonitorResponse)> = Vec::new();
    for (n, c) in hashes("consistency", &resp.update.consistency) {
        let mut x = resp.clone();
        x.update.consistency = c;
        mutants.push((n, x));
    }
    for (n, u) in list_mutants("updates", &resp.updates, |u: &VersionUpdate| VersionUpdate { entry: u.entry + 1, ..u.clone() }, None) {
        let mut x = resp.clone();
        x.updates = u;
        mutants.push((n, x));
    }
    for (i, u) in resp.updates.iter().enumerate() {
        let mut variants: Vec<(String, VersionUpdate)> = Vec::new();
        variants.push((format!("update[{i}] entry+1"), VersionUpdate { entry: u.entry + 1, ..u.clone() }));
        if u.entry > 0 {
            variants.push((format!("update[{i}] entry-1"), VersionUpdate { entry: u.entry - 1, ..u.clone() }));
        }
        let mut a = u.clone();
        a.value.version += 1;
        variants.push((format!("update[{i}] version+1"), a));
        let mut a = u.clone();
        a.value.identity = w.keys["mallory"].clone();
        variants.push((format!("update[{i}] identity->mallory"), a));
        let mut a = u.clone();
        a.value.opening[0] ^= 1;
        variants.push((format!("update[{i}] opening flip"), a));
        for (n, vu) in variants {
            let mut x = resp.clone();
            x.updates[i] = vu;
            mutants.push((n, x));
        }
    }
    for (n, p) in proof_mutants(&resp.proof) {
        let mut x = resp.clone();
        x.proof = p;
        mutants.push((n, x));
    }
    {
        let mut x = resp.clone();
        x.update.head.root = flip(&x.update.head.root);
        mutants.push(("head root flip".into(), x));
    }
    battery("monitor (alice, 2 versions, rmw 3h)", &resp, mutants, move |r| {
        let (mut mm, mut v) = (m.clone(), v0.clone());
        let p = mm.verify(&mut v, r, now)?;
        Ok(format!("{p:?} mon={} head={}", fold(&mm.to_bytes()), vstate(&v)))
    })
}

// ------------------------------------------------------- contact monitor
fn contact_battery() -> Tally {
    // rmw = one day, hourly entries: Bob finds alice's newest key (made 2 hours ago) right of every
    // distinguished entry, so he must keep monitoring it.
    let mut w = World::new(35, DAY);
    let mut t = T0;
    w.publish("alice", "alice");
    for e in 0..40u64 {
        if e == 37 {
            w.publish("alice", "alice2");
        }
        w.seal(t);
        t += HOUR;
    }
    let now = t;
    let mut v = Verifier::new(w.cfg(DAY));
    let r = w.log.search(b"alice", 0).expect("search");
    let found = v.search(b"alice", &r, now).expect("search ok").expect("present");
    let entry = found.monitor.expect("the new key is right of every distinguished entry");
    let mut cm = ContactMonitor::new(b"alice").expect("cm");
    cm.add(&entry).expect("add");
    // the log grows by a few entries, then Bob runs contact monitoring
    for _ in 0..6 {
        w.seal(t);
        t += HOUR;
    }
    let now = t;
    let resp: ContactResponse = w.log.contact_monitor(&cm.request(), v.known_size()).expect("cm resp");
    let mut mutants: Vec<(String, ContactResponse)> = Vec::new();
    for (n, c) in hashes("consistency", &resp.update.consistency) {
        let mut x = resp.clone();
        x.update.consistency = c;
        mutants.push((n, x));
    }
    for (n, p) in proof_mutants(&resp.proof) {
        let mut x = resp.clone();
        x.proof = p;
        mutants.push((n, x));
    }
    battery("contact monitor", &resp, mutants, move |r| {
        let (mut c, mut vv) = (cm.clone(), v.clone());
        let done = c.verify(&mut vv, r, now)?;
        Ok(format!("done={done} cm={} head={}", fold(&c.to_bytes()), vstate(&vv)))
    })
}

// ----------------------------------------------------------------- auditor
fn auditor_battery() -> Tally {
    let mut w = World::new(37, 3 * HOUR);
    let t = history(&mut w);
    let now = t + 1;
    let a0 = Auditor::new(w.cfg(3 * HOUR));
    let resp = w.log.audit(0, usize::MAX).expect("audit");
    let mut mutants: Vec<(String, AuditResponse)> = Vec::new();
    for (n, es) in list_mutants("entries", &resp.entries, |e: &LogEntry| LogEntry { timestamp_ms: e.timestamp_ms + 1, ..*e }, Some(resp.entries[0])) {
        let mut x = resp.clone();
        x.entries = es;
        mutants.push((n, x));
    }
    for (i, e) in resp.entries.iter().enumerate() {
        for (n, m) in [
            ("ts+1", LogEntry { timestamp_ms: e.timestamp_ms + 1, ..*e }),
            ("ts-1", LogEntry { timestamp_ms: e.timestamp_ms - 1, ..*e }),
            ("root flip", LogEntry { prefix_root: flip(&e.prefix_root), ..*e }),
            ("transition added", LogEntry { transition: Some([5; 32]), ..*e }),
        ] {
            let mut x = resp.clone();
            x.entries[i] = m;
            mutants.push((format!("entry[{i}] {n}"), x));
        }
    }
    for s in [resp.start + 1, resp.start.wrapping_sub(1), 5] {
        let mut x = resp.clone();
        x.start = s;
        mutants.push((format!("start={s}"), x));
    }
    let mut x = resp.clone();
    x.head.root = flip(&x.head.root);
    mutants.push(("head root flip".into(), x));
    let mut x = resp.clone();
    x.head.tree_size += 1;
    mutants.push(("head size+1".into(), x));
    battery("auditor full audit", &resp, mutants, move |r| {
        let mut a = a0.clone();
        a.update(r, now)?;
        Ok(format!("aud={} size={}", fold(&a.to_bytes()), a.size()))
    })
}

// -------------------------------------------------------------- semantics
fn cross_label() -> usize {
    println!("\n== Part 2a: answer for one label used for another");
    let mut w = World::new(31, 0);
    let t = history(&mut w);
    let mut bad = 0;
    for (asked, answered) in [("alice", "bob"), ("alice", "carol"), ("bob", "alice"), ("carol", "alice"), ("alice", "nobody"), ("nobody", "alice"), ("nobody", "carol")] {
        let r = w.log.search(answered.as_bytes(), 0).expect("search");
        let mut v = Verifier::new(w.cfg(0));
        let res = v.search(asked.as_bytes(), &r, t + 1);
        let ok = res.is_err() && v.head().is_none();
        println!("  asked={asked:<7} answer-for={answered:<7} -> {}", if ok { format!("rejected ({:?}), state unchanged", res.unwrap_err()) } else { bad += 1; format!("ACCEPTED {res:?}") });
    }
    // label-length / prefix confusion: labels that are prefixes of each other and a trailing NUL
    let mut w = World::new(32, 0);
    w.publish("al", "alice");
    w.publish("alice", "bob");
    w.publish("alice\0", "carol");
    w.seal(T0);
    for (asked, answered) in [("al", "alice"), ("alice", "al"), ("alice\0", "alice"), ("alice", "alice\0")] {
        let r = w.log.search(answered.as_bytes(), 0).expect("search");
        let mut v = Verifier::new(w.cfg(0));
        let res = v.search(asked.as_bytes(), &r, T0 + 1);
        let ok = res.is_err();
        println!("  prefix labels asked={asked:?} answer-for={answered:?} -> {}", if ok { "rejected".to_string() } else { bad += 1; format!("ACCEPTED {res:?}") });
    }
    bad
}

fn rollback_and_fork() -> usize {
    println!("\n== Part 2b: rollback, equivocation, split view");
    let mut bad = 0;
    let mut w = World::new(41, 0);
    let t = history(&mut w);
    let heads: Vec<_> = (1..=8).map(|n| w.log.head_at(n).expect("head").clone()).collect();
    // rollback: client at 8 is shown a validly signed head of size 5
    let mut v = Verifier::new(w.cfg(0));
    v.update_head(&HeadUpdate { head: heads[7].clone(), consistency: vec![] }).unwrap();
    let before = vstate(&v);
    for k in [0usize, 3, 4, 6] {
        let r = v.update_head(&HeadUpdate { head: heads[k].clone(), consistency: w.log.consistency(k as u64 + 1, 8) });
        let ok = r == Err(Error::Rollback) && vstate(&v) == before;
        println!("  rollback to size {} -> {:?}{}", k + 1, r, if ok { "" } else { bad += 1; "  <-- BREAK" });
    }
    // same size, different root (equivocation): fork the log before the last two epochs
    let mut a = World::new(41, 0);
    history(&mut a);
    let mut b = World { rng: <chacha20::ChaCha20Rng as rand_core::SeedableRng>::from_seed([99; 32]), log: a.log.fork(), keys: a.keys.clone() };
    a.log.publish(b"alice", &a.keys["mallory"].clone(), &mut a.rng).unwrap(); // not published in b
    a.seal(t + HOUR);
    b.seal(t + HOUR);
    let (ha, hb) = (a.log.head().unwrap().clone(), b.log.head().unwrap().clone());
    let mut va = Verifier::new(a.cfg(0));
    va.update_head(&HeadUpdate { head: ha.clone(), consistency: vec![] }).unwrap();
    let r = va.update_head(&HeadUpdate { head: hb.clone(), consistency: vec![] });
    println!("  equivocation, same size: update_head -> {r:?}{}", if r == Err(Error::Fork) { "" } else { bad += 1; "  <-- BREAK" });
    let r = compare_heads(a.log.keys(), &ha, &hb, &[]);
    println!("  equivocation, compare_heads -> {r:?}{}", if r == Err(Error::Fork) { "" } else { bad += 1; "  <-- BREAK" });
    // different sizes: b keeps going, its history differs from a's at the last entry
    b.seal(t + 2 * HOUR);
    let hb2 = b.log.head().unwrap().clone();
    let proof = b.log.consistency(9, 10);
    let r = compare_heads(a.log.keys(), &ha, &hb2, &proof);
    println!("  split view, sizes 9 vs 10, b's proof for ITS history -> {r:?}{}", if r.is_err() { "" } else { bad += 1; "  <-- BREAK (heads of different histories judged consistent)" });
    let r = va.update_head(&HeadUpdate { head: hb2.clone(), consistency: proof.clone() });
    println!("  split view, client of a follows b -> {r:?}{}", if r.is_err() { "" } else { bad += 1; "  <-- BREAK" });
    // an auditor that followed b must not vouch for a's head, and an auditor that followed a must not take b's
    let mut aud_b = Auditor::new(b.cfg(0));
    aud_b.update(&b.log.audit(0, usize::MAX).unwrap(), t + 3 * HOUR).unwrap();
    let vouch = aud_b.vouch(&ha);
    println!("  auditor of b vouches a's head -> {vouch:?}{}", if matches!(vouch, Ok(true)) { bad += 1; "  <-- BREAK" } else { "" });
    let vouch = aud_b.vouch(&hb2);
    println!("  auditor of b vouches b's head -> {vouch:?}{}", if matches!(vouch, Ok(true)) { "" } else { bad += 1; "  <-- BREAK (honest vouch failed)" });
    let mut aud_a = Auditor::new(a.cfg(0));
    aud_a.update(&a.log.audit(0, usize::MAX).unwrap(), t + 3 * HOUR).unwrap();
    let r = aud_a.update(&b.log.audit(0, usize::MAX).unwrap(), t + 3 * HOUR);
    println!("  auditor of a fed b's full history -> {r:?}{}", if r.is_err() { "" } else { bad += 1; "  <-- BREAK" });
    let r = aud_a.update(&b.log.audit(9, usize::MAX).unwrap(), t + 3 * HOUR);
    println!("  auditor of a fed b's continuation from entry 9 -> {r:?}{}", if r.is_err() { "" } else { bad += 1; "  <-- BREAK" });
    bad
}

/// Detection latency: how long can a malicious log keep a fake key for
/// `alice` out of her monitor's sight, choosing entry timestamps, while
/// clients still accept the log as fresh? Real time advances hourly.
fn timestamp_games(omit_report: bool) -> usize {
    println!("\n== Part 2c: timestamp manipulation vs detection latency (rmw = 24h, max_age = 24h, hourly entries), log {} the new-version report", if omit_report { "OMITS" } else { "sends" });
    let mut bad = 0;
    // The most a log can trail real time and still pass the client's checks: just under max_age
    // without the backdating check; one slack with it (an entry is sealed before the owner's next
    // hourly look, and the owner's previous look set the floor at its own clock minus the slack).
    let slack = World::new(43, DAY).cfg(DAY).max_head_lag_ms;
    let allowed = if slack == u64::MAX { 23 * HOUR + 50 * 60 * 1000 } else { slack };
    println!("  (max_head_lag_ms = {}; the adaptive policy trails real time by {:.2} h)", if slack == u64::MAX { "OFF".to_string() } else { slack.to_string() }, allowed as f64 / HOUR as f64);
    for (policy, name) in [(0, "honest: ts = real time"), (1, "lag 23h: ts = real time - 23h"), (2, "stall: freeze ts, then trail real time by 23h"), (3, "stall + only 1 entry/day"), (4, "adaptive: stall, then trail by the most the checks allow")] {
        let mut w = World::new(43, DAY);
        // 3 honest days first
        let mut tau = T0;
        w.publish("alice", "alice");
        let mut last_ts = 0u64;
        for _ in 0..72 {
            w.seal(tau);
            last_ts = tau;
            tau += HOUR;
        }
        let mut m = Monitor::new(b"alice").unwrap();
        m.expect(w.keys["alice"].clone());
        let mut v = Verifier::new(w.cfg(DAY));
        // catch the monitor up
        for _ in 0..5 {
            let r = w.log.monitor(&m.request(), v.known_size(), 100).unwrap();
            if m.verify(&mut v, &r, tau).unwrap().caught_up {
                break;
            }
        }
        // the fake key goes in now; the log picks timestamps from here
        let tau0 = tau;
        w.publish("alice", "mallory");
        let mut detected_at: Option<u64> = None;
        let mut err_note = String::new();
        let step = if policy == 3 { 24 } else { 1 };
        let mut i = 0u64;
        while tau < tau0 + 12 * DAY && detected_at.is_none() {
            i += 1;
            let ts = match policy {
                0 => tau,
                1 => tau - 23 * HOUR,
                4 => last_ts.saturating_add(1).max(tau.saturating_sub(allowed)),
                _ => {
                    // freeze (1 ms per entry) until trailing real time by 23h would be forced
                    let frozen = last_ts + 1;
                    frozen.max(tau.saturating_sub(23 * HOUR + 50 * 60 * 1000))
                }
            }
            .max(last_ts + 1);
            if i % step == 0 || policy != 3 {
                w.seal(ts);
                last_ts = ts;
            }
            tau += HOUR;
            // the owner monitors every hour, and Bob-style freshness must hold for the log to be accepted
            let mut r = w.log.monitor(&m.request(), v.known_size(), 100).unwrap();
            if omit_report {
                // a malicious log does not tell the owner about the fake version, and sends only
                // the ladders of the owner's walk; drop every entry the client then does not use
                r.updates.clear();
                r.proof.ladders.retain(|l| l.kind == 3);
                let ok = |x: &MonitorResponse| m.clone().verify(&mut v.clone(), x, tau).is_ok();
                // try every subset of entries (answers have few), keep the first that the client accepts
                let all = r.proof.entries.clone();
                let k = all.len().min(14);
                let mut best: Option<MonitorResponse> = None;
                for mask in (0u32..(1 << k)).rev() {
                    let mut t = r.clone();
                    t.proof.entries = all.iter().enumerate().filter(|(i, _)| *i >= k || mask & (1 << i) != 0).map(|(_, e)| e.clone()).collect();
                    if ok(&t) {
                        best = Some(t);
                        break;
                    }
                }
                if let Some(b) = best {
                    r = b;
                }
            }
            match m.verify(&mut v, &r, tau) {
                Err(Error::UnexpectedValue) => detected_at = Some(tau - tau0),
                Err(e) => {
                    err_note = format!("(monitor error {e:?} at +{}h)", (tau - tau0) / HOUR);
                    if omit_report && policy == 0 {
                        let honest = w.log.monitor(&m.request(), v.known_size(), 100).unwrap();
                        let kinds: Vec<(u64, u8)> = honest.proof.ladders.iter().map(|l| (l.index, l.kind)).collect();
                        println!("    [debug] n={} known={} honest ladders (entry,kind)={kinds:?} entries={:?} updates={:?}",
                            honest.update.head.tree_size, v.known_size(),
                            honest.proof.entries.iter().map(|e| e.index).collect::<Vec<_>>(),
                            honest.updates.iter().map(|u| (u.entry, u.value.version)).collect::<Vec<_>>());
                        let mut m2 = m.clone();
                        println!("    [debug] honest answer verifies as: {:?}", m2.verify(&mut v.clone(), &honest, tau).map(|p| format!("{p:?}")));
                        let mut variants: Vec<(&str, MonitorResponse)> = Vec::new();
                        let mut a = honest.clone(); a.updates.clear(); variants.push(("updates cleared, ladders kept", a));
                        let mut a = honest.clone(); a.updates.clear(); a.proof.ladders.clear(); variants.push(("updates cleared, no ladders", a));
                        let mut a = honest.clone(); a.proof.ladders.clear(); variants.push(("updates kept, no ladders", a));
                        let mut a = honest.clone(); a.updates.clear(); a.proof.ladders.clear(); a.proof.entries.retain(|e| e.index != 71 && e.index != 72); variants.push(("updates cleared, no ladders, entries 71,72 dropped", a));
                        for (n, vr) in variants { println!("    [debug] {n}: {:?}", m.clone().verify(&mut v.clone(), &vr, tau).map(|p| format!("{p:?}"))); }
                        println!("    [debug] stripped answer: ladders {:?} entries {:?}", r.proof.ladders.iter().map(|l| (l.index, l.kind)).collect::<Vec<_>>(), r.proof.entries.iter().map(|e| e.index).collect::<Vec<_>>());
                    }
                    break;
                }
                Ok(_) => {}
            }
            let r = w.log.search(b"alice", 0).unwrap();
            let mut bob = Verifier::new(w.cfg(DAY));
            if let Err(e) = bob.search(b"alice", &r, tau) {
                if err_note.is_empty() {
                    err_note = format!("(a fresh searcher refuses the log: {e:?} at +{}h)", (tau - tau0) / HOUR);
                }
            }
        }
        println!(
            "  policy {policy} [{name}]: fake key detected by Alice after {} {err_note}",
            detected_at.map_or("NEVER (within 12 days)".to_string(), |d| format!("{:.1} h", d as f64 / HOUR as f64))
        );
        if detected_at.is_none() {
            bad += 1;
        }
    }
    bad
}

fn rotation_attacks() -> usize {
    println!("\n== Part 2d: log key rotation boundaries");
    let mut bad = 0;
    let mut rng = <chacha20::ChaCha20Rng as rand_core::SeedableRng>::from_seed([77; 32]);
    let k1 = LogSigningKey::generate(&mut rng);
    let k2 = LogSigningKey::generate(&mut rng);
    let k3 = LogSigningKey::generate(&mut rng);
    let evil = LogSigningKey::generate(&mut rng);
    let root = [3u8; 32];
    let check = |name: &str, ok: bool, bad: &mut usize| {
        println!("  {name:<78} {}", if ok { "held" } else { *bad += 1; "<-- BREAK" });
    };
    let t12 = k1.transition_to(&k2, 5, &mut rng).unwrap();
    let mut keys = LogKeys::new(k1.public().clone());
    check("apply honest k1->k2@5", keys.apply(&t12).is_ok(), &mut bad);
    let h4_k1 = k1.sign_head(4, &root, &mut rng).unwrap();
    let h5_k2 = k2.sign_head(5, &root, &mut rng).unwrap();
    let h5_k1 = k1.sign_head(5, &root, &mut rng).unwrap();
    let h4_k2 = k2.sign_head(4, &root, &mut rng).unwrap();
    let h9_k1 = k1.sign_head(9, &root, &mut rng).unwrap();
    let h5_evil = evil.sign_head(5, &root, &mut rng).unwrap();
    check("head size 4 by k1 accepted", keys.verify_head(&h4_k1).is_ok(), &mut bad);
    check("head size 5 by k2 accepted", keys.verify_head(&h5_k2).is_ok(), &mut bad);
    check("head size 5 by retired k1 refused", keys.verify_head(&h5_k1).is_err(), &mut bad);
    check("head size 9 by retired k1 refused", keys.verify_head(&h9_k1).is_err(), &mut bad);
    check("head size 4 by k2 (new key early) refused", keys.verify_head(&h4_k2).is_err(), &mut bad);
    check("head by unknown key refused", keys.verify_head(&h5_evil).is_err(), &mut bad);
    // transition forgeries
    let mut t = t12.clone();
    std::mem::swap(&mut t.old_signature, &mut t.new_signature);
    check("transition with swapped signatures refused", LogKeys::new(k1.public().clone()).apply(&t).is_err(), &mut bad);
    let mut t = t12.clone();
    t.to = evil.public().clone();
    check("transition with `to` replaced by attacker key refused", LogKeys::new(k1.public().clone()).apply(&t).is_err(), &mut bad);
    let mut t = t12.clone();
    t.start_size = 3;
    check("transition with start_size edited refused", LogKeys::new(k1.public().clone()).apply(&t).is_err(), &mut bad);
    let t_evil_old = evil.transition_to(&k2, 5, &mut rng).unwrap();
    check("transition signed by an unrelated 'old' key refused", LogKeys::new(k1.public().clone()).apply(&t_evil_old).is_err(), &mut bad);
    match k1.transition_to(&k2, 0, &mut rng) {
        Err(e) => println!("  signing a transition with start_size = 0 is refused at creation ({e:?}); held"),
        Ok(t_zero) => check("transition start_size = 0 refused", LogKeys::new(k1.public().clone()).apply(&t_zero).is_err(), &mut bad),
    }
    match k1.transition_to(&k2, u64::MAX, &mut rng) {
        Err(e) => println!("  signing a transition with start_size = u64::MAX refused at creation ({e:?})"),
        Ok(t_max) => println!("  transition start_size = u64::MAX -> {:?} (informational)", LogKeys::new(k1.public().clone()).apply(&t_max)),
    }
    let mut ks = keys.clone();
    check("replaying the same transition is refused or idempotent", ks.apply(&t12).is_err() || ks.knows(k2.public().id()), &mut bad);
    // log forks its key history: k1->k2@5 for client A, k1->k3@5 for client B
    let t13 = k1.transition_to(&k3, 5, &mut rng).unwrap();
    let mut ka = LogKeys::new(k1.public().clone());
    ka.apply(&t12).unwrap();
    let r = ka.with_peer_transitions(&[t13.clone()]);
    check(&format!("key-history fork (k1->k2@5 vs k1->k3@5) detected: {:?}", r.as_ref().err()), r.is_err(), &mut bad);
    let mut kb = LogKeys::new(k1.public().clone());
    kb.apply(&t13).unwrap();
    let r = kb.verify_head(&h5_k2);
    check(&format!("B (k3) refuses a head by k2: {:?}", r.as_ref().err()), r.is_err(), &mut bad);
    // a later, longer chain cannot rewrite earlier history
    for (start, what) in [(3u64, "before"), (5, "equal to")] {
        match k2.transition_to(&k3, start, &mut rng) {
            Err(e) => println!("  signing k2->k3 with start_size {what} k1->k2's start refused at creation ({e:?}); held"),
            Ok(t) => {
                let mut kc = keys.clone();
                check(&format!("transition k2->k3 with start_size {what} k1->k2's start refused"), kc.apply(&t).is_err(), &mut bad);
            }
        }
    }
    // a transition recorded nowhere: client head past start needs the logged entry
    let mut log = ReferenceLog::new(k1_clone(&k1));
    log.set_rmw_ms(0);
    let mut r2 = <chacha20::ChaCha20Rng as rand_core::SeedableRng>::from_seed([98; 32]);
    log.seal(T0, &mut r2).unwrap();
    let _ = log.rotate_key(LogSigningKey::generate(&mut r2), &mut r2);
    bad
}

fn k1_clone(k: &LogSigningKey) -> LogSigningKey {
    LogSigningKey::from_secret_bytes(&k.to_secret_bytes()).unwrap()
}

/// Panics and overflows: heads of every awkward size, junk proofs of every awkward length.
fn extremes() -> usize {
    println!("\n== Part 2e: extreme sizes and junk proofs (panic / overflow hunt, overflow-checks on)");
    let mut rng = <chacha20::ChaCha20Rng as rand_core::SeedableRng>::from_seed([88; 32]);
    let key = LogSigningKey::generate(&mut rng);
    let cfg = LogConfig::new(key.public().clone());
    let sizes: Vec<u64> = {
        let mut s = vec![0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 255, 256, 257, 65535, 65536, (1 << 32) - 1, 1 << 32, (1 << 32) + 1, (1 << 62) - 1, 1 << 62, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, u64::MAX - 1, u64::MAX];
        s.sort();
        s.dedup();
        s
    };
    let mut panics = 0usize;
    let mut tried = 0usize;
    let mut accepted: Vec<String> = Vec::new();
    for &old in &sizes {
        for &new in &sizes {
            for plen in [0usize, 1, 2, 5, 31, 63, 64, 65, 200] {
                let proof: Vec<[u8; 32]> = (0..plen).map(|i| [i as u8 ^ 0x5a; 32]).collect();
                let h_old = key.sign_head(old, &[1; 32], &mut rng).unwrap();
                let h_new = key.sign_head(new, &[2; 32], &mut rng).unwrap();
                tried += 1;
                let r = catch_unwind(AssertUnwindSafe(|| {
                    let mut v = if old == 0 { Verifier::new(cfg.clone()) } else { Verifier::resume(cfg.clone(), h_old.clone()).unwrap() };
                    let u = v.update_head(&HeadUpdate { head: h_new.clone(), consistency: proof.clone() });
                    let c = compare_heads(&LogKeys::new(key.public().clone()), &h_old, &h_new, &proof);
                    (u, c)
                }));
                match r {
                    Err(_) => {
                        panics += 1;
                        if panics <= 5 {
                            println!("  PANIC old={old} new={new} proof_len={plen}");
                        }
                    }
                    Ok((u, c)) => {
                        // junk must never be accepted as a consistency proof between differing roots
                        if old != new && old > 0 && (u.is_ok() || c.is_ok()) {
                            accepted.push(format!("junk proof ACCEPTED old={old} new={new} len={plen}"));
                        }
                    }
                }
            }
        }
    }
    println!("  head pairs x proof lengths tried: {tried}; panics: {panics}; junk accepted: {}", accepted.len());
    for a in accepted.iter().take(5) {
        println!("    {a}");
    }
    // junk search / monitor answers under heads of extreme size
    let mut p2 = 0usize;
    for &n in &sizes {
        let h = key.sign_head(n, &[9; 32], &mut rng).unwrap();
        let junk = SearchResponse { update: HeadUpdate { head: h.clone(), consistency: vec![] }, proof: Default::default(), value: None };
        let r = catch_unwind(AssertUnwindSafe(|| Verifier::new(cfg.clone()).search(b"alice", &junk, T0)));
        if r.is_err() {
            p2 += 1;
            println!("  PANIC searching under head size {n}");
        }
        let mut m = Monitor::new(b"alice").unwrap();
        let mr = MonitorResponse { update: HeadUpdate { head: h.clone(), consistency: vec![] }, updates: vec![], proof: Default::default() };
        let r = catch_unwind(AssertUnwindSafe(|| m.verify(&mut Verifier::new(cfg.clone()), &mr, T0)));
        if r.is_err() {
            p2 += 1;
            println!("  PANIC monitoring under head size {n}");
        }
    }
    println!("  junk search/monitor answers under {} head sizes: panics {p2}", sizes.len());
    panics + p2 + accepted.len()
}

pub fn run(which: &str) -> usize {
    let want = |n: &str| which == "all" || which == n;
    let mut breaks = 0;
    if want("consistency") {
        breaks += consistency_exhaustive();
    }
    if want("monitor") {
        println!("\n== Part 1c: monitor / contact monitor / auditor batteries");
        for t in [monitor_battery(), contact_battery(), auditor_battery()] {
            t.print();
            breaks += t.different.len();
        }
    }
    if want("semantic") {
        breaks += cross_label();
        breaks += rollback_and_fork();
        breaks += rotation_attacks();
    }
    if want("timestamps") {
        breaks += timestamp_games(false);
        breaks += timestamp_games(true);
    }
    if want("extremes") {
        breaks += extremes();
    }
    let _ = (hex(&[]), KeyTransition::tbs as fn(&_, _, &_) -> Vec<u8>);
    breaks
}
