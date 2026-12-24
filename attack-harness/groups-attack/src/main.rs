//! Attacks on cryptarch-groups as a malicious member / committer / delivery server.
//! Public API of cryptarch-groups, plus plain OpenMLS for the members who break the rules.
//!
//! usage: groups-attack [e1 e2 ...]   (default: all)

#![allow(clippy::unwrap_used)]

mod kit;

use kit::*;
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let want = |n: &str| args.is_empty() || args.iter().any(|a| a == n);
    if std::env::var("SHOW_PANICS").is_err() {
        std::panic::set_hook(Box::new(|_| {}));
    }
    if want("e1") {
        e1_group_id_collision();
    }
    if want("e2") {
        e2_mutation_fuzz();
    }
    if want("e2b") {
        e2b_welcome_key_package_burn();
    }
    if want("e2c") {
        e2c_credential_mutation();
    }
    if want("e3") {
        e3_replay_reorder_epochs();
    }
    if want("e4") {
        e4_authorisation_and_freeze();
    }
    if want("e5") {
        e5_rule_breaking_member();
    }
    if want("e6") {
        e6_removed_member();
    }
    if want("e7") {
        e7_resources();
    }
    if want("e8") {
        e8_welcome_attacks();
    }
    summary();
    let _ = Instant::now();
}

// ---------------------------------------------------------------------------------------------
// E1: a member of group G makes a second group with the SAME group id and invites a fellow
// member of G. Both groups then live in one client's key store.
// ---------------------------------------------------------------------------------------------
fn e1_group_id_collision() {
    section("E1  group-id collision: a member invites a fellow member into a shadow group with the same id");
    let mut ds = MemoryDeliveryService::new();
    // Honest A creates G with victim V; plain-OpenMLS M is added in the same commit so that
    // V sits at leaf 1 and G's epoch is 1.
    let mut ms = group_of(2, SUITE, &mut ds); // ms[0] = A, ms[1] = V
    let mut mallory = Plain::honest();
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[mallory.key_package(caps())])).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    mallory.join(out.welcome.as_ref().unwrap());
    let gid = ms[0].g().group_id().to_vec();
    let g_epoch = ms[1].g().epoch();
    note(&format!("honest group G: epoch {g_epoch}, 3 members; M knows its id"));

    // M builds a shadow group with the same id and invites V with a fresh key package.
    let mut shadow = Plain::honest();
    shadow.create(&gid);
    ms[1].publish(&mut ds);
    let vkp = ds.fetch_key_package(ms[1].client.identity()).unwrap();
    let (_c, w) = shadow.add(&[vkp]);
    let before = snap(ms[1].g());
    let joined = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Group::join(&ms[1].client, &w)));
    let mut shadow_v = match joined {
        Ok(Ok(g)) => {
            finding(
                "E1a",
                "Medium",
                "Group::join accepted a Welcome whose group id equals the id of a group this client is already in",
            );
            Some(g)
        }
        Ok(Err(e)) => {
            held("E1a", &format!("join of a same-id Welcome refused: {e:?}"));
            None
        }
        Err(_) => {
            finding("E1a", "High", "PANIC in Group::join on a same-id Welcome");
            None
        }
    };
    let after = snap(ms[1].g());
    if before != after {
        finding("E1b", "High", "victim's EXISTING group changed state when it joined the same-id shadow group");
    }
    // Does the victim's original group still work? Another honest member updates; V must follow.
    let upd = ms[0].op(|g, c| g.update(c)).unwrap();
    ms[0].commit(&mut ds, &upd);
    let ev = ms[1].sync(&ds);
    let ok = ev.iter().all(|e| e.is_ok());
    if ok {
        held("E1c", "after the shadow join, V still processes G's next commit");
    } else {
        finding(
            "E1c",
            "Medium (DoS of a member by any fellow member)",
            &format!("after the shadow join V can no longer follow G: {:?}", ev.iter().map(|e| e.as_ref().err().cloned()).collect::<Vec<_>>()),
        );
    }
    // And G's messages in both directions.
    let ct = ms[0].op(|g, c| g.encrypt(c, b"after")).unwrap();
    let r = ms[1].op(|g, c| g.process(c, &ct));
    note(&format!("V reads A's message in G after shadow join: {:?}", r.as_ref().map(|e| matches!(e, GroupEvent::Message { .. })).map_err(|e| e.clone())));
    let ct = ms[1].op(|g, c| g.encrypt(c, b"from V")).map_err(|e| e.clone());
    note(&format!("V can encrypt in G after shadow join: {:?}", ct.as_ref().map(|_| "ok")));
    // Cross-feed: a message from the shadow group delivered to G (same id).
    let sm = shadow.encrypt(b"from shadow");
    let r = ms[1].op(|g, c| g.process(c, &sm));
    note(&format!("shadow message fed to V's G object: {:?}", r.as_ref().map(|_| "ACCEPTED").map_err(|e| e.clone())));
    if let Some(sg) = shadow_v.as_mut() {
        let r = sg.process(&ms[1].client, &sm);
        note(&format!("shadow message fed to V's shadow object: {:?}", r.as_ref().map(|e| matches!(e, GroupEvent::Message { .. })).map_err(|e| e.clone())));
    }
}

// ---------------------------------------------------------------------------------------------
// E2: mutation fuzz of every message type. Invariants: no panic; a refused input changes nothing;
// the genuine input still works afterwards.
// ---------------------------------------------------------------------------------------------
fn e2_mutation_fuzz() {
    section("E2  mutation fuzz of every wire message type (release build)");
    let iters: u64 = std::env::var("FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(1500);
    let mut ds = MemoryDeliveryService::new();
    // V (victim, index 0) + A + B; an extra plain member is not needed here.
    let mut ms = group_of(3, SUITE, &mut ds);
    let mut p = Pick::new(0xABCDEF);
    let mut stats = vec![];

    // --- application message from A (V = ms[0] receives) ---
    let genuine = ms[1].op(|g, c| g.encrypt(c, b"genuine app message")).unwrap();
    stats.push(fuzz_target("application message", &genuine, iters, &mut p, |bytes| {
        let before = snap(ms[0].g());
        let r = ms[0].op(|g, c| g.process(c, bytes));
        let after = snap(ms[0].g());
        (r.is_ok(), before == after)
    }));
    match ms[0].op(|g, c| g.process(c, &genuine)) {
        Ok(GroupEvent::Message { plaintext, .. }) if plaintext == b"genuine app message" => {
            held("E2.app.genuine", "genuine application message still decrypts after the fuzz");
        }
        e => finding("E2.app.genuine", "High", &format!("genuine message no longer decrypts after fuzz: {e:?}")),
    }

    // --- a standalone proposal from B (remove A is harmless to store; use Update proposal via plain?) ---
    // Use a commit instead: B updates (commit) -> V processes. Proposal path is exercised in E5 with plain OpenMLS.
    let upd = ms[2].op(|g, c| g.update(c)).unwrap();
    stats.push(fuzz_target("commit (update)", &upd.commit, iters, &mut p, |bytes| {
        let before = snap(ms[0].g());
        let r = ms[0].op(|g, c| g.process(c, bytes));
        let after = snap(ms[0].g());
        (r.is_ok(), before == after)
    }));
    // deliver genuine commit through the DS properly
    let dec = ms[2].commit(&mut ds, &upd);
    assert_eq!(dec, CommitDecision::Accepted);
    let evs = ms[0].sync(&ds);
    if evs.iter().all(|e| e.is_ok()) {
        held("E2.commit.genuine", "genuine commit still merges after the fuzz");
    } else {
        finding("E2.commit.genuine", "High", &format!("genuine commit refused after fuzz: {:?}", evs.iter().map(|e| e.as_ref().err().cloned()).collect::<Vec<_>>()));
    }
    ms[1].sync(&ds);

    // --- add commit carrying a Welcome ---
    let newbie = Member::new(SUITE);
    newbie.publish(&mut ds);
    let kp = ds.fetch_key_package(newbie.client.identity()).unwrap();
    let kp_copy = kp.clone();
    let add = ms[1].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    let welcome = add.welcome.clone().unwrap();
    // fuzz the Welcome on the joining side: a failed join must not consume the key package
    let mut newbie = newbie;
    stats.push(fuzz_target("welcome (Group::join)", &welcome, iters, &mut p, |bytes| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Group::join(&newbie.client, bytes)));
        match r {
            Ok(Ok(_)) => (true, true),
            Ok(Err(_)) => (false, true),
            Err(_) => (false, false),
        }
    }));
    ms[1].commit(&mut ds, &add);
    match Group::join(&newbie.client, &welcome) {
        Ok(g) => {
            newbie.group = Some(g);
            held("E2.welcome.genuine", "genuine Welcome still joins after the fuzz (failed joins did not consume the key package)");
        }
        Err(e) => finding("E2.welcome.genuine", "Medium", &format!("fuzzed Welcomes consumed the key package or corrupted the client: {e:?}")),
    }
    for m in ms.iter_mut().take(1) {
        m.sync(&ds);
    }
    ms[2].sync(&ds);

    // --- key package bytes handed to Group::add ---
    stats.push(fuzz_target("key package (Group::add)", &kp_copy, iters / 2, &mut p, |bytes| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ms[0].op(|g, c| g.add_unchecked(c, &[bytes.to_vec()]))));
        match r {
            Ok(Ok(_)) => {
                // clean up the pending commit so the next iteration is independent
                let _ = ms[0].op(|g, c| g.discard_pending_commit(c));
                (true, true)
            }
            Ok(Err(_)) => (false, ms[0].op(|g, c| g.encrypt(c, b"x")).is_ok()),
            Err(_) => (false, false),
        }
    }));

    // --- junk and edge inputs on every entry point ---
    let junk: Vec<Vec<u8>> = vec![vec![], vec![0], vec![0xff; 8], vec![0; 100_000], (0..=255).collect(), vec![0x00, 0x01, 0x00, 0x01]];
    let mut bad = 0;
    for j in &junk {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = ms[0].op(|g, c| g.process(c, j));
            let _ = Group::join(&ms[0].client, j);
            let _ = ms[0].op(|g, c| g.add_unchecked(c, &[j.clone()]));
        }));
        if r.is_err() {
            bad += 1;
        }
    }
    if bad == 0 {
        held("E2.junk", "junk / empty / oversized inputs to process, join and add never panic");
    } else {
        finding("E2.junk", "High", &format!("{bad} junk inputs panicked"));
    }

    println!("  {:<28} {:>9} {:>10} {:>9} {:>9}", "target", "inputs", "accepted", "panics", "state-changed-on-reject");
    for s in &stats {
        println!("  {:<28} {:>9} {:>10} {:>9} {:>9}", s.name, s.n, s.accepted, s.panics, s.state_changed);
        if s.panics > 0 {
            finding(&format!("E2.{}", s.name), "High", &format!("{} panics", s.panics));
        }
        if s.state_changed > 0 {
            finding(&format!("E2.{}", s.name), "High", &format!("{} refused inputs changed state", s.state_changed));
        }
        if s.accepted_mutated > 0 {
            finding(&format!("E2.{}", s.name), "Medium", &format!("{} MUTATED inputs were accepted", s.accepted_mutated));
        }
    }
    if stats.iter().all(|s| s.panics == 0 && s.state_changed == 0 && s.accepted_mutated == 0) {
        held("E2", "no panic, no state change on refusal, no mutated input accepted");
    }
}

// The rest of the experiments live in kit2.rs-style functions below.
include!("experiments.rs");
