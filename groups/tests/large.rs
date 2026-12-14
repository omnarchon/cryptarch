//! A 1,000-member group (roadmap Phase 5 "done when"). Slow in debug
//! builds: `cargo test --release --test large -- --ignored`.

#![allow(missing_docs, clippy::unwrap_used)]

mod common;

use std::time::Instant;

use common::*;
use pqratchet_groups::*;

#[test]
#[ignore = "slow; run with --release -- --ignored"]
fn thousand_members() {
    const N: usize = 1000;
    let t = Instant::now();
    let mut ds = MemoryDeliveryService::new();
    let mut ms: Vec<Member> = (0..N).map(|_| Member::new(GroupSuite::default())).collect();
    for m in &ms[1..] {
        m.publish(&mut ds);
    }
    eprintln!("{N} devices + key packages: {:?}", t.elapsed());

    // One commit adds 999 members.
    let t = Instant::now();
    ms[0].create(&ds, b"thousand");
    let kps: Vec<Vec<u8>> = ms[1..].iter().map(|m| ds.fetch_key_package(m.client.identity()).unwrap()).collect();
    let out = ms[0].op(|g, c| g.add(c, &kps)).unwrap();
    assert_eq!(ms[0].commit(&mut ds, &out), CommitDecision::Accepted);
    eprintln!(
        "add 999: {:?}, commit {} B, Welcome {} B",
        t.elapsed(),
        out.commit.len(),
        out.welcome.as_ref().unwrap().len()
    );

    // Every member can join; we let a sample do so, spread over the tree.
    let sample = [1usize, 2, 250, 499, 500, 777, 998, 999];
    let t = Instant::now();
    for &i in &sample {
        ms[i].join(&mut ds);
    }
    eprintln!("join (each, verifying {N} credentials): {:?}", t.elapsed() / sample.len() as u32);

    ms[500].send(&mut ds, b"hello thousand");
    for &i in sample.iter().chain([0usize].iter()) {
        if i != 500 {
            assert_eq!(texts(ms[i].sync(&ds)), vec![b"hello thousand".to_vec()]);
        }
    }

    // Remove 100 members not in the sample, then a sampled member updates.
    let gone: Vec<_> = (600..700).map(|i| ms[i].client.identity().clone()).collect();
    let t = Instant::now();
    let out = ms[999].op(|g, c| g.remove(c, &gone)).unwrap();
    ms[999].commit(&mut ds, &out);
    eprintln!("remove 100: {:?}, commit {} B", t.elapsed(), out.commit.len());
    ms[2].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    let t = Instant::now();
    let out = ms[2].op(|g, c| g.update(c)).unwrap();
    assert_eq!(ms[2].commit(&mut ds, &out), CommitDecision::Accepted);
    eprintln!("update: {:?}, commit {} B", t.elapsed(), out.commit.len());
    for &i in sample.iter().chain([0usize].iter()) {
        ms[i].sync(&ds).into_iter().for_each(|e| {
            e.unwrap();
        });
    }
    let refs: Vec<&Member> = sample.iter().chain([0usize].iter()).map(|&i| &ms[i]).collect();
    assert_converged(&refs);
    assert_eq!(ms[0].g().members().unwrap().len(), N - 100);
    assert_eq!(ms[0].g().epoch(), 3);
}
