//! Measure group message sizes (SPEC §28.6): the two pqratchet-groups suites
//! against a classical MLS baseline (X25519 + Ed25519, basic credential).
//!
//! `cargo run --release --example sizes -- 2 10 100`

#![allow(missing_docs, clippy::unwrap_used)]

use std::time::Instant;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use pqratchet::IdentityKeyPair;
use pqratchet_groups::*;

#[derive(Default, Debug)]
struct Sizes {
    key_package: usize,
    add_commit: usize,
    welcome: usize,
    update_commit: usize,
    message_100b: usize,
    add_ms: u128,
    join_ms: u128,
}

fn pq(n: usize, suite: GroupSuite) -> Sizes {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let clients: Vec<GroupClient> =
        (0..n).map(|_| GroupClient::new(IdentityKeyPair::generate(&mut rng), suite).unwrap()).collect();
    let kps: Vec<Vec<u8>> = clients[1..].iter().map(|c| c.key_package().unwrap()).collect();
    let mut g = Group::create(&clients[0]).unwrap();
    let t = Instant::now();
    let out = g.add_unchecked(&clients[0], &kps).unwrap();
    let add_ms = t.elapsed().as_millis();
    g.merge_pending_commit(&clients[0]).unwrap();
    let welcome = out.welcome.clone().unwrap();
    let t = Instant::now();
    let _joined = Group::join(&clients[n - 1], &welcome).unwrap();
    let join_ms = t.elapsed().as_millis();
    let up = g.update(&clients[0]).unwrap();
    g.merge_pending_commit(&clients[0]).unwrap();
    let msg = g.encrypt(&clients[0], &[0u8; 100]).unwrap();
    Sizes {
        key_package: kps[0].len(),
        add_commit: out.commit.len(),
        welcome: welcome.len(),
        update_commit: up.commit.len(),
        message_100b: msg.len(),
        add_ms,
        join_ms,
    }
}

fn classic(n: usize) -> Sizes {
    let cs = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let mk = |i: usize| {
        let p = OpenMlsRustCrypto::default();
        let s = SignatureKeyPair::new(cs.signature_algorithm()).unwrap();
        s.store(p.storage()).unwrap();
        let c = CredentialWithKey {
            credential: BasicCredential::new(format!("member-{i}").into_bytes()).into(),
            signature_key: s.public().into(),
        };
        (p, s, c)
    };
    let members: Vec<_> = (0..n).map(mk).collect();
    let kps: Vec<KeyPackage> = members[1..]
        .iter()
        .map(|(p, s, c)| KeyPackage::builder().build(cs, p, s, c.clone()).unwrap().key_package().clone())
        .collect();
    let kp_len = MlsMessageOut::from(kps[0].clone()).tls_serialize_detached().unwrap().len();
    let (p, s, c) = &members[0];
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(cs)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let mut g = MlsGroup::new(p, s, &cfg, c.clone()).unwrap();
    let t = Instant::now();
    let (commit, welcome, _) = g.add_members(p, s, &kps).unwrap();
    let add_ms = t.elapsed().as_millis();
    g.merge_pending_commit(p).unwrap();
    let welcome_bytes = welcome.tls_serialize_detached().unwrap();
    let t = Instant::now();
    let (jp, _, _) = &members[n - 1];
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(welcome_bytes.as_slice()).unwrap().extract()
    else {
        panic!()
    };
    let jcfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let _j = StagedWelcome::new_from_welcome(jp, &jcfg, w, None).unwrap().into_group(jp).unwrap();
    let join_ms = t.elapsed().as_millis();
    let up = g.self_update(p, s, LeafNodeParameters::default()).unwrap();
    let (upc, _, _) = up.into_contents();
    g.merge_pending_commit(p).unwrap();
    let msg = g.create_message(p, s, &[0u8; 100]).unwrap();
    Sizes {
        key_package: kp_len,
        add_commit: commit.tls_serialize_detached().unwrap().len(),
        welcome: welcome_bytes.len(),
        update_commit: upc.tls_serialize_detached().unwrap().len(),
        message_100b: msg.tls_serialize_detached().unwrap().len(),
        add_ms,
        join_ms,
    }
}

fn main() {
    let ns: Vec<usize> = std::env::args().skip(1).map(|a| a.parse().unwrap()).collect();
    let ns = if ns.is_empty() { vec![2, 10, 100] } else { ns };
    println!(
        "| members | suite | key package | add commit | Welcome | update commit | 100 B message | add (ms) | join (ms) |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for n in ns {
        for (name, s) in [
            ("classic X25519 + Ed25519", classic(n)),
            ("X-Wing + ML-DSA-44 (default)", pq(n, GroupSuite::XWingMlDsa44)),
            ("ML-KEM-768 + ML-DSA-65", pq(n, GroupSuite::MlKem768MlDsa65)),
        ] {
            println!(
                "| {n} | {name} | {} | {} | {} | {} | {} | {} | {} |",
                s.key_package, s.add_commit, s.welcome, s.update_commit, s.message_100b, s.add_ms, s.join_ms
            );
        }
    }
}
