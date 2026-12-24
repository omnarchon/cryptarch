//! Amplification: the biggest answers the decoder accepts, as a network attacker (or a log)
//! could send. A valid signed head is replayed (a MITM needs no key), the proof is junk.
use std::time::Instant;
use pqratchet::IdentityKeyPair;
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{CombinedProof, Ladder, LadderStep, LogConfig, LogEntry, LogSigningKey, PrefixProof, ProvenEntry, SearchResponse, Verifier};
use rand_core::SeedableRng;

fn main() {
    let mut rng = chacha20::ChaCha20Rng::from_seed([3; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    log.set_rmw_ms(0);
    let id = IdentityKeyPair::generate(&mut rng).public().clone();
    log.publish(b"alice", &id, &mut rng).unwrap();
    for i in 0..9u64 { log.seal(1_800_000_000_000 + i * 3_600_000, &mut rng).unwrap(); }
    let cfg = LogConfig::new(log.public_key().clone());
    let honest = log.search(b"alice", 0).unwrap();
    println!("honest answer: {} bytes", honest.to_bytes().len());
    for (n_entries, incl, n_lad, steps, sib) in [(64usize, 8usize, 64usize, 8usize, 40usize), (4096, 300, 0, 0, 0), (4096, 8, 0, 0, 0), (0, 0, 4096, 16, 256), (1024, 300, 1024, 16, 256)] {
        let entries: Vec<ProvenEntry> = (0..n_entries).map(|i| ProvenEntry { index: (i % 9) as u64, entry: LogEntry { timestamp_ms: 1_800_000_000_000, prefix_root: [i as u8; 32], transition: None }, inclusion: vec![[7; 32]; incl] }).collect();
        let ladders: Vec<Ladder> = (0..n_lad).map(|i| Ladder { index: (i % 9) as u64, kind: 0, steps: (0..steps).map(|s| LadderStep { version: s as u32, commitment: Some([1; 32]), proof: PrefixProof { present: [0xFF; 32], siblings: vec![[2; 32]; sib] } }).collect() }).collect();
        let mut r = honest.clone();
        r.proof = CombinedProof { entries, ladders };
        let bytes = r.to_bytes();
        let t = Instant::now();
        let decoded = SearchResponse::from_bytes(&bytes, &cfg.keys);
        let td = t.elapsed();
        let (res, tv) = match &decoded {
            Ok(d) => {
                let t = Instant::now();
                let r = Verifier::new(cfg.clone()).search(b"alice", d, 1_800_000_000_000 + 9 * 3_600_000);
                (format!("{:?}", r.err()), t.elapsed())
            }
            Err(e) => (format!("decode: {e:?}"), std::time::Duration::ZERO),
        };
        println!("entries={n_entries:<5} incl={incl:<4} ladders={n_lad:<5} steps={steps:<3} siblings={sib:<4} -> {:>9} bytes; decode {:>8.1?}; verify (rejects with {res}) {:>8.1?}", bytes.len(), td, tv);
    }
}
