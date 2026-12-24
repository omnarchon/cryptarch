//! Total-size caps on untrusted messages (SPEC §27.6): every network
//! decoder refuses input over its cap before parsing or allocating, honest
//! messages are far below the caps, and the largest messages the documented
//! count limits allow still fit.
//!
//! Found by the key-transparency attack pass: `SearchResponse::from_bytes`
//! accepted a 541 MB answer (137 ms, about 500 MB of memory) because only
//! the counts inside it were capped.
//!
//! The tests that build a large log or the largest messages are `#[ignore]`d
//! because they take minutes in a debug build; run them with
//! `cargo test --release --features test-util --test message_size -- --ignored --nocapture`
//! (about 30 s), which also prints the sizes.

#![cfg(feature = "reference-log")]

use std::time::Instant;

use chacha20::ChaCha20Rng;
use cryptarch::IdentityKeyPair;
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{
    AuditResponse, ContactRequest, ContactResponse, Error, GossipHead, KeyTransition, LogEntry, LogKeys, LogSigningKey,
    MAX_AUDIT_LEN, MAX_ENTRIES, MAX_GOSSIP_TRANSITIONS, MAX_HEAD_LEN, MAX_LABEL_LEN, MAX_LIST, MAX_MESSAGE_LEN,
    MAX_PROOF_ITEMS, MAX_REQUEST_LEN, Monitor, MonitorRequest, MonitorResponse, SearchResponse, TreeHead, WIRE_VERSION,
};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;

/// A log with `labels` other labels, one label (`alice`) with `versions`
/// versions, and `hours` more hourly entries, every entry distinguished (the
/// worst case for a monitor, `rmw_ms = 0`).
struct Busy {
    log: ReferenceLog,
    keys: LogKeys,
    label: Vec<u8>,
}

fn busy(labels: u32, versions: u32, hours: u64) -> Busy {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    log.set_rmw_ms(0);
    let id = IdentityKeyPair::generate(&mut rng).public().clone();
    for i in 0..labels {
        log.publish(format!("user{i}").as_bytes(), &id, &mut rng).expect("publish");
    }
    let label = b"alice".to_vec();
    for i in 0..versions {
        let k = IdentityKeyPair::generate(&mut rng).public().clone();
        log.publish(&label, &k, &mut rng).expect("version");
        if i % 10 == 0 {
            log.seal(T0 + u64::from(i) * HOUR, &mut rng).expect("seal");
        }
    }
    for e in 0..hours {
        log.seal(T0 + (u64::from(versions) + e) * HOUR, &mut rng).expect("seal");
    }
    let keys = log.keys().clone();
    Busy { log, keys, label }
}

fn kib(n: usize) -> f64 {
    n as f64 / 1024.0
}

/// Honest answers from a small log decode, and are small next to the caps.
#[test]
fn honest_answers_decode_under_their_caps() {
    let b = busy(10, 20, 20);
    let search = b.log.search(&b.label, 0).expect("search");
    let mut m = Monitor::new(&b.label).expect("monitor");
    m.expect(IdentityKeyPair::generate(&mut ChaCha20Rng::from_seed([9; 32])).public().clone());
    let monitor = b.log.monitor(&m.request(), 0, MAX_PROOF_ITEMS).expect("monitor");
    let audit = b.log.audit(0, MAX_ENTRIES as usize).expect("audit");
    assert!(search.to_bytes().len() * 1000 < MAX_MESSAGE_LEN);
    assert!(monitor.to_bytes().len() * 100 < MAX_MESSAGE_LEN);
    SearchResponse::from_bytes(&search.to_bytes(), &b.keys).expect("search decodes");
    MonitorResponse::from_bytes(&monitor.to_bytes(), &b.keys).expect("monitor decodes");
    AuditResponse::from_bytes(&audit.to_bytes(), &b.keys).expect("audit decodes");
}

/// The worst honest case at scale: a monitor answer carrying every entry of
/// a busy log. At its density an answer with `MAX_PROOF_ITEMS` entries still
/// fits under the cap.
#[test]
#[ignore = "slow in a debug build; run with --release -- --ignored"]
fn honest_answers_at_scale_fit_with_margin() {
    let b = busy(100, 300, 170);
    let size = b.log.size();
    let search = b.log.search(&b.label, 0).expect("search");
    let search_len = search.to_bytes().len();

    // The owner who has seen nothing, asking for as much as one answer may hold.
    let mut m = Monitor::new(&b.label).expect("monitor");
    m.expect(IdentityKeyPair::generate(&mut ChaCha20Rng::from_seed([9; 32])).public().clone());
    let req = m.request();
    let monitor_all = b.log.monitor(&req, 0, MAX_PROOF_ITEMS).expect("monitor");
    let monitor_len = monitor_all.to_bytes().len();
    let monitor_small = b.log.monitor(&req, 0, 16).expect("monitor").to_bytes().len();

    let audit = b.log.audit(0, MAX_ENTRIES as usize).expect("audit");
    let audit_len = audit.to_bytes().len();
    eprintln!(
        "tree size {size}: search {:.1} KiB, monitor(16) {:.1} KiB, monitor({MAX_PROOF_ITEMS}) {:.1} KiB \
         ({} entries, {} ladders, {} updates), audit {:.1} KiB",
        kib(search_len),
        kib(monitor_small),
        kib(monitor_len),
        monitor_all.proof.entries.len(),
        monitor_all.proof.ladders.len(),
        monitor_all.updates.len(),
        kib(audit_len)
    );
    // A search answer is tiny. A monitor answer that carries every entry of
    // the log is the worst honest case; at its density an answer with
    // MAX_PROOF_ITEMS entries must still fit under the cap.
    assert!(search_len * 1000 < MAX_MESSAGE_LEN, "search {search_len}");
    let entries = monitor_all.proof.entries.len().max(1);
    let per_entry = monitor_len / entries;
    eprintln!(
        "monitor answer: {per_entry} bytes per entry; {MAX_PROOF_ITEMS} entries would be {:.1} MiB (cap {} MiB)",
        (per_entry * MAX_PROOF_ITEMS) as f64 / (1 << 20) as f64,
        MAX_MESSAGE_LEN >> 20
    );
    assert!(monitor_len < MAX_MESSAGE_LEN);
    assert!(per_entry * MAX_PROOF_ITEMS < MAX_MESSAGE_LEN, "{per_entry} bytes per entry");
    assert!(audit_len < MAX_AUDIT_LEN);
    // And every honest answer decodes under its cap.
    SearchResponse::from_bytes(&search.to_bytes(), &b.keys).expect("search decodes");
    MonitorResponse::from_bytes(&monitor_all.to_bytes(), &b.keys).expect("monitor decodes");
    AuditResponse::from_bytes(&audit.to_bytes(), &b.keys).expect("audit decodes");
}

/// The largest requests the documented list limits allow fit under their cap
/// (and decode), so the cap never refuses an honest request.
#[test]
fn requests_at_the_list_limits_fit_their_cap() {
    let label = vec![b'a'; MAX_LABEL_LEN];
    let req = MonitorRequest {
        label: label.clone(),
        positions: (0..MAX_LIST as u64).collect(),
        start: Some(u64::MAX),
        init: true,
        contact: (0..MAX_LIST as u64).map(|i| (i, i as u32)).collect(),
    };
    let bytes = req.to_bytes();
    eprintln!("MonitorRequest at the list limits: {:.1} KiB (cap {} KiB)", kib(bytes.len()), MAX_REQUEST_LEN / 1024);
    assert!(bytes.len() < MAX_REQUEST_LEN);
    assert_eq!(MonitorRequest::from_bytes(&bytes).expect("decodes"), req);

    let creq = ContactRequest { label, entries: (0..MAX_LIST as u64).map(|i| (i, i as u32)).collect() };
    let bytes = creq.to_bytes();
    assert!(bytes.len() < MAX_REQUEST_LEN, "{}", bytes.len());
    assert_eq!(ContactRequest::from_bytes(&bytes).expect("decodes"), creq);
}

/// The largest audit answer and gossiped head the limits allow fit under
/// their caps (and decode).
#[test]
#[ignore = "slow in a debug build; run with --release -- --ignored"]
fn audit_and_gossip_at_the_limits_fit_their_caps() {
    // The biggest audit answer: MAX_ENTRIES entries, every one recording a
    // key transition, and the most transitions the answer may carry.
    let mut rng = ChaCha20Rng::from_seed([11; 32]);
    let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let mut transitions: Vec<KeyTransition> = Vec::new();
    for i in 0..MAX_GOSSIP_TRANSITIONS as u64 {
        log.publish(b"x", IdentityKeyPair::generate(&mut rng).public(), &mut rng).expect("publish");
        log.seal(T0 + i * HOUR, &mut rng).expect("seal");
        transitions.push(log.rotate_key(LogSigningKey::generate(&mut rng), &mut rng).expect("rotate"));
    }
    let head: TreeHead = log.head().expect("head").clone();
    let keys = log.keys().clone();
    let transition_len = transitions[0].to_bytes().len();
    let audit = AuditResponse {
        head: head.clone(),
        start: 0,
        entries: (0..MAX_ENTRIES)
            .map(|i| LogEntry {
                timestamp_ms: T0 + u64::from(i),
                prefix_root: [i as u8; 32],
                transition: Some([1; 32]),
            })
            .collect(),
        transitions: transitions.clone(),
    };
    let bytes = audit.to_bytes();
    eprintln!(
        "AuditResponse at the limits: {:.1} KiB (cap {} KiB); one key transition is {transition_len} bytes",
        kib(bytes.len()),
        MAX_AUDIT_LEN / 1024
    );
    assert!(bytes.len() < MAX_AUDIT_LEN);
    assert_eq!(AuditResponse::from_bytes(&bytes, &keys).expect("decodes"), audit);

    let gossip = GossipHead::from_parts(head, transitions).expect("63 transitions fit");
    let bytes = gossip.to_bytes();
    eprintln!(
        "GossipHead with {MAX_GOSSIP_TRANSITIONS} transitions: {:.1} KiB (cap {} KiB)",
        kib(bytes.len()),
        MAX_HEAD_LEN / 1024
    );
    assert!(bytes.len() < MAX_HEAD_LEN, "{}", bytes.len());
    assert!(GossipHead::from_bytes(&bytes, &keys).is_ok());
}

/// One byte over the cap is refused, for every network decoder, before
/// anything is parsed: the buffer starts with a valid version byte and is
/// otherwise junk that a parser would trip over only later, and the refusal
/// is the same error and instant.
#[test]
fn one_byte_over_each_cap_is_refused_immediately() {
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let keys = log.keys().clone();
    let over = |cap: usize| {
        let mut v = vec![0u8; cap + 1];
        v[0] = WIRE_VERSION;
        v
    };
    let t = Instant::now();
    let head = over(MAX_HEAD_LEN);
    assert_eq!(TreeHead::from_bytes(&head, &keys).err(), Some(Error::Decode));
    assert_eq!(KeyTransition::from_bytes(&head).err(), Some(Error::Decode));
    assert_eq!(GossipHead::from_bytes(&head, &keys).err(), Some(Error::Decode));
    let req = over(MAX_REQUEST_LEN);
    assert_eq!(MonitorRequest::from_bytes(&req).err(), Some(Error::Decode));
    assert_eq!(ContactRequest::from_bytes(&req).err(), Some(Error::Decode));
    let audit = over(MAX_AUDIT_LEN);
    assert_eq!(AuditResponse::from_bytes(&audit, &keys).err(), Some(Error::Decode));
    let msg = over(MAX_MESSAGE_LEN);
    assert_eq!(SearchResponse::from_bytes(&msg, &keys).err(), Some(Error::Decode));
    assert_eq!(MonitorResponse::from_bytes(&msg, &keys).err(), Some(Error::Decode));
    assert_eq!(ContactResponse::from_bytes(&msg, &keys).err(), Some(Error::Decode));
    eprintln!("ten over-cap refusals took {:?}", t.elapsed());
}

/// The 541 MB answer from the attack pass: refused at once. (A zeroed
/// `Vec` is lazily mapped, so building it is cheap and a parser that read
/// it would take far longer than the budget.)
#[test]
fn the_541_mb_answer_is_refused_fast() {
    let mut rng = ChaCha20Rng::from_seed([6; 32]);
    let log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
    let keys = log.keys().clone();
    let mut huge = vec![0u8; 541_000_000];
    huge[0] = WIRE_VERSION;
    let t = Instant::now();
    assert_eq!(SearchResponse::from_bytes(&huge, &keys).err(), Some(Error::Decode));
    assert_eq!(MonitorResponse::from_bytes(&huge, &keys).err(), Some(Error::Decode));
    assert_eq!(AuditResponse::from_bytes(&huge, &keys).err(), Some(Error::Decode));
    let took = t.elapsed();
    eprintln!("three 541 MB refusals took {took:?}");
    assert!(took.as_millis() < 50, "took {took:?}: the input was parsed, not refused");
}
