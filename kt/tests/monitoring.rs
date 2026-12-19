//! KEYTRANS-style monitoring (SPEC §27.7, issue #22): greatest-version
//! search, owners checking reported versions and distinguished entries,
//! and searchers' contact monitoring.

use chacha20::ChaCha20Rng;
use cryptarch::{IdentityKey, IdentityKeyPair};
use cryptarch_kt::reference::ReferenceLog;
use cryptarch_kt::{
    ContactMonitor, ContactResponse, Error, ErrorKind, LogConfig, LogSigningKey, Monitor, MonitorRequest,
    MonitorResponse, SearchResponse, Verifier,
};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;

struct World {
    rng: ChaCha20Rng,
    log: ReferenceLog,
    config: LogConfig,
    alice: IdentityKey,
    mallory: IdentityKey,
    /// Timestamp of the next seal.
    t: u64,
}

impl World {
    fn new() -> Self {
        let mut rng = ChaCha20Rng::from_seed([22; 32]);
        let log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
        let config = LogConfig::new(log.public_key().clone());
        let alice = IdentityKeyPair::generate(&mut rng).public().clone();
        let mallory = IdentityKeyPair::generate(&mut rng).public().clone();
        World { rng, log, config, alice, mallory, t: T0 }
    }

    /// Seal `k` hourly entries.
    fn hours(&mut self, k: u64) {
        for _ in 0..k {
            self.log.seal(self.t, &mut self.rng).expect("seal");
            self.t += HOUR;
        }
    }

    fn now(&self) -> u64 {
        self.t - HOUR + 1
    }

    fn verifier(&self) -> Verifier {
        Verifier::new(self.config.clone())
    }

    /// Run the owner's monitor until it has checked every distinguished
    /// entry; returns how many answers that took (`BadRange` if it never
    /// catches up).
    fn monitor_all(&self, m: &mut Monitor, v: &mut Verifier) -> Result<usize, Error> {
        for round in 1..100 {
            let r = self.log.monitor(&m.request(), v.known_size(), 16)?;
            if m.verify(v, &r, self.now())?.caught_up {
                return Ok(round);
            }
        }
        Err(Error::BadRange)
    }
}

/// Alice publishes, the log runs for ten days of hourly entries, she
/// rotates her key; Bob searches and Alice monitors, all honestly.
#[test]
fn honest_log_end_to_end() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("monitor");
    let mut av = w.verifier();
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(240);

    // Alice checks her first version and the distinguished entries.
    let rounds = w.monitor_all(&mut am, &mut av).expect("owner");
    assert!(rounds >= 1);
    assert_eq!(am.current(), Some((0, &w.alice)));
    assert!(am.incident().is_none());
    let checked = am.checked_through().expect("checked some");
    assert!(checked < 240);
    assert!(w.now() - am.checked_through_ms() <= 2 * DAY, "rightmost distinguished entry is recent");

    // Bob finds her key.
    let mut bv = w.verifier();
    let r = w.log.search(b"alice", 0).expect("search");
    let found = bv.search(b"alice", &r, w.now()).expect("verify").expect("present");
    assert_eq!((found.version, &found.identity), (0, &w.alice));
    assert!(found.monitor.is_none(), "version 0 is old: a distinguished entry covers it");
    // Carol has no key.
    let r = w.log.search(b"carol", bv.known_size()).expect("search");
    assert_eq!(bv.search(b"carol", &r, w.now()), Ok(None));

    // Alice rotates. Bob, searching right away, must monitor the new
    // version until a distinguished entry covers it.
    let alice2 = IdentityKeyPair::generate(&mut w.rng).public().clone();
    am.expect(alice2.clone());
    w.log.publish(b"alice", &alice2, &mut w.rng).expect("publish");
    w.hours(1);
    let r = w.log.search(b"alice", bv.known_size()).expect("search");
    let found = bv.search(b"alice", &r, w.now()).expect("verify").expect("present");
    assert_eq!((found.version, &found.identity), (1, &alice2));
    let entry = found.monitor.expect("new version must be monitored");
    let mut cm = ContactMonitor::new(b"alice").expect("contact");
    cm.add(&entry).expect("add");
    assert!(!cm.is_done());

    // Alice sees her own new version reported.
    w.monitor_all(&mut am, &mut av).expect("owner after rotation");
    assert_eq!(am.current(), Some((1, &alice2)));

    // A day or two later a distinguished entry covers it, and Bob stops.
    let mut done = false;
    for _ in 0..60 {
        w.hours(1);
        let r = w.log.contact_monitor(&cm.request(), bv.known_size()).expect("contact");
        if cm.verify(&mut bv, &r, w.now()).expect("contact ok") {
            done = true;
            break;
        }
    }
    assert!(done, "contact monitoring ends at a distinguished entry");
    w.monitor_all(&mut am, &mut av).expect("owner later");
}

/// Owner monitoring costs grow with the number of distinguished entries,
/// not the number of entries.
#[test]
fn owner_cost_follows_distinguished_entries() {
    let mut w = World::new();
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(24 * 30);
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(w.alice.clone());
    let mut v = w.verifier();
    let r = w.log.monitor(&m.request(), 0, 10_000).expect("monitor");
    let walk = r.proof.ladders.iter().filter(|l| l.kind == 3).count();
    assert!(walk < 100, "{walk} distinguished entries for 720 hourly entries");
    assert!(r.proof.entries.len() < 200, "{} entries inspected", r.proof.entries.len());
    let p = m.verify(&mut v, &r, w.now()).expect("verify");
    assert!(p.caught_up);
    // A day later, an update touches only a few entries.
    w.hours(24);
    let r = w.log.monitor(&m.request(), v.known_size(), 10_000).expect("monitor");
    assert!(r.proof.ladders.len() <= 8, "{} ladders", r.proof.ladders.len());
    assert!(m.verify(&mut v, &r, w.now()).expect("verify").caught_up);
    let bytes = r.to_bytes();
    assert!(bytes.len() < 64 * 1024, "daily monitoring answer is {} bytes", bytes.len());
    assert_eq!(MonitorResponse::from_bytes(&bytes, &w.config.keys).as_ref(), Ok(&r));
}

/// The log adds Mallory's key as Alice's next version and reports it.
#[test]
fn a_reported_foreign_version_is_an_incident() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("monitor");
    let mut av = w.verifier();
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(48);
    w.monitor_all(&mut am, &mut av).expect("owner");
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("fake");
    w.hours(2);
    assert_eq!(w.monitor_all(&mut am, &mut av), Err(Error::UnexpectedValue));
    let i = am.incident().expect("incident").clone();
    assert_eq!((i.version, i.identity.as_ref()), (Some(1), Some(&w.mallory)));
    assert_eq!(i.entry, 48);
    // It stays reported until acknowledged.
    assert_eq!(w.monitor_all(&mut am, &mut av), Err(Error::UnexpectedValue));
    // Acknowledged: tolerated but disputed, until Alice republishes.
    assert_eq!(am.acknowledge(), Some(i));
    let r = w.log.monitor(&am.request(), av.known_size(), 100).expect("monitor");
    let p = am.verify(&mut av, &r, w.now()).expect("tolerated");
    assert!(p.disputed);
    let alice2 = IdentityKeyPair::generate(&mut w.rng).public().clone();
    am.expect(alice2.clone());
    w.log.publish(b"alice", &alice2, &mut w.rng).expect("republish");
    w.hours(1);
    let r = w.log.monitor(&am.request(), av.known_size(), 100).expect("monitor");
    let p = am.verify(&mut av, &r, w.now()).expect("back");
    assert!(!p.disputed);
    assert_eq!(am.current(), Some((2, &alice2)));
}

/// The log keeps a fake version until a distinguished entry but does not
/// report it to Alice: her walk over distinguished entries finds it.
#[test]
fn an_unreported_version_is_found_at_a_distinguished_entry() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("monitor");
    let mut av = w.verifier();
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(48);
    w.monitor_all(&mut am, &mut av).expect("owner");
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("fake");
    w.hours(72);
    let mut r = w.log.monitor(&am.request(), av.known_size(), 100).expect("monitor");
    r.updates.clear();
    assert_eq!(am.verify(&mut av, &r, w.now()), Err(Error::UnexpectedValue));
    let i = am.incident().expect("incident");
    assert_eq!((i.version, i.identity.as_ref()), (Some(1), None));
}

/// The log shows Bob a fake key in a recent entry, then removes it
/// before any distinguished entry. Alice never sees it, but Bob's contact
/// monitoring does.
#[test]
fn a_fake_key_removed_before_the_owner_looks_is_caught_by_the_searcher() {
    let mut w = World::new();
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(48);
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("fake");
    w.hours(1);
    let mut bv = w.verifier();
    let r = w.log.search(b"alice", 0).expect("search");
    let found = bv.search(b"alice", &r, w.now()).expect("verify").expect("present");
    assert_eq!(found.identity, w.mallory);
    let mut cm = ContactMonitor::new(b"alice").expect("contact");
    cm.add(&found.monitor.expect("must monitor")).expect("add");
    // The log takes it out again.
    w.log.remove_version(b"alice", 1);
    let mut caught = None;
    for _ in 0..60 {
        w.hours(1);
        let r = w.log.contact_monitor(&cm.request(), bv.known_size()).expect("contact");
        match cm.verify(&mut bv, &r, w.now()) {
            Ok(false) => {}
            Ok(true) => break,
            Err(e) => {
                caught = Some(e);
                break;
            }
        }
    }
    assert_eq!(caught, Some(Error::InconsistentLabel));
    assert_eq!(Error::InconsistentLabel.kind(), ErrorKind::Misbehaviour);
}

/// The log swaps the key of Alice's existing version, or removes it.
#[test]
fn a_swapped_or_removed_version_is_an_incident() {
    for remove in [false, true] {
        let mut w = World::new();
        let mut am = Monitor::new(b"alice").expect("monitor");
        let mut av = w.verifier();
        am.expect(w.alice.clone());
        w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
        w.hours(48);
        w.monitor_all(&mut am, &mut av).expect("owner");
        if remove {
            w.log.remove(b"alice");
        } else {
            let mallory = w.mallory.clone();
            w.log.set(b"alice", 0, &mallory, &mut w.rng).expect("swap");
        }
        w.hours(72);
        assert_eq!(w.monitor_all(&mut am, &mut av), Err(Error::UnexpectedValue));
        let i = am.incident().expect("incident");
        assert_eq!(i.version, if remove { None } else { Some(0) }, "remove = {remove}");
    }
}

/// A new device starts at a distinguished entry the owner confirmed.
#[test]
fn start_at_a_distinguished_entry() {
    let mut w = World::new();
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(96);
    // Find a distinguished entry by monitoring once from scratch.
    let mut first = Monitor::new(b"alice").expect("m");
    first.expect(w.alice.clone());
    let mut v = w.verifier();
    w.monitor_all(&mut first, &mut v).expect("first device");
    let d = first.checked_through().expect("distinguished");

    let mut m = Monitor::start_at(b"alice", d, Some((0, w.alice.clone()))).expect("start");
    let mut v2 = w.verifier();
    w.hours(48);
    w.monitor_all(&mut m, &mut v2).expect("second device");
    assert!(m.checked_through() > Some(d));
    // Not distinguished: refused.
    let mut bad = Monitor::start_at(b"alice", w.log.size() - 1, Some((0, w.alice.clone()))).expect("start");
    let r = w.log.monitor(&bad.request(), 0, 100).expect("monitor");
    assert_eq!(bad.verify(&mut w.verifier(), &r, w.now()), Err(Error::BadRange));
    // The wrong version: an incident.
    let mut wrong = Monitor::start_at(b"alice", d, Some((3, w.alice.clone()))).expect("start");
    let r = w.log.monitor(&wrong.request(), 0, 100).expect("monitor");
    assert_eq!(wrong.verify(&mut w.verifier(), &r, w.now()), Err(Error::UnexpectedValue));
}

/// Monitors persist; messages encode and decode exactly.
#[test]
fn persistence_and_encoding() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("monitor");
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(30);
    let mut av = w.verifier();
    w.monitor_all(&mut am, &mut av).expect("owner");
    let bytes = am.to_bytes();
    assert_eq!(Monitor::from_bytes(&bytes).as_ref(), Ok(&am));
    for cut in 0..bytes.len() {
        assert!(Monitor::from_bytes(&bytes[..cut]).is_err());
    }

    let req = am.request();
    assert_eq!(MonitorRequest::from_bytes(&req.to_bytes()).as_ref(), Ok(&req));
    let r = w.log.search(b"alice", 0).expect("search");
    let b = r.to_bytes();
    assert_eq!(SearchResponse::from_bytes(&b, &w.config.keys).as_ref(), Ok(&r));
    for cut in (0..b.len()).step_by(97) {
        assert_eq!(SearchResponse::from_bytes(&b[..cut], &w.config.keys), Err(Error::Decode));
    }

    // A contact monitor with something in it.
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("v1");
    w.hours(1);
    let mut bv = w.verifier();
    let found = bv.search(b"alice", &w.log.search(b"alice", 0).expect("s"), w.now()).expect("ok").expect("some");
    let mut cm = ContactMonitor::new(b"alice").expect("cm");
    cm.add(&found.monitor.expect("monitor")).expect("add");
    let cb = cm.to_bytes();
    assert_eq!(ContactMonitor::from_bytes(&cb).as_ref(), Ok(&cm));
    let cr = w.log.contact_monitor(&cm.request(), bv.known_size()).expect("contact");
    assert_eq!(ContactResponse::from_bytes(&cr.to_bytes(), &w.config.keys).as_ref(), Ok(&cr));
}

/// Tampered proofs are refused without changing anything.
#[test]
fn tampered_search_proofs_are_refused() {
    let mut w = World::new();
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(30);
    let good = w.log.search(b"alice", 0).expect("search");
    let mut v = w.verifier();

    let mut r = good.clone();
    r.proof.entries.pop();
    assert!(v.search(b"alice", &r, w.now()).is_err());
    let mut r = good.clone();
    r.proof.ladders.pop();
    assert!(v.search(b"alice", &r, w.now()).is_err());
    let mut r = good.clone();
    r.proof.entries[0].entry.timestamp_ms += 1;
    assert_eq!(v.search(b"alice", &r, w.now()), Err(Error::BadInclusion));
    let mut r = good.clone();
    let last = r.proof.ladders.len() - 1;
    r.proof.ladders[last].steps[0].commitment = Some([7; 32]);
    assert_eq!(v.search(b"alice", &r, w.now()), Err(Error::BadPrefixProof));
    // A value whose opening does not match the commitment.
    let mut r = good.clone();
    r.value.as_mut().expect("value").identity = w.mallory.clone();
    assert_eq!(v.search(b"alice", &r, w.now()), Err(Error::BadPrefixProof));
    // Claiming no key.
    let mut r = good.clone();
    r.value = None;
    assert!(v.search(b"alice", &r, w.now()).is_err());
    assert_eq!(v.known_size(), 0, "nothing changed");
    assert!(v.search(b"alice", &good, w.now()).is_ok());
    // Stale.
    let mut late = w.verifier();
    assert_eq!(late.search(b"alice", &good, w.now() + 2 * DAY), Err(Error::Stale));
}

/// Review of PR #41, M1: a log that hides a version from the owner and
/// serves no walk ladders is refused, not answered with `Ok` forever.
#[test]
fn a_stalled_owner_walk_is_refused() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("m");
    let mut av = w.verifier();
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(48);
    w.monitor_all(&mut am, &mut av).expect("honest");
    let checked = am.checked_through_ms();
    w.log.publish(b"alice", &w.mallory, &mut w.rng).expect("swap");
    let fake_pos = w.log.size();
    w.hours(10 * 24);
    // The log answers as if Alice already knew version 1 (so it reports
    // nothing) and serves no walk ladders.
    let mut req = am.request();
    req.positions.push(fake_pos);
    let r = w.log.monitor(&req, av.known_size(), 0).expect("m");
    assert!(r.updates.is_empty());
    let before = am.clone();
    assert_eq!(am.verify(&mut av, &r, w.now()), Err(Error::BadRange));
    assert_eq!(am, before);
    assert_eq!(am.checked_through_ms(), checked);
    // The honest answer finds Mallory at once.
    assert_eq!(w.monitor_all(&mut am, &mut av), Err(Error::UnexpectedValue));
}

/// Review of PR #41, M1: a log that walks one distinguished entry per
/// answer, to an owner who asks once a day, keeps the owner behind; after
/// `max_age_ms` of that the owner gets `Stale` (progress kept).
#[test]
fn an_owner_kept_behind_gets_stale() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("m");
    let mut av = w.verifier();
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(30 * 24);
    let mut results = Vec::new();
    for _ in 0..4 {
        // An app restores the monitor from storage before each daily
        // poll: the time it fell behind must survive.
        am = Monitor::from_bytes(&am.to_bytes()).expect("restore");
        let r = w.log.monitor(&am.request(), av.known_size(), 1).expect("m");
        let before = am.checked_through();
        let got = am.verify(&mut av, &r, w.now());
        assert_ne!(am.checked_through(), before, "progress is kept either way");
        results.push(got.map(|p| p.caught_up));
        w.hours(24);
    }
    assert_eq!(results[0], Ok(false));
    assert_eq!(results[1], Ok(false));
    assert_eq!(results[2], Err(Error::Stale));
    // Catching up clears it (answers stay `Stale` until then).
    let mut caught_up = false;
    for _ in 0..100 {
        let r = w.log.monitor(&am.request(), av.known_size(), 16).expect("m");
        match am.verify(&mut av, &r, w.now()) {
            Ok(p) if p.caught_up => {
                caught_up = true;
                break;
            }
            Ok(_) | Err(Error::Stale) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(caught_up);
    let r = w.log.monitor(&am.request(), av.known_size(), 1).expect("m");
    assert!(am.verify(&mut av, &r, w.now()).expect("fresh").caught_up);
}

/// Review of PR #41, M1: a contact-monitoring answer on a frozen head is
/// `Stale`, as for a search, and changes nothing.
#[test]
fn a_frozen_contact_answer_is_stale() {
    let mut w = World::new();
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(240);
    let alice2 = IdentityKeyPair::generate(&mut w.rng).public().clone();
    w.log.publish(b"alice", &alice2, &mut w.rng).expect("publish");
    w.hours(1);
    let mut bv = w.verifier();
    let r = w.log.search(b"alice", 0).expect("search");
    let found = bv.search(b"alice", &r, w.now()).expect("ok").expect("present");
    let mut cm = ContactMonitor::new(b"alice").expect("contact");
    cm.add(&found.monitor.expect("monitored")).expect("add");
    let frozen = w.log.contact_monitor(&cm.request(), bv.known_size()).expect("contact");
    let before = cm.clone();
    assert_eq!(cm.verify(&mut bv, &frozen, w.now() + 2 * DAY), Err(Error::Stale));
    assert_eq!(cm, before);
    assert!(cm.verify(&mut bv, &frozen, w.now()).is_ok());
}

/// A caught-up `Stale` (old head) clears the time the owner fell behind,
/// so the first partial answer after it is not `Stale` at once.
#[test]
fn a_caught_up_stale_resets_the_behind_clock() {
    let mut w = World::new();
    let mut am = Monitor::new(b"alice").expect("m");
    let mut av = w.verifier();
    am.expect(w.alice.clone());
    w.log.publish(b"alice", &w.alice, &mut w.rng).expect("publish");
    w.hours(30 * 24);
    let r = w.log.monitor(&am.request(), av.known_size(), 1).expect("m");
    assert_eq!(am.verify(&mut av, &r, w.now()).map(|p| p.caught_up), Ok(false));
    // Caught up, but checked two days later on the same head: Stale.
    let r = w.log.monitor(&am.request(), av.known_size(), 10_000).expect("m");
    assert_eq!(am.verify(&mut av, &r, w.now() + 2 * DAY), Err(Error::Stale));
    // The log moves on; the owner's first partial answer since then.
    w.hours(30 * 24);
    let r = w.log.monitor(&am.request(), av.known_size(), 1).expect("m");
    assert_eq!(am.verify(&mut av, &r, w.now()).map(|p| p.caught_up), Ok(false));
}
