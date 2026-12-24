//! The backdating check (SPEC §27.7, `LogConfig::max_head_lag_ms`).
//!
//! Timestamps are chosen by the log. Without a check on how far new
//! entries may be stamped behind the client's own clock, a log can hold the
//! stamp of its newest entries up to `max_age_ms` in the past, which delays
//! the owner's detection of a hidden key by up to `max_age_ms` more (the
//! key-transparency attack pass measured 39 h against 16 h).
//!
//! The rule: after a client accepts an answer at its local time `t`, every
//! entry the log adds later is stamped no earlier than `t` less the slack
//! for replica lag and clock skew.

#![cfg(feature = "test-util")]

use chacha20::ChaCha20Rng;
use pqratchet::{IdentityKey, IdentityKeyPair};
use pqratchet_kt::reference::ReferenceLog;
use pqratchet_kt::{DEFAULT_MAX_HEAD_LAG_MS, Error, LogConfig, LogSigningKey, Monitor, SearchResponse, Verifier};
use rand_core::SeedableRng;

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;
const MINUTE: u64 = 60 * 1000;

struct World {
    rng: ChaCha20Rng,
    log: ReferenceLog,
    config: LogConfig,
    alice: IdentityKey,
}

impl World {
    /// A log with alice's key and three honest hourly entries (stamped
    /// `T0`, `T0 + 1 h`, `T0 + 2 h`).
    fn new() -> Self {
        let mut rng = ChaCha20Rng::from_seed([31; 32]);
        let mut log = ReferenceLog::new(LogSigningKey::generate(&mut rng));
        let alice = IdentityKeyPair::generate(&mut rng).public().clone();
        log.publish(b"alice", &alice, &mut rng).expect("publish");
        for h in 0..3 {
            log.seal(T0 + h * HOUR, &mut rng).expect("seal");
        }
        let config = LogConfig::new(log.public_key().clone());
        World { rng, log, config, alice }
    }

    fn search(&self, v: &mut Verifier, now: u64) -> Result<(), Error> {
        let resp: SearchResponse = self.log.search(b"alice", v.known_size()).expect("search");
        v.search(b"alice", &resp, now).map(|_| ())
    }
}

/// The newest entry is stamped `T0 + 2 h`. A client looks `idle` later (the log
/// has added nothing; `max_age_ms` allows a day). Then the log adds one entry,
/// stamped `behind` before that look, and the client looks again a minute
/// later with `max_head_lag_ms = lag`.
#[allow(clippy::panic_in_result_fn)] // a test helper: it asserts setup steps, then returns the outcome under test
fn scenario(idle: u64, behind: u64, lag: u64) -> Result<(), Error> {
    let mut w = World::new();
    let mut cfg = w.config.clone();
    cfg.max_head_lag_ms = lag;
    let mut v = Verifier::new(cfg);
    let seen = T0 + 2 * HOUR + idle;
    w.search(&mut v, seen).expect("an idle log is fine within max_age_ms");
    let stamp = seen - behind;
    assert!(stamp >= T0 + 2 * HOUR, "stamps must not go back: a test mistake");
    w.log.seal(stamp, &mut w.rng).expect("seal");
    w.search(&mut v, seen + MINUTE)
}

#[test]
fn the_default_slack_is_one_hour() {
    assert_eq!(DEFAULT_MAX_HEAD_LAG_MS, HOUR);
    assert_eq!(World::new().config.max_head_lag_ms, HOUR);
}

/// A log that idles ten hours and then stamps a new entry nine hours in the
/// past is refused; the knob set to `u64::MAX` is the old behaviour.
#[test]
fn a_backdated_entry_is_refused_and_was_accepted_before() {
    assert_eq!(scenario(10 * HOUR, 9 * HOUR, DEFAULT_MAX_HEAD_LAG_MS), Err(Error::BadTimestamp));
    assert_eq!(scenario(10 * HOUR, 9 * HOUR, u64::MAX), Ok(()), "without the check it passes");
}

/// Entries stamped inside the slack (replica lag, clock skew) are accepted, so
/// an honest log behind a lagging replica is not refused; just outside it is.
#[test]
fn the_slack_is_the_boundary() {
    let lag = DEFAULT_MAX_HEAD_LAG_MS;
    assert_eq!(scenario(10 * HOUR, 50 * MINUTE, lag), Ok(()));
    assert_eq!(scenario(10 * HOUR, lag, lag), Ok(()), "exactly the slack");
    assert_eq!(scenario(10 * HOUR, lag + MINUTE, lag), Err(Error::BadTimestamp));
    // An honest stamp right at the client's clock.
    assert_eq!(scenario(10 * HOUR, 0, lag), Ok(()));
}

/// Every accepted answer moves the floor, also one that shows no new entry:
/// a client that looked again later has seen more of the log's past.
#[test]
fn every_accepted_answer_moves_the_floor() {
    let mut w = World::new();
    let mut v = Verifier::new(w.config.clone());
    let first = T0 + 2 * HOUR + HOUR;
    let second = first + 5 * HOUR;
    w.search(&mut v, first).expect("first look");
    w.search(&mut v, second).expect("second look: the same head, the log is idle");
    assert_eq!(v.observed_ms(), Some(second));
    // Stamped after the first look but before the second: the log could not
    // have added it after the second, so it is refused.
    w.log.seal(first + HOUR, &mut w.rng).expect("seal");
    assert_eq!(w.search(&mut v, second + MINUTE), Err(Error::BadTimestamp));
    assert_eq!(v.known_size(), 3, "a refused answer changes nothing");
}

/// `Verifier::resume` has no observation to compare with; `resume_observed`
/// restores it, so the check holds across a restart.
#[test]
fn the_observation_survives_a_restart_with_resume_observed() {
    let mut w = World::new();
    let mut v = Verifier::new(w.config.clone());
    let seen = T0 + 12 * HOUR;
    w.search(&mut v, seen).expect("first");
    let (head, observed) = (v.head().expect("head").clone(), v.observed_ms().expect("observed"));
    w.log.seal(T0 + 3 * HOUR, &mut w.rng).expect("seal"); // stamped far behind the look
    let resp = w.log.search(b"alice", head.tree_size).expect("search");

    let mut plain = Verifier::resume(w.config.clone(), head.clone()).expect("resume");
    assert_eq!(plain.observed_ms(), None);
    plain.search(b"alice", &resp, seen + MINUTE).expect("without an observation the check waits");

    let mut restored = Verifier::resume_observed(w.config.clone(), head, observed).expect("resume_observed");
    assert_eq!(restored.observed_ms(), Some(seen));
    assert_eq!(restored.search(b"alice", &resp, seen + MINUTE), Err(Error::BadTimestamp));
}

/// The owner's monitor takes the same rule.
#[test]
fn the_owners_monitor_applies_the_rule() {
    let mut w = World::new();
    let mut m = Monitor::new(b"alice").expect("monitor");
    m.expect(w.alice.clone());
    let mut v = Verifier::new(w.config.clone());
    let seen = T0 + 12 * HOUR;
    let r = w.log.monitor(&m.request(), v.known_size(), 16).expect("monitor");
    let _progress = m.verify(&mut v, &r, seen).expect("the idle log, ten hours after its newest entry");
    assert_eq!(v.observed_ms(), Some(seen));

    w.log.seal(T0 + 3 * HOUR, &mut w.rng).expect("seal"); // nine hours behind the look
    let r = w.log.monitor(&m.request(), v.known_size(), 16).expect("monitor");
    assert_eq!(m.verify(&mut v, &r, seen + MINUTE).err(), Some(Error::BadTimestamp));
}
