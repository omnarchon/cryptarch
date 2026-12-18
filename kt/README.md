# pqratchet-kt

**Experimental, unaudited, and the wire format is a prototype** (see
SPEC §27.10). Key transparency for
[pqratchet](../README.md) hybrid identities (v2 roadmap, Phase 4).

A key-transparency log publishes every user's identity key in an
append-only structure so that a server cannot quietly give Bob a fake key
for Alice:

- **Bob** checks that the key he was given is the one the log shows
  everyone: `Verifier::search`.
- **Alice** checks her own label in every log entry and gets an alarm if a
  key she never published appears: `Monitor`. Her app must also warn if
  monitoring falls behind (`Monitor::checked_through_ms`).
- **Clients and auditors** check that everyone sees the same log:
  `Verifier::check_gossip`, `compare_heads`, `Auditor::vouch_gossip`.
  Auditors sign their answers with their own key (`AuditorTreeHead`,
  checked by `Verifier::check_auditor_head` within a maximum lag), vouch
  in O(log n) and save their state (`Auditor::to_bytes`).

Log signatures are hybrid Ed25519 + ML-DSA-65, by a dedicated
`LogSigningKey` that can never double as a user identity. Every tree head
names its key, and a log rotates keys with a `KeyTransition` signed by the
old and the new key; clients keep the key history in `LogKeys` (SPEC
§27.12). The design follows the
shape of IETF KEYTRANS, with the differences listed in
[SPEC §27](../docs/SPEC.md#27-key-transparency-v2-roadmap-phase-4); the
largest is that labels are not hidden behind a VRF. Clients must derive
labels themselves (from the username or phone number the user sees),
never take them from the server.

The `reference-log` feature adds `reference::ReferenceLog`, an in-memory
log for tests and demos; `test-util` adds the methods that fake a lying
log. Running a production log is the app's job.

```sh
cargo test --all-features
cargo run --example kt_demo --features test-util
python3 vectors/check_vectors.py   # recompute the known-answer vectors
```

`tests/lying_server.rs` plays a log that lies in each of the ways listed
there (unlogged fake key, logged fake key then reverted, same-version
swap, removal, squatting, split view, rollback, stale answers, forged
heads and proofs, frozen or stalled monitoring) and checks that a client
catches it, plus regression tests for the PR 5 review.
`tests/key_rotation.rs` covers key rotation: clients, monitors and
auditors following a rotation, persistence, a retired key that keeps
signing, two transitions from one key, malformed transitions and keys
pinned by an app update.
`tests/auditor.rs` covers auditors: signed answers and their encoding,
forged or foreign signatures, a lagging auditor, a split view caught as
evidence through an auditor's head, vouching on a 300-entry log, a
failed batch rolling back, and saving and resuming (also across a log
key rotation).

Licensed under Apache-2.0 or MIT, at your option.
