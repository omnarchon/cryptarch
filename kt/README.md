# pqratchet-kt

**Experimental, unaudited.** Key transparency for
[pqratchet](../README.md) hybrid identities (v2 roadmap, Phase 4).

A key-transparency log publishes every user's identity key in an
append-only structure so that a server cannot quietly give Bob a fake key
for Alice:

- **Bob** checks that the key he was given is the one the log shows
  everyone: `Verifier::search`.
- **Alice** checks her own label in every log entry and gets an alarm if a
  key she never published appears: `Monitor`.
- **Clients and auditors** check that everyone sees the same log:
  `Verifier::check_peer_head`, `compare_heads`, `Auditor`.

Log signatures are hybrid Ed25519 + ML-DSA-65. The design follows the
shape of IETF KEYTRANS, with the differences listed in
[SPEC §27](../docs/SPEC.md#27-key-transparency-v2-roadmap-phase-4); the
largest is that labels are not hidden behind a VRF.

The `reference-log` feature adds `reference::ReferenceLog`, an in-memory
log for tests and demos. Running a production log is the app's job.

```sh
cargo test --all-features
cargo run --example kt_demo --features reference-log
```

`tests/lying_server.rs` plays a log that lies in each way we know of
(unlogged fake key, logged fake key then reverted, same-version swap,
removal, squatting, split view, rollback, stale answers, forged heads and
proofs) and checks that a client catches it.

Licensed under Apache-2.0 or MIT, at your option.
