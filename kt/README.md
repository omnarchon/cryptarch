# cryptarch-kt

**Experimental, unaudited, and the wire format (version 3) is a
prototype** (see SPEC §27.10). Key transparency for
[cryptarch](../README.md) hybrid identities (v2 roadmap, Phase 4).

A key-transparency log publishes every user's identity key in an
append-only structure so that a server cannot quietly give Bob a fake key
for Alice:

- **Bob** checks that the key he was given is the one the log shows
  everyone, with a KEYTRANS greatest-version search: `Verifier::search`.
  If the version is newer than the log's last distinguished entry, he
  keeps checking it for a while: `ContactMonitor`.
- **Alice** checks each new version of her label and the log's
  distinguished entries (about one per day of log history, KEYTRANS's
  reasonable monitoring window), and gets an alarm if a key she never
  published appears or one of hers changes: `Monitor`. Her app must also
  warn if monitoring falls behind (`Monitor::checked_through_ms`).
- **Clients and auditors** check that everyone sees the same log:
  `Verifier::check_gossip`, `compare_heads`, `Auditor::vouch_gossip`.
  Auditors sign their answers with their own key (`AuditorTreeHead`,
  checked by `Verifier::check_auditor_head` within a maximum lag), vouch
  in O(log n) and save their state (`Auditor::to_bytes`).

Log signatures are hybrid Ed25519 + ML-DSA-65, by a dedicated
`LogSigningKey` that can never double as a user identity. Every tree head
names its key, and a log rotates keys with a `KeyTransition` signed by the
old and the new key, recorded in the log so every auditor sees it;
clients keep the key history in `LogKeys` (SPEC §27.12). The design
follows IETF KEYTRANS, with the differences listed in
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
there (unlogged fake key, logged fake key then hidden, same-version
swap, removal, squatting, split view, rollback, stale answers, forged
heads and proofs, incomplete or reordered monitoring answers, frozen or
stalled monitoring) and checks that a client catches it, plus regression
tests for the PR 5 review.
`tests/monitoring.rs` covers KEYTRANS monitoring with a realistic window
(ten to thirty days of hourly entries): owner cost, reported and hidden
foreign versions, a fake key removed before the owner looks (caught by
the searcher's contact monitoring), starting at a distinguished entry,
persistence and tampered proofs.
`tests/key_rotation.rs` covers key rotation: clients, monitors and
auditors following a rotation, transitions recorded in the log (and
refused when they are not), persistence, a retired key that keeps
signing, two transitions from one key, malformed transitions and keys
pinned by an app update.
`tests/auditor.rs` covers auditors: signed answers and their encoding,
forged or foreign signatures, a lagging auditor, a split view caught as
evidence through an auditor's head, vouching on a 300-entry log, a
failed batch rolling back, and saving and resuming (also across a log
key rotation).

## Using it

```sh
cargo add cryptarch-kt@0.1.0-alpha.2 cryptarch@0.1.0-alpha.2   # name the versions: they are pre-releases
```

Pin the exact version (`=0.1.0-alpha.2`): before 1.0 any release may break, and the wire format is a prototype.
The crate is `#![no_std]` (with `alloc`), pure Rust, no `unsafe`.

**From native Android code.** Rust code in an Android app (built with the NDK, for example through
[`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk)) can use the crate directly. There is no JNI layer and nothing
native to ship besides your own library. CI checks that it compiles for the three Android targets:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app/src/main/jniLibs build --release   # your own crate that depends on cryptarch-kt
```

It is **not** part of the Android library on Maven Central (`cryptarch-android`) or of the Swift, JavaScript and C
bindings: those expose the messaging API only. A Kotlin or Java app, or C++ code, cannot call the verifier until a
binding for it exists; write the verifier side in Rust and call it through your own binding.

Licensed under Apache-2.0 or MIT, at your option.
