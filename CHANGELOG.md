# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/) (everything before 1.0 may break).

## [Unreleased]

- `cryptarch-groups` 0.1.0-alpha.2 is on crates.io (alpha, Rust only). `publish-registries.yml` gained a `groups` job for later versions: it refuses unless the tag is on `main` and the groups CI jobs passed on it, but it cannot compare with a Release build, because the Release workflow does not build groups.

- `cryptarch-groups` is publishable (alpha). Its README now says what an alpha user accepts: provisional draft cipher suite code points, no audit, no server, not in the bindings.

- CI: the Swift job runs on an Intel macOS image, because the arm64 pool never gave it a machine (it was cancelled on every run).

- Android: instrumented tests run the library on emulators in CI (API 30, and API 35 with 16 KB pages).

## [0.1.0-alpha.2] - 2026-12-25

Adds the Android library. **Experimental, not audited: do not use to protect real people yet.**

### Highlights
- **Android library (AAR):** `io.github.omnarchon:cryptarch-android` on Maven Central, and the same file
  attached to this release. It holds the native library for `arm64-v8a`, `armeabi-v7a` and `x86_64`, the
  generated Kotlin (package `dev.cryptarch`) and ProGuard rules, and needs Android 7 (API 24) or later. CI builds
  it and checks its contents and the 16 KB alignment of the 64-bit libraries; **it has not been run on a device
  or emulator yet**.
- **No code change:** no Rust source file changed since `0.1.0-alpha.1`, so the cryptography and the wire and
  storage formats are the same. The crates.io, npm and Swift packages move to the new number so that every
  package has the same version as the tag.
- **Review state is unchanged:** five AI auditors and a verifying pass, formal models, fuzzing. **No human has
  audited it.**
- **Start here:** the README ("Use it from your language"), `docs/SPEC.md` and `docs/THREAT_MODEL.md`.

### Added
- `bindings/android/`: a Gradle project that builds the AAR (`build-aar.sh`) and, with the maintainer's Central
  Portal account and signing key, publishes it (`RELEASING.md`).
- The release workflow builds the AAR and attaches it to the draft release with the other files.

### Changed
- The `android` CI job now builds the AAR and checks it instead of only building the shared library.
- README, `bindings/README.md` and `RELEASING.md` say what is published (Swift package included) and how to build
  or publish the Android library.

## [0.1.0-alpha.1] - 2026-12-25

Adds the Swift package. **Experimental, not audited: do not use to protect real people yet.**

### Highlights
- **Swift package:** add `https://github.com/omnarchon/cryptarch` with Swift Package Manager (iOS 15 and
  later, macOS 12 and later). It uses a prebuilt `CryptarchFFI.xcframework`, attached to this release, and
  the generated Swift wrapper. The XCFramework has slices for iOS devices, the iOS simulator (arm64 and
  x86_64) and macOS (arm64 and x86_64).
- **No code change:** no Rust source file changed since `0.1.0-alpha`, so the cryptography and the wire and
  storage formats are the same. The crates.io and npm packages are republished under the new number so that
  every package has the same version as the tag.
- **Review state is unchanged:** five AI auditors and a verifying pass, formal models, fuzzing. **No human has
  audited it.**
- **Start here:** the README ("Use it from your language"), `docs/SPEC.md` and `docs/THREAT_MODEL.md`.

### Added
- `Package.swift` at the repository root and `bindings/swift/make-package.sh`, which builds the XCFramework,
  computes the SwiftPM checksum and writes the manifest (`RELEASING.md` step 8).
- An `android` CI job: it builds the shared library for `arm64-v8a`, `armeabi-v7a` and `x86_64` with the NDK and
  generates the Kotlin source. Nothing Android-related is published yet (no AAR, no Maven Central).

### Changed
- `cryptarch-kt` and `cryptarch-groups` now contain `LICENSE-APACHE` and `LICENSE-MIT` (they are still not
  published).
- README: how to use it from Rust, Swift, Kotlin, C and JavaScript, and what is published.
- The release workflow's notes are the Highlights block plus a link to this file.

## [0.1.0-alpha] - 2026-12-25

First release. **Experimental, not audited: do not use to protect real
people yet.** Wire and storage formats may change before 1.0.

### Highlights
- **What it is:** a Rust library, with Swift, Kotlin, C and JavaScript bindings, for end-to-end encrypted
  messaging: a hybrid post-quantum handshake (PQXDH with X25519 and ML-KEM-1024), the Double Ratchet, an
  optional post-quantum Triple Ratchet (`experimental-spqr`) and hybrid Ed25519 plus ML-DSA-65 identities.
  It adds no new cryptography; it combines reviewed crates.
- **Also in this release:** sealed sender, padding and cover messages; key transparency
  (`cryptarch-kt`, a prototype) and MLS group chats (`cryptarch-groups`, experimental). Only the core
  crate `cryptarch` is published to crates.io; the other crates are not.
- **Review so far:** five independent AI auditors and a verifying pass, formal models (ProVerif, Tamarin),
  known-answer tests, and fuzzing of ten targets (about 441 million executions in one 2-hour run, nothing
  found). **No human has audited it.** Do not use it to protect real people yet.
- **Breaking:** the project was renamed from pqratchet. The name is part of every key-derivation label, so
  the wire and storage formats changed; nothing was published before the rename, so there is no migration.
- **Start here:** the README ("Use it from your language"), `docs/SPEC.md` and `docs/THREAT_MODEL.md`.
  The complete list of changes is in this file.

### Release preparation
- **npm package renamed to `@omnarchon/cryptarch`.** The plain name `cryptarch` on npm belongs
  to an unrelated package. Imports change to `from "@omnarchon/cryptarch"` and
  `"@omnarchon/cryptarch/indexeddb-store"`. Nothing was published under the old name.
- The crates.io package no longer contains `attack-harness/`, `formal/` or `interop/`
  (317 KB instead of 384 KB).
- The npm package now contains `LICENSE-APACHE` and `LICENSE-MIT` (it had neither), and CI
  checks that `npm pack` lists both.
- New `Release` workflow: for a version tag it builds the source package, the npm package
  and the Linux C library, adds `SHA256SUMS` and a build attestation, and creates a draft
  pre-release. It publishes to no registry. `RELEASING.md` is now a step-by-step runbook.

### Renamed: pqratchet is now Cryptarch (breaking, alpha)
- The project, every crate (`cryptarch`, `cryptarch-kt`, `cryptarch-groups`,
  `cryptarch-embed`, `cryptarch-uniffi`, `cryptarch-c`, `cryptarch-wasm`), the C
  header file (`cryptarch.h`, include guard `CRYPTARCH_H`), the Swift/Kotlin
  module (`CryptarchFFI`) and the repository (`omnarchon/cryptarch`) were
  renamed. The C functions and types keep their short `pq_*` / `Pq*` / `PQ_*`
  prefix; that is not the old project name and was not changed.
- **Wire and storage break.** The name is part of every domain-separation label
  fed to HKDF and hashes, in the core crate, key transparency and groups (for
  example `cryptarch_v2_Transcript`, `cryptarch_DoubleRatchet_RootKey`,
  `cryptarch_Storage_v1`, `cryptarch_kt_v3_TreeHead`). Renaming them
  changes all derived keys, handshake ids, safety numbers and saved state:
  builds from before the rename cannot talk to builds after it, and old
  exported sessions will not import. Nothing was published, so no migration
  is provided.
- The known-answer vectors were recomputed: the Double Ratchet and PQ ratchet
  KDF files with the Python generators (`tests/vectors/gen_ratchet_kdf.py`,
  `gen_pq_kdf.py`), the safety numbers with `gen_safety_number*.py`, and the
  key-transparency values with `kt/vectors/check_vectors.py`. The
  self-generated regression snapshots (`pqxdh_regression.txt`,
  `ratchet_regression.txt`, `session_regression.txt`,
  `pq_ratchet_regression.txt`) were refreshed from the new code.
- History below this entry keeps the old name.

### Breaking changes decided from the AI pre-audit
- **`Group::add` now takes the identities you meant** (`add(client, key_packages, expected)`); it is
  what `add_expecting` was, and `add_expecting` is gone. The old behaviour (add whoever the key
  package names) is `Group::add_unchecked`, for key packages you made yourself. **Migration:**
  rename `add(c, kps)` to `add_unchecked(c, kps)`, or pass the identities you expect.
- **`SealedMessage` fields are no longer public.** Use `sender()` and `unverified_message()`; the
  checked paths (`Session::decrypt_sealed`, `Session::accept_sealed`) are unchanged. Values can only
  come from `sealed::open`. The accessor's name says that the bytes are not tied to the sender;
  anyone routing them by hand must compare the sender with the peer first.
- **New `PreKeySecrets::resign_rotated` and `RetiredPreKeys` (not a change to `resign`).** After an
  identity upgrade it signs *new* signed, last-resort and ML-KEM one-time prekeys, so a classic
  bundle the server still holds can no longer be used once `remove_retired` ends the grace period
  (SPEC §26.6). `resign` itself keeps its behaviour: the bindings call it for every ordinary
  re-upload, where rotating all keys each time would be wrong. Its docs now say to use
  `resign_rotated` after an upgrade. Test `rotated_resign_ends_the_old_classic_bundle`.

### Hardening from the AI pre-audit: items first left for later
- **Identity keys have one encoding.** `VerifyingKey::from_bytes` now also
  refuses non-canonical encodings and keys with a small-order component (an
  Ed25519 key had seven torsion aliases and about 20 non-canonical forms, each
  giving a different `Enc(IK)`, safety number and pin). Honest keys pass.
- **Restored limits are capped.** Saved state's `max_skip` and
  `max_skipped_keys` are lowered to 2^20 on import (a forged blob could carry
  `u32::MAX`; the storage key is still needed to make one).
- **Bindings export `handshake_id`** (`pq_handshake_id` in C, `handshakeId`
  in JavaScript, `handshake_id` in the shared facade for Kotlin and Swift), so
  an application using a binding can keep the replay cache SPEC §8 asks for.
  The C header also says output parameters must not overlap.
- **`GroupClient` wipes its key store on drop** (everything still held; what
  OpenMLS freed earlier is not reached, see SPEC §28.8 item 14).
- **Three new fuzz targets**: `erasure_decode`, `embed_inputs`,
  `groups_inputs`; each ran 60 s with no finding. A randomized unit test
  drives the chunk decoder in the ordinary test run.

### Documentation and demo hardening (from an adversarial test pass)
- **`RatchetConfig::max_skipped_keys` docs now match the behaviour.** It caps
  each ratchet's cache; a post-quantum session has two, so it holds at most
  twice the limit (as SPEC §20 already said). `Session::skipped_key_count`
  documents that it counts both. New test
  `skipped_keys_are_capped_per_ratchet_so_twice_in_total`.
- **`Error::DuplicateMessage` docs now match the behaviour.** A repeat on the
  current receiving chain is `DuplicateMessage`; a message from a chain that
  has been replaced (including one whose skipped key expired) cannot be told
  from a forgery and fails as `Decrypt` (as SPEC §10 already said). New test
  `late_and_repeated_messages_get_the_documented_error`. No behaviour change.
- **`examples/chat` listener (demo only):** a 3 s HELLO timeout (was 10 s), a
  60 s limit for a connection that never delivers a decryptable message (it
  could hold the single chat slot forever), and a cap of 64 unused one-time
  prekeys (each unauthenticated connection used to add one and grow
  `prekeys.bin` without limit). Then **HELLO is authenticated**: the listener
  sends a fresh challenge and the connector must sign it (`Purpose::
  ConnectionChallenge`) before the listener creates or saves anything, so a
  claimed identity is proven, unauthenticated connections no longer touch
  `prekeys.bin` at all (178 bytes after 200 attempts, was 43 KB and growing),
  and an unproven connection is dropped after 3 s instead of holding the chat
  slot. A stranger with a key of their own can still connect (the demo is
  first-contact), so this is still not hardening against a determined
  denial of service.
- **Core: `SessionOptions::require_post_quantum_ratchet`.** `accept` refuses a
  classic-ratchet session with `Error::Downgrade` before any one-time prekey
  is touched; `initiate` refuses to start one. Replaces having to remember
  `has_pq_ratchet` after `accept`. Opt-in (default unchanged). New test
  `requiring_the_pq_ratchet_refuses_classic_sessions`.
- **Core: `Purpose::ConnectionChallenge` and
  `IdentityKeyPair::sign_connection_challenge`** (SPEC §26.7a): a
  domain-separated proof of key possession for transports. Hybrid identities
  only. New test `connection_challenge_signature_is_domain_separated`.
- **C ABI: out-of-range flag bytes are refused (found by the FFI attack
  pass).** `PqSessionOptions` flags were Rust `bool` fields read straight
  from caller memory, which is undefined behaviour for any byte other than 0
  or 1; in practice the low bit won, so `require_initiator_signature = 2`
  silently read as off and Bob accepted an unsigned initiation. The fields
  are now `uint8_t` (same size and layout) and anything other than 0 or 1
  fails with `PQ_ERROR_INVALID_ARGUMENT`. Callers that pass `true`/`false`
  are unaffected. New test `out_of_range_flag_bytes_are_refused`.
- **Key transparency: total-size caps on every network decoder.** `TreeHead`, `KeyTransition`,
  `GossipHead` and `AuditorTreeHead` (`MAX_HEAD_LEN`, 1 MiB), `MonitorRequest` and
  `ContactRequest` (`MAX_REQUEST_LEN`, 2 MiB), `AuditResponse` (`MAX_AUDIT_LEN`, 8 MiB) and
  `SearchResponse`, `MonitorResponse` and `ContactResponse` (`MAX_MESSAGE_LEN`, 64 MiB) refuse
  longer input with `Error::Decode` before parsing. Found by the attack pass: a 541 MB answer was
  accepted (137 ms, about 500 MB). The caps are new public constants; honest answers are 50 to
  1,000 times smaller. New tests `kt/tests/message_size.rs`.
- **Key transparency: backdating check.** New `LogConfig::max_head_lag_ms` (default one hour,
  `DEFAULT_MAX_HEAD_LAG_MS`): an answer that shows a larger tree is refused with
  `BadTimestamp` if its newest entry is stamped earlier than the client's last accepted answer
  less this slack. A log can no longer hold its stamps up to `max_age_ms` in the past to delay the
  owner's detection (39 h measured, now refused; the strongest remaining attack: 17 h against 16 h
  honest). New `Verifier::observed_ms` and `Verifier::resume_observed` to persist the
  observation across restarts; `Verifier::resume` still works and starts without one. **API:**
  `LogConfig` has a new public field (no struct-literal use in the workspace); set
  `max_head_lag_ms = u64::MAX` for the old behaviour. `BadTimestamp` can now also mean a replica
  lagging by more than the slack: raise the slack to the real lag. New tests
  `kt/tests/backdating.rs`.
- **Security fixes from the independent AI pre-audit (five auditors and a
  verifying pass, December 2026; every item below was reproduced by a second
  agent before it was fixed).**
  - **Classic (v1) handshake: replay cache bypass.** Adding a small-order point
    to Alice's ephemeral key gave seven more canonical encodings of the same
    first message, each with a different `handshake_id` and each accepted, so
    an application's replay cache of first messages (the defence for messages
    sent without a one-time prekey) did not hold; the v1 Triple Ratchet path
    was affected too, v2 was not. Received ephemeral keys must now be in the
    prime-order subgroup (`dh::PublicKey::is_torsion_free`, applied by
    `from_canonical_bytes` and by `accept`); new direct dependency
    `curve25519-dalek` (already in the tree). Test
    `small_order_aliases_of_the_ephemeral_key_are_refused`. The Kani proof
    for `from_canonical_bytes` now covers the syntactic check only.
  - **Post-quantum ratchet: lost messages could kill a session in one
    direction.** The post-quantum message counter runs across Diffie-Hellman
    steps but shared the per-chain `max_skip`, so more than `max_skip`
    consecutive losses straddling one step left the session refusing every
    later message with `TooManySkippedMessages` (the classic ratchet coped).
    The gap check is now `2 x max_skip`, the same total the Double Ratchet
    accepts across one step. The pre-authentication work this allows doubles
    (SPEC §11). Test `lost_messages_across_one_dh_step_do_not_kill_the_pq_ratchet`.
  - **HMAC and HKDF key state was not wiped on drop.** `sha2` is now built with
    its `zeroize` feature, which wipes the keyed SHA-256 states inside every
    HMAC and HKDF object (they alone recompute the outputs under the key).
    Tests in `leak-checks/tests/hmac_state_wiped.rs`.
  - **C binding:** `from_secret` copies the plaintext into an exact-size block
    while the original wipes itself, instead of `into_boxed_slice`, which could
    leave a freed, unwiped copy with an allocator that moves memory when
    shrinking.
  - `Received` no longer prints its plaintext in `Debug`; the ratchet's epoch
    counter is checked rather than wrapped (`CounterExhausted`).
  - CI builds use `--locked`; all eight lockfiles verified consistent.
  - Documentation corrected where it overstated or omitted: padding is on by
    default only when an identity is hybrid, the one-time-prekey size claim,
    how long post-quantum protection takes to return after a device theft
    (194 messages measured, not 71), rollback also reopens the replay window,
    `max_chain_age` wording, the message-size figure (62), the storage
    nonce assumption (a non-repeating RNG), the pre-authentication CPU cost,
    the deniability cost of `ConnectionChallenge`, `resign` keeping the old
    classic bundle valid, and identity encodings not being unique.
- **Groups: fixes from the independent review (verified findings).**
  - `Group::add` refuses a key package with too little MLS lifetime left, one that has run out and
    one that does not start yet (`GroupError::KeyPackageLifetime`); margin
    `GroupClient::min_key_package_remaining_secs`, default 7 days, settable with
    `set_min_key_package_remaining_secs`. A receiver who sees an Add whose key package ran out gets
    `KeyPackageLifetime` instead of `UnreadableCommit`, so recovery does not exclude an honest
    committer. `Group::join` no longer checks the MLS lifetime of leaves already in the tree (one idle
    member made every later join fail after 84 days). **Behaviour change:** adding a key package that
    expires within 7 days is now refused unless the margin is lowered.
  - `Group::add_expecting(client, key_packages, expected_identities)` (new, `add` is unchanged): refuses
    a key package that belongs to anyone else (`GroupError::UnexpectedIdentity`). The crate example uses
    it. Documented that `add` adds whoever the key package names.
  - A joiner checks the Welcome's author against the group's policy (`NotAuthorized`) and the group
    against its own `max_members` (`LimitExceeded`).
  - `MemoryDeliveryService` (and the `DeliveryService::send` contract) refuse commits in `send`
    (`delivery::is_commit_message`), refuse to found a group at an epoch other than 0, and no longer
    panic or wrap on the last epoch. **Behaviour change:** a commit posted through `send` is now an
    error. New defaulted trait methods `DeliveryService::fetch_welcome` and `::fetch_messages`
    (authenticated receive side), implemented by `MemoryConnection`.
  - `GroupEvent::Message::sender_removed` compares the sender's leaf and identity, so a member who
    rotated its signer is no longer reported as removed.
  - `Group::join` saves and restores only the key packages the Welcome names, instead of copying the
    whole key store on every Welcome.
  - Documented: the key store never wipes secrets, randomness is seeded once and not fork-safe, the
    receive side of the delivery contract, and that Welcome vetting limits junk but does not stop it.
  - New `GroupError` variants `KeyPackageLifetime` and `UnexpectedIdentity` (the enum is
    `non_exhaustive`). Tests: nine new tests in `groups/tests/hardening.rs`.
- **Key transparency: an old auditor head no longer vouches for a client forked off after it.**
  `Verifier::check_auditor_head` returned `Ok(true)` for any consistent auditor head, including one
  far smaller than the client's: a log that forked a client 30 days earlier could present a genuine
  consistency proof from the last shared head together with a fresh `checked_through_ms` (the auditor
  puts its current time on any head it vouches for). It now returns `Ok(true)` only when the auditor's
  head is at least as large as the client's. New `Verifier::check_auditor_coverage` and
  `AuditorCoverage::{Covered, NotYetCovered, NoLocalHead}` say which case it was. **Behaviour change:**
  `check_auditor_head` returns `Ok(false)` where it used to return `Ok(true)` for an auditor behind the
  client (one existing test expectation was corrected). A fork is still `Err(Error::Fork)`.
- **Key transparency: a fast clock no longer blocks honest answers.** The backdating check
  (`max_head_lag_ms`) now uses the lesser of the stored observation and the current clock, so one
  answer accepted while the client's clock was ahead cannot refuse every honest answer afterwards
  (18 hourly answers were refused in the reproduction, none now). The security property is unchanged.
- **Key transparency: refusing an answer full of unused ladders is cheap.** Ladder prefix
  proofs are checked on first use instead of all up front; a ladder with more than 66 steps is refused
  immediately. A 10.5 MiB answer that cost 4.0 s (about 69 million hashes) to refuse is refused in 2 ms.
  Honest answers cost the same. An unused ladder with a bad prefix proof is now reported as `BadRange`
  (unused item) instead of `BadPrefixProof`; every existing test is unchanged. New tests:
  `kt/tests/audit_fixes.rs`.
- **Groups: leave, admins-only policy, limits, vetted Welcomes, forget (from the groups attack
  pass).** New `Group::leave`, `Group::forget`, `Group::create_with(GroupConfig)`,
  `GroupConfig` / `GroupPolicy::{AnyMember, AdminsOnly}` / `GroupLimits`, `Group::limits`,
  `Group::is_admins_only`, `Group::may_change_members`, `RULES_EXTENSION_TYPE`,
  `delivery::welcome_is_for`, and errors `NotAuthorized`, `LimitExceeded`, `InvalidConfig`.
  A non-default config is a required group-context extension (`0xF0A1`), enforced by every receiver
  on every commit and proposal however it was built, so plain OpenMLS members cannot skip it. Default
  limits: 2,048 members, 1,024 adds per commit, 256 pending proposals (16 per member). The default
  policy and a default-config group are unchanged. `MemoryDeliveryService` now delivers a Welcome
  only for unused key packages it published, addressed to exactly their owners; key packages exchanged
  outside the service must be published through it first (**behaviour change for tests and apps that
  add key packages made out of band**). All key packages advertise the extension type. See SPEC §28.9.
  Not fixed: the impostor-add freeze (§28.4, §28.8 item 1) and one-time key package draining (item 12).
- **Groups: a refused Welcome no longer burns the joiner's key package
  (found by the groups attack pass).** OpenMLS deletes the key package as soon
  as it finds the Welcome's `new_member` reference, before anything is
  decrypted or checked, so any corrupted or hostile Welcome naming it made the
  genuine one fail with `NoMatchingKeyPackage`. `Group::join` now restores
  what a failed attempt deleted. New test
  `refused_welcome_does_not_burn_the_key_package`. Documented remaining group
  limits (no roles or `leave`, no resource caps, delivery-service duties) in
  SPEC §28.8 items 10 to 13.
- **New adversarial tests** (`src/ratchet/attack_tests.rs`,
  `src/pq_ratchet/attack_tests.rs`): a malicious peer with valid keys lies in
  headers and post-quantum chunks; checks no panic, no state change on
  failure, saved state always restorable, caps respected. No behaviour change.
- `attack-harness/`: mutation harness, targeted attack scenarios and a
  man-in-the-middle proxy used for the pass above. Not built by the main crate.

### Security: pre-release fixes (issues #27, #28, #29, #30, #33)
- **Sealed sender expiry is enforced at every step (#30).** `seal` and
  `seal_cover` refuse a cached `SealingKey` once `now > not_after`, and
  `open` refuses envelopes once `now > not_after + sealed::OPEN_GRACE`
  (30 days, for envelopes queued while the recipient is offline), all with
  `Error::KeyExpired`. `RecipientKey::verify` refuses a key valid for more
  than `sealed::MAX_KEY_LIFETIME` (90 days), including `not_after =
  u64::MAX` (`Error::InvalidKey`). `RecipientKeyPair::generate` applies
  the same checks with the recipient's clock, so a recipient cannot publish
  a key every sender would refuse. **Breaking:** `seal`, `seal_cover`,
  `open` and `RecipientKeyPair::generate` take `now: u64`;
  `RecipientKeyPair` stores `not_after` (`RecipientKeyPair::not_after()`),
  saved state version 2 (version 1 blobs are refused with
  `UnsupportedVersion`).
- **`require_padding` also checks our own policy (#29).** Either side now
  refuses (`Error::NotPadded`) its own `padding` if it never adds a byte
  (`Some(Padding::Off)`, `Some(Padding::Block(0 | 1))`; new
  `Padding::is_exact`), so a responder that insists on padding cannot send
  exact-length replies.
- **Swift and Kotlin: the returned plaintext buffer is wiped (#33).**
  `pqratchet-uniffi` installs a global allocator that wipes every heap
  block before freeing it (`WipeOnFree`, default feature `wipe-on-free`),
  which covers the `RustBuffer` that Swift or Kotlin frees after copying a
  plaintext out. UniFFI frees every buffer through one function, so no
  converter could reach it. An integration test checks that the library's
  own global allocator is installed.
- **Groups: receivers refuse long-expired credentials (#28).** A leaf that
  someone else's commit or proposal brings in (add, update, path leaf) is
  refused if its credential expired more than
  `credential::RECEIVER_EXPIRY_GRACE` (7 days) ago (`CredentialExpired`,
  inside `CommitRefused` for a commit), so a malicious member can no
  longer add a key package from a long-dead device key. Members offline
  for longer than that may refuse an honest commit (SPEC §28.3).
- **Groups: the test delivery service authenticates the sender (#27).**
  **Breaking:** `DeliveryService::submit_commit` and `send` no longer take
  a sender; an implementation is one device's authenticated connection.
  `MemoryDeliveryService` now needs a `DeviceLogin`
  (`register_device`, `connect`) and implements the trait on the returned
  `MemoryConnection`; it records the authenticated submitter of each log
  entry (`submitter`). `DeviceLogin::new` takes the device's identity
  (its account), and a connection publishes key packages only for that
  identity and only ones whose credential names it (new
  `delivery::key_package_identity`). The service also refuses any key
  package whose HPKE init key it has accepted before, whoever publishes
  it, so a one-time key package cannot be put back after it was fetched.
  The inherent `MemoryDeliveryService::publish_key_package` is removed
  (publish through a connection); `fetch_key_package` stays inherent.
  `add_member` now returns `Result` and refuses a device that has not
  registered a login (or a group not yet founded); a device must register
  when it is created, before its id is known. Only the first commit to an
  unknown group founds it, so an emptied group cannot be claimed, and a
  group exists on the server only from that first commit: `send` to it is
  refused before then, and always for non-members. The `DeviceLogin`
  secret is no longer `Clone` and is wiped on drop.

### Changed: KEYTRANS monitoring, wire format version 3 (issues #22 and #38; SPEC §27)
- **Breaking: key-transparency wire format version 3.** Every
  `pqratchet-kt` message starts with `0x03`; version 2 messages are
  refused. The prefix tree is keyed by label-version pairs
  (`pqratchet_kt_v3_SearchKey`), answers carry a `CombinedProof` (entries
  with inclusion proofs, and binary ladders), and `Lookup` and
  `MonitoredEntry` are gone. Stored `Monitor` state is version 3; older
  monitors must be recreated with `Monitor::start_at`.
- **Owner monitoring follows distinguished entries** (issue #22). Owners
  check each new version the log reports and the distinguished entries of
  KEYTRANS's reasonable monitoring window (`LogConfig::rmw_ms`, default
  one day), not every entry: a daily check is about 10 KB instead of 3 KB
  per entry. `Monitor::request` builds the request; `MonitorProgress`
  has `checked_through` instead of `next_entry`; `Incident` has `version`
  and `identity` instead of `found`. A key the log reported can still be
  tolerated as disputed after `acknowledge`; a hidden, changed or lost
  version is found again.
- **Searches are greatest-version searches**, and a result newer than
  the last distinguished entry names an entry to watch:
  `SearchResult::monitor`, checked with the new `ContactMonitor`
  (`ContactRequest` / `ContactResponse`). A log that removes a version
  is `InconsistentLabel`.
- **Log key transitions are recorded in the log** (issue #38).
  `LogEntry` has `transition` (the hash of the `KeyTransition` that
  starts at that entry); `AuditResponse` carries the batch's transitions,
  and auditors apply them and refuse unlogged ones
  (`UnloggedTransition`). `Verifier::check_transition_logged` and
  `ReferenceLog::transition_entry` let a client check one.
- **Owners cannot be stalled quietly.** A monitoring answer that checks
  no distinguished entry although one is left is `BadRange`, and answers
  that keep the owner not caught up for more than `max_age_ms` are
  `Stale` (progress kept). `ContactMonitor::verify` refuses an answer
  older than `max_age_ms` (`Stale`), as searches do.
- **Signed bodies carry v3 labels:** `pqratchet_kt_v3_TreeHead`,
  `pqratchet_kt_v3_KeyTransition`, `pqratchet_kt_v3_AuditorTreeHead`
  and `pqratchet_kt_v3_AuditorKeyId`. The leaf hash changed, so a v2
  head and a v3 head of the same size must never verify as a fork of
  one log. Known-answer values 5 and 6 changed.
- **Stored state:** besides `Monitor`, stored `TreeHead`, `GossipHead`
  and `KeyTransition` bytes from version 2 no longer decode, and v2
  signatures no longer verify: start with `Verifier::new` and fetch the
  log's transitions again.
- `ReferenceLog::transition_entry(t, tree_size)` proves the entry at
  the client's own size (`Verifier::known_size`).
- SPEC §27.12 no longer says auditors alone catch an unlogged log key
  transition: it gives the client rule (a transition stays pending until
  `check_transition_logged` passes; send heads signed by the new key to
  auditors with `vouch_gossip`). SPEC §27.7.3 says a log must check at
  least one distinguished entry per monitoring answer.
- `ReferenceLog::monitor` takes a `MonitorRequest`;
  `ReferenceLog::set_rmw_ms`, `remove_version` and `contact_monitor`
  are new. New known-answer values for the search key and the log root.

### Added: signed, fast, persistent key-transparency auditors (issue #23; SPEC §27.13)
- **Signed answers.** `AuditorSigningKey` / `AuditorPublicKey`, a dedicated
  hybrid auditor key (stored secret prefixed `PQKTAUD1`, refused as a log
  key or a user identity). `Auditor::vouch_signed` and
  `Auditor::sign_head` return an `AuditorTreeHead`: the log's own signed
  head, how far the auditor has checked (`checked_through_ms`), and the
  auditor's signature. `Verifier::check_auditor_head` checks it; a head
  of the same size with another root is `Fork` evidence that does not
  depend on the auditor.
- **Maximum lag.** `LogConfig::max_auditor_lag_ms` (default
  `DEFAULT_MAX_AUDITOR_LAG_MS`, one day; KEYTRANS `max_auditor_lag`).
  Older auditor answers are `Stale`. **Breaking** for code that builds
  `LogConfig` with a struct literal.
- **O(log n) vouching.** The auditor caches every complete subtree root,
  so `vouch` and each batch's root check cost O(log n) hashes instead of
  rehashing the whole log.
- **Persistence.** `Auditor::to_bytes` / `Auditor::from_bytes(bytes,
  config)` (32 bytes per entry), and `Auditor::checked_through_ms`.
- New known-answer vector for `AuditorTreeHeadTBS`.

### Added: formal model of classic identities and the downgrade check (issue #16; SPEC §26.9)
- `formal/models/identity_pin.pvm` (ProVerif) models classic and hybrid
  identities side by side, the v1/v2 mix, the grace-period classic key and
  `check_identity`. It proves that once a contact's hybrid key, or a valid
  upgrade from their classic key, is known, neither side runs a handshake
  with that contact's Ed25519 key as a classic identity, even against an
  active quantum attacker, also for an app that lets the user accept an
  `IdentityChanged` warning. Negative controls (no pin, a classic pin
  without the upgrade, row 2 of §26.8 mutated, and row 1 removed in an app
  that lets the user accept `IdentityChanged`) find the downgrade.
  Row 2 is checked on both sides (Bob pinning Alice's classic key while
  holding her upgrade, too). Sanity queries show the classic, v1 and
  hybrid paths really run. `formal/models/run_v2.sh` runs the 23 new
  scenarios.
- SPEC §26.8, the `Error::Downgrade` / `IdentityChanged` docs (Rust, C,
  Swift, Kotlin) and `bindings/README.md` (which the Wasm package points
  to) now say outright that `Downgrade` is a hard refusal an app must
  never let the user accept or re-pin from, unlike `IdentityChanged`.
  The proof above relies on it.

### Fixed: restoring a saved session no longer reuses message keys (issue #32; SPEC §30)
- **Root cause of review finding H1 (PR #8).** Restoring a session blob
  older than what was already sent (a backup restore, or a crash between
  sending and saving) made the next message reuse a message key and nonce,
  leaking the XOR of two plaintexts. `Session::import_encrypted` now draws
  a fresh random **restore salt**; until the session's next DH ratchet
  step, every message key is salted with it and the salt travels with the
  message. No key is reused however often a blob is restored, with or
  without the bindings' save marker, as long as `rng` is fresh. An older
  blob still loses the messages it had already sent (`DuplicateMessage`),
  and one older than a ratchet step of its own (a reply the peer has
  read) breaks the session (`Decrypt` both ways); keep using the save marker (SPEC §30.3).
- **Breaking:** `Session::import_encrypted(key, bytes, rng)` takes an RNG.
  `ratchet::Message` and `pq_ratchet::TripleMessage` have a `salt` field.
  New wire kinds `0x08` (salted ratchet message) and `0x09` (salted Triple
  Ratchet message), and prekey-message flag bit 4 (salted body); older
  receivers reject them, so upgrade both sides together. Unsalted classic
  messages, the classic regression vectors and the classic storage format
  are unchanged.
- **Breaking (Triple Ratchet, `experimental-spqr`):** a restore in the
  middle of an ML-KEM exchange could stall the post-quantum ratchet for
  good, or rebuild a key or ciphertext from chunks of two (SPEC §30.6).
  The key owner now keeps sending its key in `CtReceiving`, and every chunk
  carries a 4-byte payload tag (post-quantum header 47 → 51 bytes with a
  chunk; `pq_ratchet::Chunk` has a `tag` field). Decoders keep one payload
  at a time and check its tag when rebuilding. The Triple Ratchet
  regression vector changes; SCKA states with collected chunks save as new
  tags 5 and 6, and older saves still load. Triple Ratchet peers from
  before and after this change cannot read each other's messages at all
  (salted or not): upgrade both sides together. Messages sent in
  `CtReceiving` grow from a 13- to a 51-byte post-quantum header. A
  rebuilt ML-KEM key that is invalid is now dropped (the exchange starts
  collecting again) instead of failing every later message.
- **Added:** `Error::SessionBehind` (`PqError::SessionBehind`, code 24, in
  the bindings). A Triple Ratchet message that uses a post-quantum epoch
  the session has not reached was reported as `DuplicateMessage`, which
  apps drop as a replay; it means the session was restored from a save its
  peer has moved past and will not read that peer again (SPEC §30.3). It is
  reported before authentication, so anyone who can inject messages can
  cause it: replace the session only when the peer's messages keep failing
  with it and none of them decrypts in between.
- Docs: an older blob is still not harmless. It loses messages, one older
  than a ratchet step of its own breaks the session, and in the Triple Ratchet so does
  one whose ML-KEM exchange the peer has already finished (SPEC §30.3). In
  the Triple Ratchet only the restored side gets a clear error
  (`SessionBehind`, or `Decrypt`): the peer refuses the restored side's
  messages as `DuplicateMessage`, because the post-quantum check runs
  before the DH ratchet.

### Added: language bindings (v2 roadmap, Phase 7; `bindings/`)
- **One facade, four languages.** `pqratchet-embed` wraps the core in a
  small byte-oriented API (identities, prekey stores with ready-to-serve
  bundles, sessions, encrypted export/import) with stable error codes.
  Swift and Kotlin bindings via UniFFI 0.33, a C API with a cbindgen
  header, and an npm package via wasm-bindgen with an IndexedDB storage
  adapter and a browser demo. A separate Cargo workspace: the core crate
  is unchanged.
- **Safe restores:** saved sessions and prekey stores carry an
  authenticated save marker (a random id fixed at creation and a save
  counter); `import_encrypted(key, blob, last_save_marker)` refuses an
  older blob, or a blob of an earlier session with the same contact
  (`StaleState`), which would otherwise reuse message keys and nonces.
  `decrypt` and `accept_session` return no plaintext for cover messages.
  Rotation deletes signed and last-resort prekeys older than one
  rotation. Secret buffers are wiped across the UniFFI and Wasm
  boundaries.
- **Budgets in CI:** a full hybrid handshake plus post-quantum-ratchet
  chat must fit a 192 KiB stack and 384 KiB peak heap; the Wasm module
  must stay under 480,000 bytes (431 KB today).

### Added: post-quantum group chats on MLS (v2 roadmap, Phase 5; SPEC §28)
- **New crate `pqratchet-groups`** (`groups/`, experimental, not published
  yet): MLS (RFC 9420) via OpenMLS 0.9.2 with the draft hybrid suite
  `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` by default
  (or ML-KEM-768 + ML-DSA-65). `GroupClient`, `Group::create / join / add /
  remove / update / encrypt / process`, and a `DeliveryService` trait with
  an in-memory implementation.
- **Hybrid identities as MLS credentials** (credential type `0xF0A5`): a
  composite Ed25519 + ML-DSA-65 signature binds each leaf signature key to
  the member's pqratchet identity, checked on every key package, commit,
  proposal and Welcome; identity changes, external senders and
  group-context changes are refused. Credentials expire (30 days by
  default); `GroupClient::rotate_signer` replaces the leaf signing key and
  the next `Group::update` moves each group to it.
- Hardening from review: a refused commit returns `CommitRefused` naming
  the committer; the delivery service refuses bytes that are not a commit
  for the group and epoch; `add` / `remove` / `update` no longer sweep in
  other members' pending proposals (`commit_pending_proposals` does that,
  reporting who is added and removed); messages carry their `epoch` and a
  `sender_removed` flag; application messages are padded to 256 bytes;
  group ids are random; CI runs `cargo audit` on the groups crate.
- Hardening from the second review: credential expiry is judged only when
  making a commit (an expired member must rotate first; members processing
  late never refuse an add that was valid when made); a commit that cannot
  be read returns `UnreadableCommit`; the in-memory delivery service accepts
  commits only from group members; a failed commit leaves nothing pending.
  SPEC §28 documents that the delivery service must authenticate senders
  itself and name who submitted an unreadable commit (so the group is
  re-created without them), and that expiry binds only honest committers.
- `IdentityKeyPair::sign_group_credential` and `keys::Purpose::GroupCredential`
  (context `pqratchet_v2_GroupCredential`) in the main crate.
- Tests for interop with plain OpenMLS, impostor attacks by malicious
  members, concurrent commits and a 1,000-member group; measured sizes
  (a key package is about 14 KB, an application message about 2.6 KB).

### Changed (breaking, key transparency): log signing keys and rotation (SPEC §27.12, issue #24)
- **Dedicated log key.** `pqratchet-kt` logs sign with `LogSigningKey`, which
  can only sign tree heads and key transitions; its stored secret has a
  `PQKTLOG1` prefix, so it cannot be loaded as a user identity, or the
  reverse. Clients hold `LogPublicKey` (always hybrid).
- **Key id in tree heads** (wire version 2): heads carry
  `key_id = SHA-256("pqratchet_kt_v2_LogKeyId" || Enc(key))`, also signed
  in `TreeHeadTBS` (label now `pqratchet_kt_v2_TreeHead`).
- **Rotation.** `KeyTransition`, signed by the old and the new key, hands
  heads from a given tree size on to the new key; `LogKeys` holds a
  client's key history (`apply`, `pin` for keys shipped in an app update,
  `transitions` to persist). `Verifier::add_transition`,
  `Auditor::add_transition`, `ReferenceLog::rotate_key / transitions`.
  New errors: `UnknownLogKey` (transient), `RetiredLogKey`,
  `BadTransition`, `ConflictingTransition` and `RetiredKeyStillSigning`
  (evidence: a key signed a head outside the range a transition it signed
  gave it; `LogKeys::evidence_for` returns that transition).
- **Gossip carries transitions.** `GossipHead` (a head plus the sender's
  transitions), `Verifier::gossip / check_gossip / check_peer_gossip` and
  `Auditor::vouch_gossip`, so a log that forks its key history, or rotates
  for only some clients, is caught. `Verifier::check_peer_head` is
  deprecated.
- **Pins and restore.** `LogKeys::pin` overrides transitions for its
  sizes; keys it drops stay refused (`RetiredLogKey` for their heads,
  `BadTransition` for their transitions), across restarts when the app
  stores `LogKeys::replaced` (up to `MAX_REPLACED_KEYS`, 256; past that
  the oldest is forgotten, so a pin never fails for lack of room).
  `LogKeys::restore(shipped, pins, retired, transitions)` rebuilds a
  history after a restart; a lost stored transition or wrong pin lists
  give `StoredHistoryGap` (kind `Caller`).
  `KeyTransition::proves_out_of_range` checks `RetiredKeyStillSigning`
  evidence without a key history.
- API: `LogConfig { keys }` replaces `log_key`; `LogConfig::new`,
  `Verifier::new`, `Auditor::new` and `ReferenceLog::new` no longer fail;
  decoders and `compare_heads` take `&LogKeys`.

### Added: key transparency (v2 roadmap, Phase 4; SPEC §27)
- **New crate `pqratchet-kt`** (`kt/`, not published yet): a client-side
  verifier for a key-transparency log of hybrid identity keys. Search
  (inclusion and absence proofs for a contact's current key), owner
  monitoring of every log entry, RFC 9162 consistency checks between tree
  heads, gossip (`compare_heads`) and an `Auditor`. Log tree heads are
  signed with hybrid Ed25519 + ML-DSA-65 keys. Structure follows IETF
  KEYTRANS; the differences (no VRF, so labels are not hidden; owners
  check every entry) are listed in SPEC §27.1.
- `LogCheck` and `ContactVerification` show "verified by log" separately
  from "verified in person" (safety numbers).
- Feature `reference-log`: an in-memory reference log for tests and demos.
- `tests/lying_server.rs`: a log that lies in many ways, each caught.
- Owner monitoring: freshness check against frozen or stalled answers,
  several announced keys (retries), `start_at` for new devices, sticky
  incidents with `acknowledge` (the owner's key stays the baseline and
  the label is reported `disputed` until it returns), `withdraw` for
  cancelled registrations. `Error::kind()` separates evidence and
  misbehaviour from transient, clock and caller errors.
- Version byte on every message and on stored monitors; known-answer
  vectors with an independent Python check; `kt_decode` fuzz target.
- Core crate: `Purpose::TransparencyTreeHead` and
  `IdentityKeyPair::sign_tree_head` (hybrid keys only). `Purpose` is now
  `#[non_exhaustive]`.
### Added: less metadata (v2 roadmap, Phase 6; SPEC §29, docs/METADATA.md)
- **Padding, on by default for hybrid identities.** Sessions frame every message (`type ||
  content || 0x80 00…`) and pad it to a size bucket before encryption:
  `Padding::Padme { min_len: 256 }` by default (all messages up to 254
  bytes look alike; larger ones cost at most ~12 %), or `Padding::Block(n)`.
  The initiator decides per session (`SessionOptions::padding`); the
  choice is prekey flag bit 3, bound into the session AD and the v2
  transcript. `Session::padding()` reports it.
- **Cover messages.** `Session::encrypt_cover(len)` makes a message that
  looks like a real `len`-byte one on the wire; the peer's new
  `decrypt_received` / `accept_received` return `Received::Cover`
  (`decrypt` returns an empty plaintext). Timing policy is the app's.
- **Sealed sender.** New `sealed` module: `RecipientKeyPair` /
  `RecipientKey` (X25519 + ML-KEM-768, signed by the hybrid identity; wire
  kind `0x07`), `seal` / `seal_cover` / `open` envelopes (kind `0x06`) that
  hide the sender and the whole wire message from the server.
  `Session::accept_sealed` and `Session::decrypt_sealed` refuse a false
  sender claim (`Error::SenderMismatch`). Recipient keys expire
  (`not_after`).
- `docs/METADATA.md`: what is hidden, what is still visible, and what the
  app and server have to do. `examples/cover_traffic.rs`. New fuzz target
  `sealed_open`; new `tests/metadata.rs`.

### Changed (breaking, Phase 6)
- **New sessions with a hybrid identity on either side are padded by
  default** (`SessionOptions::padding = None`). Classic-to-classic sessions
  stay in the 0.1 format, so a classic initiator still reaches a peer on
  0.1.0-alpha. `Some(policy)` pads every session (a 0.1 peer then refuses
  it with `Malformed` on its own side); `Some(Padding::Off)` pads none.
  `require_padding` refuses unpadded sessions. Saved sessions are byte for
  byte unchanged.
- **Migration: switch to `decrypt_received`.** Once a peer sends cover
  messages, `Session::decrypt` returns an empty plaintext for each one,
  which looks exactly like a real empty message. Apps that may receive
  cover traffic should call `decrypt_received` (and `accept_received` /
  `accept_sealed`) and drop `Received::Cover`.
- **Sealed sender:** use `Session::accept_sealed` and
  `Session::decrypt_sealed` on envelope contents, never plain `accept` /
  `decrypt`, which cannot check the envelope's sender claim. Recipient keys
  carry a signed `not_after`; `RecipientKey::verify(owner, now)` refuses
  expired keys (`Error::KeyExpired`).
- `SessionOptions` gained `padding` (`Option<Padding>`), `require_padding`
  and `expected_sender`; `Error` gained `NotPadded`, `SenderMismatch` and
  `KeyExpired`; `keys::Purpose` gained
  `SealedSenderKey`; `wire::Kind` gained `SealedEnvelope` and
  `RecipientKey`; `InitialMessage` gained `padded`.
- `wire::MAX_CIPHERTEXT_LEN` is two bytes larger (padding framing) and
  `wire::MAX_FRAMED_LEN` is new.

### Added: hybrid post-quantum identities (v2 roadmap, Phase 1; SPEC §26)
- **Hybrid identities.** `IdentityKeyPair::generate` now makes an Ed25519 +
  ML-DSA-65 identity. Prekey signatures are RFC 10073 composite signatures
  (`id-MLDSA65-Ed25519-SHA512`), valid only if both halves verify, with
  pqratchet's own context strings and the signer's full key in the signed
  message (so halves cannot be recombined across identities).
  ML-DSA-65 comes from RustCrypto `ml-dsa`, behind `primitives::mldsa`.
  The optional `libcrux-ml-dsa` feature swaps in Cryspen's partly formally
  verified implementation instead (same keys and signatures; Apache-2.0
  only; check it with `deny-libcrux.toml`); tests cross-check the two.
- **Handshake v2.** When either identity is hybrid, the HKDF info carries a
  transcript hash over both full identity keys, every public key and the
  KEM ciphertext; the AD is `Enc(IK_A) || Enc(IK_B)`.
- **Optional initiator signature** (`SessionOptions::sign_initiator`, off by
  default): post-quantum authentication of Alice to Bob, at the cost of
  her deniability toward Bob. The signature is sealed under a key derived
  from the handshake secrets, so the server and network observers cannot
  read it. `require_initiator_signature` on the responder side.
- **Wire format v2** (version byte 2): typed identities, composite
  signatures, kind `0x05` identity upgrade. Between two classic identities
  nothing changes byte for byte; every v1 regression vector still passes.
- **Migration:** `IdentityKeyPair::upgrade` keeps the Ed25519 key, adds an
  ML-DSA key and returns a cross-signed `IdentityUpgrade`;
  `PreKeySecrets::resign` re-signs the prekeys; `to_classic` accepts
  in-flight messages built for the old key during a grace period (retry on
  `Malformed` or `Decrypt`).
- **Downgrade protection:** `keys::check_identity` and
  `SessionOptions::pinned_peer` refuse a classic identity from a contact
  pinned as hybrid (`Error::Downgrade`), the old classic key of a contact
  whose valid upgrade is already known (`Error::Downgrade`), and an
  unexplained key change (`Error::IdentityChanged`).
- **Safety numbers** for hybrid keys cover both halves (version `0x0002`).
- Vectors: RFC 10073 composite, NIST ACVP ML-DSA-65 keyGen / sigVer,
  Wycheproof `mldsa_65_verify` / `mldsa_65_sign_seed`. New
  `tests/hybrid_identity.rs`; `leak-checks` covers hybrid keys.

### Changed (breaking)
- `IdentityKey` is no longer `Copy`; `to_bytes()` returns `Enc(IK)` (33 or
  1985 bytes) instead of the 32-byte Ed25519 key. **Apps that stored
  `to_bytes()` as a contact pin** keep working: `from_bytes` still accepts
  those 32 bytes as a classic key, but new pins and comparisons should use
  the new encoding (compare `IdentityKey`s, or re-save the pin). Use
  `from_classic_bytes` / `ed25519_bytes` for the bare v1 key.
- `IdentityKeyPair::from_secret_bytes` takes a slice (32 or 64 bytes) and
  returns `Result`; `to_secret_bytes` returns a `Vec`.
- Prekey signatures are `keys::IdentitySignature`; `IdentityKey::verify`
  takes a `keys::Purpose`. `InitialMessage` has two new fields
  (`triple_ratchet`, `initiator_signature`). `wire::VERSION` is now 2
  (`wire::VERSION_1` is the old value).

### Security (adversarial review, December 2026)
- **F1 (medium):** prekey messages had one malleable bit. X25519 ignores
  bit 255 of Alice's ephemeral key, so flipping it gave a second valid
  encoding of the same handshake with a different `handshake_id`, which
  defeated the replay cache that SPEC §8 / §15 recommend. `EK_A` must now
  be canonical (`dh::PublicKey::from_canonical_bytes`, below 2^255 − 19);
  the wire parser and `handshake::accept_with` refuse anything else with
  `InvalidKey`. Honest peers are unaffected (their keys are always
  canonical).
- **F2 (low):** secrets were left unwiped in freed heap memory when
  containers of keys grew or keys were moved out of temporary vectors:
  skipped message keys (both ratchets), the whole Double Ratchet state
  during a post-quantum session export (its buffer was sized
  `ec.len() + 8192` and could grow), and prekeys in `BTreeMap` nodes.
  Skipped keys and prekeys are now boxed so they never move, temporary
  vectors are pre-sized, and the post-quantum export buffer is sized
  exactly. New unpublished crate `leak-checks/` (run in CI) checks freed
  memory with a capturing allocator.
- **F3 (low):** less work before a message is authenticated. Keys left
  on the old receiving chain are derived only after a message with a new
  ratchet key authenticates (about half the worst-case cost of a forged
  message in classic sessions), and the Triple Ratchet no longer copies the
  SPQR skipped-key cache for every message.
- Regression tests: `tests/security_review.rs`, `leak-checks/`.

### Added (M5 — hardening)
- Constant-time audit of every comparison in `src/` (SPEC §24) and a
  dudect timing harness, `ct-checks/` (unpublished crate,
  `dudect-bencher` 0.7): 10 checks on our glue (secret comparison, chain /
  root / hybrid KDFs, X25519 wrapper, ML-KEM-768 and -1024 implicit
  rejection, forged-message and tampered-blob rejection in classic and
  post-quantum sessions) plus a deliberately leaky control. All checks
  under |t| = 3.0; the control at |t| = 2041. Hooks for crate-private
  KDFs in `pqratchet::ct_hooks`, compiled only with `--cfg pqratchet_ct`.
- Criterion 0.8 benchmarks, `benches/pqratchet.rs` (primitives,
  handshake, sessions, storage); results in `docs/BENCHMARKS.md`.
- `# Errors` sections on every public function that returns `Result`;
  a new crate-level overview (quick start, module map, features,
  guarantees); `RELEASING.md`.
- SPEC §24 (constant-time behaviour) and §25 (supply chain and release).
- Fuzzing re-run after the M5 changes: 5 minutes per target (10 for
  `pq_session_decrypt`), 12.7 million runs in total, no crashes. The
  plan's 24-hour runs are still to do.

### Changed
- Version `0.1.0-alpha`. `categories` now sits in `[package]` (it was
  misplaced under the docs.rs metadata and ignored).
- `Session::decrypt` compares handshake ids in constant time (they are
  public hashes; this is defence in depth).
- `deny.toml`: checks all features, denies wildcard versions and
  unmaintained or unsound crates, documents the one accepted duplicate
  (`cpufeatures` 0.2 / 0.3).
- `Cargo.lock`: `serde` / `serde_json` dev-dependencies moved off yanked
  `serde` 1.0.229 to 1.0.230.
- Package excludes `ct-checks/` and `.github/`.
- CI: builds the timing checks and benchmarks, checks docs with
  `-D warnings`.

### Fixed
- Post-quantum sessions: copying the ratchet state for all-or-nothing
  decryption re-ran ML-KEM-768 key generation every message. It now clones
  the expanded key: same-direction post-quantum messages about 5.5× faster
  (69 µs → 12 µs), round trips 305 µs → 189 µs. Outputs unchanged (all
  regression vectors pass).
- Crate docs without `experimental-spqr` had broken links to
  `pq_ratchet` and `Session::initiate_pq`.

### Included from milestones M0 to M4
- **M4 — Post-quantum ratchet (experimental, feature
  `experimental-spqr`).** `pq_ratchet::TripleRatchet`: the Double Ratchet
  plus a Sparse Post-Quantum Ratchet (SPQR) whose epochs come from
  ML-KEM-768 exchanges sent in 32-byte Reed-Solomon chunks (new optional
  dependency `reed-solomon-simd` 3.1); every message key is
  `KDF_HYBRID(ec_mk, pq_mk)`. `Session::initiate_pq` /
  `initiate_pq_with_config`, `Session::has_pq_ratchet`, `Session::pq_epoch`;
  `Session::accept` takes either kind. Wire: kind `0x04` (Triple Ratchet
  message), prekey-message flag bit 1, `wire::pq_handshake_id`,
  `wire::Incoming::{PqPreKey, PqMessage}`, `Incoming::initial()`. Session
  state version 2 for post-quantum sessions. SPEC §19–§23 (deviations
  D6–D8, KDF choices). Tests: `tests/pq_ratchet.rs`, unit tests, KDFs
  checked with Python, fixed-seed regression vector; fuzz target
  `pq_session_decrypt`. Chat example: `--pq`.
- Non-breaking: classic sessions, their wire bytes and their saved state
  (version 1) are unchanged; the M2 and M3 regression vectors still pass.
  Internally the Double Ratchet gained `encrypt_with` / `decrypt_with`.

### Fixed
- `tests/wire.rs`: `tampered_bundle_signature_is_caught_by_initiate` failed
  about one run in ten (a flipped bit inside the ML-KEM key is sometimes
  caught earlier, as an invalid key). It now flips a bit in the KEM
  signature instead. Test-only; no library change.
- **M3 — Sessions and wire format.** `Session` (`initiate`, `accept`,
  `encrypt`, `decrypt`, `safety_number`, `export_encrypted`,
  `import_encrypted`), the versioned `wire` format (prekey message, ratchet
  message, prekey bundle; strict parsing), encrypted `storage` with
  `StorageKey` for `IdentityKeyPair`, `PreKeySecrets` and `Session`,
  `SafetyNumber` (60 digits), `wire::handshake_id`. Alice re-sends the
  PQXDH initial message with every message until Bob replies. SPEC §13–§18.
- `primitives::hash` (SHA-256 / SHA-512 wrapper over `sha2`).
- New errors: `Malformed`, `UnsupportedVersion`, `MessageTooLarge`,
  `WrongSession`.
- Tests: `tests/session.rs`, `tests/wire.rs` (exact layouts, every bit
  flip rejected, strict parsing, 20,000 random inputs), safety-number
  known-answer vector checked with Python `hashlib`, fixed-seed session
  regression vector.
- `examples/chat.rs`: interactive two-terminal chat over TCP with
  persistent encrypted state. `examples/two_party_chat.rs` now uses
  `Session`.
- `fuzz/`: cargo-fuzz targets `wire_decode`, `session_decrypt`,
  `session_accept`, `storage_import`, with seed corpora. First runs: 20
  minutes per target, no crashes.

### Changed
- `ratchet::Message::to_bytes` is now documented as the bare, unversioned
  encoding (bytes unchanged); applications should use `wire` / `Session`.

- **M2 — Double Ratchet** (`ratchet` module), following Signal's Double
  Ratchet specification revision 4: `DoubleRatchet` with `init_alice`,
  `init_bob`, `initiate` / `accept` (PQXDH + first message in one step),
  `encrypt`, `decrypt`; `Header`, `Message` (provisional encoding until M3),
  `RatchetConfig` limits (`max_skip`, `max_skipped_keys`, `max_chain_age`).
  KDF_RK = HKDF-SHA-256, KDF_CK = HMAC-SHA-256, ChaCha20-Poly1305 with key
  and nonce derived from each message key. All-or-nothing decryption; used
  and expired keys are deleted and wiped.
- `primitives::mac` (HMAC-SHA-256, new dependency `hmac` 0.13).
- New errors: `TooManySkippedMessages`, `DuplicateMessage`, `NoSendingChain`,
  `CounterExhausted`.
- Ratchet tests: conversations, reordering, late messages across DH steps,
  lost messages, randomised unreliable-network runs, duplicates and replays,
  tampered headers and ciphertexts, low-order keys, all limits, deletion of
  used keys, PQXDH integration; an independent Python known-answer test and
  a fixed-seed regression vector.
- `examples/two_party_chat.rs`.

### Changed
- SPEC deviation D3 resolved: `DoubleRatchet::accept` deletes one-time
  prekeys only after Alice's first message decrypts.
- **M1 — PQXDH handshake** (`handshake` module), following Signal PQXDH
  revision 3: `IdentityKeyPair` / `IdentityKey`, `PreKeySecrets`,
  `PreKeyUpload`, `PreKeyBundle`, `initiate`, `accept`, `accept_with`.
  ML-KEM-1024 prekeys (one-time and last-resort), optional X25519 one-time
  prekeys, strict signature checks, one-time prekey deletion.
- Handshake tests: matching secrets, bad / swapped signatures, reused
  one-time prekeys, low-order keys, tampering, plus a fixed-seed regression
  vector (`tests/vectors/pqxdh_regression.txt`).
- **M0 — foundations**: primitive wrappers `kem` (ML-KEM-768/1024), `dh`
  (X25519), `aead` (ChaCha20-Poly1305, optional AES-256-GCM), `kdf`
  (HKDF-SHA-256/512), `sign` (Ed25519) with RFC 7748 / 8032 / 8439 / 5869,
  NIST ACVP and Wycheproof known-answer tests.
- README, licenses, SECURITY, CONTRIBUTING, SPEC and THREAT_MODEL drafts, CI.
