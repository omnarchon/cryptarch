# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/) (everything before 1.0 may break).

## [Unreleased]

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

## [0.1.0-alpha] - not yet tagged (prepared 2026-12-09)

First release. **Experimental, not audited: do not use to protect real
people yet.** Wire and storage formats may change before 1.0.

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
