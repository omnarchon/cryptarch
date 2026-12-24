# Audit package

A brief for an outside reviewer (a cryptographer, a Rust security reviewer, or a firm). It says what to read,
how to build and run everything, what has already been checked and by whom, what is known to be weak, and where
we most want a second pair of eyes. [`AUDIT_PLAN.md`](AUDIT_PLAN.md) lists the checks; this file is the hand-over.

**Status: experimental, and no human has audited it.** Every review so far was done by AI agents (five
independent auditors, a verifying pass, and the maintainers' own attack harness). Treat that as a head start for
you, not as assurance. Do not use pqratchet to protect real people yet.

Before handing this out, fill in the commit hash under review and the tag, if any.

## 1. Scope

| Crate | Path | What it is | Rust lines (incl. inline tests) |
|-------|------|------------|-------------------------------|
| `pqratchet` | `src/` | PQXDH (v1 classic, v2 hybrid identities), Double Ratchet, Triple Ratchet / SPQR (`experimental-spqr`), sealed sender, padding, storage | about 9,900 |
| `pqratchet-groups` | `groups/` | MLS groups on OpenMLS 0.9.2 with hybrid identities | about 5,000 |
| `pqratchet-kt` | `kt/` | Key transparency (client, auditor, reference log). Wire format is a prototype | about 9,600 |
| `pqratchet-embed` | `bindings/embed/` | Shared facade for Kotlin and Swift (uniffi) | about 1,800 |
| `pqratchet-c` | `bindings/c/` | C ABI, header made by cbindgen | about 1,000 |
| wasm | `bindings/wasm/` | JavaScript binding | about 450 |

Out of scope for review: the demo in `examples/chat`, the benchmark code, and the third-party crates themselves
(`ml-kem`, `ml-dsa`, `ed25519-dalek`, `x25519-dalek`, `openmls`, `reed-solomon-simd`, `libcrux-ml-dsa`). Their
use is in scope: parameters, input checks, and what we do with their outputs.

Read in this order: [`SPEC.md`](SPEC.md) (the wire formats and every deviation from the source specs; the
open questions and known weaknesses are in §8, §23, §26.10, §27.10 and §28.8), [`THREAT_MODEL.md`](THREAT_MODEL.md), then the code.

## 2. Build and run everything

```bash
cargo test --all-features                       # root: about 250 tests
cargo test --no-default-features                # classic build
cargo clippy --all-targets --all-features -- -D warnings
(cd groups && cargo test)                       # about 70 tests
(cd kt && cargo test --all-features)            # about 110 tests
(cd bindings && cargo test --all-features)      # facade, C ABI, wasm crate
(cd bindings/c && ./run-test.sh)                # C test under ASan and LSan
(cd leak-checks && cargo test)                  # secrets are wiped on drop
(cd cross-checks && cargo test)                 # known-answer cross-checks (e.g. X25519 against OpenSSL)
(cd fuzz && cargo +nightly fuzz build)          # 10 fuzz targets (see §5)
```

Formal models: `sh formal/models/run.sh` (ProVerif 2.05; the v2 models are `run_v2.sh`; Tamarin model in
`formal/tamarin/`). Kani proofs run in CI. The Kotlin and wasm tests also run only in CI.

## 3. What has been checked, and by what

| Check | Covers | Limits |
|-------|--------|--------|
| Unit, property, vector and black-box attack tests | Parsers, ratchets, handshake, storage, groups, KT | Written by the same team that wrote the code |
| ProVerif / Tamarin (`formal/`) | PQXDH v1 and v2 secrecy, authentication, no downgrade, hybrid security, Double and Triple Ratchet forward secrecy and healing | Symbolic model, ideal primitives. No computational proof. The KT argument is not modelled. The model has no small-order points |
| Kani | Selected parsers and arithmetic | Bounded |
| Fuzzing (10 targets) | Every byte-level decoder: wire, sessions, storage import, PQ ratchet, KT, sealed sender, erasure decoder, bindings facade, group messages | Minutes to hours so far, not days |
| dudect (`ct-checks/`) | Timing of our glue code | Not ML-DSA signing or composite verify |
| `leak-checks/` | Secrets wiped on drop | Heap only; stack residue is out of scope (SPEC §24) |
| Miri (parsers), ASan and LSan (C test), `cargo deny`, `cargo audit` | Undefined behaviour in the parsers and the C ABI test, known-vulnerable or disallowed dependencies | Miri covers only `padding` and `wire` tests |
| Five AI auditors plus a two-verifier pass (Dec 2026) | Protocol and crypto; ratchets and state; formats, identity and metadata; memory, side channels, supply chain; groups, KT and delivery | Every reported item was reproduced by a second agent before it was fixed. Reports are not in the repository; the fixes and their regression tests are |

## 4. Finding history (so you do not re-find these)

The full list, with the behaviour changes, is in [`CHANGELOG.md`](../CHANGELOG.md) under "Unreleased". In short:

* **Classic (v1) handshake: replay-cache bypass.** Adding an order-2 point to Alice's ephemeral key gave seven more
  canonical encodings of the same first message. Fixed with a prime-order-subgroup check
  (`dh::PublicKey::is_torsion_free`); test `small_order_aliases_of_the_ephemeral_key_are_refused`.
* **Identity keys had many encodings** (torsion aliases and non-canonical forms of an Ed25519 key, each with its own
  safety number). `VerifyingKey::from_bytes` is now strict; tests in `src/primitives/sign.rs`.
* **Post-quantum ratchet: lost messages could kill a session in one direction.** Gap check is now `2 x max_skip`.
* **HMAC / HKDF key state was not wiped.** `sha2` built with `zeroize`; tests in `leak-checks/`.
* **C ABI: out-of-range flag bytes** were undefined behaviour; now refused. C `from_secret` could leave an unwiped
  copy.
* **Imported state could carry huge limits** (`max_skip = u32::MAX`). Capped at 2^20 on import.
* **Groups:** key packages near expiry, a Welcome from an unauthorised author, `add` adding whoever the key package
  names (`Group::add` now checks the expected identities; `add_unchecked` is the old behaviour), delivery-service contract gaps, a false "sender removed" report.
* **Key transparency:** unbounded decoder sizes (a 541 MB answer was accepted), backdating the log's timestamps
  (39 h of delayed detection, now bounded by `max_head_lag_ms`), an old auditor head vouching for a client forked
  later, a fast client clock refusing honest answers, 4 s of CPU to refuse a 10 MB answer (now 2 ms).
* Documentation that overstated or omitted something was corrected (see the CHANGELOG list).

## 5. Known weaknesses we have not fixed (please judge these)

1. **Group secrets are not fully wiped.** OpenMLS keeps keys in a map it never wipes. `GroupClient` wipes what it
   still holds on drop; what OpenMLS freed earlier is not reached. Group randomness is seeded once and is not
   fork-safe. (SPEC §28.8 item 14.) A real fix needs a wiping storage provider.
2. **A late MLS receiver can fall out of step.** The receiving-side key-package lifetime check in OpenMLS cannot be
   switched off. Mitigated and documented.
3. **Stack residue of secrets** inside `ml-kem`, `ml-dsa` and `ed25519-dalek` temporaries (SPEC §24, §26.10 item 8).
4. **The post-quantum ratchet is behind a feature flag** (`experimental-spqr`); without it, healing after a
   compromise rests on classical Diffie-Hellman only. The wire format is not frozen.
5. **Classic (v1) identities are classical.** A quantum attacker can impersonate a v1 identity in real time. They
   cannot read recorded traffic (ML-KEM in the handshake).
6. **Key transparency has no label privacy** (no VRF) and the wire format is a prototype.
7. **Replay cache is the application's job.** The bindings export `handshake_id` for it.
8. **Metadata** (who talks to whom, when) is visible to the server apart from sealed sender and padding.
9. **`reed-solomon-simd`** uses unsafe SIMD on data an attacker controls before authentication. It is fuzzed and
   has randomised tests, not proven.
10. **Defaults not yet decided:** group policy and limits, `max_head_lag_ms` (1 hour). (The three breaking API
    changes from the pre-audit are made: see the CHANGELOG, "Breaking changes decided from the AI pre-audit".)

## 6. Long-fuzz results

On 23 December 2026 all 10 targets ran in parallel for 2 hours each (7,200 s), on fresh scratch corpora seeded
from the committed ones: `cargo +nightly fuzz run <target> -- -max_total_time=7200 -rss_limit_mb=4096`
(nightly, ASan, on an 18-core Apple-silicon laptop). **No crash, panic, leak or out-of-memory report in any target.**

| Target | Executions | Coverage (edges) |
|--------|-----------:|-----------------:|
| `erasure_decode` | 291,051,360 | 115 |
| `kt_decode` | 54,389,305 | 1,676 |
| `wire_decode` | 43,258,148 | 1,237 |
| `embed_inputs` | 11,608,295 | 1,974 |
| `pq_session_decrypt` | 11,208,820 | 2,409 |
| `sealed_open` | 9,821,450 | 1,260 |
| `session_decrypt` | 7,265,921 | 1,892 |
| `storage_import` | 6,050,473 | 4,433 |
| `session_accept` | 4,001,680 | 2,859 |
| `groups_inputs` | 2,747,951 | 6,024 |

That is about 2 hours per target, not the 24 hours or more the plan asks for, and the corpora were not kept: the
run shows only that nothing was found in this time. The slow targets (`groups_inputs`, `session_accept`) are
dominated by key generation and are the ones to give the longest runs. The weekly `deep.yml` job and a
persistent corpus are the way to reach the 24-hour goal.

## 7. Where we most want review

1. The hybrid construction: the composite signature (`src/primitives/composite.rs`, per RFC 10073) and the KDF binding of ML-KEM and X25519 in PQXDH (SPEC §5, §6, §26.3). Nobody has given a computational
   proof of the combiner as used.
2. The Triple Ratchet / SPQR design and the erasure-coded ML-KEM chunk exchange (`src/pq_ratchet/`), including
   the ordering and counter rules across DH steps.
3. The v2 transcript hash and the downgrade rules (SPEC §26.3, §26.10): is every field that must be bound, bound?
4. Storage encryption and rollback handling (`src/storage.rs`, the save marker) and the nonce assumption.
5. Key transparency: the ladder and monitoring logic against KEYTRANS, and the timestamp rules
   (`rmw_ms`, `max_age_ms`, `max_head_lag_ms`).
6. The C ABI (`bindings/c/src/lib.rs`): handle locking, output-parameter rules, ownership of returned bytes.
7. How groups join OpenMLS to hybrid identities (`groups/src/`): credential validation, the Welcome checks and the
   lifetime handling.

## 8. How to report

Privately, through GitHub's "Report a vulnerability" on the repository (see [`SECURITY.md`](../SECURITY.md)).
