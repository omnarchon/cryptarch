# attack-harness

Adversarial testing for `pqratchet`, kept outside the main crate (nothing here
is built by `cargo test` at the repo root). Run on 2026-12-20 against the
`main` checkout; result: **no break of the library**, a few low-severity
doc/limit mismatches, and several weaknesses in the *demo chat* only.

## What is here

| Path | What it does |
|---|---|
| `harness/src/main.rs` | Structure-biased mutation harness (stable Rust). Same invariants as `fuzz/fuzz_targets/*`, but mutates valid seeds and biases toward the unauthenticated header bytes. Targets: wire decoders, decrypt (classic and PQ), accept, storage import, sealed-sender open. |
| `harness/src/bin/scenarios.rs` | Targeted logic attacks S1-S7 (below). |
| `harness/src/bin/mkhello.rs` | Writes a valid hybrid identity public key for the listener scripts. |
| `scripts/mitm.py`, `scripts/run_mitm.sh` | Frame-aware TCP proxy between two `examples/chat` processes: passive, flip, replay, reorder, drop, truncate, dupfirst. |
| `scripts/attack_listener.py` | Attacks on the chat listener: garbage, silent connections, held connection, prekey growth. |

## Running it

```sh
cd attack-harness/harness
# `--cfg fuzzing` also enables storage::fuzz_seal_and_import (parsers behind the AEAD)
RUSTFLAGS="--cfg fuzzing" cargo build --release

HARNESS_FINDINGS=../out/findings ./target/release/harness all 150000 7   # ~3.5 min
./target/release/scenarios all                                          # ~40 s
# env knobs for scenario S7: NORESTART, NODROP, NODUP, WINDOW=<reorder window>

# proxy / listener attacks (build the chat example first: cargo build --example chat)
mkdir -p ../out && ./target/release/mkhello ../out/hello.bin
../scripts/run_mitm.sh flip        # modes: passive flip replay reorder drop truncate dupfirst
```

`attack_listener.py` modes: `garbage`, `slowloris N`, `hold SECONDS`,
`growth K PATH_TO_prekeys.bin` (start a `chat listen` first). Any panic or
invariant violation is saved to `HARNESS_FINDINGS` (default `./findings`).

## Results

### Library: clean
- 3.3 M mutated inputs (150k per target, 2 identity types): 0 panics, 0 invariant violations.
- S1: every single-bit flip of a 10,378-byte bundle. `Session::initiate` (classic and PQ) still accepts a flip only in the SPK id (offset 1988-1991), the KEM id (5397-5400) and the unsigned one-time prekey (10342-10377). Ids are not covered by the signatures; a server can already drop messages, so this is DoS-equivalent, not a break.
- S3: reflection and cross-session injection refused (`WrongSession` / `Decrypt`).
- S4: a jump of 4000 messages rejected in ~12 microseconds (`TooManySkippedMessages`), state unchanged.
- S5: pinned identity refuses a swapped bundle (`IdentityChanged`) and a classic-only bundle with the same Ed25519 key (`Downgrade`).
- S7: 300 lossy conversations (classic + PQ; drop, reorder, duplicate, restart): 0 wrong plaintexts, 0 accepted duplicates.
- Live chat through the proxy: flip, truncate, replay, reorder, drop, duplicate-first all refused or tolerated; both sides stayed up.

### Findings
**Status: all three addressed on this branch** (see CHANGELOG). The first two turned out to be doc errors, not bugs: SPEC §20 and §10 already described the real behaviour; the `RatchetConfig` and `Error` doc comments were corrected and pinned with tests. The listener issues are mitigated, not eliminated (HELLO is still unauthenticated): silent-connection stall 30 s to 9 s, prekey file capped (6.8 KB vs 43 KB and growing after 400 connections), a connection that never sends a decryptable message is dropped after 60 s.

| Severity | Finding |
|---|---|
| Low | PQ (Triple Ratchet) sessions held 4000 skipped keys with `max_skipped_keys = 2000`: the classic and PQ ratchets each keep a cache capped at the limit (`src/pq_ratchet/mod.rs` `skipped_key_count`). `RatchetConfig::max_skipped_keys` says "in total". Fix the doc or the cap. |
| Low (unverified path) | Very late messages (keys already discarded) failed with `Decrypt`; the `Error::DuplicateMessage` docs say a deleted key ("arrived too late") gives `DuplicateMessage`. Only seen with a reorder window of 32 or more; none with a window of 8 or less. |
| Demo only | `examples/chat` listener serves one client at a time with a 10 s HELLO timeout: 3 silent connections stalled it 30 s. |
| Demo only | A connection that sends any HELLO and then idles holds the single chat slot indefinitely (no idle timeout; HELLO identity is not proven), so real clients get "refused a second connection". |
| Demo only | Every unauthenticated HELLO makes the listener add and save a fresh one-time prekey and KEM prekey: +104 bytes of `prekeys.bin` per connection (linear, 43 KB after 400). |

### Already documented (confirmed, not new)
First message without a one-time prekey is replayable (S2); rollback of saved
state reopens the replay window (S6); Bob accepts classic-ratchet sessions
unless the app checks `has_pq_ratchet` (S5d); identity visible in cleartext in
the chat's HELLO.

### Not covered
Coverage-guided fuzzing (`cargo-fuzz`, nightly); inputs a malicious *peer*
could craft but the public API cannot (PQ chunk reassembly); the `groups` and
`kt` crates; timing/side channels.
