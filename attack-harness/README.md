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
| `harness/src/bin/forgery_cost.rs` | Measures what one *unauthenticated* forgery costs the receiver (classic and post-quantum), aimed at each ratchet and key-exchange state. Public API only. |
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

## Round 2: malicious peer, forgery cost, existing tools (2026-12-20)

**Crafted-header attacks** are committed as in-crate tests, because they need
private access to build messages that authenticate but lie
(`src/ratchet/attack_tests.rs`, `src/pq_ratchet/attack_tests.rs`). A peer that
holds the session keys lies about `pn`, jumps `n`, rewrites the SCKA kind and
chunk (valid ML-KEM keys, junk of the right size, wild indices and tags),
replays and tampers; the key-exchange state machine is also fed arbitrary
messages in every state. Checked after every step: no panic; a failed
`decrypt` leaves the state byte-identical; the saved state always reads back
(a hostile peer cannot make a session unrestorable); skipped-key caps hold;
epochs never go backwards. `ATTACK_ITERS=4000` (classic) and `1500` (PQ) in
release: no failures.

**Cost of an unauthenticated forgery** (`forgery_cost`, Apple silicon, one core).
Headers are plaintext, so an attacker can aim at the worst case:

| Forgery | Cost | Forgeries/s/core |
|---|---|---|
| Double Ratchet, counter 999 ahead on the current chain | 249 us (126x an honest decrypt) | ~4,000 |
| Double Ratchet, new ratchet key + counter 999 | 271 us (137x) | ~3,700 |
| Post-quantum, worst header seen (pq n+999, any SCKA state) | 385 us (6x) | ~2,600 |
| Over the limit (`max_skip + 1`) | rejected before any work | |

No amplification of memory (nothing stored, state intact after every flood);
the CPU cost is bounded by `max_skip` (the reviewed F3 trade-off). Lower
`max_skip` to lower it proportionally.

**Existing tools, all passing:** `leak-checks` 4/4 (no secrets in freed heap);
`cross-checks` 8/8 against libcrux and OpenSSL, including the 1,000,000-iteration
RFC 7748 X25519 vector; `interop/badnet.py` classic and `--pq` (258 injected
faults, clean final exchange); `ct-checks` (dudect): 10 benches under |t| = 3.2
with the leaky control at |t| = 531 (note: `x25519` collected only ~1,000
samples, so that line is weak evidence). The core crate contains no `unsafe`
(it forbids it); the only `unsafe` is in `bindings/` (the wipe-on-free
allocator and an FFI converter) and test helpers.

**Not run:** ProVerif models (tool not installed), `cargo deny` / `cargo audit`
(not installed), the `wasm32` build (target not installed).

### Not covered
Coverage-guided fuzzing (`cargo-fuzz`, nightly); inputs a malicious *peer*
could craft but the public API cannot (PQ chunk reassembly); the `groups` and
`kt` crates; timing/side channels.
