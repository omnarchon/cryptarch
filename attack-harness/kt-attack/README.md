# kt-attack

Attacks on the logic of `cryptarch-kt` (public API only; uses the `test-util` reference log).

    RUSTFLAGS= cargo run --release -- all        # or: search | consistency | monitor | semantic | timestamps | extremes
    cargo run --release --bin amp                # decode/verify cost of maximum-size junk answers

* Part 1: structural mutation batteries. Each honest answer (search, monitor, contact monitor,
  auditor) is mutated in every field and the verifier must reject or return the honest result.
  Also every RFC 9162 consistency proof pair up to 40 entries.
* Part 2: cross-label answers, rollback, equivocation, split view (client, gossip, auditors),
  log-key rotation boundaries, extreme tree sizes (overflow checks on), and a timestamp-backdating
  experiment (a log that omits the owner's new-version report).
