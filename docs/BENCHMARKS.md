# Benchmarks

Run them yourself with:

```sh
cargo bench --all-features                 # everything (about 5 minutes)
cargo bench --all-features -- session/     # just the session benchmarks
```

The suite is `benches/cryptarch.rs` (Criterion 0.8, fixed seeds). Numbers
depend heavily on the machine; treat the table below as a rough guide to
*relative* costs, not as a promise.

## Reference run (0.1.0-alpha)

Recorded on 9 December 2026: a 4-vCPU Intel Xeon cloud VM, Linux 6.18,
Rust 1.97, release profile, `--warm-up-time 1 --measurement-time 4`.
Median times.

### Primitives (thin wrappers over the dependencies)

| Operation | Time |
|-----------|------|
| X25519 Diffie-Hellman | 35 µs |
| Ed25519 verify (strict) | 34 µs |
| ML-KEM-768 keygen / encapsulate / decapsulate | 60 / 59 / 81 µs |
| ML-KEM-1024 keygen / encapsulate / decapsulate | 92 / 86 / 115 µs |
| ChaCha20-Poly1305 open, 64 B / 1 KiB / 64 KiB | 1.3 / 1.9 / 45 µs (1.4 GiB/s) |

### Handshake (PQXDH)

| Operation | Time |
|-----------|------|
| Generate prekeys (signed + last-resort + 1 one-time of each kind) | 259 µs |
| Decode a bundle from bytes | 13 µs |
| Verify a bundle's two signatures | 70 µs |
| `handshake::initiate` (Alice, includes bundle verification) | 319 µs |
| `handshake::accept` (Bob) | 227 µs |

### Sessions

| Operation | Classic | Post-quantum (`experimental-spqr`) |
|-----------|---------|-------------------------------------|
| `initiate` + `accept` (incl. first message) | 751 µs | 825 µs |
| Send + receive one 64 B message, same direction | 4.9 µs | 12.4 µs |
| Send + receive one 1 KiB message, same direction | 6.2 µs | 13.7 µs |
| Send + receive one 64 KiB message, same direction | 94 µs (664 MiB/s) | 102 µs (611 MiB/s) |
| Round trip, 64 B each way (two DH ratchet steps) | 179 µs | 189 µs |
| `export_encrypted` | 2.6 µs | 2.9 µs |
| `import_encrypted` | 29 µs | 88 µs |

What the numbers say:

* A turn of the conversation (the DH ratchet) costs about two X25519
  operations per side, so a round trip is dominated by X25519.
* Messages in the same direction cost microseconds: one HMAC chain step,
  one HKDF and the AEAD.
* The post-quantum ratchet adds roughly 7 µs per message on top (the
  erasure code, the extra KDF chain, and copying the state so decryption
  stays all-or-nothing). ML-KEM work is spread out: one key generation,
  one encapsulation and one decapsulation per exchange of about 71
  messages.
* Importing a post-quantum session re-derives its ML-KEM key from the
  stored seed (about 60 µs).

## Fixed during M5

The first benchmark run showed post-quantum messages costing about 69 µs
each. The cause: making a working copy of the ratchet state (so a failed
decrypt changes nothing) re-ran ML-KEM key generation from the seed. It
now clones the expanded key instead (both copies are still wiped on drop).
Same-direction post-quantum messages became about 5.5 times faster and a
post-quantum round trip went from 305 µs to 189 µs. No change to any
output: every regression vector still matches.
