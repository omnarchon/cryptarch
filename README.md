# cryptarch

> Formerly named *pqratchet*. See [CHANGELOG.md](CHANGELOG.md) for what the rename changed.

> **⚠️ Experimental. Not audited. Do not use to protect real people yet.**

Signal-style end-to-end encryption for Rust, with hybrid post-quantum
protection. It glues together well-known, already-reviewed crypto crates
(RustCrypto and dalek) and follows Signal's public specifications. It adds
**no new cryptography**.

## Status

| Milestone | What | State |
|-----------|------|-------|
| M0 Foundations | Primitive wrappers (ML-KEM, X25519, Ed25519, ChaCha20-Poly1305, HKDF) with NIST / RFC / Wycheproof known-answer tests; licenses, CI, policy docs | ✅ done |
| M1 Handshake | PQXDH: identity keys, prekey bundles, signature checks, initiate / accept | ✅ done |
| M2 Double Ratchet | Per-message keys, DH ratchet, capped skipped-key cache for late and out-of-order messages, old keys wiped | ✅ done |
| M3 Sessions + wire format | `Session` API, versioned wire format, encrypted export / import, safety numbers, fuzz targets, chat example | ✅ done (fuzzing: 20-minute runs so far, plan asks for 24 h) |
| M4 PQ ratchet | Triple Ratchet: SPQR with ML-KEM-768 chunks mixed into every message key (feature `experimental-spqr`, **experimental**) | ✅ done (deviations D6–D8 in SPEC §21) |
| M5 Hardening | Constant-time audit and dudect timing checks, complete API docs, benchmarks, cargo-deny / cargo-audit clean, `0.1.0-alpha` | ✅ done (release not yet tagged or published) |
| v2 Phase 1 Hybrid identities | Ed25519 + ML-DSA-65 identities (RFC 10073 composite signatures), handshake transcript binding, optional initiator signature, wire format v2, migration by cross-signing, downgrade protection (SPEC §26) | 🚧 built and tested, not reviewed |
| v2 Phase 5 PQ groups | Separate crate [`cryptarch-groups`](groups/): MLS via OpenMLS with the hybrid X-Wing (X25519 + ML-KEM-768) + ML-DSA suite, hybrid identities as credentials, checked on every change (SPEC §28) | 🚧 built and tested, not reviewed; Audit B to come |
| v2 Phase 6 Less metadata | Padding to size buckets (on by default), cover messages, post-quantum sealed-sender envelopes; what stays visible is in `docs/METADATA.md` (SPEC §29) | 🚧 built and tested, not reviewed |

`0.1.0-alpha` is the first release. It is **experimental**: the wire and
storage formats may still change, nothing has been audited, and the
post-quantum ratchet stays behind a feature flag. See
[`docs/SPEC.md`](docs/SPEC.md) §24–§25 for what M5 checked and what it
cannot rule out.

Apps can now use `Session`: start a conversation from a prekey bundle,
encrypt and decrypt wire bytes, save and restore sessions encrypted, and
show safety numbers. By default the chat after the handshake is protected
by the Double Ratchet (X25519). With the **experimental** feature
`experimental-spqr`, `Session::initiate_pq` starts a Triple Ratchet
session instead: ML-KEM-768 key exchanges ride along with
ordinary messages (32-byte erasure-coded chunks), and every message key
mixes the X25519 and the ML-KEM chains, so a future quantum computer
cannot follow the conversation either.

## Try it: a two-terminal chat

```sh
# terminal 1
cargo run --example chat -- listen bob
# terminal 2
cargo run --example chat -- connect alice
```

With the post-quantum ratchet:

```sh
# terminal 1
cargo run --features experimental-spqr --example chat -- listen bob
# terminal 2
cargo run --features experimental-spqr --example chat -- connect alice --pq
```

Type to chat; `/safety` shows the safety number (the same in both
windows), `/info` the session state (with `--pq`, how many ML-KEM
exchanges have completed: the first after about 40 messages each way),
`/quit` leaves. Quit and restart
either side and the conversation resumes from the encrypted state in
`./chat-data/`. Delete `chat-data/alice` to see what a reinstall looks like.
For a scripted run with lost, late and tampered messages:
`cargo run --example two_party_chat`.

## Example

```rust
use cryptarch::{IdentityKeyPair, Session, StorageKey, wire};
use cryptarch::handshake::{PreKeyOptions, PreKeySecrets};
# let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

let alice_id = IdentityKeyPair::generate(&mut rng);
let bob_id = IdentityKeyPair::generate(&mut rng);

// Bob uploads the public part of his prekeys and keeps the private part.
let (mut server, mut bob_prekeys) = PreKeySecrets::generate(&bob_id, PreKeyOptions::default(), &mut rng);

// Alice downloads a bundle (as bytes) and starts a session with her first message.
let bundle = wire::decode_bundle(&wire::encode_bundle(&server.next_bundle()))?;
let (mut alice, first) = Session::initiate(&alice_id, &bundle, b"hi Bob", &mut rng)?;

// Bob accepts it. Used one-time prekeys are deleted only if it decrypts.
let (mut bob, text) = Session::accept(&bob_id, &mut bob_prekeys, &first, &mut rng)?;
assert_eq!(text, b"hi Bob");

// From now on it is just encrypt / decrypt of byte strings.
let wire_bytes = bob.encrypt(b"hi Alice")?;
assert_eq!(alice.decrypt(&wire_bytes, &mut rng)?, b"hi Alice");

// Both people see the same 60-digit safety number.
assert_eq!(alice.safety_number(), bob.safety_number());

// Save after every change, encrypted under a key the app keeps safe.
let key = StorageKey::generate(&mut rng);
let saved = alice.export_encrypted(&key, &mut rng)?;
let alice = Session::import_encrypted(&key, &saved, &mut rng)?;
# let _ = alice;
# Ok::<(), cryptarch::Error>(())
```

See `examples/chat.rs`, `examples/two_party_chat.rs` and
`examples/handshake.rs`.

## Building blocks

| Job | Crate |
|-----|-------|
| Post-quantum KEM | `ml-kem` 0.3 (ML-KEM-1024 for the handshake, ML-KEM-768 for the ratchet) |
| Key exchange | `x25519-dalek` 3 |
| Signatures | `ed25519-dalek` 3 (strict verification) |
| AEAD | `chacha20poly1305` 0.11 (default), `aes-gcm` 0.11 (feature `aes-gcm`) |
| KDF / MAC | `hkdf` 0.13, `hmac` 0.13, `sha2` 0.11 |
| Hygiene | `zeroize`, `subtle`, `rand_core` 0.10 |
| Erasure code (PQ ratchet only, not crypto) | `reed-solomon-simd` 3.1 (feature `experimental-spqr`) |

Properties: `#![no_std]` + `alloc`, builds for `wasm32-unknown-unknown`,
`#![forbid(unsafe_code)]`, every secret type wipes itself on drop and has a
redacted `Debug`.

## Documents

* [`docs/SPEC.md`](docs/SPEC.md): exactly what we implement and every
  deviation from Signal's specs.
* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): what this protects against
  and what it does not.
* [`docs/METADATA.md`](docs/METADATA.md): what padding, sealed sender and
  cover messages hide, and what the server can still see.
* [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md): how fast it is.
* [`CHANGELOG.md`](CHANGELOG.md): what changed in each release.
* [`SECURITY.md`](SECURITY.md): how to report a vulnerability.

## Install

```toml
[dependencies]
cryptarch = "=0.1.0-alpha"            # pin exactly: pre-1.0 releases may break
# cryptarch = { version = "=0.1.0-alpha", features = ["experimental-spqr"] }
```

## Performance

On a 4-vCPU cloud VM: a new session (handshake plus first message) takes
about 0.75 ms, a message in the same direction about 5 µs (12 µs with the
post-quantum ratchet), a full round trip about 0.18 ms. Details and how to
run the benchmarks: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

## Running the checks

```sh
cargo test --all-features          # includes the post-quantum ratchet tests
cargo test                         # classic build only
cargo clippy --all-targets --all-features -- -D warnings
cargo build --target wasm32-unknown-unknown --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# supply chain
cargo deny check
cargo audit

# benchmarks and timing (constant-time) checks
cargo bench --all-features
cd ct-checks && cargo run --release

# fuzzing (nightly + cargo-fuzz)
cd fuzz && cargo +nightly fuzz run wire_decode corpus/wire_decode
cd fuzz && cargo +nightly fuzz run pq_session_decrypt corpus/pq_session_decrypt
```

## Export notice

Some countries regulate encryption software. Publicly available open-source
cryptography is generally treated leniently, but this is not legal advice.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Note that the optional
`libcrux-ml-dsa` feature pulls in a dependency of the same name that is
Apache-2.0 only; the default build has none. Unless you explicitly state
otherwise, any contribution you submit for inclusion in this work, as defined
in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
