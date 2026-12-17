<!--
  Product name: the library is still called "pqratchet" (rename tracked in
  issue #14). Prose below says "this library" wherever it can, so a rename
  only touches the title, crate and package names in code, and links.
-->

# pqratchet

> **⚠️ Experimental. Not audited. Do not use to protect real people yet.**

End-to-end encryption for your app's chats that is built to stay private
after large quantum computers arrive. Drop it into a messenger, a support
chat or a device-to-device channel: you move opaque bytes through your own
server, and only the people in the conversation can read them.

It follows Signal's public specifications, adds **no new cryptography**, and
glues together well-known, already-reviewed crates (RustCrypto, dalek,
OpenMLS).

## What you get

* **Quantum-safe identities.** Every new identity is a hybrid of Ed25519
  and ML-DSA-65 (RFC 10073 composite signatures). One identity and one
  60-digit safety number cover both one-to-one and group chats.
* **One-to-one chats.** A PQXDH handshake (X25519 + ML-KEM-1024), then the
  Double Ratchet: forward secrecy, recovery after a device compromise, late
  and out-of-order messages. Turn on `experimental-spqr` and every message
  key also mixes in fresh ML-KEM-768 secrets (the Triple Ratchet), so a
  recording quantum attacker cannot follow the conversation either.
* **Group chats.** [`pqratchet-groups`](groups/): MLS (RFC 9420) through
  OpenMLS, with the hybrid X-Wing (X25519 + ML-KEM-768) suite and ML-DSA
  signatures. Signal and Matrix groups are classical today.
* **Key transparency.** [`pqratchet-kt`](kt/) lets clients check that the
  server hands everyone the same identity keys, and alarms the owner when a
  key they never published appears.
* **Less metadata.** Messages are padded to size buckets by default; cover
  messages and post-quantum sealed-sender envelopes are there when you need
  them. [`docs/METADATA.md`](docs/METADATA.md) lists what your server can
  still see.
* **Every platform.** Swift, Kotlin, C and WebAssembly bindings share one
  small API ([`bindings/`](bindings/)). The core crate is `#![no_std]` +
  `alloc`, `#![forbid(unsafe_code)]`, and builds for
  `wasm32-unknown-unknown` and microcontrollers.
* **Permissive licence.** Apache-2.0 OR MIT, your choice. No copyleft, no
  fees.
* **Checked, not just tested.** Known-answer tests against NIST, RFC and
  Wycheproof vectors, fuzzing, constant-time checks, and ProVerif, Tamarin
  and Kani models of the protocol ([`formal/`](formal/README.md)). Secret
  types wipe themselves on drop and never print.

## Quick start

The crate is not on crates.io yet. Until the first release, depend on the
repository and pin a commit:

```toml
[dependencies]
pqratchet = { git = "https://github.com/kya-chahiye/pqratchet", rev = "<commit>" }
# with the post-quantum ratchet:
# pqratchet = { git = "https://github.com/kya-chahiye/pqratchet", rev = "<commit>", features = ["experimental-spqr"] }
```

A whole conversation, from prekeys to saved state:

```rust
use pqratchet::{IdentityKeyPair, Session, StorageKey, wire};
use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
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
# Ok::<(), pqratchet::Error>(())
```

Or try a real chat in two terminals:

```sh
cargo run --example chat -- listen bob        # terminal 1
cargo run --example chat -- connect alice     # terminal 2
```

Add `--features experimental-spqr` to both and `--pq` to the `connect` side
for the post-quantum ratchet. `/safety` shows the safety number, `/info`
the session state, `/quit` leaves; restart either side and the chat resumes
from the encrypted state in `./chat-data/`. More examples:
`examples/two_party_chat.rs` (lost, late and tampered messages),
`examples/handshake.rs`, `examples/cover_traffic.rs`, and the group, key
transparency and binding examples in their folders.

Building a mobile or web app? Start with [`bindings/README.md`](bindings/README.md):
it has the API in every language and the storage rules your app must follow.

## Honest limits

Read these before you ship anything.

* **Nobody outside the project has audited it.** An outside audit of the
  one-to-one protocol (then 1.0) and another of group chats are planned,
  not done. The v2 features (Phases 1, 2 and 4 to 7) are built and tested, and have
  had internal reviews only.
* **Formats will change.** Wire and storage formats may break between
  pre-1.0 versions. Upgrade both sides of a conversation together.
* **Some parts are more experimental than others.** The Triple Ratchet is
  behind a feature flag. The group crate uses provisional code points from
  an IETF draft and is not published. The key-transparency wire format is a
  prototype, and labels are not hidden behind a VRF. The bindings API may
  still change (`API_VERSION` tracks it).
* **Without `experimental-spqr`, only the start is post-quantum.** The
  handshake mixes in ML-KEM-1024, but the ongoing chat is protected by
  X25519. A quantum attacker who recorded the traffic *and* once stole a
  device key could follow it from there.
* **Your app owns storage.** Save the session after every `encrypt` and
  `decrypt`, keep the storage key in the platform key store, and never let
  an older saved blob come back (backups, profile restores). An old blob
  loses messages and can break the session for good (SPEC §30).
* **Verification is your users' job.** If people never compare safety
  numbers (or your app skips key transparency), a malicious server can
  sit in the middle with keys of its own.
* **Out of scope:** malware on the device, side channels beyond our glue
  code (we rely on the dependencies being constant-time), multi-device for
  one-to-one chats, backups, and most network metadata such as IP
  addresses and timing.

The full picture is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Where it stands

| Area | State |
|------|-------|
| Primitives, PQXDH handshake, Double Ratchet, sessions and wire format, hardening (M0–M5) | ✅ done, `0.1.0-alpha` not yet tagged or published |
| Post-quantum Triple Ratchet (M4, `experimental-spqr`) | ✅ done, experimental |
| Hybrid identities (Phase 1) | ✅ merged, internal review |
| Formal models: ProVerif, Tamarin, Kani (Phase 2) | ✅ merged; open gaps in issues #16–#21 |
| Outside audit of one-to-one chats, then 1.0 (Phase 3) | ○ not started |
| Key transparency (Phase 4) | ✅ merged, prototype wire format |
| Group chats on MLS (Phase 5) | ✅ merged, not published; outside audit to come |
| Less metadata: padding, cover messages, sealed sender (Phase 6) | ✅ merged |
| Swift, Kotlin, C and WebAssembly bindings (Phase 7) | ✅ merged |

What changed in each release: [`CHANGELOG.md`](CHANGELOG.md).

## Performance

On a 4-vCPU cloud VM (0.1.0-alpha, classic identities): a new session
(handshake plus first message) takes about 0.75 ms, a message in the same
direction about 5 µs (12 µs with the post-quantum ratchet), a full round
trip about 0.18 ms. Details and how to run the benchmarks:
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

## Under the hood

| Job | Crate |
|-----|-------|
| Post-quantum KEM | `ml-kem` 0.3 (ML-KEM-1024 for the handshake, ML-KEM-768 for the ratchet) |
| Key exchange | `x25519-dalek` 3 |
| Signatures | `ed25519-dalek` 3 (strict verification), `ml-dsa` 0.1 (ML-DSA-65; optional `libcrux-ml-dsa`) |
| AEAD | `chacha20poly1305` 0.11 (default), `aes-gcm` 0.11 (feature `aes-gcm`) |
| KDF / MAC | `hkdf` 0.13, `hmac` 0.13, `sha2` 0.11 |
| Hygiene | `zeroize`, `subtle`, `rand_core` 0.10 |
| Erasure code (PQ ratchet only, not crypto) | `reed-solomon-simd` 3.1 (feature `experimental-spqr`) |
| Group chats (`pqratchet-groups`) | `openmls` 0.9 |

## Documents

* [`docs/SPEC.md`](docs/SPEC.md): exactly what we implement and every
  deviation from Signal's specs.
* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): what this protects against
  and what it does not.
* [`docs/METADATA.md`](docs/METADATA.md): what padding, sealed sender and
  cover messages hide, and what the server can still see.
* [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md): how fast it is.
* [`formal/README.md`](formal/README.md): what the formal models prove.
* [`SECURITY.md`](SECURITY.md): how to report a vulnerability.
* [`CONTRIBUTING.md`](CONTRIBUTING.md): how to build, test and send changes.

## Running the checks

```sh
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo build --target wasm32-unknown-unknown --all-features
cargo deny check && cargo audit
cargo bench --all-features
cd ct-checks && cargo run --release          # constant-time checks
cd fuzz && cargo +nightly fuzz run wire_decode corpus/wire_decode
```

The group, key-transparency and binding crates are separate workspaces; each
folder's README says how to test it.

## Export controls

This library implements encryption, and many countries control the export
of encryption software. A few facts we know of, without any claim about how
they apply to this code or to your product:

* **India.** Encryption software and other information-security items are
  listed in SCOMET Category 8 (8A5 Part 2, "Information Security"),
  administered by the Directorate General of Foreign Trade (DGFT). Some
  exports can use general authorisations such as GAICT and GAEIS; others
  need a licence.
* **United States.** Under the Export Administration Regulations, publicly
  available encryption source code no longer needs an email notification to
  BIS and the NSA when it uses only standard cryptography (rule of 29 March
  2021). Code with non-standard cryptography still does.

We have not obtained a classification, licence or legal opinion for this
library. Whether and how these or other rules apply depends on where you
are, what you ship and to whom. This is not legal advice: check with a
qualified adviser before you distribute the library or an app built on it.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. The optional `libcrux-ml-dsa`
feature pulls in a dependency of the same name that is Apache-2.0 only; the
default build has none. Unless you explicitly state otherwise, any
contribution you submit for inclusion in this work, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional
terms or conditions.
