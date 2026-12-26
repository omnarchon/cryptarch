# cryptarch

> **⚠️ Experimental. Not audited. Do not use to protect real people yet.**

End-to-end encryption for Rust, with hybrid post-quantum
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
| M5 Hardening | Constant-time audit and dudect timing checks, complete API docs, benchmarks, cargo-deny / cargo-audit clean, `0.1.0-alpha` | ✅ done (released as `0.1.0-alpha`) |
| v2 Phase 1 Hybrid identities | Ed25519 + ML-DSA-65 identities (RFC 10073 composite signatures), handshake transcript binding, optional initiator signature, wire format v2, migration by cross-signing, downgrade protection (SPEC §26) | 🚧 built and tested, not reviewed |
| v2 Phase 5 PQ groups | Separate crate [`cryptarch-groups`](groups/): MLS via OpenMLS with the hybrid X-Wing (X25519 + ML-KEM-768) + ML-DSA suite, hybrid identities as credentials, checked on every change (SPEC §28) | 🚧 built and tested, not reviewed; Audit B to come |
| v2 Phase 6 Less metadata | Padding to size buckets (on by default for hybrid identities), cover messages, post-quantum sealed-sender envelopes; what stays visible is in `docs/METADATA.md` (SPEC §29) | 🚧 built and tested, not reviewed |

`0.1.0-alpha` was the first release and `0.1.0-alpha.2` is the current one (`alpha.1` added the Swift package and
`alpha.2` the Android library; the Rust code is the same). It is **experimental**: the wire and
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

## Use it from your language

**Published so far (version `0.1.0-alpha.2`):** the Rust crate on [crates.io](https://crates.io/crates/cryptarch) (and, separately, the
alpha group-chat crate [`cryptarch-groups`](https://crates.io/crates/cryptarch-groups): Rust only, not in the packages below), the
JavaScript package on [npm](https://www.npmjs.com/package/@omnarchon/cryptarch), the Swift package (Swift Package
Manager, from this repository), the Android library on
[Maven Central](https://central.sonatype.com/artifact/io.github.omnarchon/cryptarch-android), and a Linux x86-64 C library on the
[GitHub release](https://github.com/omnarchon/cryptarch/releases/tag/v0.1.0-alpha.2). It is experimental and unaudited: do not use it to protect real people yet.

| Language | What you get | How |
|---|---|---|
| Rust | the full library: sessions, sealed sender, padding, storage | `cargo add cryptarch@0.1.0-alpha.2` (below) |
| Swift (iOS 15+, macOS 12+) | the `Cryptarch` Swift package | Swift Package Manager (below), or `bindings/swift/build-xcframework.sh` |
| Kotlin (Android, JVM) | an Android AAR, or generated Kotlin plus a native library per ABI | `bindings/android/build-aar.sh` (below) |
| C | `cryptarch.h` and `libcryptarch.a` | the release tarball (Linux x86-64), or `cargo build -p cryptarch-c --release` |
| JavaScript (browser, Node) | an npm package with TypeScript types | `npm install @omnarchon/cryptarch@0.1.0-alpha.2`, or `bindings/wasm/build.sh` |

The Swift, Kotlin, C and JavaScript bindings share one API, so a session, a prekey bundle or a saved blob means the
same thing in every language. Their first-time setup, the full API table and **the rules every app must follow**
(save after every encrypt and decrypt, never let an older blob come back, pin identities) are in
[`bindings/README.md`](bindings/README.md). Read the rules before you ship anything.

Every example below does the same thing: Bob makes prekeys, Alice starts a session with his first bundle, Bob accepts
it, and Bob replies. A message that decrypts to nothing is a cover message: show nothing.

### Rust

```sh
cargo add cryptarch@0.1.0-alpha.2 rand_core@0.10          # name the version: it is a pre-release
cargo add getrandom@0.4 --features sys_rng              # the examples need an RNG
# for the post-quantum Triple Ratchet add: --features experimental-spqr to the first command
```

Pin the exact version (`=0.1.0-alpha.2`): before 1.0 any release may break. The code is in [Example](#example) above.

### Swift

In Xcode, choose File, Add Package Dependencies, enter `https://github.com/omnarchon/cryptarch` and pin the exact
version `0.1.0-alpha.2`. Or in `Package.swift`:

```swift
.package(url: "https://github.com/omnarchon/cryptarch", exact: "0.1.0-alpha.2")
// and in your target: .product(name: "Cryptarch", package: "cryptarch")
```

To build it yourself instead (on a Mac with Xcode):

```sh
cd bindings && ./swift/build-xcframework.sh
```

This writes `bindings/target/xcframework/`: add `CryptarchFFI.xcframework` and `Cryptarch.swift` to your app target.
To try the API without Xcode, `./swift/run.sh` builds and runs [`bindings/swift/main.swift`](bindings/swift/main.swift).

```swift
import Foundation

let alice = Identity.generate(), bob = Identity.generate()

// Bob makes prekeys; the upload goes to your server.
let bobPrekeys = try PreKeyStore(identity: bob, oneTimePrekeys: 5)
let upload = try bobPrekeys.upload(identity: bob)

// Alice takes one bundle and starts a session; Bob accepts it.
let started = try initiateSession(identity: alice, bundle: upload.bundles[0],
                                  firstMessage: Data("hi Bob".utf8), options: SessionOptions())
let accepted = try acceptSession(identity: bob, prekeys: bobPrekeys,
                                 message: started.message, options: SessionOptions())

// Bob replies. decrypt returns nil for a cover message.
let reply = try accepted.session.encrypt(plaintext: Data("hi Alice".utf8))
if let text = try started.session.decrypt(message: reply) { print(String(decoding: text, as: UTF8.self)) }
```

### Kotlin (Android and JVM)

For Android, add the library from Maven Central (it brings JNA with it):

```kotlin
dependencies { implementation("io.github.omnarchon:cryptarch-android:0.1.0-alpha.2") }
```

Or build the AAR yourself (it needs the Android SDK and NDK, `cargo-ndk` and Gradle 9):

```sh
cd bindings && ./android/build-aar.sh
# writes android/cryptarch/build/outputs/aar/cryptarch-release.aar
```

The AAR holds the native library for `arm64-v8a`, `armeabi-v7a` and `x86_64`, the generated Kotlin (package
`dev.cryptarch`) and ProGuard rules, and depends on `net.java.dev.jna:jna:5.17.0@aar`. It needs Android 7 (API 24)
or later. CI builds it on every change, checks its contents and 16 KB alignment, and runs the tests in
[`bindings/android/cryptarch/src/androidTest`](bindings/android/cryptarch/src/androidTest) on x86_64 emulators (Android 11,
and Android 15 with 16 KB pages). It has not been run on a real device, and the arm64 and 32-bit ARM libraries are
not run in CI. For the JVM on a desktop, `KOTLINC=... JNA_JAR=... ./kotlin/run.sh` builds and runs
[`bindings/kotlin/Example.kt`](bindings/kotlin/Example.kt).

```kotlin
import dev.cryptarch.*

val alice = Identity.generate()
val bob = Identity.generate()

// Bob makes prekeys; the upload goes to your server.
val bobPrekeys = PreKeyStore(bob, 5u)
val upload = bobPrekeys.upload(bob)

// Alice takes one bundle and starts a session; Bob accepts it.
val started = initiateSession(alice, upload.bundles[0], "hi Bob".toByteArray(), SessionOptions())
val accepted = acceptSession(bob, bobPrekeys, started.message, SessionOptions())

// Bob replies. decrypt returns null for a cover message.
val reply = accepted.session.encrypt("hi Alice".toByteArray())
started.session.decrypt(reply)?.let { println(String(it)) }
```

### C

On Linux x86-64, download `cryptarch-c-0.1.0-alpha.2-x86_64-unknown-linux-gnu.tar.gz` from the
[release](https://github.com/omnarchon/cryptarch/releases/tag/v0.1.0-alpha.2) (it holds `include/cryptarch.h`,
`libcryptarch.a`, `libcryptarch.so` and the licences) and check it against `SHA256SUMS`. Anywhere else, build it:

```sh
cd bindings && cargo build -p cryptarch-c --release
cc -std=c11 -Ic/include quickstart.c target/release/libcryptarch.a -lpthread -ldl -lm -o quickstart
```

The header is `bindings/c/include/cryptarch.h`. Every function returns a `PQ_OK` or an error code (`pq_error_message`
turns one into text). Free each object once with its `*_free` function, and free output bytes with `pq_bytes_free`,
which wipes them first. `./c/run-test.sh` runs the full test under AddressSanitizer.

```c
#include <stdio.h>
#include "cryptarch.h"

#define OK(call) do { uint32_t rc = (call); if (rc != PQ_OK) { \
    fprintf(stderr, "%s failed: %s\n", #call, pq_error_message(rc)); return 1; } } while (0)

int main(void) {
    PqIdentity *alice = NULL, *bob = NULL;
    OK(pq_identity_generate(&alice));
    OK(pq_identity_generate(&bob));

    /* Bob makes prekeys; the upload goes to your server. */
    PqPreKeyStore *prekeys = NULL;
    PqUpload *upload = NULL;
    OK(pq_prekeys_new(bob, 5, &prekeys));
    OK(pq_prekeys_upload(prekeys, bob, &upload));
    const uint8_t *bundle; size_t bundle_len;
    OK(pq_upload_bundle(upload, 0, &bundle, &bundle_len));

    /* Alice takes one bundle and starts a session; Bob accepts it. */
    PqSession *a = NULL, *b = NULL;
    PqBytes msg = {0}, pt = {0};
    bool cover = false;
    OK(pq_session_initiate(alice, bundle, bundle_len, (const uint8_t *)"hi Bob", 6, NULL, &a, &msg));
    OK(pq_session_accept(bob, prekeys, msg.ptr, msg.len, NULL, &b, &pt, &cover));
    if (!cover) printf("Bob got: %.*s\n", (int)pt.len, pt.ptr);
    pq_bytes_free(&msg);
    pq_bytes_free(&pt);

    /* Bob replies. A cover message decrypts to nothing: show nothing. */
    OK(pq_session_encrypt(b, (const uint8_t *)"hi Alice", 8, &msg));
    OK(pq_session_decrypt(a, msg.ptr, msg.len, &pt, &cover));
    if (!cover) printf("Alice got: %.*s\n", (int)pt.len, pt.ptr);
    pq_bytes_free(&msg);
    pq_bytes_free(&pt);

    pq_session_free(a); pq_session_free(b);
    pq_upload_free(upload); pq_prekeys_free(prekeys);
    pq_identity_free(alice); pq_identity_free(bob);
    return 0;
}
```

### JavaScript (browser and Node)

```sh
npm install @omnarchon/cryptarch@0.1.0-alpha.2
```

The npm package is the browser build: an ES module with TypeScript types, and `init()` must be called once first. Its
example is in [`bindings/wasm/npm/README.md`](bindings/wasm/npm/README.md). To build it yourself, or to get the Node
build used in the example below:

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli@0.2.130     # the exact version pinned in Cargo.toml
cd bindings && ./wasm/build.sh
```

This writes the browser package to `bindings/wasm/pkg` (an ES module with TypeScript types; call its default `init()`
once first) and a Node build to `bindings/wasm/pkg-node`. The browser package also has an IndexedDB storage adapter
and a demo: see [`bindings/wasm/npm/README.md`](bindings/wasm/npm/README.md). The quickest try is Node:

```js
const { Identity, PreKeyStore, Session } = require("./wasm/pkg-node/cryptarch.js");
const enc = (s) => new TextEncoder().encode(s), dec = (b) => new TextDecoder().decode(b);

const alice = Identity.generate(), bob = Identity.generate();

// Bob makes prekeys; the upload goes to your server.
const prekeys = new PreKeyStore(bob, 5);
const upload = prekeys.upload(bob);

// Alice takes one bundle and starts a session; Bob accepts it.
const { session: a, message } = Session.initiate(alice, upload.bundles[0], enc("hi Bob"));
const { session: b, plaintext } = Session.accept(bob, prekeys, message);

// Bob replies. decrypt returns undefined for a cover message.
const text = a.decrypt(b.encrypt(enc("hi Alice")));
if (text !== undefined) console.log(dec(text));
```

The examples leave out saving state, which every real app needs: sessions and prekey stores are saved as encrypted
blobs, after every change, with a save marker that stops an older copy from coming back. That is the part most
likely to go wrong, and it is described in [`bindings/README.md`](bindings/README.md#the-api-same-shape-in-every-language).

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
