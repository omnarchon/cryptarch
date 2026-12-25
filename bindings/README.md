# cryptarch bindings: Swift, Kotlin, C and WebAssembly

**Experimental. Not audited. Do not use to protect real people yet.**

Roadmap Phase 7 ("embed anywhere"). The roadmap puts this after Audit A
and 1.0; it was started early, so the API below may still change as the
other v2 phases land. `API_VERSION` (1) is bumped on every breaking change.

## Layout

| Crate / folder | What it is | Tested by |
|---|---|---|
| `embed/` (`cryptarch-embed`) | The one facade every binding wraps: byte-oriented, thread-safe objects, stable error codes | `cargo test` (flow tests, RAM budget) |
| `uniffi/` (`cryptarch-uniffi`) | Swift and Kotlin through [UniFFI](https://mozilla.github.io/uniffi-rs/) 0.33 | `swift/run.sh`, `kotlin/run.sh` |
| `c/` (`cryptarch-c`) | C ABI with opaque handles; header `c/include/cryptarch.h` made by cbindgen | `c/run-test.sh` (ASan + LSan) |
| `wasm/` (`cryptarch-wasm`) | npm package via wasm-bindgen, IndexedDB storage adapter, browser demo | `wasm/tests` (Node) |

This is its own Cargo workspace, so the core crate's dependency tree,
lints (`forbid(unsafe_code)`) and MSRV are untouched. The C crate is the
only place with `unsafe`, and every entry point catches panics.

`no_std`: the core crate itself stays `no_std` + `alloc` and builds for
`thumbv7em-none-eabihf` and `wasm32-unknown-unknown` (already in the main
CI). The facade needs `std` (mutexes, OS randomness) and is meant for
phones, desktops and browsers; microcontrollers use the core crate
directly.

## The API (same shape in every language)

| Facade | Purpose |
|---|---|
| `Identity.generate()`, `.publicKey()`, `.exportEncrypted(key)`, `Identity.importEncrypted(key, blob)` | Long-term hybrid Ed25519 + ML-DSA-65 identity |
| `PreKeyStore(identity, n)`, `.upload(identity)`, `.addOneTimePrekeys`, `.rotateSignedPrekeys`, `.oneTimePrekeysRemaining()`, `.saveMarker()`, `.exportWithMarker(key)`, export / import | Private prekeys on the device; `upload` gives the server `bundles` (each handed out once) and a `lastResortBundle`. Rotation keeps the previous signed and last-resort prekeys for one rotation and deletes older ones |
| `initiateSession(identity, bundle, firstMessage, options)` | Alice: returns `{session, message}` |
| `acceptSession(identity, prekeys, message, options)` | Bob: returns `{session, plaintext}`, where `plaintext` is absent (`nil`, `null` or `undefined`, or `out_is_cover` set in C) if the first message was a cover message; save the session and `prekeys` afterwards |
| `session.encrypt`, `.decrypt` (no plaintext for a cover message, as for `plaintext` above: show nothing), `.encryptCover(len)`, `.isPadded()`, `.safetyNumber()`, `.remoteIdentity()`, `.saveMarker()`, `exportWithMarker(key)` (blob and marker together), `exportEncrypted(key)`, `Session.importEncrypted(key, blob, lastSaveMarker)` | The conversation |
| `messageKind(bytes)` | Prekey message (accept) or message (decrypt)? |
| `handshakeId(bytes)` | 32-byte replay-cache id of a prekey message. Keep the ids of accepted handshakes and refuse a repeat before `accept` (the library keeps no history). |
| `generateStorageKey()`, `safetyNumber(a, b)`, `apiVersion()` | Helpers |
| `SessionOptions { postQuantumRatchet, signInitiator, requireInitiatorSignature, pinnedPeer, requirePadding }` | All off / empty by default; messages are padded by default for hybrid identities (SPEC §29) |

Rules every app must follow (same as the core crate):

* Everything that is saved is an encrypted blob under a 32-byte storage
  key. Keep that key in the platform key store (Keychain, Android
  Keystore, a non-extractable WebCrypto key), not next to the blobs.
* Save a session after **every** `encrypt` and `decrypt` (before sending
  what `encrypt` returned), overwriting the old blob, and save the prekey
  store after every `acceptSession`.
* **Never let an older blob come back.** Phone backups, profile restores
  and a crash between `encrypt` and its save all bring one back. A session
  continued from an older blob loses messages: the ones sent since that
  save take numbers the contact has already used, and are refused there.
  If the blob is older than a reply sent after a message from the
  contact, and the contact has read that reply (a ratchet step), it is
  worse: neither side can decrypt the other any
  more, and every message fails with `Decrypt`, as if it were forged.
  (It does not reuse message keys any more: the core salts every restored
  session's message keys with fresh randomness until its next ratchet
  step, SPEC §30. Older versions of this library did reuse them, which
  gave away the XOR of two plaintexts.) An older prekey store brings back
  one-time prekeys that were already used and deleted. So:
  * exclude the blobs and the storage key from backups (iOS
    `isExcludedFromBackup` and a Keychain item with a `…ThisDeviceOnly`
    accessibility; Android `android:allowBackup="false"` or backup rules
    and the no-backup files directory);
  * save with `exportWithMarker(key)`, which returns the blob and its
    marker taken together (so another thread's `encrypt` or `decrypt`
    cannot make them disagree), and keep that marker (24 bytes)
    somewhere a restore cannot roll back (the Keychain or Android Keystore
    entry above, or your server), one per contact and one for the prekey
    store, and pass it as `lastSaveMarker` to `importEncrypted`. An older
    blob then fails with `StaleState` (code 21): start a new session with
    that contact instead, and store the new session's marker in place of
    the old one. Pass no marker (`nil`, `null`, `NULL`) only if you have
    none; in JavaScript the argument is required, so leaving it out throws.
  The marker is a random id fixed when the session or store is created,
  plus a save counter. The id means a backup of an *earlier* session with
  the same contact, or a blob saved for another contact, is refused too,
  even though a new session's counter starts low. Both are authenticated
  with the storage key, so they cannot be edited.
* Pin `remoteIdentity()` for each contact and pass it as `pinnedPeer`
  next time; compare safety numbers in person. `IdentityChanged` is a
  warning the user may accept (then re-pin); `Downgrade` is a hard
  refusal: never offer to accept it or re-pin from it (SPEC §26.8).
  Without a save marker, check `remoteIdentity()` after loading a blob,
  so a blob saved for one contact cannot be used for another.
* `decrypt` returns no plaintext for a **cover message** (Phase 6 cover
  traffic, `docs/METADATA.md`): show nothing, but save the session as
  usual. The first message of a session can be a cover message too.
* Storage keys and plaintexts are wiped on the Rust side, including the
  buffers UniFFI and wasm-bindgen pass through (a custom zeroizing
  converter for Swift and Kotlin; plaintexts copied straight into a JS
  `Uint8Array` and wiped from Wasm memory). The Swift and Kotlin library
  also wipes every heap block it frees (its `wipe-on-free` allocator, on by
  default), which covers the buffer each returned plaintext travels in:
  Swift or Kotlin frees it after copying the bytes out. What the library
  cannot wipe: the copies in Swift's, Kotlin's or JavaScript's own heap. In C, free plaintexts promptly with `pq_bytes_free`, which wipes
  first; an output `PqBytes` must be empty, or the call refuses to
  overwrite it.
* JavaScript `SessionOptions` are checked strictly: an unknown key or a
  value of the wrong type (`"true"` instead of `true`) throws
  `InvalidArgument` instead of quietly turning a check off.

Errors have the same numeric codes everywhere (`PqError` in Rust, Swift
and Kotlin; `PQ_ERROR_*` in C; `err.code` / `err.kind` in JavaScript).
Codes are never reused; `99` (`Internal`) means a bug.

## Building and testing

All commands run from `bindings/`.

```sh
cargo test                                            # facade tests
cargo test --release -p cryptarch-embed --test budget # RAM budget
./c/run-test.sh                                       # C, with sanitizers
KOTLINC=... JNA_JAR=... ./kotlin/run.sh               # Kotlin on the JVM
./swift/run.sh                                        # Swift (macOS or Linux)
./wasm/build.sh && (cd wasm/tests && npm ci && node --test)
```

### iOS and macOS apps

`swift/build-xcframework.sh` (on a Mac with Xcode) builds
`CryptarchFFI.xcframework` for iOS, the iOS simulator and macOS, plus
`Cryptarch.swift`. Add both to the app target (or wrap them in a Swift
package with a `binaryTarget`).

### Android apps

Build the shared library per ABI with the Android NDK, for example with
[cargo-ndk](https://github.com/bbqsrc/cargo-ndk):

```sh
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app/src/main/jniLibs \
  build -p cryptarch-uniffi --release
```

then generate Kotlin from any one of the built libraries with
`cargo run -p cryptarch-uniffi --features cli --bin uniffi-bindgen --
generate --library <lib> --language kotlin --out-dir app/src/main/java`
and add `net.java.dev.jna:jna:5.17.0@aar` to the app's dependencies.
Android builds are not in CI yet.

### Browsers

The IndexedDB adapter (`wasm/js/indexeddb-store.js`) keeps the storage key
wrapped by a non-extractable WebCrypto key, which stops other scripts on
the origin from reading its bytes through the page's APIs. It does not
protect a copied browser profile, and it is no defence against XSS. Its
first-use key creation is safe across tabs. `save` returns the save marker, and `load`
requires one for sessions and prekey stores (`null` if you have none).
Everything in IndexedDB is rolled back together when a profile is
restored, so keep the markers elsewhere, such as on your server; the demo
keeps them in `localStorage` only to show where they go.

`wasm/build.sh` writes the npm package to `wasm/pkg` (an ES module with
TypeScript types; call the default `init()` export once before anything
else) and a Node.js build to `wasm/pkg-node`. `wasm/demo/index.html` is a
two-person chat in one page that saves to IndexedDB; serve the `wasm/`
folder from `localhost` or HTTPS (WebCrypto needs a secure context) and
open `/demo/`.

## Budgets tracked in CI

| Budget | Limit | Measured (Dec 2026) |
|---|---|---|
| Stack for a full hybrid handshake + PQ-ratchet chat | 192 KiB | 128 to 160 KiB |
| Peak heap for the same, both parties | 384 KiB | about 270 KB |
| `cryptarch_bg.wasm` | 480,000 bytes | 431 KB |

A hybrid prekey bundle is 10,378 bytes on the wire (ML-KEM-1024 and
ML-DSA-65 keys and signatures); a short message is about 120 bytes.

## Not done yet

* Exposing the newer features: sealed sender (Phase 6; padding and cover
  messages are exposed), key transparency (the `cryptarch-kt` crate) and
  group chats (the `cryptarch-groups` crate). These are separate crates
  with their own APIs and will get their own facades. Until then new core
  error variants surface as `Internal` and new wire kinds as
  `MessageKind.Other`, so the bindings keep building.
* Identity upgrades (classic to hybrid) through the bindings.
* Publishing: crates.io, npm, the Swift package and Maven Central are at `0.1.0-alpha.2`; the GitHub release has a Linux
  x86-64 C tarball and the AAR.
* Android CI, and stack measurement on a real bare-metal target.
