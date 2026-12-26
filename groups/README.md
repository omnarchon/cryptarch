# cryptarch-groups

**Experimental and unaudited. Do not use to protect real people yet.**

Post-quantum group chats for [cryptarch](../README.md): MLS (RFC 9420) via
[OpenMLS](https://github.com/openmls/openmls), with

* the hybrid **X-Wing (X25519 + ML-KEM-768)** cipher suite from
  draft-ietf-mls-pq-ciphersuites, so recorded group traffic stays secret
  unless both X25519 and ML-KEM are broken;
* **ML-DSA** signatures on every commit, proposal and message;
* cryptarch's **hybrid Ed25519 + ML-DSA-65 identities** as MLS credentials,
  checked on every key package, commit, proposal and Welcome, so one
  identity and one safety number cover one-to-one and group chats.

Signal and Matrix groups are classical today.

```rust
let alice = GroupClient::new(IdentityKeyPair::generate(&mut rng), GroupSuite::default())?;
let mut group = Group::create(&alice)?;          // random 32-byte group id
let commit = group.add(&alice, &[bob_key_package], &[bob_identity])?;   // checks Bob's credential and that it is Bob's
group.publish_commit(&alice, &mut delivery_service, &commit)?;
let ct = group.encrypt(&alice, b"hello")?;
// Bob: Group::join(&bob, &welcome)?, then group.process(&bob, &ct)?
```

Design, sizes and open questions: [SPEC §28](../docs/SPEC.md#28-group-chats-on-mls-v2-roadmap-phase-5).

* `cargo test` — 30 tests, including interop with plain OpenMLS and
  attacks by members who skip our checks.
* `cargo test --release --test large -- --ignored` — a 1,000-member group.
* `cargo run --release --example sizes` — message sizes against classic MLS.

Needs Rust 1.91 (OpenMLS 0.9).

```sh
cargo add cryptarch-groups@=0.1.0-alpha.2 cryptarch@=0.1.0-alpha.2   # exact versions: they are pre-releases
```

## What an alpha user accepts

* **The cipher suites are from an IETF draft, and their code points are provisional**
  (draft-ietf-mls-pq-ciphersuites, SPEC §28.2). Until the final RFC assigns them, groups made by one release
  may not interoperate with another release, or with other MLS software. A later version may change the
  suite identifiers, which would make groups made now unreadable by it. Do not keep groups you could not
  recreate, and pin the exact version.
* **Not reviewed.** The group code (and OpenMLS as used here) has had no outside audit. The core crate's own
  status is in the [main README](../README.md).
* **No server.** Your app supplies the delivery service (the `DeliveryService` trait). The Kotlin, Swift,
  JavaScript and C bindings do not include groups.

Licence: Apache-2.0 OR MIT.
