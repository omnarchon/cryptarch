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

Needs Rust 1.91 (OpenMLS 0.9). The draft cipher suites' code points are
provisional, so this crate is not published yet.

Licence: Apache-2.0 OR MIT.
