# Threat model (draft)

**Experimental. Not audited.** This describes what pqratchet is *meant* to
protect against, and what the code delivers as of 0.1.0-alpha (M0 to M5).

## Assets

* Message contents.
* Long-term identity private keys and prekey private keys.
* Session secrets (handshake `SK`, later ratchet keys).

## Attackers we defend against

| Attacker | Can | Goal | Defence |
|----------|-----|------|---------|
| Network observer | Read all traffic | Read messages | Encryption; hybrid X25519 + ML-KEM key agreement |
| "Harvest now, decrypt later" | Record traffic today, run a quantum computer later | Read old messages | ML-KEM-1024 in PQXDH (M1); PQ ratchet (M4) |
| Malicious server | Swap, drop, replay, reorder; hand out bundles | Impersonate Bob, read messages | Prekey signatures (M1); AD binds identities; safety numbers (M3) |
| Server re-using one-time prekeys | Give the same bundle to two people | Weaken forward secrecy | One-time prekeys deleted after first use (M1) |
| Active network attacker | Tamper with bytes | Forge or alter messages | AEAD (M2); low-order key checks (M1) |
| Device thief, later | Steal current keys | Read past messages | Forward secrecy: deleted prekeys and ratchet keys (M1 partly, M2) |
| Device thief, earlier | Steal keys once | Read future messages | Post-compromise security via ratchets (M2, M4) |
| Quantum attacker forging a key-transparency head | Break Ed25519 (and only Ed25519) | Make the log show a key the owner never published | Log and auditor signatures are hybrid ML-DSA-65 + Ed25519 (both must verify; a classic log key is refused with `Error::ClassicLogKey`); tree hashes are SHA-256. A user's own classic (v1) identity is still classical (see Out of scope) |

## Out of scope

* Most metadata: who talks to whom, when, how often, IP addresses.
  Phase 6 adds building blocks (padding, sealed sender, cover messages);
  what each hides and what stays visible is in `docs/METADATA.md`.
* A compromised device while it is compromised (malware sees plaintext).
* Side channels outside our glue code: we rely on the dependencies being
  constant-time. Our own code was audited for secret-dependent branches
  and checked with dudect in M5 (SPEC §24); that is evidence, not proof.
* Cache-timing attacks by code sharing the CPU, and power or
  electromagnetic side channels.
* Group chats, multi-device, backups.
* An app that skips identity verification (safety numbers): a malicious
  server can then run a man-in-the-middle with its own identity key. PQXDH
  cannot prevent this on its own [PQXDH §4.1].
* A quantum attacker who can *actively* forge signatures in real time:
  Ed25519 is not post-quantum. PQXDH protects confidentiality against future
  quantum computers, not authentication [PQXDH §4.6].

## Known limitations in 0.1.0-alpha

* Classic sessions (`Session::initiate`) are protected by X25519 only after
  the PQXDH start: a future quantum computer that recorded the traffic
  could follow the DH ratchet. Post-quantum sessions
  (`Session::initiate_pq`, feature `experimental-spqr`) mix ML-KEM-768
  epoch secrets into every message key. Their protection against a
  recording quantum attacker who also stole a device once returns only
  after the exchange *after* the one in progress completes: a thief of the
  key owner's state derives the running exchange's key from the clear headers
  (measured: 194 messages in an alternating conversation; one exchange is
  about 71), and the
  M4 code is newer and less reviewed than the rest (SPEC §19–§23,
  deviations D6–D8).
* Downgrade: by default Bob's side accepts classic and post-quantum
  sessions alike. An application that requires post-quantum sessions sets
  `SessionOptions::require_post_quantum_ratchet`: `accept` then refuses a
  classic session with `Error::Downgrade` before any one-time prekey is
  touched (and `initiate` refuses to start one). Without the option, check
  `Session::has_pq_ratchet` after `accept`.
* Initial messages that use no one-time prekey can be replayed to Bob
  unless the application keeps a set of accepted `handshake_id`s
  (SPEC §8, §15). One captured message has one `handshake_id`: the parser
  accepts exactly one canonical, prime-order-subgroup encoding of Alice's
  ephemeral key (SPEC §7; before this check, v1 messages had eight). The
  language bindings export `handshake_id` (`pq_handshake_id`,
  `handshakeId`) but keep no replay store: the application keeps the set.
* Message headers (ratchet public key, counters) are not encrypted. A
  server can see how many messages each side sent per turn, unless the
  app wraps messages in sealed-sender envelopes (`docs/METADATA.md`).
* Skipped-message keys are kept (within limits) so late messages can be
  read. A thief who steals the device can read those particular messages
  if they also recorded them [DR §8.4]. Tune `RatchetConfig` to trade
  late-message delivery against this.
* **Rollback of saved state is not detected** (SPEC §17), but no longer
  breaks confidentiality: a restored session salts its message keys with
  fresh randomness until its next ratchet step (SPEC §30), so an older blob
  restored from a backup never reuses a message key. It is not harmless:
  every message it had already delivered is accepted again (its duplicate
  memory is rolled back with it), messages it had already sent are lost, and a blob older than a ratchet
  step of its own (a reply the peer has read) breaks the session. In the Triple Ratchet, so does a blob whose
  ML-KEM exchange the peer has already finished: the peer's messages then
  fail with `SessionBehind` (SPEC §30.3). In the Triple Ratchet the peer
  refuses a broken restored session's messages as `DuplicateMessage`, which
  apps usually ignore, so only the restored side learns that the session
  is broken. Applications
  should still overwrite the blob after every change and keep no older
  copies (the bindings' save marker enforces this), and must pass a fresh
  RNG to `import_encrypted`. The `StorageKey` is the application's to protect (platform
  keystore); anyone holding it and the blobs holds the sessions.
* Safety numbers only help if people compare them. The chat example prints
  them but cannot make anyone check.
* Message sizes are visible only up to a size bucket: sessions with a
  hybrid identity on either side are padded by default (SPEC §29);
  classic-to-classic sessions, and sessions started with `Padding::Off`, are
  not. `require_padding` refuses only policies that add no bytes at all
  (`Off`, `Block(0|1)`): weak ones such as `Block(2)` or `Padme{min_len:0}`
  pass it, so choose the policy, not just the flag.
* **Pre-authentication cost.** Headers are plaintext, so an attacker who can
  send packets can aim at the worst case. Rejecting a forged packet costs the
  receiver roughly 30 microseconds (sealed envelope) to 1 ms (Triple Ratchet
  with both counters at the limit) on one core, against about 5 microseconds
  for an honest message; nothing is stored. Lower `max_skip` to lower it and
  rate-limit per peer (SPEC §11).
* The erasure-code decoder for post-quantum key chunks
  (`reed-solomon-simd`, with `unsafe` SIMD) processes peer-supplied bytes
  before the message is authenticated, on a copy of the state. It is fuzzed
  through the session targets but is the one dependency with substantial
  unsafe code that sees unauthenticated input.
* Nothing has been audited by an outside expert yet. The timing checks
  ran on one machine and compiler (SPEC §24).
* Zeroization is best effort: Rust may leave copies of secrets on the
  stack or in moved-from memory that we cannot wipe.
