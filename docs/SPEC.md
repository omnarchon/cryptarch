# cryptarch specification (draft)

Status: **draft, covers M0 to M5, plus v2 Phase 1 (hybrid identities, §26)** (M4, §19–§23, is experimental and behind the `experimental-spqr` feature; M5 adds §24–§25 on timing and the supply chain). Reviewers should be able to check the code
against this document line by line. Section numbers in brackets refer to
Signal's PQXDH specification, revision 3 (2023-05-24, last updated
2024-01-23), <https://signal.org/docs/specifications/pqxdh/>, or, when
marked `DR`, to Signal's Double Ratchet specification, revision 4
(2025-11-04), <https://signal.org/docs/specifications/doubleratchet/>.

## 1. Primitives (M0)

| Name in this doc | Algorithm | Crate | Notes |
|------------------|-----------|-------|-------|
| `DH` | X25519, RFC 7748 | `x25519-dalek` 3.0 | All-zero outputs rejected (`NonContributoryDh`). |
| `SIG` | Ed25519, RFC 8032 | `ed25519-dalek` 3.0 | `verify_strict`; weak public keys rejected. |
| `PQKEM` | ML-KEM-1024, FIPS 203 | `ml-kem` 0.3.4 | Private keys stored as 64-byte seed `d‖z`. |
| `PQKEM-R` | ML-KEM-768, FIPS 203 | `ml-kem` 0.3.4 | The PQ ratchet (M4, §20). |
| `AEAD` | ChaCha20-Poly1305, RFC 8439 | `chacha20poly1305` 0.11 | AES-256-GCM optional (`aes-gcm` feature). |
| `HKDF` | HKDF, RFC 5869, SHA-256 / SHA-512 | `hkdf` 0.13, `sha2` 0.11 | |
| `HMAC` | HMAC-SHA-256, RFC 2104 | `hmac` 0.13, `sha2` 0.11 | Added in M2 for `KDF_CK`. |

Known-answer tests: RFC 7748 §5.2 and §6.1, RFC 8032 §7.1 test 1, RFC 8439
§2.8.2, RFC 5869 A.1 and A.3, NIST ACVP ML-KEM keyGen / encapDecap
(768 and 1024), Wycheproof (x25519, ed25519, chacha20_poly1305,
hkdf_sha256/512, mlkem_768, mlkem_1024, mlkem_1024_encaps).

## 2. Identity keys

Each user has one Ed25519 key pair `IK`. For Diffie-Hellman the same key is
converted to X25519:

* private: the first 32 bytes of `SHA-512(seed)` (RFC 8032 §5.1.5), which
  X25519 then clamps; this is the same scalar Ed25519 signs with.
* public: the Edwards point mapped to its Montgomery u-coordinate.

**Deviation D1.** Signal uses XEdDSA, where the identity key is an X25519 key
that can also sign. We use Ed25519 plus the standard conversion because it
needs only the most widely used crates (decision recorded in the plan). Both
designs use one key for signing and DH; see Thormarker, "On using the same
key pair for Ed25519 and an X25519 based KEM", ePrint 2021/509. XEdDSA can be
revisited after review.

## 3. PQXDH parameters [§2.2]

| Parameter | Value |
|-----------|-------|
| curve | curve25519 |
| hash | SHA-512 |
| info | `cryptarch_CURVE25519_SHA-512_ML-KEM-1024` |
| pqkem | ML-KEM-1024 |
| AEAD | ChaCha20-Poly1305 (used from M2 on) |
| `EncodeEC(PK)` | `0x05 ‖ PK` (32-byte little-endian u-coordinate) |
| `EncodeKEM(PK)` | `0x21 ‖ PK` (1568-byte FIPS 203 encoding) |

The type bytes keep the two encodings disjoint, as the spec requires.
`0x21` (ML-KEM-1024) and `0x20` (ML-KEM-768) are **our own** values.
cryptarch is not wire-compatible with Signal and does not try to be.

`KDF(KM)` [§2.5] = HKDF-SHA-512 with salt = 64 zero bytes, input key
material `F ‖ KM` where `F` = 32 bytes of `0xFF`, info as above, 32-byte
output.

## 4. Prekeys and bundles [§3.2]

Bob holds:

* `SPK_B`: signed X25519 prekey; `Sig(IK_B, EncodeEC(SPK_B))`.
* `PQSPK_B`: signed last-resort ML-KEM-1024 prekey; `Sig(IK_B, EncodeKEM(PQSPK_B))`.
* `PQOPK_B[i]`: signed one-time ML-KEM-1024 prekeys, same signature form.
* `OPK_B[i]`: unsigned one-time X25519 prekeys.

Every prekey has a `u32` identifier, unique per `PreKeySecrets`. Identifiers
are not signed; per [§4.10] they are not security-critical.

A bundle handed to Alice contains `IK_B`, `SPK_B`, **one** KEM prekey (a
one-time one if available, otherwise the last-resort one) and at most one
`OPK_B`. `PreKeyUpload::next_bundle` models the server doing this.

## 5. Alice: `initiate` [§3.3]

1. Verify both signatures with `IK_B` (strict Ed25519). Abort on failure.
2. Generate ephemeral `EK_A`.
3. `DH1 = DH(IK_A, SPK_B)`, `DH2 = DH(EK_A, IK_B)`, `DH3 = DH(EK_A, SPK_B)`,
   and if `OPK_B` is present `DH4 = DH(EK_A, OPK_B)`. Abort if any is all zero.
4. `(CT, SS) = PQKEM-ENC(PQPK_B)`.
5. `SK = KDF(DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS)`.
6. `AD = IK_A ‖ IK_B` (see D2).
7. Send `InitialMessage { IK_A, EK_A, CT, id(SPK_B), id(PQPK_B), id(OPK_B)? }`.
8. `EK_A` private, the DH outputs and `SS` are wiped when they go out of scope.

**Deviation D2.** The spec says `AD = EncodeEC(IK_A) ‖ EncodeEC(IK_B)`. Our
identity keys are Ed25519, so AD contains the two raw 32-byte Ed25519 public
keys (64 bytes total). Same purpose (binding both identities), different bytes.

The spec's optional extra AD (usernames, certificates) is left to the
application.

**KEM binding [§4.13].** ML-KEM's shared secret hashes the encapsulation key,
so, as the spec allows, `PQPK_B` is not added to AD.

## 6. Bob: `accept` / `accept_with` [§3.4]

1. Reject a ciphertext that is not exactly 1568 bytes.
2. Look up `SPK_B`, the KEM prekey (one-time first, then last-resort) and, if
   named, `OPK_B`. Unknown id → `UnknownPreKey`. This is also what a reused
   one-time prekey produces, because used ones are deleted.
3. Recompute `DH1..DH4`, decapsulate `SS`, derive `SK` and `AD` as in §5.
4. Run the caller's `confirm` step (from M2 on: decrypt Alice's first message).
   If it fails, return its error; **nothing is deleted** and `SK` is wiped.
5. Delete the used `OPK_B` and the used `PQOPK_B` (if it was one-time). The
   last-resort KEM prekey and the signed prekey are kept.

**Deviation D3 (resolved in M2).** The spec's initial message includes the
first AEAD ciphertext, and Bob only deletes one-time keys after it decrypts.
`ratchet::DoubleRatchet::accept` does exactly this: it calls `accept_with`
with "start the ratchet and decrypt Alice's first message" as the confirm
step. The bare `handshake::accept` (which deletes immediately) remains for
handshake-only tests and should not be used by applications.

## 7. Extra checks beyond the spec

* Strict Ed25519 verification; weak (small-order) identity keys rejected.
* All-zero X25519 results rejected (catches low-order `OPK_B`, `SPK_B`, `EK_A`).
* Corrupted ML-KEM ciphertexts of the right length do not error (implicit
  rejection); they produce an unrelated `SK`, caught by AEAD from M2 on.
* `EK_A` must be the canonical encoding (u < 2^255 − 19). X25519 ignores
  bit 255 and reduces mod p, and `EK_A` is not otherwise bound byte for byte,
  so an alias would be a second valid encoding of the same handshake with a
  different `handshake_id`, defeating the replay cache of §8 / §15
  (security review, December 2026, finding F1).
* `EK_A` must also lie in the **prime-order subgroup** (checked with
  `dh::PublicKey::is_torsion_free`, one scalar multiplication). Every X25519
  private key is a multiple of 8, so adding a point of order 2, 4 or 8 to
  `EK_A` gives another canonical encoding with identical DH results; in v1
  the KDF input has no transcript, so such an alias decrypted and carried a
  different `handshake_id`, again defeating the replay cache (eight
  encodings per message, also for the v1 Triple Ratchet; v2 is protected by
  the transcript hash). An honest key always passes. Regression test:
  `small_order_aliases_of_the_ephemeral_key_are_refused` (AI pre-audit,
  December 2026).

## 8. Open questions for review

* **Replay without one-time prekeys [§4.2].** When the server has run out of
  `OPK_B`, an initial message can be replayed and Bob will accept it again,
  starting a second ratchet with the same keys. The spec leaves mitigation
  optional. M3 decision: the crate stays storage-free, so it exposes a
  public `handshake_id` (§15) and the docs tell applications to keep the
  ids of accepted handshakes and refuse repeats. Review whether a built-in
  `ReplayStore` trait would be better.
* **Signed prekey rotation schedule.** `rotate_signed_prekey` /
  `remove_signed_prekey` exist; the policy (e.g. rotate weekly, delete after a
  grace period) is the application's and should be recommended in the docs.
* **Hash choice.** SHA-512 in the handshake (matching the PQXDH example
  parameters), SHA-256 in the Double Ratchet (§9). Both are allowed by the
  specs; review whether one hash throughout is preferable.
* **Header encryption [DR §4].** Not implemented. Headers (ratchet key,
  counters) are visible to the server, as in Signal's main protocol.
* **Skipped-key limits (§11).** The defaults are our choice; the spec gives
  only the example of 1000.

## 9. Double Ratchet parameters (M2) [DR §5.2, §7.1]

| Function | Definition |
|----------|------------|
| `GENERATE_DH`, `DH` | X25519 (`dh` wrapper; all-zero results rejected) |
| `KDF_RK(rk, dh_out)` | HKDF-SHA-256, salt = `rk`, IKM = `dh_out`, info = `cryptarch_DoubleRatchet_RootKey`, 64 bytes → `rk' = out[0..32]`, `ck = out[32..64]` |
| `KDF_CK(ck)` | `mk = HMAC-SHA-256(ck, 0x01)`, `ck' = HMAC-SHA-256(ck, 0x02)` |
| Message-key expansion | HKDF-SHA-256, salt = 32 zero bytes, IKM = `mk`, info = `cryptarch_DoubleRatchet_MessageKey`, 44 bytes → AEAD key `out[0..32]`, nonce `out[32..44]` |
| `ENCRYPT(mk, pt, ad)` | ChaCha20-Poly1305 with the derived key and nonce (see D4) |
| `HEADER(dh, pn, n)` | `dh` (32 bytes) ‖ `pn` (u32 big-endian) ‖ `n` (u32 big-endian), 40 bytes |
| `CONCAT(ad, header)` | `len(ad)` (u32 big-endian) ‖ `ad` ‖ `header` |

Initialisation [DR §7.1]: `SK` is the PQXDH output, `AD` is the PQXDH `AD`
(`IK_A ‖ IK_B`, 64 bytes), and Bob's signed prekey `SPK_B` is his initial
ratchet key pair (Alice's `DHr`). Alice runs `RatchetInitAlice` and encrypts
her first message straight away; Bob runs `RatchetInitBob` inside the PQXDH
confirm step (D3).

Both sides use SHA-256 for every ratchet KDF. Independent check: the KDFs
are compared with Python `hmac`/`hashlib` in `src/ratchet/kdf.rs`, and two
whole messages are compared with a separate Python implementation
(`tests/vectors/gen_ratchet_kat.py`, pyca/cryptography for X25519 and
ChaCha20-Poly1305).

**Deviation D4.** The spec's recommended `ENCRYPT` is AES-256-CBC +
HMAC-SHA-256 with keys and IV derived from `mk` by HKDF. We use
ChaCha20-Poly1305 (project decision), keeping the same idea: the AEAD key
and nonce are both derived from `mk` with HKDF, so no random nonce is sent.
This is safe because each `mk` encrypts exactly one message (§10).

**Deviation D5 (temporary).** The header is not versioned and messages are
`header ‖ ciphertext`. The versioned wire format is M3; changing it then
changes the bytes that go into `CONCAT`, which is fine before any release.

## 10. Encrypt and decrypt [DR §3.4, §3.5]

`encrypt` follows `RatchetEncrypt`. It refuses to run before a sending chain
exists (Bob before his first received message: `NoSendingChain`) and when
`Ns` would reach 2^32 − 1 (`CounterExhausted`). State changes only after the
AEAD call succeeds.

`decrypt` follows `RatchetDecrypt`, in three cases:

1. `(dh, n)` is in the skipped-key cache: decrypt with that key, then delete
   it. If decryption fails, the key stays.
2. `dh == DHr`: `n < Nr` → `DuplicateMessage`. Otherwise derive (without
   storing) the skipped keys `Nr..n`, the key for `n` and the next chain key;
   decrypt; commit only on success.
3. New `dh`: derive (without storing) the rest of the old receiving chain up
   to `pn`, run the receiving half of `DHRatchet`, derive the new chain up to
   `n`, decrypt. Only **after** decryption succeeds is the new sending key
   pair generated and the sending half of `DHRatchet` run, and then
   everything is committed.

This is the spec's "if an exception is raised, discard any changes to the
state" made concrete: no forged, replayed or corrupted message can change the
state, start a DH ratchet step, or fill the skipped-key cache. A header with
`n = 2^32 − 1` is rejected (`CounterExhausted`) because no honest sender
produces it.

A replayed message from a receiving chain that has since been replaced looks
like case 3 with an unknown key; it fails as `Decrypt`, not
`DuplicateMessage`.

## 11. Skipped message keys and deletion [DR §3.2, §8.4]

`RatchetConfig` (defaults in brackets):

* `max_skip` [1000]: most keys one message may make us derive per chain, for
  the old chain (`pn − Nr`) and the new chain (`n − Nr`) separately. Over the
  limit → `TooManySkippedMessages`, nothing changed. Only the new chain's
  keys are needed to read the message, so the old chain's keys are derived
  after it authenticates (its limit is checked first): an unauthenticated
  message can cause at most `max_skip` chain steps, plus up to 2 x `max_skip`
  SPQR steps in post-quantum sessions (the SPQR counter runs across a DH
  step, so one gap can span the end of the old chain and the start of the
  new one, the same total the Double Ratchet accepts across one step) and,
  when the header moves the key exchange, one ML-KEM operation (tens of
  microseconds) (security review F3). Measured on one core, rejecting such a
  forged packet costs roughly 0.25 to 1 ms against about 5 microseconds for
  an honest message; nothing is stored. Lowering `max_skip` lowers this cost
  proportionally; rate-limit per peer.
* `max_skipped_keys` [2000]: most stored by one ratchet. When over, the
  oldest keys are deleted first. A post-quantum session has a second cache
  under the same limit (§20), so it holds at most twice this many.
* `max_chain_age` [5]: keys from a receiving chain are kept while at most
  that many newer receiving chains exist and deleted when one more starts
  (the key of a chain 5 changes of direction old is still held, at 6 it is
  gone) (one per change of direction by the
  other side). Event-based, not time-based, as the spec prefers.

Deletion and wiping:

* Every chain key, message key and root key is a `SharedSecret`, which is
  not `Clone` and is zeroized on drop. Replacing a field drops (and wipes)
  the old value, so the previous chain key is gone after each step.
* Ratchet private keys are `dh::PrivateKey` (x25519-dalek `StaticSecret`,
  zeroized on drop) and are replaced at each DH ratchet step.
* A skipped key is removed from the cache, and wiped, as soon as it decrypts
  its message.
* Unit tests check that, after use, neither side holds the message key,
  the chain key it came from, or an old root key
  (`src/ratchet/mod.rs` tests).

Bob's signed prekey is **copied** into his ratchet as his first ratchet
key. The copy is replaced at his first DH ratchet step; the original stays
in `PreKeySecrets` until the application rotates it (§8).

## 12. Our own regression vector

`tests/vectors/ratchet_regression.txt` holds three messages (Alice's first,
Bob's reply, Alice's answer) produced from fixed seeds through the full
PQXDH + Double Ratchet path. Any change to these bytes is a compatibility
break and must be listed in `CHANGELOG.md`.

## 13. Wire format (M3)

All integers big-endian. Every encoding starts `version (u8) = 0x01 | kind (u8)`.
Parsing is strict: exact field sizes, no trailing bytes, unknown flag bits
rejected (`Malformed`), unknown version rejected (`UnsupportedVersion`).
Parsers do not panic and allocate at most the input size (fuzzed, §17).

**Ratchet message, kind `0x02`** (62 + plaintext bytes, measured: 2 + 40 header
+ 4 + the ciphertext, whose minimum is the 16-byte tag; a 0-byte body is a
62-byte message):

| Field | Size |
|-------|------|
| version, kind | 1 + 1 |
| header: `DHs` public key, `PN`, `N` | 32 + 4 + 4 |
| ciphertext length `L` | 4 (`16 ≤ L ≤ 2^20 + 16`) |
| AEAD ciphertext with tag | `L` |

**Prekey message, kind `0x01`**: what Alice sends until her first reply
arrives (§14).

| Field | Size |
|-------|------|
| version, kind | 1 + 1 |
| flags (bit 0: one-time prekey id present; other bits must be 0) | 1 |
| `IK_A` (Ed25519 public key) | 32 |
| `EK_A` (X25519 public key; canonical: below 2^255 − 19, so bit 255 clear, else `InvalidKey`) | 32 |
| signed prekey id, KEM prekey id | 4 + 4 |
| one-time prekey id (only if flag bit 0) | 4 |
| ML-KEM-1024 ciphertext | 1568 |
| ratchet message body (header, `L`, ciphertext, as above) | 48 + `L` |

**Prekey bundle, kind `0x03`**:

| Field | Size |
|-------|------|
| version, kind, flags (bit 0: one-time prekey present) | 3 |
| `IK_B` | 32 |
| signed prekey id, `SPK_B`, signature | 4 + 32 + 64 |
| KEM prekey id, ML-KEM-1024 encapsulation key, signature | 4 + 1568 + 64 |
| one-time prekey id, `OPK_B` (only if flag bit 0) | 4 + 32 |

Bundle decoding does not verify signatures; `Session::initiate` always
does (`PreKeyBundle::verify`).

The maximum plaintext is 1 MiB (`wire::MAX_PLAINTEXT_LEN`); larger payloads
should be encrypted separately with their key sent in a message.

Our own format, not Signal's. The bare M2 encoding
(`ratchet::Message::to_bytes`, no version byte) is kept for low-level use
and the M2 regression vectors only.

## 14. Sessions (M3)

`Session` composes §5, §6 and §10 and adds:

* **Associated data.** The ratchet's `AD` is `IK_A || IK_B ||
  "cryptarch_Session_v1"` (PQXDH §3.3 allows appending information to AD).
  The label binds every message to this session format and wire version.
  The low-level `DoubleRatchet::initiate` / `accept` keep plain
  `IK_A || IK_B`, so `Session` and raw-ratchet peers do not interoperate.
* **Prekey messages until acknowledged.** Until Alice has decrypted any
  message from Bob, every message she sends is a prekey message carrying the
  same PQXDH initial message. Bob can therefore start the session from
  whichever arrives first; later ones are routed to `Session::decrypt`,
  which accepts a prekey message only if its handshake id (§15) equals the
  session's, and otherwise returns `WrongSession`. Alice never accepts
  prekey messages.
* **One-time prekeys** are deleted only after the first message decrypts
  (unchanged from M2, §6).
* All-or-nothing: a failed `accept` leaves `PreKeySecrets` unchanged; a
  failed `decrypt` leaves the session unchanged.

## 15. Handshake id (M3)

`handshake_id = SHA-256("cryptarch_HandshakeId" || flags || IK_A || EK_A ||
ids || KEM ciphertext)`, that is, over the prekey-message fields before the
ratchet body. Public; the same on both sides. Used to match re-sent prekey
messages to their session and offered to applications as a replay-cache key.

## 16. Safety numbers (M3)

Per identity key `IK` (32-byte Ed25519 public key):
`h_1 = SHA-512(0x0001 || "cryptarch_SafetyNumber" || IK)`,
`h_{i+1} = SHA-512(h_i || IK)` up to `h_5200`. The first 30 bytes of
`h_5200` are split into six 5-byte big-endian integers, each reduced mod
100000 and written as 5 digits: 30 digits per person. The two halves are
sorted ascending and concatenated: 60 digits, shown as 12 groups of 5.

Modelled on the format Signal describes publicly (60 digits, 30 per person,
iterated SHA-512), but with our own label and no phone number or account id,
so the digits differ from Signal's. Known-answer vector computed with
Python's `hashlib`: `tests/vectors/gen_safety_number.py`,
`tests/vectors/safety_number.txt`.

Open question: whether to include an application-supplied stable user id
in the hash (Signal does), which ties the number to an account as well as
a key.

## 17. Encrypted storage (M3)

`IdentityKeyPair`, `PreKeySecrets` and `Session` each have
`export_encrypted(&StorageKey, rng)` / `import_encrypted`. Blob layout:

| Field | Size |
|-------|------|
| magic `"pqrs"` | 4 |
| version = 1 | 1 |
| kind (1 identity, 2 prekeys, 3 session) | 1 |
| random salt | 32 |
| ChaCha20-Poly1305 ciphertext + tag | rest |

AEAD key and nonce = HKDF-SHA-256(salt = salt, IKM = storage key,
info = `cryptarch_Storage_v1`), 32 + 12 bytes. AD = the first 38 bytes.
A fresh salt per blob means no (key, nonce) pair repeats **provided the
caller's RNG does not repeat**: the salt is the only per-blob input, so two
blobs sealed with the same salt share a keystream and a Poly1305 key (the
XOR of the states leaks and a blob can be forged). Pass the operating
system's RNG (the bindings do); never a seeded or restored RNG. The same
assumption holds for every ephemeral key and restore salt in the protocol.
A blob is not bound to a contact or slot (it decrypts wherever the storage
key and format match), and import takes the limits from it, lowered to at most 2^20 for `max_skip`
and for `max_skipped_keys` (about 0.25 s of key derivation for one forged
message at the ceiling; a limit above it is lowered, never trusted); the
storage key is the only authentication. State buffers are
sized exactly and wiped after use. Decrypted state is parsed strictly
(counts checked against remaining bytes, duplicate ids rejected,
`skipped.len() ≤ max_skipped_keys`).

**Rollback is not detected, but it no longer reuses keys.** The core cannot
tell an older session blob from the newest one. Restoring an older one used
to reuse message keys (and so AEAD key/nonce pairs) that were already used;
since §30, `Session::import_encrypted` salts the restored session's message
keys with fresh randomness until its next ratchet step, so it cannot. But
an older state still loses messages, and one older than a ratchet step (or,
in the Triple Ratchet, part of an ML-KEM exchange) breaks the session
(§30.3), so the API docs still say
to overwrite the blob after every `encrypt` / `decrypt` and keep no older
copies. The bindings add a save marker that the app keeps outside backups
(`bindings/README.md`), which refuses older blobs outright.

## 18. Fuzzing (M3)

`fuzz/` holds `cargo-fuzz` targets: `wire_decode` (every parser, plus
parse → encode round trip must be byte-identical), `session_decrypt`
(failure must leave the session usable), `session_accept` (failure must not
consume prekeys), `storage_import` (also feeds arbitrary decrypted state
to the state parsers), `pq_session_decrypt`, `kt_decode`, `sealed_open`, and
three that reach code the others cannot: `erasure_decode` (the chunk decoder
and `reed-solomon-simd` under it, which sees chunks only after message
authentication, so fuzzing `decrypt` never gets there), `embed_inputs` (every
function of the bindings' facade that takes wire bytes or a saved blob) and
`groups_inputs` (processing a message, joining from a Welcome and adding a
key package, in OpenMLS-based groups). The plan's exit criterion is 24 hours per target
without a crash; so far they have run for 20 minutes each (see CHANGELOG).


## 19. Post-quantum ratchet: overview and KDFs (M4, experimental)

Feature `experimental-spqr`. Sources: Signal's Double Ratchet
specification revision 4 (2025-11-04) §5 (Sparse Post-Quantum Ratchet,
"SPQR"), §6 (Triple Ratchet), §7.1–§7.2, written `DR`; and the ML-KEM
Braid specification <https://signal.org/docs/specifications/mlkembraid/>,
written `Braid`. We followed the public specifications only; we did not
read Signal's (AGPL) implementation.

The Triple Ratchet [DR §6] runs our Double Ratchet (§9–§11) and an SPQR
side by side. Each message gets one key from each and mixes them:

```
TripleRatchetEncrypt(pt):
  ec_mk, ec_header        = Double Ratchet sending step      (§10)
  scka_msg, n, pq_mk      = SPQR sending step                (§20, §21)
  key, nonce              = KDF_HYBRID(ec_mk, pq_mk)
  header                  = ec_header (40) || pq_header (13 or 51)
  ct                      = ChaCha20-Poly1305(key, nonce, CONCAT(AD, header), pt)
```

Reading a message therefore needs both the classical and the
post-quantum chain keys.

**Unspecified details, our choices.** The DR spec names these functions
but does not fix their encodings (and its §7.2 table repeats the "Chain
Start" label for `KDF_SCKA_CK`, which looks like an editing slip). Every
choice below is ours and is an **open question for review**. All use
HKDF-SHA-256; checked against Python `hmac`/`hashlib`
(`tests/vectors/gen_pq_kdf.py`, `src/pq_ratchet/kdf_vectors/`).

| Function | Salt | IKM | Info | Out |
|----------|------|-----|------|-----|
| split `SK → SK_ec ‖ SK_scka` [DR §7.1] | zero | PQXDH `SK` | `cryptarch_TripleRatchet_v1_SplitSecret` | 64 |
| `KDF_SCKA_INIT` → `RK ‖ CK_A→B ‖ CK_B→A` | zero | `SK_scka` | `SPQR_INFO ‖ ":Chain Start"` | 96 |
| `KDF_SCKA_RK(RK, key, e)` → `RK' ‖ CK_A→B ‖ CK_B→A` | `RK` | epoch key | `SPQR_INFO ‖ ":Chain Add Epoch" ‖ e (u64 BE)` | 96 |
| `KDF_SCKA_CK(CK, n)` → `CK' ‖ mk` | zero | `CK` | `SPQR_INFO ‖ ":Chain Next" ‖ n (u32 BE)` | 64 |
| `KDF_OK(ss, e)` [Braid] | zero | ML-KEM secret | `BRAID_INFO ‖ ":SCKA Key" ‖ e (u64 BE)` | 32 |
| `KDF_HYBRID(ec_mk, pq_mk)` [DR §7.2] | `pq_mk` | `ec_mk` | `TR_INFO` | 44 = key 32 ‖ nonce 12 |

`SPQR_INFO = "cryptarch_SPQR_v1_ML-KEM-768_SHA-256"`,
`BRAID_INFO = "cryptarch_MLKEM768_SHA-256"`,
`TR_INFO = "cryptarch_TripleRatchet_v1"`. `KDF_HYBRID` follows DR §7.2
(salt = `scka_mk`, IKM = `ec_mk`) and expands straight to our AEAD key and
nonce, replacing the Double Ratchet's message-key expansion (§9, D4). The
epoch number in `KDF_SCKA_RK` and the counter in `KDF_SCKA_CK` are extra
binding that the spec's table does not list.

## 20. SPQR chains [DR §5]

* Init [DR §5.4]: `RK, CK_A→B, CK_B→A = KDF_SCKA_INIT(SK_scka)`, epoch 0.
  Alice sends on `A→B` and receives on `B→A`; Bob the reverse.
* Send [DR §5.5]: ask the SCKA (§21) for a message; its epoch label `e`
  means "use the chain of epoch `e − 1`". Increment that sending chain's
  counter `n` (the first message is `n = 1`), then
  `CK, pq_mk = KDF_SCKA_CK(CK, n)`.
* Receive [DR §5.6]: look up `(e − 1, n)` among stored skipped keys;
  otherwise walk the receiving chain of epoch `e − 1` to `n`, storing the
  keys passed over. `n` at or below the chain's counter →
  `DuplicateMessage`; more than `max_skip` steps →
  `TooManySkippedMessages`; no chain for an epoch older than the newest →
  `DuplicateMessage` (the epoch was retired); no chain for an epoch newer
  than the newest → `SessionBehind` (the peer finished an exchange this
  state has not: it was restored from a save the peer has moved past,
  §30.3). Then feed the SCKA message to the SCKA; if it
  outputs a new key for epoch `e'`, require `e' = newest + 1` and
  `RK, CK_A→B, CK_B→A = KDF_SCKA_RK(RK, key, e')`.
* Clearing [DR §5.7]: chains of the **two** newest epochs are kept; older
  chains, and skipped keys from them, are deleted. `max_skip` and
  `max_skipped_keys` from `RatchetConfig` apply to SPQR's own skipped keys
  as well (so a session holds at most twice `max_skipped_keys`).
* All-or-nothing: `decrypt` works on a copy of the SPQR state and keeps it
  only if the whole message (both ratchets, the AEAD) succeeds. Forged
  messages can therefore neither move a chain nor plant a chunk. The copy
  leaves out the skipped-key cache: processing records which cached key was
  used and which keys were passed over, and that change is applied to the
  cache only on success (security review F3; copying up to
  `max_skipped_keys` keys per message was wasted work).

## 21. The ML-KEM-768 SCKA [Braid]

One ML-KEM-768 exchange per epoch. In odd epochs Alice owns the key pair
and Bob encapsulates; in even epochs the roles swap. Every message carries
the sender's SCKA state epoch `e` and is keyed from epoch `e − 1`, which is
the newest key the other side is sure to have [Braid `Send`:
`sending_epoch = epoch − 1`].

| State | Sends | On receiving | Next |
|-------|-------|--------------|------|
| `EkSending(e)` (key owner) | next `Ek` chunk | first `Ct` chunk of `e` | `CtReceiving(e)` |
| `CtReceiving(e)` | next `Ek` chunk (§30.6; was `None`) | `Ct` chunks of `e` until any 34 distinct → decapsulate, output `KDF_OK(ss, e)` | `WaitingForEk(e+1)` |
| `WaitingForEk(e)` (encapsulator) | `None` | `Ek` chunks of `e` until any 37 distinct → check key (FIPS 203), encapsulate, output `KDF_OK(ss, e)` | `CtSending(e)` |
| `CtSending(e)` | next `Ct` chunk | any message with epoch `e + 1` → make a new key pair | `EkSending(e+1)` |

Start: Alice `EkSending(1)` (key pair made at session start), Bob
`WaitingForEk(1)`. Messages from other epochs, or of an unexpected kind,
are ignored, as in the braid.

**Deviation D6 (non-incremental ML-KEM).** The braid splits ML-KEM into a
64-byte header plus vector, and the ciphertext into `ct1` / `ct2`, so the
encapsulator can start before the whole key has arrived. That needs an
"incremental" ML-KEM API that the RustCrypto `ml-kem` crate does not
offer, and writing it ourselves would mean writing ML-KEM internals (ruled
out by the project's rules). We exchange whole FIPS 203 encapsulation keys
(1184 bytes) and ciphertexts (1088 bytes) instead. Security is that of
ML-KEM-768 itself; the cost is latency: the ciphertext can only start once
the key is complete. About 71 messages (37 + 34) complete an exchange
without losses. A later switch to `libcrux-ml-kem`, whose incremental API
is formally verified, would allow the full braid.

**Deviation D7 (no braid authenticator).** The braid MACs its header and
ciphertext with keys ratcheted from the epoch secrets, and says this "could
be removed" when a higher layer authenticates [Braid §3.3]. Every SCKA
chunk here sits inside a Triple Ratchet message whose AEAD key depends on
the post-quantum chain of the previous epoch (seeded by ML-KEM-1024 in
PQXDH), and chunks are only kept once that message decrypts. Review
whether this is enough against an attacker with a quantum computer **and**
a one-time state compromise.

**Deviation D8 (key pairs made on state changes).** Fresh key pairs and
encapsulations are made while processing an incoming message (or at session
start), not while sending, so `encrypt` needs no random number generator,
as before M4. The key pair therefore exists slightly earlier than in the
braid.

**Erasure code.** Keys and ciphertexts are cut into 32-byte chunks and
encoded with Reed-Solomon over GF(2^16) (the braid's recommendation), from
the `reed-solomon-simd` crate (MIT AND BSD-3-Clause; not cryptography). A
payload of `k` chunks gets indices `0..4k`: `0..k` are the payload itself,
`k..4k` recovery chunks. The sender walks the indices in order and starts
over after the last. Any `k` distinct chunks rebuild the payload, so lost
messages only delay an exchange. Chunk indices outside `0..4k` are
rejected.

## 22. Wire and storage format (M4)

**Post-quantum header** (inside every Triple Ratchet message):

| Field | Size |
|-------|------|
| SCKA epoch `e` (≥ 1) | 8 (u64) |
| SPQR counter `n` (≥ 1, < 2^32 − 1) | 4 |
| kind: 0 `None`, 1 `Ek`, 2 `Ct` | 1 |
| chunk index, payload tag (§30.6), chunk (only for `Ek` / `Ct`) | 2 + 4 + 32 |

**Triple Ratchet message, kind `0x04`**: `version, kind (2) | Double
Ratchet header (40) | post-quantum header (13 or 51) | ct_len u32 | ct`.

**Prekey message with flag bit 1 set**: as §13, then a Triple Ratchet
message body instead of a classic one. Flag bit 1 is unknown (so
`Malformed`) in builds without the feature. The handshake id of such a
session covers the flags byte with bit 1 set (`wire::pq_handshake_id`),
and the ratchet AD label is `cryptarch_Session_v1_TripleRatchet` instead of
`cryptarch_Session_v1`, so a flipped flag makes the first message fail to
decrypt (and no one-time prekey is used up). Classic and post-quantum
messages are never accepted by a session of the other kind.

**Session state version 2** (post-quantum sessions; classic sessions keep
writing version 1 unchanged): the version 1 layout (§17) followed by the
SPQR state: `alice u8 | RK 32 | chain count u8 (1–2) | count × (epoch u64
| CKs 32 | Ns u32 | CKr 32 | Nr u32) | skipped count u32 | count × (epoch
u64 | n u32 | mk 32) | SCKA state`, where the SCKA state is `tag u8 |
epoch u64` then: 1 `EkSending`: ML-KEM seed (64) | next index u16; 2
`CtReceiving`: seed (64) | chunks; 3 `WaitingForEk`: chunks; 4
`CtSending`: ciphertext (1088) | next index u16; 5 and 6 (§30.6): as 2 and
3 with the payload tag (4) before the chunks; with `chunks = count u16 |
count × (index u16 | data 32)`. Parsing is strict (consecutive epochs,
skipped keys only from kept epochs, the SCKA epoch consistent with the
chains, no duplicate chunk indices).

## 23. Tests, regression vector and open questions (M4)

`tests/pq_ratchet.rs`: exchanges complete during ordinary chat; 30%
message loss in both directions (lost chunks); reordered batches; long
one-sided stretches and a 900-message gap; a message held back across a
whole exchange still decrypts, one held back across two is refused
cleanly; every tampered position, truncation, extension and replay is
refused and changes nothing; forged chunks are never stored; save /
restore at every stage of an exchange; the PQ flag cannot be flipped;
re-sent PQ prekey messages; exact wire layout; random conversations with
loss, reordering and restarts; and a fixed-seed regression vector
(`tests/vectors/pq_ratchet_regression.txt`, SHA-256 of a 300-message
transcript). Unit tests: erasure code (any `k` chunks), SCKA agreement and
state round trips, "both message keys are needed", old PQ keys deleted,
KDF vectors. Fuzz target `pq_session_decrypt`; `wire_decode` covers the
new encodings.

Open questions for review, beyond §19's KDF choices and D6–D8:

* **Bandwidth.** Each message carries 47 extra bytes while an exchange is
  running (13 otherwise). Signal tunes chunk sizes; we fixed 32 bytes.
* **Two kept epochs.** A message held back across two completed exchanges
  cannot be read (DR §5.7 keeps two). With ~71 messages per exchange this
  is rare, but busy group-like traffic patterns could hit it.
* **Policy.** `Session::accept` takes either kind of session by default.
  `SessionOptions::require_post_quantum_ratchet` makes `accept` refuse a
  classic-ratchet prekey message with `Error::Downgrade` (checked before
  any one-time prekey is used, so a refusal changes nothing) and makes
  `initiate` refuse to start a classic session; without it, check
  `Session::has_pq_ratchet`.
* **Interoperability.** None with Signal (different encodings, D6, D7).


## 24. Constant-time behaviour (M5)

Our rule: no branch, loop bound or memory index in our own code may depend
on a secret. Secret *values* are only ever combined inside dependencies
(RustCrypto, dalek), which are written to be constant-time; we rely on
them for that and do not re-check their internals.

**Inventory of comparisons.** Reviewed by reading every `==`, `!=`,
`PartialEq` and `match` in `src/` (December 2026):

| Where | Compares | Secret? | How |
|-------|----------|---------|-----|
| `SharedSecret: PartialEq` | any 32-byte secret | yes | `subtle::ConstantTimeEq` |
| AEAD tag check | Poly1305 / GHASH tag | yes | inside `chacha20poly1305` / `aes-gcm` |
| `dh::PrivateKey::diffie_hellman` | all-zero output check | yes | `x25519-dalek` `was_contributory` (constant-time) |
| ML-KEM decapsulation | FO re-encryption check | yes | inside `ml-kem` (implicit rejection) |
| Ed25519 verification | signature | no (public) | `verify_strict` |
| `Session::decrypt` handshake id | SHA-256 of public data | no | `subtle` anyway (`same_id`), since M5 |
| Skipped-key lookup | ratchet public key, counter | no (header) | plain `==` |
| PQ epochs, chunk indexes, wire kinds, flags, lengths, storage magic / version / kind | public framing | no | plain `==` |
| `SafetyNumber: PartialEq` | hash of public identity keys | no | derived |

Errors are returned as soon as a public check fails (a malformed header,
an unknown prekey id), which reveals only public facts. A failed
authentication always takes the same path whatever byte was wrong.

**Timing checks.** `ct-checks/` is a separate, unpublished crate that runs
[dudect](https://eprint.iacr.org/2016/1123) (crate `dudect-bencher` 0.7)
on our glue. Each check times two classes of input that would differ if
the code leaked, then applies Welch's t-test; `|t| < 5` means no leak
found, `|t| > 10` means a leak is near-certain. Crate-private KDFs are
reached through `cryptarch::ct_hooks`, which exists only when built with
`--cfg cryptarch_ct` (set in `ct-checks/.cargo/config.toml`).

| Check | Left class | Right class | max \|t\| (9 Dec 2026) |
|-------|-----------|-------------|-------------------------|
| `leaky_control` (must fail) | equal 4 KiB slices, `==` | differ in byte 0 | **2041** (leak seen, as intended) |
| `shared_secret_eq` | equal secrets | differ in byte 0 | 1.2 |
| `kdf_ck` (HMAC chain step) | all-zero chain key | random | 1.1 |
| `kdf_rk` (HKDF root step) | all-zero DH output | random | 2.5 |
| `kdf_hybrid` (`KDF_HYBRID`) | all-zero PQ key | random | 2.7 |
| `x25519` wrapper | fixed peer key | random peer keys | 1.6 |
| `mlkem768_decapsulate` | valid ciphertext | one bit flipped (implicit rejection) | 2.4 |
| `mlkem1024_decapsulate` | valid ciphertext | one bit flipped | 1.8 |
| `session_reject_forgery` | bit flipped in first ciphertext byte | in last tag byte | 2.2 |
| `pq_session_reject_forgery` | same, post-quantum session | | 3.0 |
| `storage_reject_tampered` | blob flipped in first ciphertext byte | in last tag byte | 2.4 |

Raw output: `ct-checks/RESULTS-2026-12-09.txt`. Machine: 4-vCPU Intel
Xeon cloud VM, Linux 6.18, Rust 1.97, release build, between 5,000 and
100,000 samples per check after dudect's outlier cropping.

Limits: dudect finds leaks, it cannot prove their absence. A shared cloud
VM is noisy, the checks ran on one CPU model and one compiler version,
and LLVM may compile the same source differently elsewhere (for example
on WebAssembly). Cache-timing attacks by a co-located process and power
or electromagnetic side channels are out of scope (THREAT_MODEL). An
expert review of the dependencies' constant-time claims is part of the
planned audit.

## 25. Supply chain and release (M5)

* `cargo deny check` (cargo-deny 0.22, `deny.toml`): licences limited to
  Apache-2.0, MIT, BSD-3-Clause and Unicode-3.0; crates.io only; no
  wildcard versions; vulnerable, yanked, unmaintained and unsound crates
  fail the check; all features included. One warning is accepted and
  listed in `deny.toml`: two versions of `cpufeatures` (0.2 via
  `reed-solomon-simd`, 0.3 via the RustCrypto crates).
* `cargo audit` (cargo-audit 0.23, RustSec database of 9 Dec 2026): no
  findings for the library's `Cargo.lock` (69 crates).
* The development-only crates are checked separately and are never
  shipped: `fuzz/` has no findings; `ct-checks/` pulls in `clap` 2 through
  `dudect-bencher`, which brings three informational advisories
  (`ansi_term` and `atty` unmaintained, RUSTSEC-2021-0145 for `atty` on
  Windows). They affect only the timing tool's command-line parsing.
* `Cargo.lock` is committed, so CI and `cargo install` see the audited set.
* The published package (`cargo package --list`) leaves out `tests/vectors`,
  `fuzz/`, `ct-checks/` and `.github/`.
* Versions stay `0.x`; `0.1.0-alpha` is the first release, marked
  experimental in the description, README and crate docs, with the
  post-quantum ratchet behind `experimental-spqr`.

## 26. Hybrid identities (v2, roadmap Phase 1)

Status: **design note, implemented in this tree, not yet reviewed or
audited.** Goal: a forger must break **both** Ed25519 and ML-DSA-65 to
impersonate anyone. Version 1 identities, sessions and wire bytes keep
working unchanged.

### 26.1 Algorithm: RFC 10073 composite ML-DSA

We use `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48) from RFC 10073
(composite ML-DSA, November 2026) exactly as specified, so its test vectors
apply to our code:

```text
Prefix = "CompositeAlgorithmSignatures2025"         (32 bytes)
Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"
M'     = Prefix || Label || len(ctx) (1 byte) || ctx || SHA-512(M)
sig    = ML-DSA-65.Sign(sk_ml, M', ctx = Label) || Ed25519.Sign(sk_ed, M')
valid  ⇔ ML-DSA-65.Verify(pk_ml, M', sig_ml, ctx = Label)
         AND Ed25519.Verify_strict(pk_ed, M', sig_ed)
```

| Item | Encoding | Size |
|------|----------|------|
| public key | `pk_ml (1952) || pk_ed (32)` | 1984 |
| private key | `seed_ml (32) || seed_ed (32)` (RFC order) | 64 |
| signature | `sig_ml (3309) || sig_ed (64)` | 3373 |

ML-DSA signing is *hedged* (FIPS 204 default: 32 fresh random bytes per
signature); verification is deterministic. Both halves are always
evaluated before the result is combined, so the time taken does not say
which half failed. The ML-DSA private key is kept as its 32-byte seed `ξ`
and expanded with `ML-DSA.KeyGen_internal(ξ)` (FIPS 204 Alg. 6), which is
what the RFC's private-key format requires.

**Domain separation.** The RFC's `Label` names the algorithm and must stay
as is; cryptarch's own label goes in the RFC's application context `ctx`,
which is its intended use. Every cryptarch signature uses one of:

Every hybrid signature is over `M = Enc(IK) || body`, where `IK` is the
signer's own identity:

| Purpose (`keys::Purpose`) | `ctx` | `body` |
|---------|-------|--------------------|
| signed X25519 prekey | `cryptarch_v2_SignedPreKey` | `EncodeEC(SPK)` |
| signed ML-KEM prekey | `cryptarch_v2_KemPreKey` | `EncodeKEM(PQPK)` |
| identity upgrade (§26.6) | `cryptarch_v2_IdentityUpgrade` | empty |
| initiator signature (§26.4) | `cryptarch_v2_Initiator` | `TH` (§26.3) |

Two choices go beyond the RFC, on purpose:

* **The signer's full identity is in `M`.** RFC 10073's `M'` does not
  contain the composite public key, so the two component signatures of one
  composite signature can be recombined with *another* key's components
  over the same `M'`. Concretely, without this, an attacker could take
  Bob's real v2 bundle, keep his Ed25519 half-signatures, add ML-DSA
  signatures made with the attacker's own key, and present the identity
  `(pk_ml_attacker, pk_ed_Bob)`, which would verify. Putting `Enc(IK)` in
  `M` ties both halves to one composite key. (ML-DSA already hashes its own
  public key into `μ`, and Ed25519 its own key into `k`; this ties each
  half to the *other* half too.)
* **v1 signatures can never be reused as v2 ones, or the reverse.** A v1
  Ed25519 signature is over the bare `EncodeEC(SPK)`; a v2 Ed25519
  half-signature is over `M'`, which starts with the 32-byte RFC prefix.
  So stripping the ML-DSA half of a v2 bundle does not give a valid v1
  bundle.

**Crate.** RustCrypto `ml-dsa` 0.1.3 by default, behind
`primitives::mldsa`, with its `zeroize` feature so the expanded key wipes
itself. It matches the other RustCrypto primitives in the crate, keeps the
build under "Apache-2.0 OR MIT", and adds no build-time proc macros or
`deny.toml` exceptions. It says it has never been independently audited.

The optional `libcrux-ml-dsa` cargo feature swaps in Cryspen's
`libcrux-ml-dsa` 0.0.13 (portable), whose field arithmetic, NTT and
serialisation are formally verified with hax/F*, for users who want that.
It is wire-compatible (same keys, same signatures, either verifies the
other's). Its costs are an Apache-2.0-only licence and build-time
dependencies (`hax-lib` in two versions, `syn` 2, and the unmaintained
`proc-macro-error2`, RUSTSEC-2026-0173) that need the exceptions recorded
in `deny-libcrux.toml`; the default `deny.toml` leaves the feature out.
With the feature on (`--all-features`), a test cross-checks the two crates
on the same keys, messages and contexts. NIST ACVP ML-DSA-65 keyGen /
sigVer, Wycheproof `mldsa_65_verify` / `mldsa_65_sign_seed` and the
RFC 10073 vector run against whichever backend is built. Swapping the
backend touches only the `backend` module in `src/primitives/mldsa.rs`.

### 26.2 Identity keys

```text
IdentityKey      = Classic { ed25519 }              (v1, 32-byte key)
                 | Hybrid  { mldsa65, ed25519 }      (v2, 1984-byte key)
Enc(IK)          = 0x01 || pk_ed                      (classic, 33 bytes)
                 | 0x02 || pk_ml || pk_ed             (hybrid, 1985 bytes)
```

* Encodings are unique per key: `VerifyingKey::from_bytes` accepts exactly
  one encoding of each key in the prime-order subgroup (canonical y, on the
  curve, no small-order component, not weak). Earlier versions accepted seven
  small-order aliases and about 20 non-canonical low-y encodings of every
  key; they gave different `Enc(IK)`, safety numbers and pins for one person
  (not exploitable: swapping `IK_A` for an alias gave `Decrypt`, and
  signatures cover the key bytes). An identity blob or bundle that carries
  such an encoding is now refused with `InvalidKey`; honest keys are
  unaffected.
* The X25519 key used in PQXDH's DH1 / DH2 is still derived from the
  Ed25519 half (D1, §2). The ML-DSA half is used only for signing; it is
  never converted or used for key agreement.
* `IdentityKeyPair::generate` makes a **hybrid** identity.
  `IdentityKeyPair::generate_classic` makes a v1 identity and is kept for
  tests and for apps that are not ready yet; it is deprecated.
* A classic identity signs with plain Ed25519 exactly as in v1 (no `ctx`,
  no `Enc(IK)`), so v1 peers can still check its bundles. A hybrid
  identity signs only with the composite scheme. `IdentityKey::verify`
  accepts only the signature type that matches the key type.
* Secret storage (§17, kind 1): 32 bytes = classic, 64 bytes = hybrid
  (`seed_ml || seed_ed`). Any other length is `Malformed`.

### 26.3 Handshake transcript (PQXDH v2)

A session is **v2** when either identity is hybrid; between two classic
identities nothing changes, byte for byte (so v1 regression vectors still
pass). A v2 handshake differs from §5–§6 in three places:

1. **Transcript hash.** Both sides compute
   ```text
   TH = SHA-512("cryptarch_v2_Transcript" || flags || Enc(IK_A) || Enc(IK_B)
                || EK_A || SPK_B || [OPK_B] || EncodeKEM(PQPK_B) || CT)
   ```
   `flags` is the prekey message's flags byte (§26.5), which says whether a
   one-time prekey and an initiator signature are present.
2. **KDF.** `SK = HKDF-SHA-512(salt = 0^64, IKM = F || DH1..DH4 || SS,
   info = "cryptarch_v2_CURVE25519_SHA-512_ML-KEM-1024_MLDSA65-Ed25519" || TH)`.
   `SK` therefore depends on both full identity keys (both halves) and on
   every public value in the handshake. Agreeing on `SK` (which the first
   reply confirms) means agreeing on the whole transcript.
3. **Associated data.** `AD = Enc(IK_A) || Enc(IK_B)`, and the session
   label is `cryptarch_Session_v2` (or `..._v2_TripleRatchet`). The v1
   64-byte AD is unchanged for v1 sessions.

What this gives, stated for the ProVerif model (§26.9):

* **Alice authenticates Bob's prekeys** against both halves of his
  identity: a quantum attacker who can forge Ed25519 still cannot make
  Alice accept a prekey Bob did not sign with ML-DSA, and the reverse.
* **Bob's implicit authentication of Alice is still classical** unless the
  initiator signature is used: PQXDH authenticates Alice only through DH1,
  which a quantum attacker who recovers her X25519 key can compute. This is
  the same as Signal's PQXDH.

### 26.4 Initiator signature (optional, flag bit 2)

When the application asks for it (`SessionOptions::sign_initiator`, per
session), Alice computes `sig_A = CompositeSign(IK_A,
ctx = "cryptarch_v2_Initiator", M = Enc(IK_A) || TH)` and puts it in her
prekey message **sealed**, so that only Bob can read it:

```text
K_sig  = HKDF(salt = 0^64, F || DH1 || DH2 || DH3 [|| DH4] || SS,
              info = "cryptarch_v2_InitiatorSignatureKey" || TH, 32)
sealed = ChaCha20-Poly1305(K_sig, nonce = 0^12, aad = TH, sig_A)   (3,389 bytes)
```

`K_sig` uses the same key material as `SK` with a different info string,
and is used once, so the zero nonce is safe. Bob derives it, opens and
verifies the signature before deriving `SK` or consuming any prekey; any
failure is `InvalidSignature`. It requires a hybrid `IK_A` (a classic
initiator with the flag set is `Malformed`). Without the sealing, the
server or any observer of the prekey message would hold the transferable
proof described below, not only Bob.

* With it, Bob's authentication of Alice also needs both Ed25519 and
  ML-DSA broken. `TH` contains `IK_B`, `EK_A` and `CT`, so the signature
  says "Alice started this handshake with Bob" and cannot be replayed to
  anyone else.
* **Cost: deniability toward Bob.** Without it, Bob cannot prove to a
  third party that Alice talked to him (as in Signal). With it, Bob holds
  transferable proof that Alice started a conversation with him at some
  point (he can open the seal and publish `sig_A` with `TH`'s inputs).
  The server and network observers cannot: they do not have `K_sig`. The
  message contents stay deniable. It adds 3,389 bytes to every prekey
  message.
* The flag is inside `TH` and so inside `SK`: removing the signature and
  clearing the flag makes the first message fail to decrypt. An
  application that requires the signature from a given contact sets
  `SessionOptions::require_initiator_signature` when accepting (refused
  with `InvalidSignature` before any prekey is used); either side can read
  `Session::initiator_signed()`.
* Default: **off** (deniable). Decision of 10 December 2026: each
  application chooses per session.

### 26.5 Wire format v2

Version byte `0x02`. Kinds are as in §13, plus `0x05` identity upgrade
(refused in version 1). A session between a classic Alice and a hybrid
Bob is v2 too, with Alice's identity encoded as the 33-byte classic
`Enc(IK_A)`.
A v2 session sends every message (including ratchet messages, kinds
`0x02` / `0x04`) with version `0x02`, and refuses version `0x01` messages
and the reverse (`WrongSession`), so a message cannot be moved between the
two formats. Decoders accept both versions; v1 decoding is unchanged.

**Prekey message, v2, kind `0x01`:**

| Field | Size |
|-------|------|
| version = 2, kind | 1 + 1 |
| flags (bit 0: OPK id; bit 1: Triple Ratchet; bit 2: initiator signature) | 1 |
| `Enc(IK_A)` | 33 or 1985 |
| `EK_A` (canonical) | 32 |
| signed prekey id, KEM prekey id, [OPK id] | 4 + 4 + [4] |
| ML-KEM-1024 ciphertext | 1568 |
| sealed initiator signature (only if bit 2; §26.4) | 3389 |
| ratchet message body | as §13 / §22 |

**Prekey bundle, v2, kind `0x03`:**

| Field | Size |
|-------|------|
| version = 2, kind, flags | 3 |
| `Enc(IK_B)` (must be hybrid: a classic bundle is sent as v1) | 1985 |
| SPK id, `SPK_B`, composite signature | 4 + 32 + 3373 |
| KEM id, ML-KEM-1024 key, composite signature | 4 + 1568 + 3373 |
| [OPK id, `OPK_B`] | [36] |

**Handshake id, v2.** For a hybrid Alice, `handshake_id` hashes the
label `cryptarch_v2_HandshakeId` and the v2 initial-message fields *without*
the initiator signature (its flag bit is included). For a classic Alice it
is the v1 value (§15), whatever Bob's identity. Because the id leaves
out the sealed signature, a later copy of the same prekey message in an
already-accepted session is matched by id and its signature bytes are not
checked again; this is harmless, as the ratchet message in it is still
authenticated by the session.

Sizes, measured by `tests/hybrid_identity.rs::sizes`:

| Encoding | v1 (both classic) | v2 (hybrid) | Growth |
|----------|----|----|--------|
| bundle with OPK | 1,807 | 10,378 | +8,571 |
| prekey message with OPK, empty plaintext | 1,707 | 3,660 | +1,953 |
| the same with initiator signature | — | 7,049 | +5,342 |
| ratchet message | unchanged | unchanged | 0 |

The roadmap's "about 5 KB" assumed one signature per bundle; a bundle
carries **two** signed prekeys (X25519 and ML-KEM) plus the larger
identity, so it grows by about 8.6 KB. Each extra ML-KEM one-time prekey
uploaded to the server grows from 1,636 to 4,945 bytes. Servers storing
100 one-time KEM prekeys per user need about 0.5 MB per user instead of
0.16 MB. Ideas to shrink this later (not done): sign a Merkle root of a
batch of one-time KEM prekeys once, and ship the per-key path.

### 26.6 Migrating a v1 identity

`IdentityKeyPair::upgrade(rng)` turns a classic identity into a hybrid one
that **keeps the same Ed25519 key** and adds a fresh ML-DSA-65 key. It
returns the new identity and an `IdentityUpgrade`:

```text
IdentityUpgrade = Enc(IK_new) || CompositeSign(IK_new,
                     ctx = "cryptarch_v2_IdentityUpgrade", M = Enc(IK_new))
wire: 02 | 05 | Enc(IK_new) (1985) | signature (3373)
```

Because the Ed25519 half of `IK_new` *is* the old key, the composite
signature contains an Ed25519 signature by the old identity over the new
key (the cross-signature), and an ML-DSA signature by the new half over the
same bytes (so nobody can attach somebody else's ML-DSA key).
`IdentityUpgrade::verify_from(old)` checks that `old` is classic, that its
Ed25519 key equals the new key's Ed25519 half, and the signature.

* Keeping the Ed25519 key keeps DH1 / DH2 unchanged, so v1 sessions that
  already exist continue as they are.
* **Grace period.** A contact who fetched Bob's old bundle before the
  upgrade built the handshake for his classic key. A classic contact's
  message is version 1, which the hybrid identity refuses as `Malformed`
  (the version does not match the identities). A hybrid contact's message
  is version 2 but its transcript has Bob's classic key, so it fails as
  `Decrypt`. In both cases Bob retries with `IdentityKeyPair::to_classic()`
  (same Ed25519 key) and his existing prekeys, for as long as such
  messages may still arrive. An app should retry on either error, not
  only on `Malformed`. The result is a v1 or v2 session respectively.
* The app uploads the new bundle and the upgrade with
  `PreKeySecrets::resign_rotated`, which makes a **new** signed prekey, a
  new last-resort KEM prekey and new ML-KEM one-time prekeys, signs them
  with the hybrid identity, and returns the ids of the old ones
  (`RetiredPreKeys`). The old private prekeys stay in the store for the grace
  period so that contacts who already fetched the classic bundle still get
  in (Bob's `to_classic` retry accepts those sessions); the app deletes them
  with `remove_retired` when it ends, and from then on a classic bundle a
  server kept is dead. Plain `PreKeySecrets::resign` signs the **same** keys
  again (right for an ordinary re-upload, wrong after an upgrade): a classic
  bundle uploaded earlier would still verify for the keys in use, and a
  server could keep serving it to contacts who have not seen the upgrade,
  who then authenticate Bob with Ed25519 alone. X25519 one-time prekeys are
  unsigned and carry over. `RetiredPreKeys` is in memory only: save its ids
  (`ids`, `from_ids`) until the grace period ends.
* A contact who had pinned the classic key and sees a valid upgrade
  updates its pin silently (`IdentityCheck::Upgraded`). The safety number
  changes (§26.7), but the app should show it as an upgrade of a verified
  contact, not as a "safety number changed" warning. A hybrid key with the
  right Ed25519 half but **no** valid upgrade is `Error::IdentityChanged`.
* Limit: the upgrade is only as strong as Ed25519 on the day it is
  verified. Once a quantum attacker can forge Ed25519, they can forge an
  upgrade to their own ML-DSA key for any contact still pinned as classic.
  This is why the upgrade has to happen well before that day.

### 26.7 Safety numbers

A classic key's 30 digits are computed as in §16 (unchanged). A hybrid
key's 30 digits use version bytes `0x0002` and `Enc(IK)` (1985 bytes) in
place of the 32-byte key, with the same 5,200 iterations:
`h_1 = SHA-512(0x0002 || "cryptarch_SafetyNumber" || Enc(IK))`,
`h_{i+1} = SHA-512(h_i || Enc(IK))`. The digits cover both halves, so
swapping either half changes them. Cost: about 10 MB of SHA-512 per
hybrid key, about 15–25 ms on a phone; apps should cache the result.

### 26.7a Connection-challenge purpose

`Purpose::ConnectionChallenge` (context `cryptarch_v2_ConnectionChallenge`,
hybrid identities only) lets a transport make a peer prove it holds the
identity it claims: the verifier sends a fresh random challenge, the prover
signs a body that binds it (the demo chat signs `challenge || Enc(IK_verifier)
|| Enc(IK_prover)`) with `IdentityKeyPair::sign_connection_challenge`, and the
verifier checks it with `IdentityKey::verify(Purpose::ConnectionChallenge, ..)`.
It is a separate purpose, and the only public signing entry for it signs
nothing else, so a verifier that chooses the challenge cannot obtain a
signature valid as a prekey, upgrade, initiator, group-credential, tree-head
or sealed-sender signature (tested: `connection_challenge_signature_is_domain_separated`).

A caveat on deniability: a `ConnectionChallenge` signature is a signature by
the prover's identity over a body naming both identities, so whoever receives
it holds transferable proof that the prover authenticated to that verifier.
That is the cost the initiator signature has (§26.4), without the sealing: do
not send it over a channel an observer can read unless that is acceptable
(the demo chat does, over plain TCP). A non-transferable proof of possession
(a MAC under a DH or KEM secret) would avoid it.

### 26.8 Downgrade protection

The library does not keep a contact list, so it gives the app one check to
run whenever it sees a contact's identity (from a bundle, a prekey message
or a session):

```text
check_identity(pinned, presented, upgrade?) ->
  pinned hybrid, presented classic        -> Err(Downgrade)
  pinned == presented, valid upgrade
     from pinned is known                 -> Err(Downgrade)
  pinned == presented                     -> Ok(Same)
  pinned classic, presented hybrid,
     valid upgrade from pinned            -> Ok(Upgraded)    (re-pin)
  otherwise                               -> Err(IdentityChanged)  (warn the user)
```

The second row closes a gap: an app that has seen a contact's valid
upgrade but not yet re-pinned must not accept the old classic key from a
server that keeps serving the old bundle. Apps should re-pin as soon as
they see an upgrade.

The two errors must be handled differently. `IdentityChanged` is a
warning: the app may show it to the user, like a changed safety number,
and re-pin if the user accepts. `Downgrade` is a hard refusal: an app
must never offer to accept it or re-pin from it. The downgrade proof of
§26.9 holds for apps that let users accept `IdentityChanged` only because
of this rule.

`Session::initiate_with_options` / `accept_with_options` run this check
when `SessionOptions::pinned_peer` is set (with `peer_upgrade` if one is
known), before any key agreement, and refuse `Downgrade` and
`IdentityChanged`. Once a contact is pinned
as hybrid, a classic-only bundle or prekey message from them fails with
`Error::Downgrade`. The wire format adds a second layer: v2 signatures
never verify as v1 ones (§26.1), so an attacker who cannot forge Ed25519
cannot strip a v2 bundle into a v1 one either.

### 26.9 Formal verification

`formal/models/pqxdh_v2.pvm` (ProVerif, run by `formal/models/run_v2.sh`)
is kept separate from the v1 model, so the v1 proofs are untouched. It
models the initiator signature in the clear; sealing it (§26.4) only hides
it from the attacker, so the authentication results carry over. It models
the composite signature as two independent schemes, each over
`(ctx, Enc(IK), body)`, and the flags byte as (signature bit, Triple
Ratchet bit) inside TH. It has no one-time prekeys, because the OPK and
replay results carry over from v1 unchanged.

| Query | none | ML-DSA broken | ML-KEM broken | Ed25519/X25519 broken | same, `require_initiator_signature` |
|-------|------|---------------|---------------|-----------------------|------|
| secrecy of both first messages and both replies | true | true | true | true, except Bob's reply to an unsigned initiator | true |
| Bob authenticates Alice, signed (Q5) | true | true | true | **true** | true |
| Bob authenticates Alice, unsigned (Q6) | true | true | true | false (expected, §26.4) | n/a |
| Alice authenticates Bob, agreeing on flags, kind and TH (Q7) | true | true | true | **true**¹ | true |

¹ Only because ML-KEM still holds. Bob signs no per-handshake value, so
Alice authenticates him through key confirmation: with X25519 and ML-KEM
both broken Q7 is false even though ML-DSA holds. Bob's view of a signing
Alice (Q5) is the property that survives either signature scheme breaking.

`pqxdh_v2.pvm` assumes each side has pinned the other's exact hybrid key.
`formal/models/identity_pin.pvm` lifts that assumption: it models classic
and hybrid identities side by side (v1, and v2 with a classic Alice or a
grace-period classic Bob) and `check_identity`, and proves that once a
contact's hybrid key or valid upgrade is known, neither side ever runs a
handshake with that contact's Ed25519 key as a classic identity, even
with Ed25519 and X25519 broken. Its negative controls (no pin, a classic
pin without the upgrade, and row 2 of §26.8 mutated to `Same`) find the
downgrade, so the proof rests on the pin and on row 2. Row 1 matters for an
app that lets the user accept `IdentityChanged`, as this section allows:
without row 1 a classic key from a hybrid-pinned contact is only an
`IdentityChanged` warning, and a user who accepts it is downgraded (the
model finds the attack with Ed25519 broken). Row 1 makes it a `Downgrade`
the user cannot accept (§26.8), and with it the proof holds for such apps
too. Row 2 is checked on both sides: with both parties upgraded and still
pinning each other's classic key, mutating row 2 breaks both D_A and D_B.
Sanity queries check that the classic, v1 and hybrid paths of the model
really run.

Negative controls (Ed25519 together with ML-DSA or ML-KEM broken) find the
expected attacks. `formal/models/identity_upgrade.pvm` proves the upgrade
of §26.6: re-pinning implies Bob made the upgrade while Ed25519 holds, and
nobody can graft another user's ML-DSA key even when it does not. An
independent Tamarin model (`formal/tamarin/pqxdh_v2.spthy`) confirms the
same properties with per-key compromise, and Kani harnesses
(`src/verification.rs`) prove the byte reader, the canonical X25519 check
and the ratchet-message encoding. All three run in CI; see
`formal/README.md` for the full results.

### 26.10 Open questions for review

1. Initiator signature on or off by default (§26.4): deniability against
   post-quantum authentication of the initiator.
2. Whether the bundle size growth is acceptable, or whether to batch-sign
   one-time KEM prekeys (§26.5).
3. XEdDSA (D1) is no longer an option for hybrid identities without a
   second Ed25519 key, because the RFC needs a standard Ed25519 key.
4. Whether `generate_classic` should be removed before 1.0.
5. **Backend (decided).** RustCrypto `ml-dsa` is the default and
   `libcrux-ml-dsa` an opt-in feature (§26.1). Licence and supply-chain
   exceptions apply only to builds with that feature.
6. `no_std`: CI builds the crate (with the default RustCrypto backend) for
   `thumbv7em-none-eabihf`; the libcrux backend is only built for wasm32.
7. CI should run `cargo test --all-features` and
   `cargo deny --config deny-libcrux.toml check` as well as the defaults,
   so the libcrux backend and the cross-check stay exercised.
8. Both backends build the expanded signing key through temporaries that
   are not all wiped (libcrux: two stack buffers; RustCrypto: stack copies
   during `KeyGen_internal`). The heap copy we keep is wiped
   (`leak-checks`); stack residue is out of scope as for the other crates
   (§24).
9. **Timing.** `ct-checks` does not yet cover ML-DSA signing or the
   composite verify; RustCrypto `ml-dsa` signing has data-dependent
   rejection-sampling loops by design (FIPS 204), which leak nothing about
   the key, but a dudect run over `sign_for` would confirm it.
10. The fuzzers run with `-max_len=16384` so a whole v2 bundle (10,378
    bytes) and a signed v2 prekey message fit.

## 27. Key transparency (v2, roadmap Phase 4)

**Status: experimental, unaudited, in the separate `cryptarch-kt` crate
(`kt/`). The wire format (version 3) is a prototype**: it may still
change before anyone builds a log server against it (see §27.10). Nothing in
`cryptarch` itself depends on the crate. The only change to the core
crate is a new signing purpose, `Purpose::TransparencyTreeHead` (context
`"cryptarch_v2_TransparencyTreeHead"`, hybrid keys only),
`IdentityKeyPair::sign_tree_head`, which the crate's dedicated
`LogSigningKey` (§27.12) wraps, and `Purpose` becoming
`#[non_exhaustive]`.

Goal (roadmap): a client can detect a server that hands out a key for a
user that the user did not publish. "Done when: a test with a lying
server is detected by the client" is `kt/tests/lying_server.rs`.

### 27.1 Design, and how it relates to KEYTRANS

We follow the IETF KEYTRANS protocol (draft-ietf-keytrans-protocol-06,
November 2026, and the working group's editor's copy of December 2026
for the algorithms): a **log tree** whose leaves are `(timestamp,
prefix-tree root)`, a **prefix tree** that maps each label-version
pair's search key to a **commitment** to its value, **signed tree
heads**, and KEYTRANS's search and monitoring algorithms over the
implicit binary search tree (§27.7). It is a deliberately smaller
subset. Differences, each one a candidate for review:

| KEYTRANS (-06) | cryptarch-kt (prototype) | Why, and the cost |
|---|---|---|
| Search key = VRF(label, version) | `SHA-256(label, version)`: one prefix-tree leaf per label-version pair, as in KEYTRANS, without the VRF | There is no audited VRF crate to use. Cost: **no label privacy**; anyone who can query the log can test whether a label (and how many versions) exists. (ECVRF's binding does not rest on DDH, so a quantum attacker would mainly cost privacy; "classical" was not the real reason.) |
| Binary ladders, greatest-version search; owners check the distinguished entries of the reasonable monitoring window (RMW) and each version update | The same algorithms (§27.7.2, §27.7.3), with `LogConfig::rmw_ms` (default one day). No fixed-version search, no maximum lifetime or expiry: entries are never pruned | Owner cost follows the distinguished entries, about one per `rmw_ms` of log history plus a logarithmic path for each new one, instead of every entry (issue #22). |
| Searchers keep monitoring the version they looked up (contact monitoring) | Done (`ContactMonitor`), and needed: a search whose version is right of every distinguished entry returns an entry to monitor until a distinguished entry covers it | Same as KEYTRANS. A searcher that skips it loses the guarantee for versions newer than the last distinguished entry. |
| `CombinedTreeProof`: one log-tree proof for all inspected entries, ladders left out when the client can infer them | `CombinedProof`: each inspected entry with its own inclusion proof, ladders labelled with their entry and purpose, nothing left out | Simpler to check, and an unused item is refused. Costs bytes (§27.9). |
| Log key changes live in the configuration | The entry that starts a new log key records the transition's hash (§27.12) | Auditors witness every rotation (issue #38). |
| Re-check the rightmost entry's timestamp whenever a tree head is verified (§11.4) | Done for searches and contact monitoring, for monitors once caught up, and for monitors kept behind for more than `max_age_ms` (`Stale`) | Same intent. |
| Signed `AuditorTreeHead`, bounded by `max_auditor_lag` (§11.3) | Done (§27.13): an `AuditorTreeHead` carries the log's signed head and how far the auditor has checked; clients refuse it past `max_auditor_lag_ms` | The auditor is still a witness of the log tree only: it does not see prefix trees. |
| Compressed prefix tree | Full-depth (256) sparse Merkle tree, empty siblings marked in a bitmap | One fixed path per key; no special cases in the verifier. Same proof size in practice. |
| Log tree hashing of its own | RFC 9162 §2.1 hashing and proofs (same left-balanced shape) | Well-known, widely implemented algorithms. |
| Ed25519 or ECDSA tree-head signatures | Hybrid Ed25519 + ML-DSA-65 (RFC 10073, as §26.1), by a dedicated log key; heads name their key, and the log rotates keys with transitions signed by both keys (§27.12) | Roadmap: the log's own signatures are hybrid. KEYTRANS changes keys through its configuration; ours is an in-band, client-checked handover. |
| Deployment modes, max_ahead/max_behind in the signed configuration | One mode; time limits are client settings | Smaller first version. |

Ciphersuite number signed into heads: `0xF001` (private use).

**Labels.** The searching client must derive the label itself from what
its user sees and checks (a username, a phone number in a canonical
form). It must never take a label from the server: a server could answer
"Alice's label" with an account it controls, holding a properly logged
key, and Alice's monitor would never see it, because her label was
never touched. Hashing labels with a server-side secret for privacy has
exactly this problem; label privacy needs a VRF or a verifiable OPRF
(RFC 9497), where the client can check the server's computation.

### 27.2 Hashing

All hashes are SHA-256.

```text
log leaf     = H(0x00 || u64 timestamp_ms || prefix_root || u8 0)   (RFC 9162 shape)
             | H(0x00 || u64 timestamp_ms || prefix_root || u8 1 || transition_hash)
log node     = H(0x01 || left || right)                             (RFC 9162)
search key   = H("cryptarch_kt_v3_SearchKey" || u8 len(label) || label || u32 version)
transition_hash = H("cryptarch_kt_v3_TransitionLeaf" || Enc(KeyTransition))   (§27.12)
commitment   = H("cryptarch_kt_v1_Commitment" || opening[32] || u8 len(label) || label
                 || u32 version || u32 len(Enc(IK)) || Enc(IK))
prefix leaf  = H(0x10 || search_key || commitment)
prefix node  = H(0x11 || left || right)
empty[0]     = H(0x12);  empty[h+1] = prefix node(empty[h], empty[h])
```

Labels are 1 to 255 bytes (`InvalidLabel` otherwise). `Enc(IK)` is the
identity's typed encoding (§26.2). The opening is 32 random bytes picked
by the log for each new value; it keeps a commitment from revealing the
key to anyone who has not been given the opening.

### 27.3 Log tree

Append-only Merkle tree over log leaves, RFC 9162 §2.1: inclusion proofs
(§2.1.3) and consistency proofs (§2.1.4), verified with the RFC's
algorithms. A tree head is never empty (size ≥ 1).

### 27.4 Prefix tree

Sparse Merkle tree of depth 256 over search keys; bit 0 (the most
significant bit of byte 0) picks the root's child, 0 = left. A proof for
a key is a 32-byte bitmap (bit `d` set = the sibling at depth `d + 1` is
not empty) and the non-empty siblings from the top down. The verifier
rebuilds the root from the leaf (or `empty[0]` for absence) and requires
every sibling to be used. Because each key has exactly one path, a root
fixes at most one value per label-version pair. A label's versions are
numbered from 0 with no gaps; an entry holds every version created up to
it, and a version's value never changes once logged.

### 27.5 Tree heads

```text
key_id      = H("cryptarch_kt_v2_LogKeyId" || Enc(log key))
TreeHeadTBS = "cryptarch_kt_v3_TreeHead" || u16 ciphersuite || key_id
              || u64 tree_size || root
signature   = hybrid signature by that log key, purpose TransparencyTreeHead,
              which by §26.1 covers Enc(log key) || TreeHeadTBS
```

Clients ship with the log's first public key, which must be hybrid; a
classic log key is refused (`ClassicLogKey`). A head must be signed by
the key that the client's key history (§27.12) assigns to its tree size. **Operating rule:** a log must seal
an entry at least once per client `max_age_ms` (default 24 hours), even
with no changes, or every search fails with `Stale`.

### 27.6 Messages

Big-endian; `hashes` = u16 count then 32-byte hashes (at most 300);
`bytes16` = u16 length then bytes; `opt(X)` = `0x00`, or `0x01 || X`;
`pairs` = u32 n (at most 65,536) then n × (u64 entry || u32 version).
Every top-level message starts with the wire version byte, `0x03`
(version 1 heads had no key id; version 2 had one prefix-tree leaf per
label and entries without transitions). Stored state has its own version
bytes: `Monitor` `0x03`, `ContactMonitor` `0x01`, `Auditor` `0x01`.

```text
TreeHead        = u64 tree_size || root[32] || key_id[32] || bytes16 signature
HeadUpdate      = TreeHead || hashes consistency
LogEntry        = u64 timestamp_ms || prefix_root[32] || opt(transition_hash[32])
PrefixProof     = bitmap[32] || hashes siblings      (popcount(bitmap) = count)
LadderStep      = u32 version || opt(commitment[32]) || PrefixProof
ProvenEntry     = u64 index || LogEntry || hashes inclusion
Ladder          = u64 index || u8 kind || u8 n || n × LadderStep     (n ≤ 66)
                  kind: 0 search, 1 monitoring, 2 explicit versions, 3 owner's walk
CombinedProof   = u32 n || n × ProvenEntry || u32 m || m × Ladder    (n, m ≤ 4096)
LabelValue      = u32 version || bytes16 Enc(IK) || opening[32]
SearchResponse  = 0x03 || HeadUpdate || CombinedProof || opt(LabelValue)
MonitorRequest  = 0x03 || bytes16 label || u32 n || n × u64 position
                  || opt(u64 start) || u8 init || pairs contact
MonitorResponse = 0x03 || HeadUpdate || u32 n || n × (u64 entry || LabelValue) || CombinedProof
ContactRequest  = 0x03 || bytes16 label || pairs entries
ContactResponse = 0x03 || HeadUpdate || CombinedProof
AuditResponse   = 0x03 || TreeHead || u64 start || u32 n || n × LogEntry   (1 ≤ n ≤ 65536)
                  || u16 k || k × bytes16 KeyTransition                     (k ≤ 64)
TreeHead alone (gossip) = 0x03 || TreeHead
GossipHead      = 0x03 || TreeHead || u8 n || n × bytes16 KeyTransition   (n ≤ 63)
KeyTransition   = 0x03 || from_key_id[32] || u64 start_size || bytes16 Enc(new key)
                  || bytes16 old_signature || bytes16 new_signature
```

Every request carries the client's known tree size so the log can send a
consistency proof from it. A proof item is identified by its entry index
(and, for a ladder, its kind), so its order does not matter, but each
entry or ladder appears once and every item must be used by the
client's own run of the algorithm, or the answer is refused
(`BadRange`). An audit answer carries the head the log signed when its
last entry was added, so logs keep their historical heads. Trailing
bytes and unknown versions are errors.

### 27.7 Verification

**27.7.1 Following heads.** A verifier stores the newest head it has
checked. A new head must be signed by the log key for its size (§27.12;
an unknown key id is `UnknownLogKey`, a known key outside its range
`RetiredKeyStillSigning` or `RetiredLogKey`); smaller is `Rollback`
(often a lagging replica); the same size with a different root is
`Fork` (the two heads are evidence); larger needs a valid consistency
proof (`Inconsistent` otherwise). The first head is taken on trust;
gossip and auditors cover it. On any error the stored head does not
change.

**27.7.2 The implicit tree, and search** (a contact's key). Log
entries form KEYTRANS's implicit binary search tree: for `n` entries the
root is entry `2^⌊log2 n⌋ − 1`, children are found from an entry's level
(its number of trailing one bits), and the *frontier* is the path of
right children from the root to entry `n − 1`. Every answer first
updates the client's view: it holds the frontier's entries, and for a
client that last saw `m < n` entries, entry `m − 1` and its ancestors at
index `m` or above, each with an inclusion proof under the new head.
Timestamps must not decrease along what the answer shows
(`BadTimestamp`); the newest entry must be within `max_age_ms` (default
24 h, `Stale`) and not more than `max_ahead_ms` (default 10 min) in the
future.

A **binary ladder** for version `t` in one entry is a list of
lookups of label-version pairs, each with a prefix proof under that
entry's prefix root: versions 0, 1, 3, 7, … (2^k − 1) until one is absent
or exceeds `t`, then a binary search between the last present and first
absent version, stopping early once a version above `t` is present or one
at or below `t` is absent. The client derives the versions itself and
refuses any other list (`BadPrefixProof`). Its result says whether the
entry's greatest version is less than, equal to, or greater than `t`.

The **greatest-version search** for a label whose answer claims version
`t` (or none) walks the frontier from the root with search ladders for
`t`: no entry may hold more than `t`, the last must hold exactly `t`,
and an entry that holds `t` may not be followed by one with fewer
versions (`InconsistentLabel`). The value in the answer must open the
commitment of version `t` in the last entry. Result: `(version,
identity)` or none. When the leftmost frontier entry holding `t` is to
the right of every distinguished entry on the frontier (27.7.3), the
result also names that entry for contact monitoring
(`SearchResult::monitor`): the searcher adds it to a `ContactMonitor`
and, from time to time, sends `ContactMonitor::request` and verifies the
answer. Each answer moves the monitored entry up its path to the
nearest ancestor holding the version (a monitoring ladder: versions
`t`, then the 2^k − 1 below it), and drops it once a distinguished entry
holds it. An ancestor that lacks the version is `InconsistentLabel`, and
the searcher should keep both answers as evidence. An answer whose newest
entry is older than `max_age_ms` is `Stale`, as for a search.

**27.7.3 Monitoring** (one's own label). An entry is **distinguished**
when every entry on the path from the root to it, inclusive, has
bounding timestamps at least `rmw_ms` apart: the left bound is the
nearest left ancestor's timestamp (0 for none), the right bound the
nearest right ancestor's (the newest entry's for none). With hourly
entries and the default window of one day, about one entry per day is
distinguished, plus the newest few.

The owner keeps a `Monitor`: the label, the entry where each of their
versions was created (with its commitment once seen), the accepted
`(version, key)`, up to 8 keys announced with `Monitor::expect` before
publishing, the rightmost distinguished entry checked so far, the
entries still in contact monitoring, and any unacknowledged incident.
It sends `Monitor::request` and checks the answer in this order:

1. **Start.** A monitor made with `start_at(label, entry, current)`
   first checks that `entry` is distinguished and holds exactly the
   accepted version.
2. **Between distinguished entries.** The entries of its own versions
   that are not yet covered by a distinguished entry are contact
   monitored, as for a searcher; an ancestor that lacks a version is an
   incident.
3. **Updates.** The log reports each new version with the entry that
   created it. The client checks they are numbered on from its own,
   placed after its last version and inside the tree, that the entry
   holds exactly the newest of them (greatest-version search on the old
   tree's frontier and the update's path, as KEYTRANS's "Updating a
   Label"), and that each reported value opens the commitment found
   there (`BadPrefixProof`). Then each key must be one the owner
   announced, which becomes accepted, it and every key announced before
   it are used up (so a registration retry with a new key is not an
   alarm, and a superseded key cannot come back); or the foreign key the
   app acknowledged last time (see below). Anything else is an incident.
4. **The walk.** Every distinguished entry to the right of the last one
   checked, in order: a search ladder for the version the owner expects
   there must match exactly, and every commitment seen for a known
   version must equal the one the owner saw first. The log may stop the
   walk early (to bound its answer); the client then reports
   `caught_up = false` and the next request resumes from the last entry
   checked. An answer that checks no distinguished entry although one is
   left is refused (`BadRange`), so a log cannot stall the walk with
   answers that look fine.

An incident (`UnexpectedValue`) means the label showed a version or key
the owner never published, or lost or changed one of theirs: someone
may have been shown it. The incident (entry, timestamp, and the version
and key when known) is stored, the verifier keeps the answer's head, and
every call returns `UnexpectedValue` until the app calls `acknowledge`.
A malformed answer, one that does not match the request (`BadRange`),
or a version update the tree contradicts is refused without touching the
monitor, and is not an incident.

After `acknowledge`, a foreign key the log *reported* as a version
update is tolerated: monitoring continues with the owner's own key still
the baseline and each answer reports `disputed`, so the app keeps
warning, until the owner re-announces and republishes their key and the
log shows it. A log that ignores the republish therefore never gets an
"all clear". A version the log hid, or a changed or lost version, cannot
be tolerated: the next check finds it again. An announced key that will
not be published after all (a cancelled registration) is taken back
with `withdraw`; if it appears anyway, that is an incident. Once caught
up, if the newest entry is older than `max_age_ms` the call returns
`Stale`: a log that freezes the monitor on an old head cannot keep it
quiet. Answers that leave the owner not caught up for more than `max_age_ms`
(by the client's clock, since the first such answer) also return `Stale`,
progress kept, so a log that walks one entry per answer cannot keep the
owner behind forever without an error; an owner catching up asks again
at once and never sees it. That assumes the app keeps asking until
caught up: one that stops after a partial answer (say its background task
is killed) and asks again more than `max_age_ms` later, still behind,
gets `Stale` from an honest log, and should simply carry on asking. A
log may bound an answer, but it must check at least one distinguished
entry while one is left, or the answer is `BadRange` however often it is
sent. Apps must also warn when
`Monitor::checked_through_ms` falls more than `max_age_ms` behind,
because a log can stop answering.

A new device or a reinstall uses `Monitor::start_at(label, entry,
current)` at a distinguished entry, after showing the owner their key
history once, instead of replaying from entry 0 and flagging the owner's
own earlier keys. Unlike KEYTRANS, it does not check the distinguished
entries to the left of `entry`; the owner's confirmation stands in.

**27.7.4 Gossip and auditors.** `compare_heads` returns `Fork` only for
two validly signed heads of the same size with different roots
(transferable evidence). Heads of different sizes need an RFC 9162
consistency proof, from the log or from an auditor, which holds every
leaf; a missing or invalid proof is `Unproven`, not evidence.
`Verifier::check_gossip` returns whether anything was compared (the
older `check_peer_head`, which takes no transitions, is deprecated: see
§27.12). An
`Auditor` (strictly, a witness) downloads every log entry in batches
against historical heads, recomputes the log root, and checks heads that
clients send it (`vouch` / `vouch_gossip`: true, not yet known, or
`Fork`). It does not
see prefix-tree contents. It caches every complete subtree root, so a
batch costs its own leaves plus O(log n) hashes and `vouch` costs
O(log n); it signs its answers and saves its state (§27.13).

**Why this catches a lying server.** To make Bob accept a fake key for
Alice, the server must give Bob a signed head whose frontier entries
hold the fake key as a version of the label Bob derived himself. Either
that head is in the log everyone sees, or it is not, and Bob's head is
inconsistent with the heads Alice and the auditors hold, which gossip
reveals. In the log everyone sees, versions never change or disappear,
so the fake version stays in every later entry. If the log reports it to
Alice as an update, her monitor flags the key. If it hides it, the next
distinguished entry Alice checks holds a version she does not know. If
the log removes the version before that entry (breaking its own rule),
Bob's contact monitoring finds an ancestor that lacks the version he
saw, which is `InconsistentLabel`. Neither monitor can be frozen past
`max_age_ms` without an alarm. The guarantee needs Alice to monitor at
least once per `rmw_ms`, searchers to contact monitor, and clients to
gossip heads with auditors or each other; without them, a fork aimed at
one victim is not detected.

*Timing of detection and the backdating check.* Timestamps are chosen by the log. Checked only for
monotonicity and against `max_age_ms`, they let a log stamp its newest entries up to `max_age_ms`
in the past, which delayed the owner's detection of a hidden version by up to about
`rmw_ms + max_age_ms` (measured with `attack-harness/kt-attack`: 16 h with honest timestamps, 39 h
with entries trailing real time by 23 h, at the defaults and hourly entries).

The client now keeps the local time at which it last accepted an answer
(`Verifier::observed_ms`, set by `search`, `Monitor::verify` and `ContactMonitor::verify`, also
when the tree did not grow). When a later answer shows a larger tree, its newest entry must be
stamped no earlier than that time less `LogConfig::max_head_lag_ms` (default one hour), or the
answer is refused with `BadTimestamp` and nothing changes. The argument: at local time `t` the
log had exactly the entries in the head the client accepted (a replica may lag, and clocks may
differ, by at most the slack); every entry added afterwards was therefore created, and honestly
stamped, no earlier than `t` less the slack. The rule needs no trusted time source and no change to
the wire format or the known-answer vectors. It is relative to the client's own clock, so a client
that has accepted no answer yet (a new `Verifier`, or one restored with `resume`) is not
protected until its first accepted answer; restore it with `Verifier::resume_observed` together
with `Verifier::observed_ms` to keep the protection across a restart. `update_head` (gossip)
carries no clock and clears the observation until the next answer.

Effect, same experiment with the owner monitoring hourly: a log trailing real time by 23 h is now
refused (`BadTimestamp`, +2 h); the strongest backdating that still passes trails by exactly the
slack, which delays detection from 39 h to 17 h against 16 h for an honest log. What remains is
inherent: a log that stamps each entry up to `max_head_lag_ms` behind the clients' last look, and
stalls until `max_age_ms` forces a new entry, can still delay detection to about
`max(rmw_ms, max_age_ms)` plus that slack. A tighter bound needs a time source the log does not
control (for example an auditor's `checked_through_ms` as a floor, §27.13). Operators who want a
shorter window lower `max_age_ms` and `rmw_ms` together (the log must then add an entry at least
that often, and owners must monitor that often) and keep `max_head_lag_ms` at the real replica
lag, with a margin: a client served a head older than the slack and then the primary's newer
entries is refused until it asks again, which is a false alarm of kind `Clock`.

*Message size caps (§27.6).* Every decoder of an untrusted network message refuses input over a
cap, before parsing or allocating (`Error::Decode`): `MAX_HEAD_LEN` (1 MiB) for tree heads, key
transitions and gossiped heads; `MAX_REQUEST_LEN` (2 MiB) for monitor and contact requests, the
most the list limits allow (about 1.3 MB); `MAX_AUDIT_LEN` (8 MiB) for audit answers, the most
`MAX_ENTRIES` entries and `MAX_LOG_KEYS` transitions allow (5.1 MiB); and
`MAX_MESSAGE_LEN` (64 MiB) for search, monitor and contact answers. Typical answers are about 10
to 15 KB (§27.9). The worst honest case is a monitor answer carrying many entries: with every entry
distinguished (`rmw_ms = 0`) and a label of 300 versions, one answer with all 1,730 entries of a
test log was 12.6 MiB (about 7.5 KB per entry, the 300 version updates included), so an answer
with `MAX_PROOF_ITEMS` (4,096) entries is about 30 MB and the cap leaves about a twofold margin
there. (A first cap of 16 MiB was refused by exactly this measurement: it would have rejected an
honest answer.) The count limits alone (`MAX_PROOF_ITEMS`, `MAX_LIST`) would allow answers of
gigabytes (a monitor answer with `MAX_LIST` updates is 133 MB, computed), so `MAX_MESSAGE_LEN` is
the binding limit for those three types and a log must split a larger answer (a monitor already
accepts partial answers). A 541 MB answer used to be accepted in 137 ms and about 500 MB; it is
now refused before any parsing (about 40 ns). Saved-state decoders
(`Monitor`, `ContactMonitor`, `Auditor`) are not network messages and are not capped.
Applications should still bound how much they read from the network.

**Size limits.** Head, transition and gossip 1 MiB; requests 2 MiB; audit answer 8 MiB; search,
monitor and contact answers 64 MiB. A message over its limit is `Decode`.

The backdating check compares the newest entry's timestamp with the **lesser** of the client's stored
observation (`Verifier::observed_ms`) and the client's clock for the answer being checked. A stored
observation recorded under a clock that ran fast (a bad RTC, a changed date) would otherwise lie in the
future of the corrected clock, and every honest answer stamped with the true time would be refused with
`BadTimestamp` until real time caught up (measured: 18 hourly answers refused after one answer accepted
20 hours fast). Capping at the current clock never makes the check stricter than the current clock allows;
an observation in the future of the clock that checks it cannot be a lower bound on anything the log did.
The security argument is unchanged: with a correct clock the cap is a no-op, and a log that stamps new
entries before the client's last look (less the slack) is still refused.

A ladder's prefix proofs are checked the first time a client algorithm uses that ladder, before anything
in the ladder is believed. A ladder no algorithm uses fails the answer (`Error::BadRange`, in `finish`)
without being hashed, and a ladder with more steps than any algorithm asks for (66) is refused at once with
`Error::BadPrefixProof`. The work done before the first failure is therefore bounded by what the client
asked for, not by the size of the answer. Previously every step of every ladder was verified up front: a
10.5 MiB answer (under the 64 MiB cap) with 4,096 ladders of 66 steps, each step an absence proof with no
siblings (39 bytes for 256 hashes), cost about 69 million hashes (4.0 s in a release build) before the
refusal. Honest answers verify the same ladders as before and cost the same.

**Error kinds.** `Error::kind()` sorts errors into `Evidence` (`Fork`,
`UnexpectedValue`, `ConflictingTransition`, `RetiredKeyStillSigning`),
`Misbehaviour` (malformed
or unverifiable answers, `RetiredLogKey`, `BadTransition`,
`InconsistentLabel`, `UnloggedTransition`), `Transient`
(`Rollback`, `Unproven`, `UnknownLogKey`), `Clock` (`Stale`,
`BadTimestamp`) and `Caller` (`InvalidLabel`, `ClassicLogKey`,
`StoredHistoryGap`). Only the
first two warn the user at once.

### 27.8 Safety numbers

`LogCheck` compares the key a contact presented with the log's answer:
`Matches`, `Different` (warn as for a changed safety number), `NotListed`,
`Failed` (an error that warns), `Unavailable` (transient, clock or caller
errors: retry, warn only if it persists), `NotChecked`.
`ContactVerification` keeps "verified in person" (safety numbers
compared, §16) and "verified by log" separate, as the roadmap asks; the
app shows both.

### 27.9 Sizes

`cargo run --release --example kt_sizes --features reference-log`,
10,000 users with hybrid keys, 100 hourly entries, one-day window: tree
head 3,448 bytes (mostly the 3,373-byte signature), search answer about
9.1 KB (head, the 1,985-byte key, and about a dozen entries with their
inclusion proofs and one-step ladders), the owner's first monitoring
answer about 14.9 KB and one a day later about 10.1 KB. Each further day
adds a few distinguished entries, so an owner who checks daily moves
about 10 KB a day (under 4 MB a year), instead of 3 KB per entry (26 MB
a year with hourly entries) in wire version 2. `tests/monitoring.rs`
checks that 720 hourly entries need fewer than 100 walk ladders and that
a daily answer stays under 64 KB. Proof compression as in KEYTRANS
(one log-tree proof per answer, omitting what the client holds) would
cut most of the rest.

### 27.10 Open questions for review

1. **Done (§27.7, issue #22):** owners monitor KEYTRANS distinguished
   entries and version updates with binary ladders over label-version
   search keys, and searchers contact monitor. Open: KEYTRANS's combined
   proof compression, and a maximum lifetime so old entries can be
   pruned.
2. A VRF or verifiable OPRF for label privacy, once an audited one is
   available.
3. **Done:** monitoring answers carry each new key once, in its version
   update; ladders carry only commitments.
4. **Done (§27.13):** signed auditor answers with a maximum lag, auditor
   persistence, and O(log n) `vouch` from cached subtree roots.
5. **Done (§27.12):** a `LogSigningKey` type, so a log key cannot also
   be used as a user identity, and a key id in heads for log-key
   rotation. **Done (issue #38):** transitions are logged, as a field of
   the entry that starts the new key (§27.12), so auditors witness them.
6. How owners authenticate updates to the log is the server's job and
   out of scope; the reference log accepts any `publish`.
7. ProVerif: the transparency argument is not yet modelled (Phase 2).

### 27.11 Test vectors

`kt/src/types.rs` (`vectors::known_answers`) freezes a search key
(label `alice`, version 2), a commitment, `empty[256]`, a 3-leaf log root
(leaf 2 records transition hash `05…05`), a 2-leaf prefix root and a
`TreeHeadTBS` (with key id `04…04`) and an `AuditorTreeHeadTBS` (auditor
id `05…05` over that head, `checked_through_ms` = 7).
`kt/vectors/check_vectors.py` recomputes them from this
section with Python's `hashlib`, and CI runs it.

### 27.12 Log keys and rotation

**A dedicated key type.** The log signs with a `LogSigningKey`, not an
`IdentityKeyPair`: it can only sign tree heads and key transitions (it
has no X25519 use, so it cannot run a handshake), and its stored secret
is `"PQKTLOG1" || seed_ml || seed_ed` (72 bytes), which
`IdentityKeyPair::from_secret_bytes` refuses, and the reverse. Clients
hold the public half as a `LogPublicKey`, which is always hybrid.

**Key history.** A client keeps a `LogKeys`: a list of `(start_size,
key)` with strictly increasing starts, beginning with `(1, shipped key)`,
at most 64 keys. The key for a head of size `n` is the one with the
largest `start_size ≤ n`. A head naming any other key fails: unknown key
ids with `UnknownLogKey` (transient: fetch the transitions and retry),
known keys outside their range (a retired key still signing, or a new
key used before its start) with `RetiredKeyStillSigning` when the head's
signature verifies and a transition signed by that same key set the
range. That is kind `Evidence`: the head and the transition
(`LogKeys::evidence_for`) together prove the key signed outside a range
it signed for itself, and anyone holding the retiring key can check the
pair without a key history (`KeyTransition::proves_out_of_range`). Otherwise (the range came from a pin, or the
signature is bad) it is `RetiredLogKey`, kind `Misbehaviour`. So historical heads keep verifying under
the key that signed them, and gossip and auditing work across
rotations.

**Planned rotation.** The log signs a transition with both keys:

```text
TransitionTBS = "cryptarch_kt_v3_KeyTransition" || u16 ciphersuite
                || from_key_id[32] || u64 start_size || bytes16 Enc(new key)
old_signature = signature by the retiring key, purpose TransparencyTreeHead
new_signature = signature by the new key over the same body
```

The label keeps it apart from `TreeHeadTBS` under the shared purpose.
The new key's signature shows its holder agreed to the handover. A log
picks `start_size` = its current size + 1, stops signing with the old key
at once, and serves its transitions to any client that names a key
(`ReferenceLog::transitions(from)`). A client applies a transition when
`from` is its newest key, both signatures verify, `start_size` is above
that key's start and the new key is not already in its history.
Applying the same statement again does nothing. A verifier or auditor
also refuses a transition if the head it holds was signed by the
retiring key at a size at or after `start_size`
(`RetiredKeyStillSigning`): the two together show the old key signed
past its retirement. Apps persist
the transitions applied (`LogKeys::transitions`) and the keys pins
replaced (`LogKeys::replaced`) in the same record as the verifier's
head, and rebuild the history on start-up with
`LogKeys::restore(shipped key, pins, retired, transitions)`. `retired`
is the stored replaced keys plus, from code, any key an earlier release
pinned that a lower pin now replaces (left in `pins`, such a key stays in
force after the lower pin). The signatures check
themselves, but storage must still stop transitions being dropped: a
client sent back to the shipped key can be handed a different successor
by anyone who holds that retired key. Each app release should ship the
log's current key history, not only its first key, so new installs do
not start from a retired key.

**Gossip carries transitions.** A head signed by a key the receiver does
not know gives `UnknownLogKey`, and the log is not the place to ask: a
log that signs two different transitions from one key (to `Ka` for some
clients, `Kb` for others) and then shows each group a different tree
would otherwise never be caught, because neither group can check the
other's heads. So a gossiped head travels with the sender's transitions,
and the receiver checks it against its own history plus those
(`GossipHead`, built by `Verifier::gossip` and checked with
`Verifier::check_gossip` or `Auditor::vouch_gossip`). Two transitions
from one key meet there as `ConflictingTransition`. A log that rotates
for only some clients and keeps signing the others' heads with the old
key is caught the same way, as `RetiredKeyStillSigning`: the receiver
checks its own head, and an auditor its own, against the merged history
too. Peers on app
releases with different pins may still get `UnknownLogKey`; the pinned
key ships with the app, not in the bundle.

**Logged transitions** (issue #38). The entry at index `start_size − 1`,
the first whose head the new key signs, records `transition_hash`
(§27.2) in its `LogEntry`; `ReferenceLog::rotate_key` sets it at the
next seal. An audit answer carries every transition that starts inside
its batch. The auditor checks that each entry recording a hash has a
supplied transition with that hash and that `start_size`, applies it
(checking both signatures as usual), refuses a supplied transition no
entry records, and requires every transition it already knew (from
`add_transition`) that starts inside the batch to be recorded there;
otherwise `UnloggedTransition`, kind `Misbehaviour`, and the auditor
does not move. So every auditor sees every rotation the log recorded,
in the order the log made it. An auditor does not see a transition the
log served to some clients but did not record, unless a client shows it
one: `Auditor::vouch_gossip` with the client's transitions, or
`Auditor::add_transition`. A plain `vouch` of a head signed by the
unrecorded key gives `UnknownLogKey`, which looks transient. Catching an
unlogged transition is therefore the client's job, by this rule:

1. A transition a client applies with `Verifier::add_transition` is
   **pending** until checked. The client persists it as pending.
2. Once the client's head reaches `start_size` (any head signed by the
   new key does), it asks the log for the recording entry at its own size
   (`ReferenceLog::transition_entry(t, known_size)`) and calls
   `Verifier::check_transition_logged(t, entry)`. `Unproven` means the
   head does not reach `start_size` yet: check again after the next
   head update.
3. `Ok` clears the pending mark. `BadInclusion` can also mean the
   client's head moved between asking and checking: ask once more at the
   current `known_size`. `UnloggedTransition`, or `BadInclusion` again,
   is misbehaviour: keep the transition, the entry and the head, warn the
   user, and send them to an auditor with `vouch_gossip`. A log that
   keeps failing to answer for a head past `start_size` is treated the
   same way.
4. While a transition is pending, the client sends heads signed by the
   new key to its auditors with `vouch_gossip` and its transitions,
   not with plain `vouch`. An auditor whose own head is at or past
   `start_size` then reports an unlogged rotation as evidence
   (`RetiredKeyStillSigning` if the log kept signing its heads with the
   old key, `ConflictingTransition` if it logged a different
   transition); one that is behind answers `Ok(false)`: ask again later.
   An auditor that stays behind `start_size` for long is itself a warning
   sign: a log that signs the auditor's heads with an unrecorded key
   leaves it stuck there (`UnknownLogKey` or `UnloggedTransition` on
   `Auditor::update`).

A proof for another tree size than the client's is `BadInclusion`; that
is why the client asks at its own size.

**Compromise.** Two different transitions signed by the same retiring
key are `ConflictingTransition` (kind `Evidence`), checkable by anyone.
A thief holding the current key can still sign a transition to their own
key. Clients that take it get `UnknownLogKey` for the honest log's later
heads (the honest successor is not in their history); gossip with
transitions exposes it as `ConflictingTransition`, as for any fork. A
retired key that leaks can still sign heads for sizes below its
successor's start, with any root, and those verify forever. A verifier
past those sizes refuses one offered as an update (`Rollback`); offered
in gossip it is `Unproven`, since no consistency proof to it exists; an
auditor that holds the leaves calls it a `Fork`. Operators should
destroy retired keys.

**Out-of-band replacement.** When a log loses its key, or a stolen key
was used for a transition, it cannot sign a trustworthy transition. The
app's next release ships the new key with `LogKeys::pin(start_size,
key)`. A pin needs no signature, and it overrides what transitions said
about its sizes: keys learned from transitions starting at `start_size`
or later are dropped first, so a thief's transition (even one with
`start_size` = 2^64 − 1, or a chain that filled the 64-key history)
cannot block recovery. A pin never drops the shipped key or another pin.
A transition from a key that a pinned key already replaced, or from or
to a key the pin dropped, is refused (`BadTransition`), and a head
signed by a dropped key is `RetiredLogKey`: an app holding a saved head
such a key signed must drop it and start again. Dropped keys stay
refused across restarts because the app stores them (`LogKeys::replaced`)
and passes them back to `restore`. At most 256 are kept, room for several
pins that each drop a full history; past that the oldest is forgotten
(its heads become `UnknownLogKey`) rather than a pin failing, so a thief
who filled the list cannot block the app's recovery. On restart, `LogKeys::restore`
skips a stored transition only when a pin replaced its branch (after
checking its signatures). Any other gap is `StoredHistoryGap`, kind
`Caller`: storage lost a transition or the app's pin lists are wrong.
Fetching cannot help; the app drops the stored transitions and saved
head, restores from its pins alone and starts again.

### 27.13 Auditors

An auditor (strictly, a witness) replays every log entry, checks the
log root at each head, and vouches for heads clients send it (§27.7.4).
It signs with its own hybrid key, an `AuditorSigningKey`: its stored
secret is `"PQKTAUD1" || seed_ml || seed_ed`, which neither
`IdentityKeyPair::from_secret_bytes` nor `LogSigningKey::from_secret_bytes`
accepts, and its id is `SHA-256("cryptarch_kt_v3_AuditorKeyId" ||
Enc(key))`. Apps ship the public half (`AuditorPublicKey`) with the log's
key.

**Signed answers.** An `AuditorTreeHead` says "the log tree I replayed,
through an entry stamped `checked_through_ms`, contains this signed log
head". Signed body (purpose `TransparencyTreeHead`, as §26.1):

```
AuditorTreeHeadTBS = "cryptarch_kt_v3_AuditorTreeHead" || u16 ciphersuite
                     || auditor_id[32] || TreeHeadTBS(head) || u64 checked_through_ms
Encoding           = 0x03 || TreeHead || u64 checked_through_ms || auditor_id[32]
                     || bytes16 signature
```

An auditor's `checked_through_ms` is the auditor's own clock when it signed (the timestamp of the
newest log entry it had checked), not the timestamp of the head it signed: `Auditor::vouch_signed`
puts its current value on whatever head it is asked about, however old. `max_auditor_lag_ms` therefore
bounds how current the *auditor* is, not how recent the vouched head is.

A client counts an auditor's answer as vouching for its own log (`Verifier::check_auditor_head` returns
`Ok(true)`, `Verifier::check_auditor_coverage` returns `AuditorCoverage::Covered`) only when the auditor's
head is **at least as large as the client's** and consistent with it. A smaller head is
`AuditorCoverage::NotYetCovered` (`Ok(false)` from `check_auditor_head`): it proves nothing about the
entries after it. This closes a gap in which a log that forked a client off long ago could hand it a
genuine consistency proof from an old head both branches share, together with a fresh-looking auditor
signature, and have it reported as "the auditor saw your log". A fork before the auditor's size is still
reported as `Error::Fork`, whichever head is larger. A client that gets `NotYetCovered` asks again later,
with a newer auditor answer.

The labels of the two bodies differ, so a log signature is never an
auditor signature or the reverse, even under one key. `checked_through_ms`
is the timestamp of the newest entry the auditor had checked when it
signed, not the head's. `Auditor::vouch_signed(head, transitions, key)`
signs a client's own head (if the auditor has reached its size);
`Auditor::sign_head` signs the auditor's newest head, to publish or to
serve beside log answers, as KEYTRANS §11.3 does.

`Verifier::check_auditor_head(ath, auditor, consistency, now)` checks, in
order: the auditor's signature (`BadSignature`); that
`checked_through_ms` is not further ahead than `max_ahead_ms`
(`BadTimestamp`) or older than `LogConfig::max_auditor_lag_ms`, default
one day (`Stale`); then the log's head inside against the client's own,
as `compare_heads` (an RFC 9162 proof when the sizes differ, from the
log). Because the answer carries the log's own signature, a client that
holds another root for the same size gets `Fork`, evidence that does not
depend on trusting the auditor; a lying auditor can only refuse to
vouch, or vouch for a head the log really signed.

**Cost.** The auditor keeps every complete, aligned subtree root (about
twice the leaves, 64 bytes per entry). The root of any prefix is the
right fold of the subtrees its size's binary digits name, so checking a
batch costs its leaves plus O(log n) hashes, and `vouch` costs O(log n).

**Persistence.** `Auditor::to_bytes` stores
`0x01 || u64 checked_through_ms || u8 has_head || [TreeHead] || u64 n ||
n × leaf hash` (32 bytes per entry; about 2.8 MB for ten years of hourly
entries). The log's key history is not in it: store
`LogKeys::transitions` beside it, as for a `Verifier`, and rebuild with
`LogKeys::restore`. `Auditor::from_bytes(bytes, config)` rebuilds the
cache, refuses leaves that do not hash to the stored head (`Decode`) and
a head that does not verify under `config` (`UnknownLogKey` until the
transitions are restored).

Auditors learn log key transitions from the log itself (§27.12, issue
#38). They still do not see prefix trees, so they cannot check that
versions never change; owners and searchers do (§27.7.3).

## 28. Group chats on MLS (v2, roadmap Phase 5)

Status: **design note, implemented in `groups/` (crate
`cryptarch-groups`), experimental, not reviewed or audited.** Goal: group
chats whose content is safe against a future quantum computer from day
one, and whose members are the same hybrid identities as in one-to-one
chats. We do not write a group protocol: groups are MLS (RFC 9420) through
OpenMLS 0.9.2 (MIT), with a post-quantum cipher suite from
draft-ietf-mls-pq-ciphersuites. Our code is the credential that binds MLS
leaves to cryptarch identities, the checks that enforce it, and a small API.

### 28.1 Why MLS and OpenMLS

MLS gives tree-based group key agreement (logarithmic cost per change),
forward secrecy and post-compromise security for groups of thousands, and
has had years of IETF analysis. A home-grown group protocol would be a
year of work and a second audit-sized risk. OpenMLS is Rust, MIT-licensed,
maintained by MLS authors, and already implements the draft PQ suites with
RustCrypto `ml-kem` / `ml-dsa`, the same primitives this crate uses.

### 28.2 Cipher suites

| `GroupSuite` | MLS suite (draft code point) | KEM | AEAD | Hash | Leaf signature |
|---|---|---|---|---|---|
| `XWingMlDsa44` (default) | `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` (0x0052, TBD9) | X-Wing (X25519 + ML-KEM-768) | ChaCha20-Poly1305 | SHA-384 | ML-DSA-44 |
| `MlKem768MlDsa65` | `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (0x0051, TBD10) | ML-KEM-768 | AES-256-GCM | SHA-384 | ML-DSA-65 |

* The default is the only draft suite that is **hybrid at the KEM**, so a
  recorded group conversation stays secret unless both X25519 and ML-KEM
  are broken, matching PQXDH's one-to-one guarantee.
* The leaf signature (on every commit, proposal and message, RFC 9420 §6)
  is ML-DSA alone, not composite: MLS fixes one signature scheme per
  suite and no draft suite has a composite one. Who a leaf *belongs to* is
  still hybrid (§28.3). What rests on ML-DSA alone is authentication of one
  member to the others *inside* the group: an attacker who breaks ML-DSA
  classically and holds the group's secrets could forge messages as
  another member. An outsider cannot, since every handshake and
  application message is also encrypted under the group's hybrid-derived
  secrets (§28.4, pure-ciphertext policy).
* The code points are provisional. Until the RFC is out, groups made by
  one release may not interoperate with another, which is why the crate
  is versioned and published separately, as an alpha with that warning in its README.

### 28.3 Credential: one identity for chats and groups

MLS leaves carry a credential naming who owns the leaf signature key. We
use a private-use credential type (RFC 9420 §17.1):

```text
Credential      { credential_type = 0xF0A5, serialized_content = GroupCredential }
GroupCredential = 0x01 || not_after || Enc(IK) || sig   (1 + 8 + 1985 + 3373 = 5367 bytes)
sig             = IK.sign(Purpose::GroupCredential,
                          u16be(signature_scheme) || not_after || leaf_signature_key)
                  ctx = "cryptarch_v2_GroupCredential"   (composite, §26.1)
not_after       = u64be, seconds since the Unix epoch
```

* `IK` must be a **hybrid** identity; classic identities are refused, both
  when issuing (`GroupClient::new`) and when verifying.
* The signature is a §26.1 composite signature over `Enc(IK) || body`, so a
  forger must break both Ed25519 and ML-DSA-65 to bind a key to someone
  else's identity. Its own context string means no other cryptarch
  signature (prekey, upgrade, initiator) can pass as a group credential or
  the reverse; `IdentityKeyPair::sign_group_credential` can only sign this
  purpose.
* The signature scheme is in the body so a binding made for an ML-DSA-44
  key cannot be presented for a same-bytes key of another scheme.
* **Expiry and rotation.** A credential is valid for new leaves until
  `not_after` (default 30 days, `GroupClient::with_validity`). Expiry is
  judged only by the member **making** a commit, against its own clock:
  `add` refuses an expired key package, `commit_pending_proposals` refuses
  (and drops from the store) a proposed add whose credential has lapsed,
  and any commit is refused while the committer's own credential has
  expired, so the app must `rotate_signer` and `update` first
  (`CredentialExpired`). Members **processing** a commit or proposal check
  the signature and binding, but judge the time only loosely: their clocks
  and the moment they come online differ, and MLS needs every member to
  accept the same commits, so an exact local-time check there would split
  the group and blame an honest committer. Instead they refuse a leaf the
  commit or proposal brings in (an add, an update, the committer's path
  leaf) only if its credential expired more than
  `credential::RECEIVER_EXPIRY_GRACE` (7 days) ago by their clock
  (`CredentialExpired`, inside `CommitRefused` for a commit; issue #28).
  So a malicious member running plain OpenMLS cannot add a key package
  whose credential expired long ago (say, from a stolen old device key);
  within the margin, expiry still binds only honest committers. The cost:
  a member who processes an honest commit more than 7 days after the
  added credential lapsed (offline that long, or a clock that far ahead)
  refuses it and falls out of step, and has to rejoin. Members joining
  from a Welcome do not check the time of the credentials of the leaves already in
the group, and leaves already in a group are never refused for their age, so members stay
attributable after expiry. They also do not check the **MLS lifetime** of those leaves
(`skip_lifetime_validation`): OpenMLS would check it against the joiner's exact clock for every leaf
that was never updated, so one member who has been idle for longer than its key package lived (84 days
by default) would stop everyone else from joining, with nobody at fault. A joiner instead judges the
Welcome as every receiver judges a commit, as far as it can: every leaf's cryptarch credential
verifies, the member who made the Welcome (the signer of its `GroupInfo`) had the right to add under
the group's policy (`NotAuthorized` otherwise), and the group is not over its own `max_members`
(`LimitExceeded`). Without those two checks a member without add rights, using plain OpenMLS, could
welcome someone into an epoch nobody else is in.

**Key-package lifetime.** An MLS key package carries its own lifetime, separate from the credential's.
OpenMLS checks it against each receiver's exact clock, with no tolerance, when it processes an Add. So
the member making a commit must leave margin: `Group::add` refuses a key package with less than
`GroupClient::min_key_package_remaining_secs` of lifetime left (default 7 days, the grace receivers
give a credential, `DEFAULT_MIN_KEY_PACKAGE_REMAINING_SECS`), one that has run out, and one that does
not start yet (`KeyPackageLifetime`); the same applies to adds swept in by
`commit_pending_proposals`, where the proposal is dropped. A receiver who is late anyway, or a plain
OpenMLS member who skipped the margin, causes a refusal on the receiving side that is reported as
`KeyPackageLifetime`, not `UnreadableCommit`: the group stays in its epoch, nothing is merged, and
the error names nobody, because the committer may be honest and the receiver merely late. An app must
not re-create the group without the committer on this error alone (§28.4 says to do that for
`UnreadableCommit` and `CommitRefused`). A member still has to be caught up by a commit it
processed late; it recovers by re-joining, as in the credential case above.
  `GroupClient::rotate_signer` makes a new leaf
  signing key and credential; each group moves this device's leaf to it on
  its next `Group::update` (OpenMLS `build_with_new_signer`, the commit
  signed by the old key). This bounds how long a stolen leaf signing key
  can put new key packages under its owner's name; before that, key
  transparency (Phase 4) is the revocation channel. `Group::update` alone
  heals confidentiality (new path secrets), not signing.
* The credential does not contain the leaf key; it is checked against the
  `signature_key` of the leaf node it sits in. Copying Bob's credential
  into a leaf with Mallory's key fails.
* Because the same `IdentityKey` names the member, safety numbers (§16,
  §26.7) and, later, key transparency (Phase 4) cover groups unchanged.
  Each device has its own leaf key and credential (multi-device can be
  built on this: every device is a member).

### 28.4 What every member checks

OpenMLS verifies MLS signatures, tree hashes, confirmation tags and leaf
node rules, but leaves credential validation to the application.
`cryptarch-groups` does it on every path by which a leaf enters a member's
view of the group, and refuses the whole operation otherwise:

| Event | Check |
|---|---|
| `Group::add` | each key package validates (MLS), uses the group's suite, has a valid credential for its leaf key |
| `Group::join` | every leaf in the Welcome's ratchet tree has a valid credential |
| commit (`process`) | every Add proposal's key package and the committer's new leaf (update path) have valid credentials; the committer's identity is unchanged |
| proposal (`process`) | Add: valid credential; Update: valid credential and same identity as the proposer's current leaf |
| `add`, `commit_pending_proposals`, any own commit | the added credentials and the committer's own credential are unexpired (above); receivers do not judge expiry |
| application message | the sender is named by the verified credential of the leaf OpenMLS checked the signature against, not by whoever holds that leaf index now (a late message from a removed member is never shown as from the member who took the leaf) |

Also refused (`UnsupportedProposal`): senders that are not members
(external commits, external proposals, new-member proposals), and
`GroupContextExtensions`, `PreSharedKey`, `ReInit`, `ExternalInit` and
custom proposals. Groups require the credential type through the
RFC 9420 `required_capabilities` extension, so plain MLS clients that do
not support it cannot be added at the MLS layer either. Handshake
messages are sent only as `PrivateMessage`s (pure-ciphertext policy), so
the delivery service does not see who adds or removes whom.

A refused commit is not merged and the member stays in the old epoch;
`process` returns `CommitRefused { committer, reason }`, naming the
committer, whose MLS signature on the commit has verified by then. The
delivery service cannot read commits, so once it has accepted a commit
that members refuse, every later commit is stale to it and the group is
frozen (application messages still flow in the old epoch). Since every
honest member refuses the same commit, recovery is (decided, 14 Dec 2026):

* **Default, now: the app re-creates the group.** On `CommitRefused`, the
  app tells the user who was refused, then one remaining member makes a
  new group (`Group::create`) and adds everyone else except the committer
  from fresh key packages (`Group::add`). No server change is needed; the
  group gets a new id and history in the old group stays as it was.
* **Later, optional: server rollback.** Members report the refused commit;
  once enough distinct members (for example a majority) report the same
  one, the server drops it and reopens that epoch. The group survives, but
  every server must implement it and reports must be authenticated so a
  minority cannot undo honest commits. Not designed yet (§28.8).

The server must still check what it can see. `delivery::is_commit_for`
(used by `MemoryDeliveryService`) refuses bytes that are not a
`PrivateMessage` of content type commit for that group and epoch. That
header is not authenticated to the server, so an outsider could replay an
old commit with its epoch rewritten; the server must therefore also accept
commits only from authenticated members of the group, taking the sender
from the authenticated connection (the app's login), never from the
request, and must record who submitted each commit.
The `DeliveryService` trait therefore takes no sender at all: an
implementation is one device's authenticated connection. The in-memory
`MemoryDeliveryService` models that (issue #27): a device registers a
`DeviceLogin` (its id and a random secret; the service keeps only a hash,
and refuses a second registration of the same id), opens a
`MemoryConnection` with it (`connect`, refused for an unknown device or a
wrong secret), and the connection's device is the sender of everything
submitted through it. It keeps the member list per group and the
authenticated submitter of every log entry (`submitter`). Only the first
commit to an unknown group founds it, with its committer as the only
member; a group whose list later becomes empty stays closed rather than
going to whoever commits next. `add_member` refuses a device that has not
registered a login, since anyone could otherwise register a member's
(public) device id first and act as that member; it can only check that
some login exists, so a device registers when it is created, before its
id is known, and a real server binds the device id to the account at
sign-up. Both commits and application messages (`send`) are accepted only
from members, and only once a first commit has founded the group. A login
also names the device's identity: a connection publishes key packages
only for that identity, and only ones whose credential (checked with
`delivery::key_package_identity`) names it. That identity is only what
the device claimed at sign-up, so the service also refuses any key package
whose HPKE init key it has accepted before: a member who has seen
someone's one-time key package cannot publish it again, under any login.
A real server does the same, and checks the identity against its own
accounts. A real server replaces
the login with its own (account, device token, mutual TLS).

If a commit for the current epoch cannot even be read (it fails to decrypt
or does not verify), `process` returns `UnreadableCommit`: there is no
verified committer to blame. Recovery is the same as above but **with
everyone except the submitter**: members report the bad commit to the
server, which names the authenticated member who submitted it (it recorded
them, above) and should drop it. The app then re-creates the group without
that member. Re-creating with everyone would let a member who sends
commit-shaped junk freeze the new group the same way, again and again.
Only if the server cannot name a submitter (a bug in its own checks) is
the group re-created with all current members.

**Proposals.** `add`, `remove` and `update` commit only what they say:
pending proposals from other members are *not* swept in (OpenMLS's
`consume_proposal_store` is turned off), so a commit never carries out
another member's add or remove under the committer's name. Stored
proposals take effect only through `Group::commit_pending_proposals`.
`CommitOutput::added` / `removed` are read from the staged commit, and
`GroupEvent::Proposal` says what a proposal does (`ProposalKind`).

**Group ids** are 32 random bytes chosen by `Group::create`, so unrelated
groups never share a log on the delivery service.

Verified (credential, leaf key) pairs are cached per group by SHA-256 of
both, so each composite signature is checked once, not per message.

`KeyPackageLifetime` is the one refusal of a current-epoch commit that is not evidence against the
committer (§28.3, "Key-package lifetime").

### 28.5 Ordering and the delivery service

MLS requires that each epoch has exactly one commit and that every member
applies the same one. The `DeliveryService` trait states what the app's
server must do: accept the first commit offered for an epoch and refuse
others (`CommitDecision`), forward messages, hold one-time key packages and
deliver Welcomes. `Group::publish_commit` merges our commit if accepted and
discards it if not; the loser processes the winner's commit and retries.
`MemoryDeliveryService` is an in-memory version for tests and examples.

Members keep the previous `MAX_PAST_EPOCHS = 2` epochs' keys so that
messages sent just before a commit can be read after it; this delays
forward secrecy by up to two epochs. It also means a removed member who
ignores its removal can keep sending in the old epoch for up to two more
commits. Such messages are not refused (a genuine in-flight message looks
the same) but flagged: `GroupEvent::Message` carries the `epoch` it was
sent in and `sender_removed` when the sender's leaf is no longer in the
group; apps should mark them.

**Padding.** Application messages are padded to a multiple of
`PADDING = 256` bytes (OpenMLS `padding_size`), so their length shows only
roughly how long the text is. Phase 6 may replace this with size buckets. OpenMLS's default sender-ratchet
window (5 out-of-order messages, 1000 forward) applies within an epoch.

**Welcome vetting.** The server cannot read commits but can read, in the clear, which key packages a Welcome is for
(each `EncryptedGroupSecrets` names its key package by hash). A delivery service must accept a
Welcome only together with an accepted commit from an authenticated member, and only if every
secret names a key package the service itself published that no earlier Welcome has used, whose
owner is one of the identities the committer addressed, and every addressed identity owns one of
them (`delivery::welcome_is_for`). The check runs before anything changes, so a refused Welcome does
not even found a group. This stops a device from addressing a Welcome to key packages it never obtained, and from sending
Welcomes for key packages already used. It is a limit, not a wall: a registered device can found a
throwaway group of its own, fetch a victim's key package, and attach a corrupted Welcome that names it.
The service cannot read the Welcome, so it delivers it. Each such Welcome costs the sender one
fetched key package, and costs the victim that key package: `Group::join` no longer burns a key
package on a *refused* Welcome (above), but the service has marked it used and will not deliver the
genuine one for it, so the invitation must use another key package. Services should rate-limit
key-package fetches per requester, cap the size of a Welcome, and keep last-resort key packages
available (§28.8 items 5 and 12). Key packages that were not published through the service (for example exchanged out of band) get no Welcome delivered by it.

**Commits only through `submit_commit`.** A service must refuse a commit offered through `send`
(`DeliveryService::send`, `delivery::is_commit_message`). The content type of a `PrivateMessage` is in
its header and bound by the AEAD, so a member cannot relabel a commit as an application message.
If a service forwarded commits, a member could advance the group's epoch behind the service's back:
every member merges it, the service still waits for a commit in the old epoch and answers `Rejected`
to every honest commit from then on, nobody can be removed, and no error names anyone. A second
use: posting a commit through `send` just before an honest `submit_commit` for the same epoch forks
that member off. `MemoryDeliveryService` refuses commits in `send`.

**The receive side.** `DeliveryService` has two defaulted methods for it: `fetch_welcome` (a Welcome
for the connection's own identity only) and `fetch_messages` (a group's log, for a member's device
only). A service that lets any caller take any identity's Welcome lets one user stop another from ever
joining, and one that lets anyone read a group's log tells them who talks to whom and how much
(ciphertext only). `MemoryDeliveryService::fetch` and `::fetch_welcome` are unauthenticated test
conveniences and say so.

**Founding a group.** The first commit to an unknown group id founds it. A group made by this crate
starts at epoch 0, so the reference service refuses a founding commit that names any other epoch
(its header is not authenticated to the server), and uses checked arithmetic for the next epoch.

**Key packages are not the requested person's until checked.** `DeliveryService::fetch_key_package`
returns what the service chose to answer. A hostile service can answer with a key package of an
identity it controls, and `Group::add_unchecked` adds whoever the key package names. `Group::add`
takes the identities the caller meant to add and refuses (`UnexpectedIdentity`, nothing staged) a key
package that names anyone else; it is the default call, and `add_unchecked` is for key packages the
caller made itself.

### 28.6 Sizes and cost

Measured with `cargo run --release --example sizes -- 2 10 100 1000`
(bytes; one-commit adds; a 2.3 GHz Xeon cloud VM, single thread). "Classic" is
plain MLS with X25519 / Ed25519 / basic credentials.

| members | suite | key package | add commit | Welcome | update commit | 100 B message | add (ms) | join (ms) |
|---|---|---|---|---|---|---|---|---|
| 2 | classic | 304 | 731 | 835 | 511 | 246 | 0 | 0 |
| 2 | X-Wing + ML-DSA-44 | 14,003 | 16,720 | 24,622 | 15,438 | 2,638 | 5 | 1 |
| 2 | ML-KEM-768 + ML-DSA-65 | 16,357 | 20,048 | 28,473 | 17,744 | 3,662 | 3 | 1 |
| 100 | classic | 304 | 30,724 | 35,739 | 8,757 | 246 | 11 | 5 |
| 100 | X-Wing + ML-DSA-44 | 14,003 | 1,388,880 | 1,161,130 | 139,344 | 2,638 | 278 | 47 |
| 100 | ML-KEM-768 + ML-DSA-65 | 16,357 | 1,622,864 | 1,308,551 | 138,320 | 3,662 | 307 | 49 |
| 1000 | classic | 304 | 305,326 | 353,645 | 82,670 | 246 | 336 | 53 |
| 1000 | X-Wing + ML-DSA-44 | 14,003 | 13,990,736 | 11,598,430 | 1,211,984 | 2,638 | 21,170 | 516 |
| 1000 | ML-KEM-768 + ML-DSA-65 | 16,357 | 16,343,120 | 13,064,351 | 1,182,288 | 3,662 | 25,939 | 578 |

* The classic baseline is unpadded; our messages are padded to 256 bytes.
* A key package is about 14 KB: the 5.4 KB credential, an ML-DSA-44 key
  (1,312) and two signatures (2 × 2,420), and two X-Wing keys (2 × 1,216).
  About 46× classic MLS. The credential is 38% of it.
* Adds and Welcomes grow by about one key package per member, so they are
  about 40× classic. Adding 999 members in **one** commit makes a 14 MB
  commit and a 12 MB Welcome; apps should add in batches and fetch the
  ratchet tree from the server instead of the Welcome for large groups
  (not implemented yet).
* An application message carries an ML-DSA signature, so it costs about
  2.4 KB (ML-DSA-44) or 3.3 KB (ML-DSA-65) more than classic, whatever the
  group size.
* An update right after a big batch add encrypts to every leaf (the tree
  has no interior keys yet): 1.2 MB at 1,000 members. It shrinks to a few
  KB × log2(n) once members have updated.
* Adding 999 members at once takes about 21 s against 0.4 s classic. We
  have not profiled where the time goes (our own checks are one composite
  verify per key package); this is the first thing to look at before
  large groups are used.

### 28.7 Tests

`groups/tests/groups.rs`: chats in both suites, sender identity, removal
(the removed member cannot read later messages and cannot send), updates
change the epoch secrets, concurrent commits (one wins, all converge on
the same epoch authenticator, the loser retries), pending-commit rules,
out-of-order messages within and across epochs, a late message from a
removed member whose leaf was reused (attributed to the real sender),
replay and tamper rejection, wrong group, wrong suite, a 50-member group with removals, random group ids, a removed member
who keeps sending (flagged), and signer rotation (the leaf moves to the new
key, the identity stays).
`groups/tests/interop.rs`: a plain OpenMLS client (no cryptarch-groups
code except `credential::issue`) joins our group and we join its group,
both ways of messaging; basic-credential and impostor key packages are
refused; a malicious member using plain OpenMLS cannot add an impostor
(every honest member refuses the commit and stays in its epoch); a Welcome
whose tree contains an impostor is refused; byte-level credential
tampering; the refusal of a malicious commit names the committer; other
members' pending proposals are not swept into a commit and are reported
when committed explicitly; expired credentials cannot be added; the
delivery service refuses junk and wrong-epoch commits; a commit that fails
on a lapsed proposed add leaves nothing pending. `groups.rs` also covers
expiry: an expired member must rotate before committing, a member
processing late still accepts an add made while the credential was valid,
and a replayed commit with a rewritten epoch is refused by the server
(sender not a member) and reported as `UnreadableCommit` by members. `groups/tests/large.rs` (ignored by default; `cargo test
--release --test large -- --ignored`): 1,000 members, a sample of eight
joins across the tree, a message, removal of 100, an update, convergence.

### 28.8 Not done yet / open questions

1. **Server rollback for frozen groups** (§28.4): the optional second
   recovery path. Needs a report format signed by members' leaf keys, a
   threshold, and a `DeliveryService` hook. Re-creating the group is the
   default meanwhile.
2. **Persistence.** Group state lives in OpenMLS's in-memory store. Saving
   it encrypted (like §17) needs a storage provider; not implemented.
3. **Composite leaf signatures.** A private-use suite with composite
   ML-DSA-65 + Ed25519 leaf signatures would make in-group authentication
   hybrid too, at the cost of interop with plain OpenMLS and ~1 KB more per
   message. Worth raising with the MLS working group.
4. **Large groups.** Ratchet tree out of band, batched adds, and profiling
   the 1,000-member add (§28.6).
5. **Key package lifetime and last-resort key packages** use OpenMLS
   defaults (about three months); apps need a refresh policy.
6. **Supply chain.** OpenMLS takes the normal dependency tree from about 60 crates to about 200 (serde, tls_codec,
   hpke-rs, ...). The groups crate is outside the main crate's `deny.toml`
   for now. CI runs `cargo audit` on `groups/Cargo.lock`; seven advisories
   are ignored with reasons in `groups/.cargo/audit.toml` (two compiled-in
   ones do not apply: P-256 is unused and the curve25519-dalek bug is in its
   nightly-only AVX-512 backend; five are in optional dependencies that are
   not built). A `cargo deny` / `cargo vet` pass is still due before Audit B.
7. **Formal model.** No ProVerif model of the credential binding yet; MLS
   itself has published analyses. A small model of §28.3 (binding,
   impostor leaves) belongs in Phase 2's work.
8. **Audit B** (roadmap): this crate and the credential integration.
9. **Expiry against malicious committers** (§28.3): done (issue #28).
   Receivers refuse new leaves whose credentials expired more than 7 days
   ago, a loose local-clock check; whether 7 days is the right margin
   (against members offline longer than that) is still open.
10. **Roles, consent and leaving: done (opt-in).** `Group::leave` sends a Remove proposal for the
    member's own leaf (anyone may leave, whatever the policy; another member commits it).
    `GroupPolicy::AdminsOnly` (§28.9) restricts who may add and remove members and protects the
    creator. The default stays `GroupPolicy::AnyMember`: any member may add and remove any other,
    including the creator, exactly as before, because changing it would break existing groups and
    apps. Apps that need a hierarchy should create groups with `Group::create_with`. The rules
    cannot change after creation (group-context changes are refused, §28.4); changing them means a
    new group. An admin is an *identity*, so all of an admin's devices have the rights.
11. **Limits: done, with generous defaults.** `GroupLimits` (§28.9) caps members, adds per commit,
    pending proposals and pending proposals per member, on the sender and on every receiver. The
    defaults only bound the damage (a full 1,024-add commit is about 0.4 s of work for each honest
    member, measured at about 0.4 ms per add); the real protection against sybil adds is the
    admins-only policy, or tighter limits in `GroupConfig`.
12. **Delivery service duties.** The `DeliveryService` implementation, not this crate, must
    authenticate who may post a Welcome, who may read, and what `send` may carry (§28.5). The
    reference service vets Welcomes against the key packages it published, refuses commits in
    `send`, refuses to found a group at a made-up epoch, and serves the receive side only to
    authenticated members. A junk Welcome still costs its sender a fetched key package and its victim
    that key package (§28.5); any authenticated device can still drain a user's one-time key packages,
    and there is no last-resort key package yet (item 5).
13. **Forgetting a group: done.** `Group::forget` deletes a group's state from the client's key
    store; without it a removed member cannot be added to the same group again from the same
    client (`GroupAlreadyExists`).

14. **The key store wipes only at the end.** OpenMLS's in-memory store keeps leaf signing keys,
    key-package private keys and epoch secrets as plain bytes in a hash map. Dropping a
    `GroupClient` now overwrites every value still held with zeros before freeing it. What OpenMLS
    deletes or replaces earlier (past epochs' secrets, a forgotten group's state, `Group::forget`)
    is still freed unwiped, so a later reader of the process's memory can recover old epoch
    secrets, which defeats MLS forward secrecy for that device until the client is dropped. The 1:1
    types wipe on drop at every step. Closing the rest needs a storage provider whose values are
    `Zeroizing` and that wipes what it replaces (the `StorageProvider` trait has about 60 methods,
    and the upstream store copies each value on write); that is a fork or an upstream change, not
    done.
15. **Group randomness is a userspace generator seeded once.** OpenMLS's RustCrypto provider draws
    group keys, HPKE ephemerals and ids from a ChaCha20 generator seeded from the operating system when
    the `GroupClient` is created and never reseeded, so a `fork()` or a restored virtual-machine
    snapshot gives parent and child the same stream. Create each client in the process that will use it.
    The 1:1 protocol asks the operating system on every call. Not fixed: the provider's own key
    generation uses the same internal generator, so replacing the `OpenMlsRand` alone would not help.

A refused Welcome no longer uses up the joiner's key package. OpenMLS
deletes the key package as soon as it finds the Welcome's `new_member`
reference, a plaintext field, before the Welcome is decrypted or checked;
`Group::join` now puts back anything a failed attempt deleted, as the 1:1
protocol does with one-time prekeys (§8). Regression test
`refused_welcome_does_not_burn_the_key_package`.

### 28.9 Group rules, policy and limits

**Configuration.** `Group::create_with(client, &GroupConfig { policy, limits })`.
`Group::create` is `create_with(GroupConfig::default())`, and a group made with the default config
carries no extension and is byte for byte what it always was.

**Where the rules live.** A non-default config is written into the group context as a private-use
MLS extension of type `0xF0A1` (`RULES_EXTENSION_TYPE`, RFC 9420 §17.3) and listed in the group's
`RequiredCapabilities`, so (a) every member agrees on it (it is part of the confirmed group state,
RFC 9420 §8.1), (b) it reaches joiners through the Welcome, and (c) every key package must advertise
the extension type. Every key package made by `GroupClient` does; a plain OpenMLS client must list
`ExtensionType::Unknown(0xF0A1)` in its capabilities to be added to such a group.

**Encoding** (big-endian): `version u8 = 1 | mode u8 (0 any member, 1 admins only) | n u8 |
n * SHA-256(identity bytes) | max_members u32 | max_adds_per_commit u32 | max_pending_proposals u32 |
max_pending_per_member u32`. In admins-only mode the first hash is the creator and `n` is at most
`MAX_ADMINS + 1 = 33`; in any-member mode `n = 0`. Parsing is strict (unknown version or mode, wrong
length, a zero limit: `GroupError::InvalidConfig`, the join or create is refused).

**Policy `AdminsOnly { admins }`.** The creator and the listed identities are admins. A commit's
Add and Remove proposals are checked against *who proposed each one* (by value the committer, by
reference the original proposer), so an admin committing a non-admin's proposal does not launder it.
Rules: only admins add; only admins remove others; nobody but the creator removes the creator; a
member removing its own leaf (leaving) is always allowed; updates are only ever of one's own leaf
(§28.4). A violation is refused by every receiver as
`GroupError::CommitRefused { reason: NotAuthorized }` (commit) or `GroupError::NotAuthorized`
(standalone proposal, not stored), with the group unchanged.

**Limits.** Defaults (`GroupLimits::default`): 2,048 members; 1,024 adds per commit; 256 pending
proposals in total; 16 pending per member. Why: 1,024 adds lets the 999-member batched add of §28.6
through; 2,048 members is twice the size tested (Welcome about 25 MB); 256 stored proposals is a few
hundred KB (the unbounded store reached 46 MB for 600 proposals in the attack pass); 16 per member
stops one member filling the store and blocking everyone else's proposals. A commit that would exceed
`max_adds_per_commit` or leave more than `max_members` members (members now, plus adds, minus
distinct removals) is refused by every receiver (`CommitRefused { reason: LimitExceeded }`), and
`add` refuses before doing any key work. These defaults are part of the protocol: members of one
group must run versions that agree on them, or a commit one accepts and another refuses splits the
group (as with any refused commit, §28.4).

**One judge.** `Group::vet` checks credentials, authorization and limits and is called both on
received commits and on the commit this member has just staged, so a member never sends a commit
that honest members would refuse for these reasons.

## 29. Less metadata: padding, cover messages, sealed sender (v2, roadmap Phase 6)

Module `padding`; what this hides and what it does not is in
`docs/METADATA.md`.

### 29.1 Framing

A padded session encrypts, in place of the plaintext `P`,

```text
F = type (1) || P || 0x80 || 0x00 * k
```

with `type = 0x00` for a message and `0x01` for a cover message (§29.3).
The `0x80 00…` tail is ISO/IEC 7816-4 padding (as in Signal). `|F|` is
chosen by the **sender's** policy (`Padding`), capped at
`wire::MAX_FRAMED_LEN = MAX_PLAINTEXT_LEN + 2` but never below `|P| + 2`;
so `wire::MAX_CIPHERTEXT_LEN` grew by two bytes.

Policies:

* `Padme { min_len }` (default, `min_len = 256`): `|F| = Padmé(max(|P| + 2,
  min_len))`, where `Padmé(L)` with `E = ⌊log2 L⌋`, `S = ⌊log2 E⌋ + 1`
  clears the low `E − S` bits of `L` after rounding up (PURBs, PETS 2019,
  Algorithm 1). Overhead ≤ 12 %; leaks `O(log log L)` bits.
* `Block(n)`: round `|P| + 2` up to a multiple of `n` (0 and 1: exact).
* `Off`: `|F| = |P| + 2` (only meaningful for a responder, §29.2).

The receiver finds the last non-zero byte of `F` (a scan over the whole
buffer with no data-dependent exit), requires it to be `0x80` at index ≥ 1
and `type` to be known, else `Malformed`. This runs inside the ratchet's
decrypt, after the AEAD succeeds and **before** anything is committed
(`decrypt_checked`), so a badly framed message leaves the session
unchanged like any other failure.

### 29.2 Negotiation

Prekey-message flag **bit 3** (`0x08`, both wire versions) says the session
is padded. Alice sets it unless her `SessionOptions::padding` is `Off`; Bob
follows the flag and pads his own messages with his own policy. The flag is
bound to the session twice: the session AD becomes `AD || label ||
"_Padded"`, and in v2 the flags byte is in the transcript hash `TH`
(§26.3). Flipping it in transit makes the first message fail (`Decrypt`)
and `accept` changes nothing. A session without the flag is byte for byte
the 0.1 format (every regression vector still passes with `Padding::Off`).

**Default and compatibility.** A peer on 0.1.0-alpha does not know bit 3
and would refuse a padded prekey message (`Malformed`, on its side only:
the initiator would never find out). Every 0.1 peer has a classic identity,
so by default (`SessionOptions::padding = None`) only version-2 sessions (a
hybrid identity on either side, which a 0.1 peer cannot read anyway) are
padded; classic-to-classic sessions stay in the 0.1 format.
`Some(policy)` pads every session, `Some(Padding::Off)` none.
`require_padding` makes either side refuse an unpadded session
(`NotPadded`; the responder checks before touching any prekey), and also
refuse its own policy if that never adds a byte (`Off`, `Block(0)`,
`Block(1)`: `Padding::is_exact`), so a responder that insists on padding
cannot send exact-length replies itself (issue #29).

### 29.3 Cover messages

`Session::encrypt_cover(len)` frames `len` zero bytes with `type = 0x01`
and pads them with the session's policy, then encrypts like any message: it
uses a message key and moves the ratchet on. The receiver's
`decrypt_received` returns `Received::Cover`; `decrypt` returns an empty
plaintext. A cover prekey message can start a session
(`accept_received`). Unpadded sessions refuse (`NotPadded`). When to send
cover messages is the application's policy (`docs/METADATA.md`).

### 29.4 Storage

A padded session is saved as state version **5**: `5 || inner version (1–4)
|| policy tag (0 Off, 1 Block, 2 Padmé) || parameter u32 || the inner
version's layout`. Unpadded sessions keep versions 1–4 unchanged. The
pending initial message's padded flag must agree with the state
(`Malformed` otherwise).

### Sealed sender

Module `sealed`. Hides the sender (and the whole wire message, including
the ratchet header) from the server. Version 2 wire format only.

### 29.5 Recipient keys

A recipient key is an X25519 key `X_R` and an ML-KEM-768 key `K_R` with a
32-bit id, signed by a **hybrid** identity with purpose `SealedSenderKey`
(context `cryptarch_v2_SealedSenderKey`, body `id || not_after ||
EncodeEC(X_R) || EncodeKEM(K_R)`; the composite signature covers `Enc(IK)`
too, §26.1). `not_after` is a 64-bit Unix time in seconds.
Classic identities cannot make one (`InvalidKey`), and a classic identity
never verifies one. Wire kind `0x07`:

| Field | Size |
|-------|------|
| version 2, kind 0x07 | 2 |
| id | 4 |
| `not_after` | 8 |
| `X_R` (canonical) | 32 |
| `K_R` | 1184 |
| composite signature | 3373 |

Total 4,603 bytes. `RecipientKey::verify(owner, now)` checks the signature
and refuses a key with `now > not_after` (`KeyExpired`), so a server cannot
keep serving a rotated-out (possibly leaked) key, and a key with
`not_after − now > MAX_KEY_LIFETIME` (90 days; `InvalidKey`), so no key is
valid for ever (`not_after = u64::MAX`; `RecipientKeyPair::generate` makes
the same checks with the recipient's clock, so a recipient notices before
publishing); it returns a `SealingKey` bound to
`owner` that remembers `not_after`. Expiry is then checked at every use
(issue #30): `seal(…, now, …)` and `seal_cover` refuse a cached key once
`now > not_after` (`KeyExpired`; senders re-verify a fresh key), and the
recipient's `RecipientKeyPair` stores `not_after` (saved state version 2;
version 1 blobs are refused) so `open(keys, envelope, now)` refuses
envelopes once `now > not_after + OPEN_GRACE` (30 days, for envelopes
queued while the recipient is offline; `KeyExpired`). The recipient should
delete the secret by then.

### 29.6 Envelope

```text
H   = 02 || 06 || id (4) || E (32) || CT (1088)
ss  = ML-KEM-768.Encaps(K_R) → (CT, ss_KEM);  ss_DH = X25519(e, X_R)
k, n = HKDF-SHA-256(salt = none, ikm = ss_KEM || ss_DH,
                    info = "cryptarch_v2_SealedSender_X25519_ML-KEM-768"
                           || SenderId(IK_R) || X_R || SHA-256(K_R) || H)   → 32 + 12 bytes
C   = ChaCha20-Poly1305(k, n, aad = H, F)
envelope = H || len(C) u32 || C
```

`F` is framed as in §29.1 with `type 0x00` and content `SenderId(IK_S) ||
M`, or `type 0x01` and `SenderId::LEN + len` zero bytes for a cover
envelope. `SenderId(IK) = SHA-256("cryptarch_v2_SenderId" || Enc(IK))`.
`e` is fresh per envelope, so the zero-free nonce is never reused under a
key. All-zero `ss_DH` is refused (`NonContributoryDh`). The combiner is the
same "concatenate both secrets, bind every public value" construction as
PQXDH and X-Wing; the info binds the recipient's identity and both
recipient keys, and `H` binds `E` and `CT`.

`open` refuses another key id (`UnknownPreKey`), a non-canonical `E`
(`InvalidKey`), trailing bytes (`Malformed`), any change (`Decrypt`) and bad
framing (`Malformed`). It keeps no state, so replays of an envelope are
caught only by the inner session (`DuplicateMessage`).

Overhead before padding: `|H| + 4 + 16 + 32 + 2 = 1180` bytes
(`ENVELOPE_OVERHEAD`). A padded short message of 318 bytes is sealed into
1,498 bytes; a padded v2 prekey message of 3,916 bytes into 5,114.

### 29.7 Sender authentication

The envelope does not authenticate the sender: anyone can seal anything and
name anyone. The content does: `Session::decrypt_sealed` refuses
(`SenderMismatch`, before decrypting) a sender id that is not the session
peer's, and `Session::accept_sealed` always refuses a prekey message whose
identity does not match the envelope's sender id (the lower-level
`SessionOptions::expected_sender` does the same for `accept_with_options`).
A message then decrypts only if it came from the session peer (AD binds
both identities). Plain `accept` / `decrypt` do not know the envelope's
claim and must not be used on envelope contents. Signal adds a
static-static DH and server-issued sender certificates at the envelope
layer; we leave certificates and delivery tokens to the application
(`docs/METADATA.md`) and rely on the session layer for authentication.

### 29.8 Open questions for review

1. ML-KEM-768 for envelopes (NIST level 3) while PQXDH uses 1024: chosen
   for size (1,088 vs 1,568 bytes per message). Revisit if reviewers want
   one parameter set throughout.
2. Whether to add a static-static key agreement (as Signal's sealed sender
   v1 does) so the envelope itself authenticates the sender. It would need
   a PQ-safe static KEM for both sides and doubles the KEM cost.
3. No ProVerif model of the envelope yet; it belongs in Phase 2.
4. Whether the default 256-byte floor is right for apps with mostly very
   short messages, or a larger floor (e.g. 512) is better.

## 30. Restored sessions: the restore salt (issue #32)

### 30.1 The problem

A session's sending chain is deterministic: message `n` of a chain always
gets the same message key, so the same ChaCha20 key and nonce. If an
application restores a saved session that is older than what it already
sent (a phone or browser-profile backup is restored, or the app crashes
after sending but before saving), the restored session encrypts its next
message under a key and nonce already used for a different plaintext. An
eavesdropper with both ciphertexts gets `p1 XOR p2`, and with one plaintext,
the other (review of PR #8, finding H1). The storage layer cannot tell a
stale blob from the newest one, so this has to be closed without that
knowledge.

### 30.2 The rule

`Session::import_encrypted` takes an RNG and draws a fresh 32-byte
**restore salt** `S`, held in memory only (never saved: every import draws a
new one). Until the session's next DH ratchet step, every message it sends
uses

```text
mk' = HKDF-SHA-256(salt = S, input = mk, info = "cryptarch_DoubleRatchet_RestoreSalt", 32 bytes)
```

in place of the Double Ratchet message key `mk`, and carries `S` in clear.
The receiver derives `mk` as usual (from its chain or its skipped-key
cache) and then `mk'`. In the Triple Ratchet the salted `mk'` is the
Double Ratchet input to `KDF_HYBRID`; the post-quantum key is unchanged.
`S` is also authenticated: `CONCAT(AD, header)` becomes
`CONCAT(AD, header || S)` (Triple Ratchet: `ec header || pq header || S`).

The salt is dropped when the session decrypts a message that starts a new
receiving chain: that step makes a new sending chain from a fresh X25519
key, which no saved state can have used. A responder restored before it
had a sending chain draws no salt.

### 30.3 Why it is enough

Two encryptions under the same `(chain, n)` after restores use salts drawn
independently at random, so their keys are independent outputs of HKDF
(collision probability 2^-256 per pair). The salt is public, but `mk` is
not, so an eavesdropper learns nothing new. A live (not restored) session
never repeats a `(chain, n)`, and does not salt. The same blob restored
any number of times never repeats a key.

What it does not do: it keeps a restored session confidential, not
working. How much an older blob costs depends on what happened after it
was saved:

* **Only messages sent on the same chain.** They take numbers the
  receiver has used, so it refuses the restored session's messages with
  those numbers (`DuplicateMessage`); they are lost, but unreadable to
  anyone else. Messages after them are read normally. (Triple Ratchet: the
  post-quantum counters are rolled back too, so the same number of messages
  is refused again on the restored side's next chain.)
* **A DH ratchet step by the restored side.** After the save, the restored
  side replied on a new ratchet key and the peer read that reply. The
  restored state's root key is behind the peer's, so neither side can read
  the other again: every message in both directions fails with `Decrypt`,
  the error a forged message gets. The session has to be replaced. In the
  Triple Ratchet the post-quantum checks (§20) run before the DH ratchet,
  so the errors differ. The restored side gets `SessionBehind` once the
  peer has finished an ML-KEM exchange it has not, and `Decrypt` otherwise.
  The peer gets `DuplicateMessage` for the restored side's messages: for
  every one once their post-quantum epoch is retired, otherwise for as many
  as the restored side had sent in that epoch since the save (the
  post-quantum counters run per epoch, across DH steps), and `Decrypt`
  after that.

  A DH step only the peer took does not break the Double Ratchet: the
  restored side still holds the ratchet key the peer stepped from, so it
  takes the same step again when the peer's next message arrives and reads
  it. The peer reads the restored side's messages, except as many as it
  had sent since the save, which are lost as in the first case (in the
  Double Ratchet only those sent on its old chain, before it read the
  peer's step). In the Triple Ratchet the ML-KEM cases below still apply.
* **Triple Ratchet: part of an ML-KEM exchange.** What counts is whether
  the peer has finished the epoch the restored side was in.
  * The peer has not: the restored side had collected chunks, or made a
    ciphertext, that the peer is still waiting for. The exchange picks up
    again (§30.6).
  * The peer has finished it with a key or ciphertext the restored side
    now makes afresh (the restored key owner makes a new key pair, which
    the peer's ciphertext does not match). The two sides' post-quantum keys
    differ, and the restored side's messages fail with `Decrypt` at the
    peer.
  * The peer has finished it, and the restored side has not: for example
    the encapsulator restored to `WaitingForEk(e)` after the key owner had
    read its ciphertext, or the key owner restored to `CtReceiving(e)`
    after the encapsulator had moved on to `EkSending(e + 1)`. The peer's
    messages now use an epoch the restored side never reaches (the
    encapsulation randomness, or the ciphertext, is gone), so every one
    fails with `SessionBehind`. The restored side's messages are still
    read if the save is one exchange back and the restored side took no
    DH step in between. Once the peer has finished a second exchange, it
    has retired the epoch the restored side sends in and refuses every one
    of them as `DuplicateMessage`. No DH step is needed for this. The post-quantum
    ratchet stops on both sides.

  The session has to be replaced in the last two cases. Only the restored
  side gets a clear error: the peer cannot tell its messages from late
  ones and refuses them as `DuplicateMessage`, which applications usually
  drop. An application that sees nothing but `DuplicateMessage` from one
  contact for a long run, with nothing decrypting in between, should treat
  that session as broken. `SessionBehind` is reported before the message
  is authenticated (like `Decrypt`), so anyone who can inject messages can
  cause it: replace the session only when the peer's messages keep failing
  with it and none of them decrypts in between, not on one.

The restore salt is only as fresh as the `rng` given to
`Session::import_encrypted`: an RNG seeded the same way on two restores
gives the same salt and reuses the keystream again. Pass the operating
system's RNG (or one seeded from it), never one restored from storage.

Keeping only the newest save (and the bindings' save marker) remains the
way to keep sessions working; the salt makes it no longer needed for
confidentiality.

### 30.4 Wire format

| encoding | plain | with a restore salt |
|---|---|---|
| ratchet message | `v \| 02 \| header (40) \| ct_len \| ct` | `v \| 08 \| header (40) \| S (32) \| ct_len \| ct` |
| Triple Ratchet message | `v \| 04 \| header \| pq header \| ct_len \| ct` | `v \| 09 \| header \| pq header \| S (32) \| ct_len \| ct` |
| prekey message | flags bit 4 (`0x10`) clear | flags bit 4 set, `S` after the (pq) header(s) of the body |

Kinds `0x08` and `0x09` exist in both wire versions. Flag bit 4 describes
the body of that one prekey message, not the handshake: it is not part of
`InitialMessage`, and `handshake_id` never covers it, so a salted and an
unsalted prekey message of the same handshake have the same id. Unsalted
messages are byte-for-byte unchanged (the regression vectors of §12 still
hold).

Receivers older than this change reject salted messages (`Malformed`):
upgrade both sides together. Without sealed sender, the kind byte and the
32 extra bytes show a server that the sender loaded a session from storage
since its last ratchet step. Apps load their newest save on every start, so
in practice this marks app restarts, not only backup restores. Inside a
padded sealed envelope the kind is hidden, but the 32 bytes move some
messages to the next size bucket.

### 30.6 Restores and the ML-KEM exchange (SCKA)

Without these rules a restore in the middle of an exchange could stall the
post-quantum ratchet for good while messages kept flowing (review of
PR #37, M3): a restored encapsulator went back to waiting for the last key
chunks, while the key owner had moved to `CtReceiving` and sent `None`.
And a restored side that made a new key pair or ciphertext with fresh
randomness sent chunks the peer mixed with those of the one it replaced
(the restored side's first messages are often refused as duplicates, so
the clashing indices never arrive), which rebuilt a wrong payload.

1. **`CtReceiving` keeps sending the key.** The key owner sends `Ek`
   chunks of its key in `CtReceiving(e)` too, instead of `None`. A peer in
   `CtSending(e)` ignores them; a restored peer still in `WaitingForEk(e)`
   finishes the key. The chunk index is not saved in this state; it starts
   again at 0 after a load. Messages sent in `CtReceiving` now carry a
   38-byte chunk where they carried none (post-quantum header 51 bytes
   instead of 13). The chunks are the public key, which the header already
   showed in `EkSending`, so nothing new is revealed.
2. **Chunks carry a payload tag.** Every chunk carries
   `tag = SHA-256("cryptarch_SCKA_ChunkTag" || payload)[0..4]` after its
   index. A decoder collects one tag at a time; a chunk with another tag
   (or a known index with other data) replaces what was collected. A
   rebuilt payload whose tag does not match is dropped and collecting
   starts again. The tag is authenticated with the rest of the header; it
   is not a MAC.
3. **The last payload to arrive wins.** A decoder cannot tell which of two
   payloads is newer: nothing in a chunk survives a restore that would
   order them. Normally the replaced payload's chunks have all arrived
   before the new one's, and a late one only costs the chunks collected
   so far. But a payload still in flight from before the restore, if
   delivered late and in bulk (34 ciphertext chunks in a row after the
   new ones, for example from a long offline queue), is rebuilt instead
   of the new one, and the two sides' keys then differ (`Decrypt`, §30.3).
4. **An invalid ML-KEM key is dropped.** A rebuilt key that fails the
   FIPS 203 check is discarded, and collecting starts again, instead of
   failing every later message. With tags this needs a mix loaded from a
   save made before them, or a faulty peer. A peer that sends an invalid
   key now stalls the post-quantum ratchet without an error; it could
   already stall it by sending no chunks.

Saves made before this change load: their decoders have no tag until the
next chunk arrives, and a mix is caught by the tag check on rebuild.

### 30.5 Open questions for review

1. The ProVerif and Tamarin models in `formal/` do not model storage or restores yet; the
   argument above is a direct one.
2. A DH re-step instead of a salt was considered: a restored sender cannot
   make a new DH chain the receiver can follow (the receiver has moved past
   the keys it would build on) without the receiver keeping older ratchet
   keys and root keys, which costs forward secrecy and protocol changes.
