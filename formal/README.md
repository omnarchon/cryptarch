# pqratchet: formal protocol verification (ProVerif)

**Date:** 10 Dec 2026. **Tool:** ProVerif 2.05, built from the official source.
**Target:** the security-fixed tree (commit 2a87393): `docs/SPEC.md` §2–§22, `src/handshake`, `src/session.rs`, `src/ratchet`, `src/pq_ratchet`. The m5 parser is modelled as well, to confirm finding F1.
**Files:** `formal/models/` (the models and `run.sh`) and `formal/results/` (`summary.txt` is tracked; `run.sh` regenerates the full ProVerif output with every attack trace next to it, and CI checks the summary is unchanged). Re-run with `sh formal/models/run.sh` (ProVerif, `cpp` and `python3` must be on PATH). It takes about 3 minutes on 4 cores.

## Bottom line

Every property we expected to hold was proven. The only attacks ProVerif found are the ones the design already accepts and documents, plus F1 on the old m5 parser.

- **F1 is confirmed and the fix is proven.** On m5, ProVerif builds the replay trace on its own. It flips EK_A's ignored top bit, Bob accepts the same honest prekey message twice under two different handshake ids, and the application's replay cache misses it. On the fixed parser the property "one captured message has exactly one handshake id" is **proven**.
- **Handshake.** Secrecy, mutual authentication (Bob's view and Alice's after key confirmation), agreement on the session kind (no PQ downgrade), and injectivity with a one-time prekey are all proven. The handshake stays secret if **either** X25519 **or** ML-KEM-1024 holds (hybrid security). Forward secrecy holds after identity keys leak.
- **Ratchets.** Forward secrecy and post-compromise security are proven for the Double Ratchet. The Triple Ratchet (SPQR) also **heals against a quantum attacker**: once a fresh ML-KEM-768 epoch completes after a compromise, messages are secret again, even though every X25519 key is broken. The classic Double Ratchet never heals in that setting. That is the measured value of `experimental-spqr`.
- **No new vulnerabilities found.**

## Results

✅ proven · ❌ attack found (expected, see the notes) · ⚠️ not proven by the tool

### Handshake (`pqxdh.pvm`): unbounded sessions, active network attacker

Scenarios. **NONE**: no compromise. **FS**: after the sessions, both identity keys leak. **FSALL**: identity keys, the signed prekey and the last-resort ML-KEM prekey all leak. **HNDL**: "harvest now, decrypt later": every X25519/Ed25519 secret leaks afterwards, including ephemerals and one-time prekeys. **KEMBROKEN**: the attacker decapsulates any ML-KEM ciphertext, from the start. **QACTIVE**: an active quantum attacker holds the identity keys from the start.

| Property | NONE | FS | FSALL | HNDL | KEMBROKEN | QACTIVE |
|---|---|---|---|---|---|---|
| First message secret, genuine one-time prekey | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ (5) |
| First message secret, any OPK the server hands out | ✅ | ✅ | ❌ (1) | ✅ | ✅ | ❌ |
| First message secret, no one-time prekey | ✅ | ✅ | ❌ (2) | ✅ | ✅ | ❌ |
| Bob's reply secret (both cases) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| Bob authenticates Alice, agreeing on kind, keys and SK (no PQ downgrade) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| …injectively, with a one-time prekey (no replay) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| …injectively, without one | ❌ (3) | ❌ | ❌ | ❌ | ❌ | ❌ |
| Alice authenticates Bob once his reply decrypts | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| One captured prekey message ⇒ one handshake id (replay cache works) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ (4) |
| **Same, m5 parser** | **❌ F1** | | | | | |

1. One-time X25519 prekeys are unsigned (SPEC §4, as in Signal). A malicious server can hand Alice its own OPK. Forward secrecy then falls back to the no-OPK level. This is a known PQXDH property (the same as the server withholding OPKs), not a new issue.
2. Without a one-time prekey, the first message's forward secrecy depends on deleting the signed prekey and the last-resort KEM prekey. Leak those, together with the identity keys, and it is gone. Bob's reply still stays secret, because it uses fresh ratchet keys. This is why SPEC §8 recommends rotating signed prekeys.
3. Expected and documented (SPEC §8): without a one-time prekey the same message can be accepted twice. The application's `handshake_id` cache is the defence, and the row above proves that the cache can no longer be bypassed.
4. Under QACTIVE the attacker *is* Alice (it has her identity key), so it can make as many prekey messages as it likes.
5. The QACTIVE model gives the attacker only the identity keys, so it cannot break the genuine one-time prekey and ProVerif reports this cell as secret. A real quantum attacker breaks that X25519 key too and reads the message (it has forged Bob's ML-KEM prekey signature), so the cell is marked ❌.

**Hybrid claim, in plain words.** HNDL shows that a future quantum computer that breaks every X25519 and Ed25519 key cannot read recorded sessions, because ML-KEM-1024 protects SK. KEMBROKEN shows that if ML-KEM is broken outright, X25519 still protects secrecy and authentication against today's attacker. QACTIVE shows the expected limit: authentication rests on Ed25519, so an attacker who can break it *during* the handshake can impersonate either side. pqratchet does not claim post-quantum authentication (that is the separate hybrid ML-DSA identity work).

### Ratchets (`gen_ratchet.py`): one session, 7 steps, 8 message keys

Steps: S1 Alice→Bob (m1a, m1b, Alice's ML-KEM-768 key), S2 Bob→Alice (m2, encapsulation), S3 (m3), S4 (m4, Bob's new KEM key), S5 (m5, encapsulation), S6 (m6), S7 (m7). "Cut n" = Alice's whole device state leaks right after step n. "+Q" = afterwards every X25519 key is broken as well.

| Scenario | m1a | m1b | m2 | m3 | m4 | m5 | m6 | m7 |
|---|---|---|---|---|---|---|---|---|
| Double Ratchet, no compromise (also +Q) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Double Ratchet, cut 1 | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Double Ratchet, cut 3 | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ |
| Double Ratchet, cut 5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| Double Ratchet, cut 1 +Q | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Double Ratchet, cut 3 +Q | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| Triple Ratchet, no compromise (also +Q) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Triple Ratchet, cut 1 / 3 / 5 | as Double Ratchet: each heals after one message | | | | | | | |
| **Triple Ratchet, cut 1 +Q** | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | **✅** | **✅** |
| **Triple Ratchet, cut 3 +Q** | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | **✅** | **✅** |
| Triple Ratchet, cut 5 +Q | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ (6) |

Reading the table:
- **Forward secrecy** ✅: no compromise ever exposes a message sent before it (every left-of-cut cell is green).
- **Post-compromise security (classical)** ✅: exactly one message is exposed after a compromise, namely the peer's next reply, which still uses Alice's stolen ratchet key. Everything after Alice's next fresh DH key is secret.
- **Post-compromise security against a quantum attacker**: the Double Ratchet never recovers. The Triple Ratchet recovers at the first message keyed from an ML-KEM epoch whose key pair was made after the compromise (m6). Messages in between ride on the PQ chain of an epoch whose secret the attacker stole or could decapsulate.
- **No compromise, quantum later** ✅ for both ratchets: the root key descends from SK, which ML-KEM-1024 protects.
- (6) After cut 5 the attacker holds the epoch-2 secret. The next epoch (3) would heal, but it lies beyond the 7 modelled steps.

### Ratchet message authenticity (`ratchet_auth.pvm`): active attacker, S1–S3

| Property | Double Ratchet | Triple Ratchet |
|---|---|---|
| Every accepted message was sent by the peer with that number and content (no forgery, no reflection, also on the skipped-key path) | ✅ | ✅ |
| Same, injectively (each accepted at most once) | ⚠️ | ⚠️ |

ProVerif cannot prove the injective form here. That is a known weakness of its injectivity check on unreplicated processes, not an attack: no trace was found. Replay rejection of ratchet messages rests on the counters and the skipped-key cache. It is covered by the test suite (replay of every message is refused) and by the review's sweep, not by this proof.

## Modelling assumptions (plain language)

What the proofs assume. Anything outside these is not covered.

1. **Perfect cryptography (symbolic model).** X25519, Ed25519, ML-KEM, HKDF/HMAC and ChaCha20-Poly1305 are ideal: no partial leaks, no algebraic shortcuts beyond what is modelled. Bugs inside the crypto crates, side channels and implementation errors are out of scope; those are covered by the tests, fuzzing, dudect and the review.
2. **Diffie-Hellman.** It is modelled with explicit "shared secret" terms instead of the usual equation, so that ProVerif terminates. The attacker learns a DH secret exactly when it holds one of the two private keys. Small-subgroup and non-canonical points are not modelled, except EK_A's top bit, which is modelled explicitly for F1. The code rejects all-zero outputs. Honest identities act in only one role (Alice initiates, Bob responds); the attacker's identities act in both.
3. **ML-KEM.** IND-CCA with K bound to the encapsulation key. A ciphertext that does not decapsulate aborts. In the real code implicit rejection gives a random key that AEAD then rejects, which has the same effect.
4. **KDFs.** Each KDF is modelled as a separate random function (domain separation by labels is assumed correct). The first-message and reply keys are simplified to `H(SK, ratchet DH, …)`, which keeps the same dependencies as `KDF_RK`/`KDF_CK`.
5. **Prekey ids.** Prekeys are identified by their public keys. The real code uses unsigned u32 ids; the review's I5 explains why that is harmless.
6. **One-time prekey deletion.** Each one-time prekey can be used by at most one accepted session. This is the code's "delete after the first message decrypts" rule.
7. **Ratchet models.** They cover one session, unrolled for 7 steps; nothing is claimed beyond that horizon. In the secrecy models the network is passive (the attacker reads everything but injects nothing). That is the standard setting for FS and PCS, since healing needs one exchange the attacker leaves alone. Active injection is covered separately, for the first 3 steps, by the authenticity model. The SCKA is modelled as one whole ML-KEM key or ciphertext per message. Erasure coding, chunk loss and out-of-order delivery are not modelled. Those are covered by the test suite (30% loss, reordering).
8. **State compromise** means the full device state at that moment: root key, chain keys, the current ratchet private key, the SPQR root and chains, and any pending ML-KEM secret key. Already-deleted keys are gone (so F2's freed-memory issue is assumed fixed).
9. **Downgrade** is modelled as the PQ flag and the AD label. Bob still accepts classic sessions by design (review I2). The proof shows that an attacker cannot turn a PQ session into a classic one, not that classic sessions are refused.

## Not done

- **Tamarin.** ProVerif already covers every property asked for, so Tamarin would mainly add an independent cross-check. Tamarin is better at unbounded ratchet state and the precise replay/deletion semantics (it would let us state the injective ratchet property and unbounded epochs). Suggested as a follow-up if you want a second tool.
- A computational proof (CryptoVerif) of the hybrid KDF combiner, and the full braid with erasure coding.

## Getting there (for reviewers)

The first models used the textbook DH equation and ProVerif's `preciseActions`. Neither terminated in 15–50 minutes. Three changes made every scenario finish in seconds to minutes: explicit DH terms, ProVerif-checked `not attacker(...)` hints for keys a scenario never leaks (phase-0-only hints for keys that leak later), and writing the passive ratchet transcript as one process. QACTIVE gives the attacker the identity keys instead of a discrete-log oracle, which can only under-approximate the attacker, so every attack it finds is real.
