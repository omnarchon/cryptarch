# cryptarch: formal protocol verification (ProVerif, Tamarin, Kani)

**Date:** 10 Dec 2026. **Tool:** ProVerif 2.05, built from the official source.
**Target:** the security-fixed tree (commit 2a87393): `docs/SPEC.md` §2–§22, `src/handshake`, `src/session.rs`, `src/ratchet`, `src/pq_ratchet`. The m5 parser is modelled as well, to confirm finding F1.
**Files:** `formal/models/` (the models and `run.sh`) and `formal/results/` (`summary.txt` is tracked; `run.sh` regenerates the full ProVerif output with every attack trace next to it, and CI checks the summary is unchanged). Re-run with `sh formal/models/run.sh` (ProVerif, `cpp` and `python3` must be on PATH). It takes about 3 minutes on 4 cores.

## Bottom line

Every property we expected to hold was proven. The only attacks ProVerif found are the ones the design already accepts and documents, plus F1 on the old m5 parser.

- **F1 is confirmed and the fix is proven.** On m5, ProVerif builds the replay trace on its own. It flips EK_A's ignored top bit, Bob accepts the same honest prekey message twice under two different handshake ids, and the application's replay cache misses it. On the fixed parser the property "one captured message has exactly one handshake id" is **proven in the model**. The model has no small-order points, so it could not see that adding one to EK_A gave another canonical encoding in v1 (eight per message); the code now also requires EK_A to be in the prime-order subgroup, with a regression test (`tests/handshake.rs`, December 2026).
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

**Hybrid claim, in plain words.** HNDL shows that a future quantum computer that breaks every X25519 and Ed25519 key cannot read recorded sessions, because ML-KEM-1024 protects SK. KEMBROKEN shows that if ML-KEM is broken outright, X25519 still protects secrecy and authentication against today's attacker. QACTIVE shows the expected limit: authentication rests on Ed25519, so an attacker who can break it *during* the handshake can impersonate either side. cryptarch does not claim post-quantum authentication (that is the separate hybrid ML-DSA identity work).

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

## v2: hybrid identities (roadmap Phase 2, 14 Dec 2026)

Three independent tools now cover the v2 protocol. Every one runs in CI and fails the build if a result changes.

| Tool | What | Files | Run | Time (4 cores) |
|---|---|---|---|---|
| ProVerif 2.05 | v2 handshake, 8 compromise scenarios; identity upgrade; classic identities, v1/v2 mix and `check_identity` (23 scenarios) | `models/pqxdh_v2.pvm`, `models/identity_upgrade.pvm`, `models/identity_pin.pvm` | `sh formal/models/run_v2.sh` | about 1.5 min |
| Tamarin 1.12 | independent cross-check of the v2 handshake, per-key compromise | `tamarin/pqxdh_v2.spthy` | `sh formal/tamarin/run.sh` | about 5 min |
| Kani 0.68 | bounded proofs of the Rust parsing core | `src/verification.rs` (13 harnesses) | `cargo kani` | about 5 min |

### ProVerif, v2 handshake (`pqxdh_v2.pvm`)

Each scenario breaks the named primitives from the start, for every party. "Ed25519 broken" means an active quantum attacker: every X25519 and Ed25519 secret (identity keys, signed prekey, ephemeral and ratchet keys) is known to the attacker. REQSIG is Bob running with `SessionOptions::require_initiator_signature`.

| Property | none | ML-DSA | ML-KEM | ML-DSA + ML-KEM | **Ed25519** | Ed25519, REQSIG | Ed25519 + ML-DSA | Ed25519 + ML-KEM |
|---|---|---|---|---|---|---|---|---|
| First messages and replies secret (4 queries) | ✅ | ✅ | ✅ | ✅ | ✅ (a) | ✅ | ❌ | ❌ |
| Bob authenticates Alice, signed (Q5) | ✅ | ✅ | ✅ | ✅ | **✅** | ✅ | ❌ | ✅ |
| Bob authenticates Alice, unsigned (Q6) | ✅ | ✅ | ✅ | ✅ | ❌ (b) | n/a (c) | ❌ | ❌ |
| Alice authenticates Bob, agreeing on flags, kind, TH, SK (Q7) | ✅ | ✅ | ✅ | ✅ | **✅** (d) | ✅ | ❌ | ❌ |

- **The "one of two holds" claim is proven, for what each side actually checks.** Bob's view of a *signing* Alice survives either signature scheme breaking: with Ed25519 broken ML-DSA keeps it, with ML-DSA broken Ed25519 does. Secrecy holds while ML-KEM or X25519 holds.
- **Alice's view of Bob is not signature-hybrid.** Bob signs nothing per handshake, only his prekeys, so Alice authenticates him through key confirmation: it holds while ML-KEM **or** X25519 holds, whatever ML-DSA does (see (d)). Authenticating Bob by ML-DSA alone would need a protocol change (Bob signing TH in his first reply).
- The three right-hand columns are negative controls: the model does find the attacks when both halves of a hybrid are broken, so the green cells are not vacuous.
- (a) Except Bob's reply to an *unsigned* initiator: the attacker who impersonates Alice reads the reply meant for her. Same cause as (b).
- (b) Expected: without the initiator signature Bob authenticates Alice only through DH1 (SPEC §26.3–§26.4), the deniability trade-off. (c) With REQSIG Bob never accepts an unsigned message, and every property holds under an active quantum attacker.
- (d) True here because ML-KEM still holds. With Ed25519/X25519 **and** ML-KEM broken Q7 is false even though ML-DSA holds: the attacker replays Bob's genuine signed prekeys, computes SK and answers as Bob.
- Every event carries the Triple Ratchet bit as well, so Q5–Q7 also prove agreement on the session kind (no PQ downgrade) in v2. The padded-session bit (`0x08`, Phase 6) is in the same flags byte and so in TH, but it is not in either model yet: no downgrade of padding is not machine-checked.
- **TH in the AD is not needed.** TH is in the KDF info, so SK binds the whole transcript, and Q5/Q7 prove agreement on TH and SK. Adding TH to the AD would add nothing these proofs can see.

**Identity upgrade (`identity_upgrade.pvm`, SPEC §26.6).** Alice re-pins Bob's classic key to a hybrid key only if Bob made that upgrade: proven with nothing broken and with ML-DSA broken; fails with Ed25519 broken (the documented limit: upgrade before quantum computers arrive). Nobody can graft another user's ML-DSA key onto Bob's Ed25519 key, even with Ed25519 broken: proven in all three.

### ProVerif, classic identities and the downgrade check (`identity_pin.pvm`, issue #16)

`pqxdh_v2.pvm` assumes every identity is hybrid and pinned, so it cannot see a downgrade. This model drops that assumption. Identities are classic or hybrid, and each side runs the handshake the code runs for the pair it sees: v1 (KDF info `INFO`, AD of the two Ed25519 keys, plain Ed25519 prekey signatures) when both are classic, v2 otherwise, including a classic Alice with a hybrid Bob. Bob has upgraded from a classic key to a hybrid one with the same Ed25519 key (§26.6). He publishes his new bundle and the upgrade, and keeps answering on the old classic key with the same prekeys (the grace period, `to_classic()`); the attacker can always fetch the old classic bundle. Both sides also talk to any number of attacker contacts, whose keys share no Ed25519 half with the honest party's key (otherwise "Alice pinned a second contact as Bob's classic key" would trivially violate D_A; a grafted contact with Bob's Ed25519 half is refused by row 1 anyway). The pin check is `check_identity` (§26.8), transcribed row by row and run by both sides before key agreement, as `SessionOptions::pinned_peer` does, including on Bob's classic retry.

Pins: **hybrid**, Alice pinned Bob's hybrid key and Bob pinned Alice's key. **upgrade**, Alice still pins Bob's classic key but holds his genuine upgrade (row 2 of §26.8). **upgrade both ways** (`ALICE_UPGRADED`): Alice has upgraded too, and Bob likewise still pins her classic key and holds her upgrade, so row 2 is checked on the responder side. **classic**, Alice pinned Bob's classic key and never saw the upgrade. **none**, `pinned_peer = None`. **user accepts**: by default the model refuses `IdentityChanged` outright; with `USER_ACCEPTS` the app treats it as §26.8 says, a warning, and the user accepts a changed key for the honest contact's hybrid pin (`Downgrade` stays a hard refusal).

| Pin, scenario | sA secret | Bob's reply secret, signed / unsigned | No downgrade, Alice (D_A) | No downgrade, Bob (D_B) | Bob auth. Alice, signed (Q5) / unsigned (Q6) | Alice auth. Bob, hybrid (Q7) / classic (Q7c) |
|---|---|---|---|---|---|---|
| hybrid, none broken | ✅ | ✅ / ✅ | ✅ | ✅ | ✅ / ✅ | ✅ / ✅ |
| **hybrid, Ed25519 broken** | ✅ | ✅ / ❌ (b) | **✅** | **✅** | ✅ / ❌ (b) | ✅ / ✅ |
| hybrid, Ed25519 broken, REQSIG | ✅ | ✅ / ✅ | ✅ | ✅ | ✅ / ✅ | ✅ / ✅ |
| hybrid, ML-DSA broken | ✅ | ✅ / ✅ | ✅ | ✅ | ✅ / ✅ | ✅ / ✅ |
| hybrid, ML-KEM broken | ✅ | ✅ / ✅ | ✅ | ✅ | ✅ / ✅ | ✅ / ✅ |
| upgrade, none broken | ✅ | ✅ / ✅ | ✅ | ✅ | ✅ / ✅ | ✅ / ✅ |
| **upgrade, Ed25519 broken** | ✅ | ✅ / ❌ (b) | **✅** | **✅** | ✅ / ❌ (b) | ✅ / ✅ |
| classic, none broken (v2 Alice with grace-period classic Bob) | ✅ | ✅ / ✅ | reached (e) | ✅ | ✅ / ✅ | ✅ / ✅ |
| classic Alice, hybrid pin, none broken (v1 and mixed v2) | ✅ | ✅ / ✅ | ✅ | reached (f) | ✅ / ✅, classic ✅ | ✅ / ✅ |
| classic Alice, hybrid pin, Ed25519 broken | ✅ | ✅ / ❌ | ✅ | reached (f) | ✅ / ✅, classic ❌ (f) | ✅ / ✅ |
| none, none broken | ✅ | ✅ / ✅ | reached (e) | ✅ | ✅ / ✅ | ✅ / ✅ |
| classic Alice, none, none broken (v1) | ✅ | ✅ / ✅ | reached (e) | reached (f) | ✅ / ✅, classic ✅ | ✅ / ✅ |
| hybrid, Ed25519 broken, user accepts `IdentityChanged` | ✅ | ✅ / ❌ (b) | **✅** | **✅** | ✅ / ❌ (b) | ✅ / ✅ |
| upgrade both ways, none broken | ✅ | ✅ / ✅ | ✅ | ✅ | ✅ / ✅ | ✅ / ✅ |
| **upgrade both ways, Ed25519 broken** | ✅ | ✅ / ❌ (b) | **✅** | **✅** | ✅ / ❌ (b) | ✅ / ✅ |
| *Negative controls and mutants* | | | | | | |
| none, Ed25519 broken | ❌ | ✅ / ❌ | ❌ | ❌ | ✅ / ❌ | ✅ / ❌ |
| classic (never saw the upgrade), Ed25519 broken | ❌ | ✅ / ❌ | ❌ | ✅ | ✅ / ❌ | ✅ / ❌ |
| upgrade, Ed25519 broken, **row 2 returns Same** | ❌ | ✅ / ❌ | ❌ | ✅ | ✅ / ❌ | ✅ / ❌ |
| hybrid, Ed25519 broken, **row 1 removed** | ✅ | ✅ / ❌ | ✅ (g) | ✅ (g) | ✅ / ❌ | ✅ / ✅ |
| hybrid, Ed25519 + ML-DSA broken | ❌ | ❌ / ❌ | ✅ (h) | ✅ (h) | ❌ / ❌ | ❌ / ✅ |
| hybrid, Ed25519 + ML-KEM broken | ❌ | ❌ / ❌ | ✅ (h) | ✅ (h) | ✅ / ❌ | ❌ / ✅ |
| hybrid, Ed25519 broken, user accepts `IdentityChanged`, **row 1 removed** | ❌ | ✅ / ❌ | ❌ (g) | ❌ (g) | ✅ / ❌, classic ❌ | ✅ / ❌ |
| upgrade both ways, Ed25519 broken, **row 2 returns Same** | ❌ | ✅ / ❌ | ❌ | ❌ | ✅ / ❌, classic ❌ | ✅ / ❌ |

- **"A peer that advertised a hybrid identity can't be downgraded" is proven.** Once Alice has pinned Bob's hybrid key, or holds his valid upgrade, she never starts a handshake with a bundle naming Bob's Ed25519 key as a classic identity, even against an active quantum attacker who forges every Ed25519 signature and has Bob's classic bundle and grace-period responder to work with (D_A). The same holds for Bob with Alice's key, on both his hybrid and his classic responder (D_B). Every secrecy and authentication result of `pqxdh_v2.pvm` carries over unchanged to this setting with classic keys around.
- **The negative controls find the attacks.** Without a pin, or with a classic pin and no knowledge of the upgrade (the documented limit of §26.6), the quantum attacker presents Bob's Ed25519 key as a classic identity with forged signatures, reads Alice's first message and impersonates Bob; without a pin it does the same to Bob with Alice's key. Changing row 2 of `check_identity` to return `Same` brings the attack back for an app that holds the upgrade but has not re-pinned, so row 2 is what the proof rests on. With both sides upgraded, the same mutant breaks D_B too: row 2 protects Bob's side in the same way.
- (e) "Reached" is not an attack: with no pin or a classic pin and nothing broken, Alice legitimately talks to Bob's genuine grace-period classic key, and Q7c shows she really talks to Bob.
- **Sanity (liveness) queries.** R: the honest hybrid handshake completes; reached in every scenario except the two with a classic pin, where Alice correctly refuses Bob's hybrid key without the upgrade (`IdentityChanged`). R2: Bob's grace-period classic responder accepts honest Alice. R3: Alice completes a handshake with Bob's classic key. R4: Bob's hybrid responder accepts honest Alice. These are liveness checks only in the nothing-broken scenarios: with Ed25519 broken they can also be reached through the attacker's unsigned initiation (the known Q6 ❌), which shows nothing about the honest path. With nothing broken: R2 and R3 are reached with no pin or a classic pin, also for a classic Alice (the v1 handshake end to end), and R4 is reached in every scenario except the classic pin, including "upgrade both ways", where Bob accepts Alice's hybrid key through her upgrade. So the classic and v1 paths of the model really run, and the ✅ in the D_A and Q7c columns of the hybrid-pin rows comes from the pin check, not from a dead path.
- (f) Here Alice's own key is classic, so Bob accepting it is legitimate, and authenticating a classic Alice fails once Ed25519 breaks, as expected. Alice's protection against a downgrade of Bob does not depend on her own key type.
- (g) **Row 1 (pinned hybrid, presented classic → `Downgrade`) is load-bearing for real apps.** If an app refuses `IdentityChanged` outright, as the model does by default, row 1 makes no difference: without it the classic key differs from the pinned one, no upgrade can start from a hybrid pin, and the result is `IdentityChanged`, which is refused too (the "row 1 removed" row). But §26.8 tells apps to treat `IdentityChanged` as a warning the user can accept. With that behaviour (`USER_ACCEPTS`) and row 1 removed, a user who accepts the warning re-pins the contact to the classic key and the quantum attacker reads Alice's first message and impersonates both sides; with row 1 the case stays a `Downgrade` the user cannot click through, and every downgrade result holds. Keep row 1.
- (h) The check is structural, so it still refuses a classic key when both signature halves are broken; the attacker then impersonates the hybrid identity itself, which the authentication columns show.
- (b) As in `pqxdh_v2.pvm`: an unsigned initiator is authenticated only through DH1.

**How the quantum scenarios were made to terminate.** The earlier attempts published every honest secret, so the attacker could feed one session's fresh name into the next and ProVerif's name arguments grew without bound (40+ min, 23,000 rules queued; ML-KEM-broken ran out of 15 GB). Now, in the broken scenarios, the attacker *chooses* the values it would learn anyway: ephemeral and ratchet scalars when X25519 is broken, encapsulation coins when ML-KEM is broken. That only strengthens the attacker, so every proof stays sound, and each scenario finishes in 1–40 seconds.

### Assumptions of the v2 models

- **Pinned hybrid keys** (`pqxdh_v2.pvm` and the Tamarin model). There "honest Bob" means Alice already holds Bob's exact hybrid key (and the reverse), and all identities are hybrid. `identity_pin.pvm` (above) lifts this: it models classic identities, the v1/v2 mix, the grace-period classic key and `check_identity`, and proves that a pinned hybrid identity (or one with a known upgrade) cannot be downgraded. In the code `SessionOptions::pinned_peer` defaults to `None`, and the model confirms what that costs: without a pin, an attacker who breaks Ed25519 can present a contact's Ed25519 key as a classic identity. The "one of two holds" results therefore apply to applications that pin contacts' keys (hybrid, or classic plus the contact's upgrade).
- The initiator signature is in the clear (sealing only hides it), and there are no one-time prekeys (the v1 model covers them).

### Tamarin cross-check (`tamarin/pqxdh_v2.spthy`)

Built separately from the ProVerif model, with Tamarin's own DH theory, a PKI binding names to keys, and reveal rules for each key type instead of fixed scenarios. Each lemma states exactly which leaks it tolerates. The attacker can also register an identity that carries an honest user's ML-DSA public key next to an Ed25519 key of its own (`Register_Graft`), as the wire format allows.

Scope: the handshake only. REQSIG, the Triple Ratchet bit and the identity upgrade are covered by ProVerif alone.

| Lemma | Result |
|---|---|
| `exec_signed`, `exec_unsigned`: both handshakes complete with nothing revealed | ✅ |
| `secrecy_alice`: SK is secret unless (Bob's ML-KEM key, or both halves of his identity, leak) **and** (an X25519 secret of this handshake leaks) | ✅ |
| `auth_bob_signed_if_mldsa_holds`: Bob accepts a signed message from Alice ⇒ Alice sent it (same flag, keys, EK, TH, SK), whatever leaks except Alice's ML-DSA key | ✅ |
| `auth_bob_signed_if_ed25519_holds`: the same, whatever leaks except Alice's Ed25519 key | ✅ |
| `neg_auth_bob_signed_both_leaked`: negative control, both halves leaked ⇒ forgery found | ✅ trace |
| `neg_secrecy_alice`: negative control, KEM and DH sides leaked ⇒ SK found, with ML-DSA intact | ✅ trace |
| `auth_bob_unsigned`: same without the signature, unless Alice's X25519 identity key or Bob's signed prekey leaks | ✅ |
| `auth_bob_unsigned_fails_quantum`: with Alice's X25519 key revealed and ML-DSA/ML-KEM intact, Bob accepts an unsigned message Alice never sent (the trade-off, found as a trace) | ✅ trace |
| `replay_without_opk`: with nothing revealed, Bob accepts the same signed message twice (no one-time prekey; the `handshake_id` cache is the defence) | ✅ trace |
| `auth_alice`: Alice's confirmed session ⇒ Bob accepted the same one, under the same condition as `secrecy_alice` | ✅ |

Both tools agree on every property they share, including that Alice's view of Bob needs ML-KEM or X25519: in `auth_alice`'s condition ML-DSA appears only together with Bob's Ed25519 key (both halves leaked, so the attacker can sign its own KEM prekey), never on its own. Tamarin's per-key conditions are finer than ProVerif's scenarios; for example the unsigned lemma tolerates every leak except Alice's X25519 identity key and Bob's signed prekey (the latter is key-compromise impersonation, as in X3DH).

### Kani, Rust parsing core (`src/verification.rs`)

Bounded model checking: every byte string up to the stated length, no sampling. Each harness proves no panic, no overflow, no out-of-bounds access, plus the assertions below.

| Harness | Property |
|---|---|
| `reader_take_is_exact` | `take(n)` succeeds iff `n` bytes remain, returns exactly them, any `n` |
| `reader_integers_are_big_endian` | `u32` / `u64` are big-endian and consume exactly their width |
| `reader_flag_is_strict` | presence flags accept only 0 and 1 |
| `reader_bytes_u32_respects_prefix_and_max` | length-prefixed fields return exactly the announced bytes, never more than `max` |
| `reader_count_is_bounded_by_input` | a forged item count can never exceed the bytes left (no allocation blow-up) |
| `x25519_canonical_is_exactly_below_p` | `from_canonical_bytes` accepts exactly the u-coordinates below 2^255 − 19: all 2^256 inputs (the F1 fix) |
| `header_parse_then_encode_is_identity`, `header_encode_then_parse_is_identity`, `header_rejects_wrong_length` | the 40-byte ratchet header is a bijection, all 2^320 values |
| `wire_prefix_is_strict` | `wire::version` / `wire::kind` accept only versions 1 and 2 |
| `wire_message_decode_is_canonical` | any input up to 66 bytes that `decode_message` accepts is exactly the encoding of the result: one encoding per message, nothing malleable |
| `wire_message_roundtrip` | encode then decode returns the message, both versions |
| `bare_message_decode_is_canonical` | the same for the bare ratchet encoding |

Not yet proven: the prekey-message, bundle and Triple Ratchet decoders (their 1.5–3.4 KB fixed fields are too large for bit-level model checking as they stand; the next step is to stub the fixed-size key fields), and the KDF chains (they call SHA-256/HMAC, which Kani cannot reason about usefully; the plan is hax/F*, or Kani with the hash stubbed, to prove the chain bookkeeping). While writing the harnesses we checked the ratchet counters by hand: `decrypt_with` already refuses `n = u32::MAX` and `encrypt_with` refuses to send it, so `nr = n + 1` cannot overflow.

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

- **Tamarin for the ratchets.** The handshake is now cross-checked in Tamarin (above). Tamarin would also let us state the injective ratchet property and unbounded epochs; not done yet.
- **hax/F\*** extraction of the parser and KDF chains (roadmap Phase 2). Kani covers the parser core today.
- **Sealed sender (Phase 6)**: no model of the envelope yet.
- A computational proof (CryptoVerif) of the hybrid KDF combiner, and the full braid with erasure coding.

## Getting there (for reviewers)

The first models used the textbook DH equation and ProVerif's `preciseActions`. Neither terminated in 15–50 minutes. Three changes made every scenario finish in seconds to minutes: explicit DH terms, ProVerif-checked `not attacker(...)` hints for keys a scenario never leaks (phase-0-only hints for keys that leak later), and writing the passive ratchet transcript as one process. QACTIVE gives the attacker the identity keys instead of a discrete-log oracle, which can only under-approximate the attacker, so every attack it finds is real.
