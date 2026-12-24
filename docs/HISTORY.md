# pqratchet: project history and roadmap

> **Renamed.** The project is now called **Cryptarch** (repository `omnarchon/cryptarch`, crates `cryptarch*`). This file is a record of what happened, so it keeps the old name and the old links; see the CHANGELOG entry "Renamed: pqratchet is now Cryptarch".

Last updated 14 December 2026. Dates are India time (IST) and were checked
against the git log and the pull requests. Some sources mentioned below
(plans, review reports, probe tests) live in the project's working files,
not in this repository.

**pqratchet is experimental and has not been audited by an outside firm. Do
not use it to protect real people yet.**

---

## 1. What pqratchet is, in one paragraph

pqratchet is a Rust library for end-to-end encrypted chat, in the style of
the Signal app, that is also designed to resist future quantum computers.
"End-to-end" means only the people talking hold the keys; the server only
ever sees scrambled bytes. The worry it addresses is **"harvest now, decrypt
later"**: someone records encrypted traffic today and decrypts it years from
now on a quantum computer. pqratchet's answer is to use a classic algorithm
and a post-quantum algorithm *together* ("hybrid"), so an attacker has to
break both. It does not invent any cryptography of its own. It assembles
well-reviewed building blocks according to published specifications, then
tests, proves and reviews the result.

## 2. Timeline at a glance

| Date (2026) | What happened |
|---|---|
| 7 Dec | Original plan written. Milestones M0 (foundations) and M1 (handshake) built. |
| 8 Dec | M2 (Double Ratchet), M3 (sessions, wire format, chat demo), M4 (post-quantum Triple Ratchet). |
| 9 Dec | M5 (hardening). **Release 0.1.0-alpha** committed and tagged `v0.1.0-alpha` (commit `0f33426`); GitHub repo created. Not published to crates.io. |
| 10 Dec | In-house adversarial security review: 3 issues found and fixed (commit `2a87393`). ProVerif formal models written ([PR 1](https://github.com/kya-chahiye/pqratchet/pull/1)). v2 roadmap written. Phase 1 (hybrid identities) built ([PR 2](https://github.com/kya-chahiye/pqratchet/pull/2)). Full test battery built ([PR 3](https://github.com/kya-chahiye/pqratchet/pull/3)). |
| 11 Dec | PR 1 (formal proofs) merged. |
| 12 Dec | PR 2 (Phase 1) merged after review fixes. The test battery (PR 3) was merged into the Phase 1 branch by mistake, seconds after PR 2, so it was re-opened against main as PR 4. |
| 14 Dec | Test battery merged to main ([PR 4](https://github.com/kya-chahiye/pqratchet/pull/4)). Phases 4, 5, 6 and 7 opened as PRs 5 to 8; Phase 2 as PR 9. Each got an independent review and fixes. **PR 7 (Phase 6) and PR 9 (Phase 2) merged.** GitHub Actions blocked by billing, so [PR 10](https://github.com/kya-chahiye/pqratchet/pull/10) was merged to pause automatic CI runs until January ([issue 11](https://github.com/kya-chahiye/pqratchet/issues/11)). Follow-up work filed as issues 12 to 34. |

## 3. The rules we followed

These were set in the original plan and carried into the v2 roadmap.

1. **Never write our own cryptography.** Every primitive comes from a
   maintained, widely used crate (mostly RustCrypto and dalek, with libcrux
   and OpenMLS later). Our job is careful assembly.
2. **Follow published specifications.** Signal's PQXDH, Double Ratchet and
   SPQR (Triple Ratchet) documents; later RFC 10073 (hybrid signatures),
   RFC 9420 (MLS group chats) and the IETF KEYTRANS draft (key
   transparency).
3. **If the spec doesn't say, stop and ask.** Every deviation from a spec is
   written down in `docs/SPEC.md` with the reason.
4. **Write the spec and threat model first** (`SPEC.md`, `THREAT_MODEL.md`),
   so reviewers can compare what we meant with what we built.
5. **Label it experimental** until an outside expert has reviewed it.
   Versions stay `0.x`; risky new parts sit behind feature flags.
6. **Licence:** Apache-2.0 OR MIT. Signal's own code is AGPL, which can't go
   into an Apache/MIT library, so we read Signal's published specifications
   instead of its code.
7. **Prove it fails safely, not just that it works.** Known-answer test
   vectors, fuzzing, timing checks, memory-wiping checks, formal proofs.
8. **Nothing is committed, pushed or merged without the project owner's
   go-ahead.**

### The review loop used for every phase

From the Phase 1 work onward (PR 2 and PRs 5 to 9), pieces of work went
through the same loop:

1. **Build** the phase on its own branch and open a pull request.
2. **Independent adversarial review.** A separate reviewer reads the code
   fresh (not the PR description) and tries to break it. Every finding comes
   with a **probe test**: a small test that *passes when the problem is
   real*. Probes are kept out of the PR, in the project files.
3. **Fix**, then **re-review**: the reviewer re-runs the old probes (they
   should now fail) and writes new ones for anything the fix introduced.
4. Repeat until the reviewer is satisfied, then **merge**. Leftover items
   become GitHub issues.

The loop was not followed perfectly on 14 December, and it's worth being
honest about that: PR 7 was merged before its re-review finished (the
re-review came afterwards and found the fixes held), and PR 9's last small
fix commit was merged without another review. PRs 1, 3 and 4 have no
written review on record, and PR 2's review exists only in the project's
working files (none of it is on GitHub).

Since 14 December, GitHub Actions has been blocked by billing, so merges
rely on checks run **locally**. Those local runs covered format, lint, tests
and docs, but not everything CI does: the long-running jobs (fuzzing, Miri,
Kani, ProVerif, Tamarin) were not all re-run for every merge. Issue 11
tracks turning CI back on and re-running everything on main.

## 4. Version 1: the original plan (7 to 9 December)

**Goal:** one thing done well, secure one-to-one chat that is quantum-safe
from the first message. Out of scope for v1: servers, group chats,
multi-device, hiding metadata, bindings for other languages.

How a message gets its key in v1, in plain terms:

- **Handshake (PQXDH).** Two strangers agree on a first secret using
  X25519 (classic) plus ML-KEM (post-quantum). Bob publishes a "prekey
  bundle" on the server so Alice can start even while he is offline.
- **Double Ratchet.** Every message gets a fresh key, and old keys are
  deleted. Stealing today's key doesn't reveal yesterday's messages
  (*forward secrecy*) and soon stops working (*post-compromise security*).
- **Triple Ratchet (SPQR).** Adds post-quantum key exchanges *during* the
  chat, so the conversation stays quantum-safe after the handshake, not just
  at the start. ML-KEM keys are big, so they are split into chunks and
  carried alongside normal messages.

| Milestone | What was built | Snapshot |
|---|---|---|
| M0 | Foundations: thin wrappers around X25519, ML-KEM, ChaCha20-Poly1305, HKDF, Ed25519, checked against official test vectors (RFCs, NIST, Wycheproof) | No separate snapshot; included in `pqratchet-m1.zip` |
| M1 | PQXDH handshake | `pqratchet-m1.zip` (7 Dec) |
| M2 | Double Ratchet, with handling for lost, late and out-of-order messages | `pqratchet-m2.zip` (8 Dec) |
| M3 | Sessions, versioned wire format, encrypted storage, safety numbers, a two-terminal chat demo, first fuzzers | `pqratchet-m3.zip` (8 Dec) |
| M4 | Post-quantum Triple Ratchet, behind the `experimental-spqr` flag | `pqratchet-m4.zip` (8 Dec) |
| M5 | Hardening: constant-time checks, timing tests, benchmarks, full API docs, supply-chain checks | `pqratchet-m5.zip` (9 Dec) |
| M6 | Paid outside audit | **Moved** to Phase 3 of the v2 roadmap |

**Result:** release **0.1.0-alpha** on 9 December (commit `0f33426`, tag
`v0.1.0-alpha`). It was not published to crates.io.

## 5. Hardening 0.1.0-alpha (10 to 14 December)

### 5.1 Adversarial security review (10 December)

We attacked our own code: read all of it as an attacker and wrote
proof-of-concept attacks in a separate crate. The fixes are listed under "Security" in
[CHANGELOG.md](../CHANGELOG.md).

- **No break of the cryptography.** A sweep that flipped every single bit of
  ordinary messages was rejected every time.
- **Three implementation issues, all fixed** in commit `2a87393`:
  - **F1 (medium):** one bit of the first message could be flipped without
    being noticed, which let an attacker replay that message past the
    replay check. Fixed by refusing the non-standard encoding.
  - **F2 (low):** some deleted keys were left behind in freed memory. Fixed,
    plus a new `leak-checks` tool that scans freed memory in CI.
  - **F3 (low):** forged messages cost the receiver about 500× more work
    than they should. Reduced (about half for classic sessions, about a quarter for
    post-quantum ones); the rest is
    inherent to the design.

### 5.2 Formal proofs, version 1 ([PR 1](https://github.com/kya-chahiye/pqratchet/pull/1), merged 11 December)

A *formal proof* uses a tool (here ProVerif) to check a mathematical model of
the protocol against every possible attacker move, not just the attacks we
thought of. Results: [formal/README.md](../formal/README.md).

- Every property we expected to hold was proven: secrecy, mutual
  authentication, no silent downgrade from post-quantum to classic, forward
  secrecy and post-compromise security.
- The handshake stays secret if **either** X25519 **or** ML-KEM holds.
- The Triple Ratchet **heals against a quantum attacker** after a
  compromise; the classic Double Ratchet does not. This is the measured
  value of the post-quantum ratchet.
- ProVerif reproduced F1 on the old code (the model included that detail on
  purpose) and proved the fix.
- The proofs are wired into CI (`.github/workflows/proverif.yml`), which is
  currently paused (see issue 11).

### 5.3 Full test battery ([PR 3](https://github.com/kya-chahiye/pqratchet/pull/3) and [PR 4](https://github.com/kya-chahiye/pqratchet/pull/4), merged to main 14 December)

- **Property tests:** random conversations over a hostile network (drops,
  reordering, duplicates, replays, bit flips, truncation, save and restore).
- **Mutation testing** (`cargo-mutants`): deliberately breaks the code to
  see whether a test notices; new tests were added for the gaps.
- **Cross-checks:** our ML-KEM and X25519 results compared against libcrux
  and OpenSSL.
- **Bad-network harness** for the chat demo, plus fixes it surfaced.
- **Miri** (checks for undefined behaviour): a partial run, no problems
  found. **dudect** (timing-leak checks): no leaks found. The highest
  reading was `kdf_rk` (|t| ≈ 3.3, still under the project's "no leak" line
  of 5); it is worth re-running. (Logs are in the project's working files.)

## 6. Version 2: the roadmap (written 10 December)

Version 1 protects the *content* of one-to-one chats; Signal already does
that too. Version 2 aims at the gaps that Signal and Matrix still have:
quantum-safe **identities**, quantum-safe **group chats**, and a
permissively licensed library any app can embed, backed by proofs and an
outside audit.

The honest pitch, as written in the roadmap: we should not claim to be
"better than Signal". Once v2 ships we can say it is the only permissively
licensed messaging library where identities, one-to-one chats and groups
are all quantum-safe, with published proofs and audits.

Decisions taken at the start of v2: audit **after** Phase 1 (one audit of the
final protocol instead of two); use **ML-DSA-65**; build groups on
**OpenMLS** rather than writing MLS ourselves.

| Phase | Topic | Status today |
|---|---|---|
| 1 | Hybrid identities | ✅ Merged ([PR 2](https://github.com/kya-chahiye/pqratchet/pull/2), 12 Dec) |
| 2 | Machine-checked proofs | ✅ Merged ([PR 9](https://github.com/kya-chahiye/pqratchet/pull/9), 14 Dec) |
| 3 | Outside audit (Audit A), then 1.0 | ⏳ Not started; auditor requests not yet sent ([issue 12](https://github.com/kya-chahiye/pqratchet/issues/12)) |
| 4 | Key transparency | 🔄 Open ([PR 5](https://github.com/kya-chahiye/pqratchet/pull/5)): two review rounds fixed, third round under way (only the first review is on GitHub) |
| 5 | Post-quantum group chats on MLS | 🔄 Open ([PR 6](https://github.com/kya-chahiye/pqratchet/pull/6)): three review rounds; highs fixed, two medium items open |
| 6 | Less metadata | ✅ Merged ([PR 7](https://github.com/kya-chahiye/pqratchet/pull/7), 14 Dec) |
| 7 | Bindings for Swift, Kotlin, C, WebAssembly | 🔄 Open ([PR 8](https://github.com/kya-chahiye/pqratchet/pull/8)): three review rounds, passed |

### Phase 1: hybrid identities ✅

**Why:** in v1 your long-term identity key was classic (Ed25519), like
Signal's. A future quantum computer could forge it and impersonate you
*live*. Identity keys last for years and changing them across a user base
takes years too, so the switch has to start well before that day.

**What was built** ([PR 2](https://github.com/kya-chahiye/pqratchet/pull/2), opened 10 Dec, merged 12 Dec; design in
[SPEC §26](SPEC.md#26-hybrid-identities-v2-roadmap-phase-1)):

- Every identity is now **Ed25519 + ML-DSA-65**. A signature counts only if
  **both** halves verify (the RFC 10073 construction), so a forger must
  break both algorithms.
- Handshake v2 binds both identity keys into the shared secret.
- Optional **initiator signature**: lets Bob authenticate Alice even
  against a quantum attacker, at the cost of some deniability. Off by
  default.
- **Migration:** an existing classic identity can upgrade by cross-signing
  its new hybrid key, so contacts don't see a scary "key changed" warning.
- **Downgrade protection:** once a contact is known to be hybrid, a
  classic-only key from them is refused.
- Safety numbers cover both halves; wire format v2; classic-to-classic
  sessions are unchanged byte for byte.

**Review:** fixes for a downgrade gap and for exposing the initiator
signature were made before merging (commit `1867c2e`).

### Phase 2: machine-checked proofs ✅

**What was built** ([PR 9](https://github.com/kya-chahiye/pqratchet/pull/9), opened and merged 14 Dec;
results in `formal/README.md` on main): three independent tools now check the
v2 protocol. Each is wired into CI so that a protocol change that breaks a
proof fails the build, though the final proof commits haven't run on GitHub
yet because CI is blocked.

- **ProVerif:** the v2 handshake under 8 "what if this algorithm is broken"
  scenarios, plus the identity-upgrade step. What is proven, precisely: if
  Alice uses the optional initiator signature, Bob's check that it's really
  Alice survives if *either* Ed25519 or ML-DSA is broken. Alice's check that
  it's really Bob also needs ML-KEM or X25519 to hold. Without the optional
  signature (the default), Bob can't authenticate Alice against a quantum
  attacker; that is the known deniability trade-off. Negative controls
  (both halves broken) do find attacks, which shows the green results are
  meaningful.
- **Tamarin:** a separately written cross-check of the handshake.
- **Kani:** proofs about the actual Rust parsing code (13 harnesses), such
  as "this decoder never panics".

**Review:** no high-severity problems. Medium findings were about the docs
claiming more than the proofs show (including the authentication claim
above, now corrected), and about gaps that should be
stated (classic identities and the downgrade check are not modelled yet).
Fixed or documented, then re-reviewed and merged. Remaining gaps are issues
16 to 21.

**Not done yet from the roadmap:** proving the core state machine in F*
with hax. That was flagged as the most uncertain part and worth a
specialist.

### Phase 3: outside audit (Audit A), then 1.0 ⏳

**Plan:** one paid audit of the complete one-to-one protocol (hybrid
identities, PQXDH, Double Ratchet, Triple Ratchet, wire format and the
formal models), then fix findings, publish the report whatever it says, turn
the post-quantum ratchet on by default and tag `1.0.0`.

**Decision taken:** auditors from **India only**: a DSCI C-SAFE design review
plus a CERT-In empanelled firm for the code review. Requests have **not been
sent yet** ([issue 12](https://github.com/kya-chahiye/pqratchet/issues/12)). A second audit of group chats
(Audit B) follows Phase 5 ([issue 13](https://github.com/kya-chahiye/pqratchet/issues/13)).

### Phase 4: key transparency 🔄

**Why:** a malicious server could hand Alice a fake key for Bob and read
everything. Key transparency puts every identity key in a public,
append-only log; clients check that the key they were given is in the log,
and owners check that nobody published a key in their name.

**What was built** ([PR 5](https://github.com/kya-chahiye/pqratchet/pull/5), opened 14 Dec): a new `pqratchet-kt`
crate with a client-side verifier following the IETF KEYTRANS draft, an
owner "monitor", gossip and auditor checks for split views, hybrid-signed log
heads, and a test where a log lies in 11 different ways and is caught every
time. "Verified by log" is shown separately from "verified in person".

**Review:** the Merkle-tree code (the hash structure that makes the log
tamper-evident) was found correct. Two rounds of findings have been fixed
(latest commit `cdfa33d`). Only the first review is on GitHub; the second
round and a third look at its fixes exist only in the project's working
files so far. Note also that, unlike the KEYTRANS draft, the
log doesn't hide which names it contains (no VRF), a documented deviation. A design question remains open: monitoring cost currently grows
forever (about 26 MB per user per year), so the KT wire format is a
prototype until that is decided ([issue 22](https://github.com/kya-chahiye/pqratchet/issues/22)).

### Phase 5: post-quantum group chats on MLS 🔄

**Why:** Signal and Matrix group chats are still classic. MLS (RFC 9420) is
the IETF standard for group messaging and has post-quantum cipher suites.

**What was built** ([PR 6](https://github.com/kya-chahiye/pqratchet/pull/6), opened 14 Dec): a new `pqratchet-groups`
crate on OpenMLS with a hybrid X25519 + ML-KEM suite and ML-DSA
signatures (the default group suite uses ML-DSA-44, the size the MLS draft
pairs with it, on top of our ML-DSA-65 identity signature). Your pqratchet
hybrid identity is the MLS credential, so one identity and one safety number
cover both one-to-one and group chats. Tested against plain OpenMLS and with
a 1,000-member group (of which 8 actually join and exchange messages).

**Review (three rounds):** the first round found that one bad commit could
freeze a group forever, plus credentials that never expired, among others.
Round 2 confirmed most fixes and found new issues around credential expiry.
Round 3 confirmed those fixes. The high findings are fixed. Two medium
issues remain: a *member* can still freeze a group with junk commits, and an
*outsider* can pass the in-memory test server's member check by claiming a
member's (non-secret) device id. The reviewer's verdict was "merge once CI runs
green". Remaining items are issues 25 to 28.

### Phase 6: less metadata ✅

**Why:** encryption hides *what* people say, not *who* talks to whom, when
and how much. Much of that can only be hidden with the server's help, so the
library offers building blocks and says plainly what is still visible
([METADATA.md](METADATA.md)).

**What was built** ([PR 7](https://github.com/kya-chahiye/pqratchet/pull/7), opened and merged 14 Dec):

- **Padding**, on by default for hybrid identities: messages are rounded up
  to size buckets so their length gives less away.
- **Cover messages:** dummy messages that look like real ones; the app
  decides when to send them.
- **Sealed sender:** the sender's identity is encrypted inside the message,
  so the message bytes no longer tell the server who sent it. (The server can
  still see which account or IP address delivered it.) Quantum-safe,
  because it uses the hybrid keys.

**Review:** two high findings were fixed before merging: the sealed-sender
check was opt-in (now `accept_sealed` always checks it), and padding on by
default broke conversations with 0.1.0-alpha users (now classic-to-classic
sessions stay unpadded). Also added `require_padding` and key expiry.
Leftovers are issues 29 to 31.

### Phase 7: bindings for other languages 🔄

**Why:** let apps on iPhone, Android, the web and small devices use the
library. The roadmap placed this after 1.0 and the v1 plan said no bindings
before an outside review; it was **started early** anyway.

**What was built** ([PR 8](https://github.com/kya-chahiye/pqratchet/pull/8), opened 14 Dec): Swift and Kotlin (via
UniFFI), a C interface, and a WebAssembly npm package with browser storage,
all on top of one shared facade. Memory and size budgets are checked in CI.

**Review (three rounds):** the first review found a serious one: restoring
an old backup of a conversation could reuse a key and expose messages. That
and the other eleven findings were fixed (one, a leftover plaintext copy in
Swift/Kotlin, only as far as possible; that is issue 33). The second round
found one remaining gap (an old backup from an *earlier* session with the
same contact still got through). It was fixed, and the third round found it **ready to
merge from a security standpoint**. Its one new low item (N6) was fixed
afterwards in commit `f82b502`, which has not been reviewed yet. Note that the
core issue behind the backup problem is tracked for the main library too
(issue 32).

## 7. What's pending

### Waiting on a decision or action from you

- **Merge or not:** PR 8 (bindings) passed review (its last small fix is
  unreviewed). PR 6 (groups) has no high findings left but two medium ones;
  the reviewer suggests merging once CI is green. PR 5 (key transparency)
  needs its third review round to finish.
- **Phase 3 audit:** contact the India-based auditors ([#12](https://github.com/kya-chahiye/pqratchet/issues/12)).
- **CI billing:** turn GitHub Actions back on in January and re-run the
  full suite on main, since PRs 7 and 9 were merged on local checks only
  ([#11](https://github.com/kya-chahiye/pqratchet/issues/11), [PR 10](https://github.com/kya-chahiye/pqratchet/pull/10)).
- **Library name** before 1.0; candidates `pqseal`, `qwire` ([#14](https://github.com/kya-chahiye/pqratchet/issues/14)).
- **Key transparency monitoring design** ([#22](https://github.com/kya-chahiye/pqratchet/issues/22)).

### Open issues, grouped

| Area | Issues |
|---|---|
| CI and process | [#11](https://github.com/kya-chahiye/pqratchet/issues/11) re-enable CI in January |
| Audits and release | [#12](https://github.com/kya-chahiye/pqratchet/issues/12) Audit A then 1.0 · [#13](https://github.com/kya-chahiye/pqratchet/issues/13) Audit B for groups · [#14](https://github.com/kya-chahiye/pqratchet/issues/14) new name · [#15](https://github.com/kya-chahiye/pqratchet/issues/15) README as a developer pitch · [#34](https://github.com/kya-chahiye/pqratchet/issues/34) optional "require PQ" policy |
| Formal proofs (Phase 2 follow-ups) | [#16](https://github.com/kya-chahiye/pqratchet/issues/16) classic identities and downgrade check · [#17](https://github.com/kya-chahiye/pqratchet/issues/17) padded-session flag and sealed-sender signing · [#18](https://github.com/kya-chahiye/pqratchet/issues/18) Kani for more decoders · [#19](https://github.com/kya-chahiye/pqratchet/issues/19) KDF chain bookkeeping · [#20](https://github.com/kya-chahiye/pqratchet/issues/20) sealed-sender model · [#21](https://github.com/kya-chahiye/pqratchet/issues/21) wording nits |
| Key transparency (Phase 4) | [#22](https://github.com/kya-chahiye/pqratchet/issues/22) monitoring cost (needs decision) · [#23](https://github.com/kya-chahiye/pqratchet/issues/23) deferred auditor work · [#24](https://github.com/kya-chahiye/pqratchet/issues/24) log signing key rotation |
| Groups (Phase 5) | [#25](https://github.com/kya-chahiye/pqratchet/issues/25) recover a stuck group · [#26](https://github.com/kya-chahiye/pqratchet/issues/26) smaller messages for large groups · [#27](https://github.com/kya-chahiye/pqratchet/issues/27) authenticate the commit sender in the test delivery service · [#28](https://github.com/kya-chahiye/pqratchet/issues/28) refuse long-expired credentials |
| Metadata (Phase 6) | [#29](https://github.com/kya-chahiye/pqratchet/issues/29) `require_padding` checks our own policy · [#30](https://github.com/kya-chahiye/pqratchet/issues/30) sealed-sender key expiry · [#31](https://github.com/kya-chahiye/pqratchet/issues/31) cover messages for classic sessions |
| Core and bindings | [#32](https://github.com/kya-chahiye/pqratchet/issues/32) fresh ratchet step after restoring a session · [#33](https://github.com/kya-chahiye/pqratchet/issues/33) wipe a plaintext buffer in Swift/Kotlin |

### Still to do from the original plans

- 24-hour fuzzing runs (only short runs so far).
- F*/hax proofs of the Rust core (Phase 2's hardest part).
- Example apps (CLI, browser, mobile) as first real users.
- A production key-transparency log is an app/server job, not the library's.
- Funding for the audits: the roadmap suggested applying to OSTIF and NLnet
  early, since their cycles take months.

### A note on pace

The v2 roadmap estimated about a year of part-time work (Q1 to Q4 2027).
The code for Phases 1, 2, 4, 5, 6 and 7 was written between 10 and 14
December. That
speed is useful, but it also means this code has had very little real-world
use or outside scrutiny. The in-house reviews, tests and proofs reduce risk;
they don't replace the outside audit and time in the field.

## 8. Glossary

| Term | Plain meaning |
|---|---|
| End-to-end encryption | Only the people talking can read messages; the server can't. |
| Harvest now, decrypt later | Recording encrypted traffic today to decrypt it once quantum computers exist. |
| Hybrid | Using a classic and a post-quantum algorithm together; an attacker must break both. |
| X25519 / Ed25519 | Classic key exchange / classic signatures. Fast, widely used, not quantum-safe. |
| ML-KEM | NIST's post-quantum key exchange (formerly Kyber). |
| ML-DSA | NIST's post-quantum signature scheme (formerly Dilithium). |
| PQXDH | Signal's handshake for starting a chat with post-quantum protection. |
| Double Ratchet | Gives every message a fresh key and deletes old ones. |
| Triple Ratchet (SPQR) | Double Ratchet plus ongoing post-quantum key exchanges. |
| Forward secrecy | A stolen key today can't unlock yesterday's messages. |
| Post-compromise security | After a key is stolen, the conversation heals and becomes private again. |
| Prekey bundle | Public keys Bob leaves on the server so Alice can start a chat while he is offline. |
| Safety number | A number two people compare to check nobody is in the middle. |
| MLS | The IETF standard for encrypted group chats (RFC 9420). |
| Key transparency | A public log of everyone's keys, so a server can't secretly swap them. |
| Sealed sender | Hiding who sent a message from the server. |
| Formal proof (ProVerif, Tamarin, Kani) | A tool checks a model of the protocol, or the code, against every attacker move *within that model*. Models simplify (for example a fixed number of messages, or small input sizes for Kani), so a proof is strong evidence, not a guarantee. |
| Crate | A Rust library package. |
| Feature flag | An optional part of the library that is off unless an app turns it on. |
| Fuzzing | Feeding millions of random, broken inputs to the code to find crashes. |
| Constant-time | Code whose running time doesn't depend on secrets, so timing can't leak them. |
| Miri | A tool that runs Rust tests while checking for undefined (memory-unsafe) behaviour. |
| KDF chain | The step that turns one key into the next, so each message gets a fresh key. |
| Deniability | Afterwards, a transcript can't prove to a third party who wrote a message. |
| MLS commit / credential | A commit is a group change (add, remove, new keys); a credential ties a member's key to their identity. |
| Merkle tree | A hash structure that makes a log tamper-evident. |
| Split view / gossip | A log showing different users different contents; gossip means clients compare notes to catch it. |
| UniFFI | A tool that generates Swift and Kotlin bindings for Rust code. |
| Probe test | A small test written by a reviewer that passes only if the problem it describes is real. |

## 9. Sources

- Git history of [kya-chahiye/pqratchet](https://github.com/kya-chahiye/pqratchet) (main at `57c38ab`), `CHANGELOG.md`, `docs/SPEC.md`.
- Pull requests 1 to 10 and issues 11 to 34 on GitHub.
- Project files: `plan/` (v1 plan, v2 roadmap), `pqratchet/` (milestone zips),
  `security-review/`, `formal/` (REPORT.md, phase2/REPORT-phase2.md),
  `test-battery/`, `phase1-identities/`, `phase2-formal/review/`,
  `phase4-key-transparency/`, `phase5-groups/review/`,
  `phase6-metadata/`, `phase7-bindings/review/`.
