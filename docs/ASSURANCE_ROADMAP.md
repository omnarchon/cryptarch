# Assurance roadmap: from experimental to something people can rely on

Written 20 December 2026, after the first adversarial pass (`attack-harness/`).
This is the plan for **evidence**, not features. Features and their status are
in [`HISTORY.md`](HISTORY.md) §6 (v2 Phases 1 to 7); the checklist of reviews
still owed is [`AUDIT_PLAN.md`](AUDIT_PLAN.md); what the design does and does
not defend against is [`THREAT_MODEL.md`](THREAT_MODEL.md). The phases here are
lettered (A to E) so they are not confused with the feature phases.

**What this plan can and cannot promise.** Nothing here makes the library
"unhackable". It is a way to shrink the unknowns in a sensible order and to
make each claim checkable. Durations are estimates that depend on budget and on
auditor availability. A phase is done when its **exit criteria** are met, not
when its time is up.

## Where we are (20 December 2026)

| Area | Evidence so far | Gap |
|------|-----------------|-----|
| Tests | Root crate 242 tests (199 classic build), groups 58, key transparency about 104, bindings pass | CI was blocked by account billing (root cause below). The repository was then made public, which removes the minute limit; new workflows are prepared and not yet pushed |
| Adversarial pass | Mutation fuzzing, malicious-peer tests, proxy attacks, forgery-cost and metadata measurements, attacks on groups, C ABI and key transparency. Two real bugs found and fixed (C ABI flag bytes; groups Welcome burning a key package), plus doc errors and design limits (see CHANGELOG) | Done once, by the same team that wrote the code |
| Fuzzing | 7 targets, 10 minutes each with AddressSanitizer, about 60 million executions, no crash | Plan asks for 24 h per target with a persistent corpus |
| Timing and leaks | dudect (10 benches, `x25519` with 6.4 million samples, all under \|t\| 3.2), leak-checks 4/4 | One machine, one compiler |
| Dependencies | `cargo audit`: no vulnerabilities in any lockfile. `cargo deny` passes for the core crate | `groups` and `bindings` need their own policy (MPL-2.0 question below) |
| Formal | ProVerif, Tamarin and Kani models exist (`formal/`) with tracked results | Not re-run in this pass (ProVerif run was blocked), not externally reviewed, proofs cover the design, not the Rust |
| External review | None | The biggest gap |

## Phase A: Make the evidence repeatable (weeks 0 to 4)

Goal: every claim above is re-checked automatically on every change.

1. **Fix CI properly (root cause found, 20 December 2026).** GitHub Actions
   is free for *public* repositories, but this repository is **private**, and a
   private repository on the free plan gets 2,000 Linux minutes a month
   (macOS minutes count ten times, Windows twice). The failing runs show
   *"The job was not started because recent account payments have failed or your
   spending limit needs to be increased"* with zero steps run: the account is
   out of included minutes with a spending limit of zero, or a payment failed.
   Nothing is wrong with the code. What used the minutes (successful runs only,
   from the run history):

   | Job | Average per run | Note |
   |-----|-----------------|------|
   | `miri` | **66 min** | About two thirds of all minutes, from one job |
   | `fuzz-short` | 13 min | Runs on every change |
   | `test` (stable and 1.88) | 9 min each | |
   | `supply-chain` | 6 min | |
   | the other 9 jobs | 1 to 3 min each | |

   About 1,440 Linux minutes went to the 21 successful runs alone, before the
   failed and cancelled ones, and the Bindings workflow also ran on both `push`
   and `pull_request`. The workflows are currently half paused: `ci.yml` and
   `proverif.yml` are manual-only, but `bindings.yml` still triggers on every
   push and pull request, so it fails every time. The plan, cheapest first:

   - Check **Settings, Billing and plans** on the `omnarchon` account for a
     failed payment or a spending limit of $0 (the API for this needs a
     permission I did not use; it has to be read by the account owner).
   - **Cut the minutes**: run `miri` only on the parser and wire modules (or
     weekly, not per change), run fuzzing nightly instead of per change,
     cancel superseded runs (`concurrency`), cache the Cargo registry and
     `target`, run macOS (Swift) only on release or weekly, and trigger on
     `pull_request` plus pushes to `main`, not both. A typical change should
     cost about 40 minutes instead of about 140, which fits the free allowance
     for roughly 50 changes a month.
   - **Or** make the repository public (free, unlimited minutes on standard
     runners), **or** use a self-hosted runner on a machine you control. Making
     it public is a separate, deliberate decision: it publishes unaudited
     security code (see "Decisions" below).
   - Put `bindings.yml` on the same manual-or-scheduled footing as the others
     until the minutes are fixed, so it stops failing on every push.

   **Update, 20 December 2026:** the owner made the repository **public**.
   Standard GitHub-hosted runners are free for public repositories, so the
   minute limit no longer applies, but the workflows still had to change: they
   were paused or failing, had no caching, ran a 66-minute job per change, and
   used floating action versions. New workflows are prepared in
   `.github/workflows/` (not yet pushed):

   | File | When it runs | What |
   |------|--------------|------|
   | `ci.yml` | every pull request and push to `main` (not for docs-only changes) | fmt, clippy, tests on stable and 1.88, docs, bench and constant-time builds, leak-checks, key-transparency, `no_std` and wasm, **Miri on the parsers (about a minute)**, 30-second fuzz smoke on all 7 targets, groups (stable and 1.91), `cargo deny` |
   | `deep.yml` | weekly and on demand | full Miri (66 min), Kani proofs, the 1,000-member groups test, the large attack campaigns, **30 minutes of fuzzing per target with a corpus that persists between weeks**, crash artifacts uploaded on failure |
   | `advisories.yml` | daily and when a `Cargo.lock` changes | `cargo audit` on all 8 lockfiles |
   | `bindings.yml` | when `bindings/` or `src/` change | Rust, MSRV, C with AddressSanitizer, Kotlin, Swift, wasm |
   | `proverif.yml` | when `formal/` or the handshake code change, and weekly | ProVerif and Tamarin |

   Every action is pinned to an exact commit (the tag stays as a comment),
   every job has a timeout, a new push cancels the older pull-request run, and
   builds are cached. All five files parse (checked with Ruby's YAML parser; a
   first draft had two real YAML errors that this caught). **Not yet run on
   GitHub**: that needs a push, and a few details can only be proven by a real
   run (for example the `taiki-e/install-action` tool names, and that the new
   `clippy`-clean code passes on the CI toolchain). If the repository goes
   private again, a typical change costs about 45 Linux minutes against the
   2,000 free per month.

   Required jobs once it runs: build and test (all features and classic),
   `clippy -D warnings`, `fmt --check`, `cargo deny`, `cargo audit`, the
   `wasm32` build, the C ABI test under AddressSanitizer, the Swift and Kotlin
   runs.
2. **Run the heavy checks on a schedule:** ProVerif and Tamarin and Kani
   (`formal/`), `cargo miri test --lib`, `ct-checks` and `leak-checks`, the
   attack-harness suites at a high `ATTACK_ITERS`, and the bad-network
   interop script.
3. **Fuzz continuously:** one hour per target per night with a persistent,
   committed corpus; if the repository becomes public, apply for OSS-Fuzz so long
   runs are free (it only accepts open-source projects).
4. **Take the decisions this pass left open** (see "Decisions").
5. **Fix what the pass left unfixed:** a last-resort key package and a
   rate limit for key-package draining in `groups`; persistence for group state
   (SPEC §28.8 item 2).

Exit criteria: CI green on `main` with all jobs above (inside the minutes budget);
a dashboard or badge showing last fuzz run, last proof run and last audit; no job is
"manual only" except by decision.

### Public repository: findings from the pre-publication checks

Run on 20 December 2026, after the repository became public (these should have
run before; they are listed so they are not forgotten):

| Check | Result | Action |
|-------|--------|--------|
| Secrets in the whole history (103 commits): private keys, cloud and GitHub tokens, API keys | none found | none |
| Local file paths or a work identity in tracked files | none | none |
| **Private vulnerability reporting** | Was disabled although `SECURITY.md` tells reporters to use it. **Enabled on 20 December 2026** and confirmed through the API | Done. Check that the owner receives the notifications (GitHub account settings) |
| **Branch protection** on `main` | none | Require pull requests and the CI checks before merging |
| **Commit identity** | Done locally on 20 December 2026: this repo's git identity is the GitHub noreply address and all 12 branch commits were rewritten to it (trees, messages and dates unchanged). **Still public:** the 2 commits already pushed (`c1ca50d`, `173f637`) until the branch is force-pushed; the owner's global git config still holds a work address and will affect other repositories | Force-push the rewritten branch (a feature branch nobody else uses) when ready; turn on GitHub's "Block command line pushes that expose my email"; consider fixing the global config |
| **Fixes are not on `main`** | The C ABI flag-byte bug and the groups Welcome bug (both fixed in the 12 local commits) are still in the public `main` | Merge the fixes soon |
| Issues (25) and pull requests (20) | Scanned for billing, auditor and contact keywords: project-planning text only | Read them once more with fresh eyes |

## Phase B: Close known gaps before anyone audits (weeks 4 to 10)

Goal: do not pay an auditor to find what we already know.

1. **Work the open issues** (#12 to #34 in `HISTORY.md`), starting with the
   formal-proof follow-ups (#16 to #20) and key transparency monitoring cost (#22).
2. **Strengthen the tests that decide whether tests would notice a bug:**
   `cargo mutants` on the core crates; every surviving mutant is either killed
   by a new test or explained.
3. **Move proofs closer to the code:** extend Kani to the remaining decoders
   (#18) and KDF chain bookkeeping (#19); decide whether to pursue hax/F\*
   for the ratchet core; add a ProVerif or Tamarin model for the group
   credential binding (SPEC §28.8 item 7) and for sealed sender (#20); state
   the injective ratchet property in Tamarin.
4. **Decide the future of the post-quantum ratchet.** It is the newest and
   least reviewed code. Either keep it behind `experimental-spqr` and say so
   at 1.0, or put it through the same review as the rest and graduate it.
5. **Freeze a candidate API and wire format** (version bytes, error codes,
   C ABI layout) so the audit reviews what will ship.
6. **Write the audit package:** scope, spec, threat model, known limitations
   (the SPEC §28.8 and `THREAT_MODEL.md` lists), build and test instructions,
   all evidence from Phase A, the `attack-harness/` notes, and a list of
   questions for reviewers (see "Design questions" below).

Exit criteria: no open issue labelled security without a decision; mutation
survivors triaged; the audit package reviewed internally by someone who did not
write the code.

## Phase B2: Five-auditor pre-audit by independent AI agents (weeks 8 to 12)

Goal: find as much as possible cheaply *before* paying human auditors, so their
time goes to what machines cannot judge. This phase is a filter, not a
replacement: the real auditors in Phase C stay mandatory.

**Why it can mislead, and how the design limits that.** An AI auditor can share
blind spots with the people and tools that built the code. The agents that
wrote and attacked this code earlier in the project were forks of the author's
own context, so their agreement counts for little. To reduce correlated
mistakes the five auditors are:

- **fresh agents**, not forks: each gets only the repository, the SPEC, the
  threat model and its charter, **not** the attack-harness notes or earlier
  findings (they may read them *after* filing their own report, to compare);
- **given different models** (a mix of the available families and sizes, one
  per charter, rotated between runs) so no single model's habits decide the result;
- told to **assume the code is wrong** and to prove otherwise;
- **read-only** on the repository (they write reports and proof-of-concept
  code only under `audit/<charter>/`), and may not edit the source they audit.

**The five charters:**

1. **Protocol and cryptographic design.** PQXDH v1 and v2, transcript binding,
   KDF inputs and key separation, signature purposes, hybrid identity and
   composite signatures, identity upgrade and pinning. Compare with the
   published specs and known results (for example KEM-binding and
   re-encapsulation attacks on PQXDH). Question the parameter choices.
2. **Ratchets and state.** Double Ratchet and Triple Ratchet (SPQR): counters,
   skipped keys, epochs, chunk handling, restore salting, rollback,
   all-or-nothing behaviour, the deviations D6 to D8. Re-derive the state machine
   independently and compare it with the code and with the ProVerif and Tamarin
   models (does the code do what the model assumes?).
3. **Formats, parsing, identity and metadata.** Wire and storage formats,
   canonical encodings, versioning and downgrade, safety numbers, sealed
   sender, padding and cover traffic, storage encryption, error oracles.
4. **Memory safety, side channels and supply chain.** Every `unsafe`
   (bindings), the C ABI contract, zeroization, panics and arithmetic overflow,
   constant-time review of secret-dependent branches and indexing, dependency
   use (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `hpke-rs`,
   `openmls`), build and release hygiene.
5. **Groups, key transparency and delivery service.** MLS integration,
   credential binding, policy and limits, Welcome handling; the transparency
   verifier (search, monitor, audit, rotation, timestamps), and what a hostile
   delivery service or log can do.

**Rules for every report** (so it can be acted on): each finding has a severity,
a minimal reproduction or a precise argument with file and line, whether it is
a real flaw, a documented limitation, or an assumption, and what the fix
would be. A **sixth, verifying pass** re-runs every claimed reproduction and
drops what does not reproduce, before anything is triaged.

Exit criteria: all five reports and the verification pass exist; every
reproducible finding is fixed, accepted in writing, or filed with a deadline;
the audit package for Phase C is updated with the results.

## Phase C: Independent human audit and fixes (months 3 to 6, after Phase B2)

Goal: expert human eyes on design and code, after the AI pre-audit has removed
the cheap findings, then proof that the fixes work.

1. **Audit A, core:** handshake (v1 and v2), Double Ratchet, hybrid identities
   and composite signatures, wire and storage formats, sealed sender, padding,
   and the Triple Ratchet if it is being graduated. Use a firm with protocol
   experience, not general application testing (`HISTORY.md` mentions
   contacting India-based auditors, #12).
2. **Audit B, the rest:** groups (MLS integration, credential binding,
   policy and limits), key transparency, the C ABI and bindings (the only
   `unsafe` code).
3. **Review the dependencies we rely on for the cryptography:** `ml-kem`,
   `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `hpke-rs`, `openmls`,
   `reed-solomon-simd`. Record each one's audit and maintenance status; where
   there is none, budget for review or for a second implementation check
   (the `cross-checks/` crate already compares against libcrux and OpenSSL).
4. **Fix, then re-test.** Every finding gets a fix, a regression test, and a
   confirmation by the auditor. Publish the reports (redacting only what
   endangers deployed users).

Exit criteria: no open Critical or High findings; every Medium fixed or
accepted in writing with a reason; reports published.

## Phase D: Peer review and a hardened release (months 5 to 9)

Goal: the design survives people who did not write it and did not get paid to
like it.

1. **Publish the design** for review: the hybrid identity scheme (SPEC §26),
   the group credential binding (§28.3), and the sealed-sender and metadata
   design (§29), as an ePrint paper and an IETF-style draft. Invite the
   formal-methods community to re-run the models.
2. **Open a bug bounty**, private first and then public, and exercise the
   disclosure process in `SECURITY.md` on real reports.
3. **Supply chain:** `cargo vet`, signed releases (for example sigstore), an
   SBOM per release, reproducible builds checked in CI, pinned toolchain.
4. **Long fuzzing and differential testing:** 24 h or more per target, plus
   differential tests against a second implementation wherever one exists.
5. **Interoperability tests** where the specs allow it (PQXDH and the Double
   Ratchet against libsignal; MLS against other OpenMLS peers). The post-quantum
   ratchet is not wire-compatible (SPEC D6 and D7); state that plainly.
6. **Release 0.9 beta** with the API frozen and semver promises.

Exit criteria: external reviewers have had at least one release cycle to look
at the paper and the code; the bounty has run without Critical findings;
release artefacts are reproducible and signed.

## Phase E: Pilot, then 1.0 (months 9 to 18)

Goal: real-world feedback in a low-risk setting, then a promise.

1. **Pilot** with a small, informed user group (not people who could be
   endangered by a flaw). Have an incident process ready before it starts.
2. **Decide the product gaps** that block real use: multi-device, backups,
   secure-storage integration on phones, message overhead (a post-quantum
   first message is about 3.9 KB), delivery-service reference
   implementation.
3. **Second, shorter audit** of everything that changed since Audit A and B.
4. **1.0 criteria:** the exit criteria of A to D, no known open security
   issues, a published algorithm-agility plan (how a broken primitive is
   retired), and a named owner for security response.
5. **After 1.0:** yearly audit, continuous fuzzing and proofs in CI, a standing
   watch on NIST and IETF changes (composite signatures, MLS post-quantum
   suites, new KEMs) and on the dependencies above.

## Decisions

| Decision | Status | Answer or recommendation |
|----------|--------|--------------------------|
| CI | **Fixed in files, not yet pushed** | Billing, not code. The owner made the repository public; workflows are rewritten (Phase A item 1) |
| Public repository: pre-publication checks | **Open, urgent** | See "Public repository: findings" below |
| MPL-2.0 | **Recommend: accept** | See "Licences" below |
| Key-transparency timestamp slack (`max_head_lag_ms`, today 1 h) | **Recommend: keep, add presets and an auditor time anchor** | See "Key transparency compared with libsignal" below |
| Auditors | **Decided** | Five independent AI auditors first (Phase B2), human firms last (Phase C) |
| Post-quantum ratchet graduation | **Open, explained below** | Recommend graduating, but only after the criteria below |
| Default policy and limits for new groups | Open | Today: any member, 2,048 members, 1,024 adds per commit. Tighter defaults protect more and break existing groups |
| Multi-device and backups in scope for 1.0? | Open | Large design effort; Signal has both |
| Run ProVerif here or on CI | Open | The binary built in this pass was blocked from running; CI would run it after the minutes are fixed |

## Licences: what MPL-2.0 is, and what libsignal does

**What it is.** MPL-2.0 (Mozilla Public License) is a "weak copyleft" licence
that applies **per file**. If you *modify* an MPL-licensed file and distribute
it, you must publish your changes to *that file*. You may use the unmodified
library from code under any other licence, including this project's
Apache-2.0 OR MIT, and you may combine it with proprietary code. Shipping a
binary that links an MPL crate requires keeping its licence notice and making
that crate's source available, which crates.io already does. A licence is a
legal term, **not a security property**: MPL-2.0 code is neither more nor less
secure than MIT code. (This is engineering guidance, not legal advice.)

**Where it appears here:** `hpke-rs` (via OpenMLS, in `groups`) and UniFFI
(in `bindings`). We use both unmodified.

**What libsignal does** (read from its public repository): libsignal is
**AGPL-3.0**, a strong copyleft. A product that distributes a combined work
containing it must offer that work under the AGPL, and a modified version that
users interact with over a network must offer its source to them. (Check the
exact obligations with a lawyer before relying on this summary.)

**What this means for "better":** being MIT/Apache-2.0 is an adoption advantage
over libsignal, since a company can embed this library without opening its own
product. Accepting two unmodified MPL-2.0 dependencies does not weaken that.
**Recommendation:** accept MPL-2.0 for these two dependencies only, add a
per-crate `deny.toml` that allows MPL-2.0 *by name* for them (and nothing
broader), and ship a `THIRD_PARTY_NOTICES` file. Never modify those files in
our tree. If a customer needs a strictly permissive tree, the alternatives are
a different HPKE crate under OpenMLS (not easy) or hand-written Swift and
Kotlin bindings instead of UniFFI (a large job), so this is worth doing only on
demand.

## Key transparency compared with libsignal

I read libsignal's `rust/keytrans` crate (public). In the files I read:

- **Timestamps.** Its verifier accepts a tree head whose timestamp is within
  **now minus 24 hours to now plus 24 hours** (and for an auditor head, now
  minus 7 days to now plus 24 hours). I found no check against the client's
  own last look. Our check (`max_head_lag_ms`, a rule relative to what the
  client last accepted) is stricter against a log that backdates its stamps, so
  here we are already ahead.
- **Label privacy.** libsignal uses a VRF (so a label cannot be guessed and
  tested offline) and hiding commitments. **We do not** (SPEC §27.10 item 2:
  labels are hashed with plain SHA-256). Here libsignal is ahead.

**How to be better on both, concretely:**

1. Keep the observation-based backdating rule, and ship **presets** so nobody
   has to guess the number: a strict one (1 hour, for deployments with
   close replicas), a standard one (a few hours) and an explicit "off".
   `max_head_lag_ms = 1 hour` stays the default because a false alarm is
   noticed and fixed, while a silent delay of detection is not.
2. Add a **time anchor the log does not control**: require, where available,
   that an auditor's signed `checked_through_ms` (SPEC §27.13) be no older than
   the newest log entry, so backdating beyond the auditor's own clock fails
   even for a client that has never looked before.
3. Add **label privacy** with a VRF and hiding commitments. Note the honest
   limit: standardised VRFs are classical (elliptic-curve), so this protects
   label privacy against today's attackers but not against a future quantum
   adversary. Log *integrity* stays hybrid and post-quantum.
4. Publish how each default was chosen, with the measured detection window
   (the kt-attack experiment), which libsignal does not.

## What "graduating the post-quantum ratchet" means

Today the Triple Ratchet (SPQR) is behind the Cargo feature `experimental-spqr`.
"Experimental" here means four things: it is **off by default**; its wire and
storage formats **may change without notice**, so a saved session might not
load after an update; it is **outside any stability or support promise**; and
the docs say it is **less reviewed** than the rest.

**Why it matters:** after the first handshake, an ordinary session is protected
by the classic ratchet, which uses X25519 only. A future quantum computer that
recorded the traffic could break it. The Triple Ratchet keeps mixing fresh
ML-KEM secrets in, so conversations stay protected *after* the first exchange
too. It is the feature that delivers lasting quantum protection, and it is also
the newest and least reviewed code. Signal has announced a comparable post-quantum ratchet (check its current
documentation for the deployment state).

**"Graduating" means** removing the feature flag from the supported path:
formats frozen under semver, covered by the audits, tested in CI, documented as
supported, and (a separate choice) offered as the default for new sessions.

**Criteria before it graduates:** (1) reviewed by the Phase B2 auditors and the
human audit; (2) a formal model of the key exchange and chunk handling, kept
green in CI; (3) the deviations D6 to D8 either closed (for example a real
incremental ML-KEM exchange) or accepted in writing by reviewers; (4) formats
frozen and a migration plan for saved sessions; (5) overhead measured
(messages carry extra chunks; the first exchange needs about 40 messages each
way). **Recommendation:** graduate it for 1.0, because without it the
post-quantum claim covers only the start of a conversation; keep it
experimental until those five are met.

## Design questions for reviewers

1. Are ML-KEM-1024 in the handshake, ML-KEM-768 in the ratchet, ML-DSA-65 in
   identities and X-Wing in groups consistent security levels, and is the
   mix defensible?
2. Does the composite signature construction (RFC 10073 draft lineage) and its
   use as the *only* identity signature carry any risk while the draft is not final?
3. Is deniability (lost when the initiator signs, SPEC §26.4) the right default?
4. Are the SPEC deviations D6 to D8 (whole keys instead of incremental ML-KEM,
   no internal braid authenticator) acceptable?
5. Does the groups credential binding (§28.3) hold if an identity key is used
   for both chats and groups?
6. Is the key-transparency timestamp rule (`max_head_lag_ms`) sound for the
   deployments we expect, given it cannot be sound without a time source the
   log does not control?
7. What does an attacker who controls the delivery service gain beyond
   denial of service, in the 1:1, group and key-transparency settings?

## What "better than Signal" would mean, measurably

We are not aiming for wire compatibility or for Signal's scale. The credible
differentiators, each to be demonstrated rather than asserted:

- **Post-quantum authentication, not only confidentiality**: hybrid identities
  with an independent review of the construction.
- **Post-quantum group chats on MLS**: audited, with the policy and limits
  from this pass.
- **A permissive licence** (MIT or Apache-2.0) against libsignal's AGPL-3.0,
  so it can be embedded in products that cannot open their source.
- **Key transparency with a stricter timestamp rule** than libsignal's fixed
  24-hour window, plus the VRF it currently lacks (above).
- **Metadata reduction** that is measured (padding, sealed sender, cover
  traffic; `docs/METADATA.md`).
- **Machine-checked proofs tied to the code** (Phase B), kept green in CI.
- **A complete public record**: audit reports, proofs, fuzzing and timing
  results, and a disclosure history.

Matching Signal's assurance also needs years of deployment, which no plan can
shorten. The realistic claim at 1.0 is "audited, formally checked, and ahead on
post-quantum authentication", not "more secure than Signal".
