# Audit plan

No test suite can prove that a cryptographic library is unhackable. This
plan lists what has been checked automatically and what still needs
independent human review before anyone relies on cryptarch.

The phased plan that schedules this work, with exit criteria and the
decisions it needs, is [`ASSURANCE_ROADMAP.md`](ASSURANCE_ROADMAP.md).

## 1. Automated checks (run in CI or by hand)

| Check | Command | Status in this pass |
|-------|---------|---------------------|
| Unit, vector, property and attack tests | `cargo test --all-features` | pass |
| Classic build | `cargo test --no-default-features` | pass |
| Black-box attacker tests (bit flips, truncation, replay, reflection, cross-session, bundle splicing, state blob) | `cargo test --test attack_battery` | added, pass |
| Lints and format | `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check` | pass |
| Known vulnerabilities in dependencies | `cargo audit` | no vulnerabilities; 1 "unmaintained" warning (`proc-macro-error2`, build-time only) |
| Licenses, bans, sources | `cargo deny check` | pass |
| Fuzzing | `cargo +nightly fuzz run <target>` (10 targets in `fuzz/`) | CI smoke run on every push; all 10 targets ran 60 s each locally (the three added in December, `erasure_decode`, `embed_inputs` and `groups_inputs`, with no finding); a 2-hour parallel run of all 10 on fresh corpora (23 Dec 2026, 441 million executions in total) found nothing (`docs/AUDIT_PACKAGE.md` §6). The plan asks for 24 h per target |
| Constant-time / leak checks | `ct-checks/`, `leak-checks/` | CI only, not run here |
| Memory safety | `cargo miri test --lib` | CI only |

## 2. Independent review still needed

1. **Independent cryptographic review** by a firm or academic group, covering
   PQXDH, the Double Ratchet, the SPQR Triple Ratchet, hybrid identities and
   MLS groups. The README itself says the v2 work is "not reviewed".
2. **Formal analysis**: extend the ProVerif models in `formal/` (CI workflow
   `proverif.yml`) and consider Tamarin or CryptoVerif for the PQ ratchet.
3. **Interop tests** against other implementations of the same specs (Signal's
   libsignal for PQXDH/Double Ratchet, other OpenMLS peers) using `interop/`.
4. **Long fuzzing**: 24 h+ per target with a persistent corpus, plus
   differential fuzzing against a second implementation where one exists.
5. **Timing and side channels** on real target hardware (dudect runs, plus
   cache and power analysis if used on embedded targets).
6. **Mutation testing** (`cargo mutants`) to show the tests would notice a
   weakened check. `tests/mutation_gaps.rs` suggests this was started.

## 3. Supply chain and release

- Generate an SBOM (`cargo cyclonedx` or `cargo sbom`) per release.
- Reproducible builds: pin the toolchain, build twice in clean containers, compare hashes.
- Sign tags and release artifacts; publish with 2FA and trusted publishing.
- Keep `cargo audit` and `cargo deny` in a scheduled CI job, not only on pushes.
- Consider `cargo vet` or `cargo crev` for the crypto dependencies.

## 4. Licensing (Apache-2.0 OR MIT)

- `LICENSE-APACHE` and `LICENSE-MIT` are present and `Cargo.toml` declares
  `Apache-2.0 OR MIT`. `cargo deny check licenses` passes with the repo's allow list.
- Note that the optional `libcrux-ml-dsa` feature is Apache-2.0 only
  (documented in `Cargo.toml`); a build with it is not MIT-usable.
- Before a release, have a person confirm the allow list in `deny.toml` is
  compatible with the dual license and that all contributors agreed to it
  (CONTRIBUTING.md already states the contribution license).
- Add SPDX headers to source files and a `NOTICE` file if redistributing
  Apache-2.0 components that require one.

## 5. Documentation for users and reviewers

- Keep `docs/THREAT_MODEL.md` explicit about what is out of scope
  (endpoint compromise, metadata, side channels) and about the quantum
  claims: the post-quantum parts rely on ML-KEM and ML-DSA assumptions, and
  these are newer than classical primitives. The hybrid design means a
  break of one half alone is not enough.
- Publish a vulnerability-disclosure process (`SECURITY.md` exists) and a
  bug bounty once audited.
- Keep the "experimental, do not use to protect real people" warning until
  items 2.1 to 2.4 are done.
