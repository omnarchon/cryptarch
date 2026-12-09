# Contributing

Thank you for helping. Because this is cryptographic code, a few rules are
stricter than usual.

1. **No new primitives.** All cryptographic math comes from vetted crates.
   `src/primitives/` contains thin wrappers only.
2. **Cite the spec.** Every protocol change must reference the section of the
   Signal specification (or RFC / FIPS) it implements. If the spec does not
   say how to do something, open an issue and ask; do not improvise.
3. **Write down deviations.** Any difference from a spec goes in
   `docs/SPEC.md` with the reason, in the same pull request.
4. **Secrets hygiene.** Secret types implement `ZeroizeOnDrop`, never derive
   `Clone` or a revealing `Debug`, and are compared with `subtle`.
5. **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
6. **Tests.** New behaviour needs a test that shows it works *and* one that
   shows it fails safely. Changing `tests/vectors/pqxdh_regression.txt` is a
   compatibility break and must be noted in `CHANGELOG.md`.
7. **Checks.** Before opening a PR run:

   ```sh
   cargo fmt --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --all-features
   cargo build --target wasm32-unknown-unknown
   ```

By contributing you agree your work is licensed as Apache-2.0 OR MIT.
