# Releasing

Every release is **experimental** until an outside audit (see README).
Steps 1–3 can run anywhere; steps 4–7 publish things and need the
maintainer's explicit go-ahead.

## 1. Checks (all must pass)

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features && cargo test --no-default-features
cargo +1.88 test --all-features                      # MSRV
cargo build --target wasm32-unknown-unknown --all-features
cargo build --target thumbv7em-none-eabihf --features experimental-spqr
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo +nightly miri test --lib
cargo deny check
cargo audit
(cd ct-checks && cargo run --release)                # every |t| < 5, control fails
cargo bench --all-features                           # update docs/BENCHMARKS.md if it moved
```

## 2. Version and notes

* Bump `version` in `Cargo.toml` (stay on `0.x`; pre-releases as
  `0.y.z-alpha` / `-alpha.N`).
* Move the `[Unreleased]` entries in `CHANGELOG.md` under the new version
  with today's date.
* Check the README status table and the experimental banner.

## 3. Package dry run

```sh
cargo package --list          # no tests/vectors, fuzz/, ct-checks/, .github/
cargo publish --dry-run       # builds the packaged crate; uploads nothing
```

## 4. Repository (once)

* Create the GitHub repository (done: kya-chahiye/cryptarch, private), add `repository = "..."` to
  `Cargo.toml`, enable private vulnerability reporting (SECURITY.md) and
  branch protection on `main`.

## 5. Commit and tag

```sh
git add -A && git commit -m "Release 0.1.0-alpha"
git tag -s v0.1.0-alpha -m "cryptarch 0.1.0-alpha (experimental, unaudited)"
git push origin main v0.1.0-alpha
```

## 6. Publish

```sh
cargo publish                 # irreversible: a version can be yanked, never deleted
```

## 7. GitHub release

Create a release from the tag, mark it **pre-release**, paste the
CHANGELOG section, and repeat the "Experimental. Not audited." warning
at the top.
