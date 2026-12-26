# Releasing

Every release is **experimental** until an outside audit (see README). Steps 1 to 4 change
nothing outside this repository. From step 5 on, things become public and some cannot be
undone, so each of those steps is run by the maintainer, by hand, on purpose.

| Where | Name | State (checked 25 Dec 2026) |
|---|---|---|
| crates.io | `cryptarch` | published: `0.1.0-alpha`, `0.1.0-alpha.1` and `0.1.0-alpha.2` (25 Dec 2026) |
| crates.io | `cryptarch-groups` | published: `0.1.0-alpha.2` (26 Dec 2026, by hand: the first version of a crate cannot use trusted publishing). Rust only: not in the npm, Maven or Swift packages |
| npm | `@omnarchon/cryptarch` | published: `0.1.0-alpha`, `0.1.0-alpha.1` and `0.1.0-alpha.2` (tag `alpha` points at the newer one, `latest` at a placeholder). Plain `cryptarch` belongs to an unrelated package, so the package is scoped |
| GitHub release | `omnarchon/cryptarch` | published: `v0.1.0-alpha`, `v0.1.0-alpha.1` and `v0.1.0-alpha.2` (pre-releases) |
| Swift package | this repository, tag `v0.1.0-alpha.2` | published (step 8) |
| Maven Central | `io.github.omnarchon:cryptarch-android` | published: `0.1.0-alpha.2` (workflow: `publish-android.yml`) |

Publishing is irreversible: crates.io and npm let you yank or deprecate a version, never
delete it, and a name, once used, stays yours but its history stays public.

## 1. Checks (all must pass)

CI runs most of these on every change. Run them on the commit you will tag, or check that
CI is green for exactly that commit.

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
(cd bindings && ./swift/run.sh)                      # CI runs it on an Intel macOS image; run it on a Mac too (Apple silicon)
```

## 2. Version and notes

* The version is in three places that must agree (the Release workflow checks it):
  `Cargo.toml`, `bindings/Cargo.toml` and `bindings/wasm/npm/package.json`. Stay on `0.x`;
  pre-releases are `0.y.z-alpha` or `-alpha.N`.
* In `CHANGELOG.md`, move the `[Unreleased]` entries into the section for the version, with
  the real date: `## [0.1.0-alpha] - 2026-MM-DD`. The workflow takes the release notes from
  that section and refuses to run for a tag whose version has none. Keep the short `### Highlights`
  block at the top of the section up to date: the release page shows it, with a link to the full
  CHANGELOG, instead of the whole history.
* Check the README status table and the experimental banner.

## 3. Package dry run

```sh
cargo package --list                 # no tests/vectors, fuzz/, attack-harness/, formal/, .github/
cargo package                        # builds the packaged crate from the tarball; uploads nothing
(cd bindings && ./wasm/build.sh && cd wasm/pkg && npm pack --dry-run)   # the npm file list
```

The `cargo publish --dry-run` step also contacts crates.io, so run it last, right before step 6.

## 4. Rehearse the release workflow

On GitHub: Actions, "Release", "Run workflow" on `main`. It builds the source package, the
npm package and the Linux C library and keeps them as workflow artifacts. It checks no tag
and creates no release. Fix anything it reports before you tag.

## 5. Tag (this starts the draft release)

Only on a commit where CI is green.

```sh
git switch main && git pull --ff-only
git tag -s v0.1.0-alpha -m "cryptarch 0.1.0-alpha (experimental, unaudited)"   # -a if you have no signing key
git push origin v0.1.0-alpha
```

The tag starts the Release workflow, which builds the files, adds `SHA256SUMS` and a build
attestation, and creates a **draft pre-release** with the notes from the CHANGELOG. It
publishes nothing. `main` is protected, so the tag is the only thing you push.

## 6 and 7. Publish the crate and the npm package (irreversible)

Run the "Publish to crates.io and npm" workflow (`publish-registries.yml`): Actions, Run workflow on
`main`, the tag, and `both` (or one of them). No token exists anywhere: crates.io and npm each trust
this workflow file and its environment (`crates-io`, `npm`) through trusted publishing (OIDC), and
hand it a publish token that lives a few minutes.

Both jobs publish the files the Release workflow built for the tag, not a new build. The crate job
packages the tag again and refuses to go on unless the result is byte-identical to the Release
build; the npm job refuses unless the `.tgz` matches its build attestation. The npm package goes out
under the `alpha` tag, so `npm install @omnarchon/cryptarch` does not pick up a pre-release.

**One-time setup (the maintainer's, in each registry's website):**

* crates.io: the `cryptarch` crate, Settings, Trusted Publishing, add a GitHub publisher: owner
  `omnarchon`, repository `cryptarch`, workflow `publish-registries.yml`, environment `crates-io`.
* npm: the `@omnarchon/cryptarch` package, Settings, Trusted Publisher, GitHub Actions: owner
  `omnarchon`, repository `cryptarch`, workflow `publish-registries.yml`, environment `npm`.
* GitHub: the environments `crates-io` and `npm` are created by the first run. Add yourself as a
  required reviewer on each, so a run waits for your approval.

By hand (without the workflow), with a token you made yourself and typed only into your own terminal
(`read -rs CARGO_REGISTRY_TOKEN && export CARGO_REGISTRY_TOKEN`): `cargo publish --locked` from a clean
checkout of the tag, and `npm publish <the .tgz from the release> --access public --tag alpha`.

The core crate goes out through the workflow. `cryptarch-groups` is published too (see "Publishing `cryptarch-groups`"
below): its first version went out by hand, because crates.io cannot set up trusted publishing for a crate that
did not exist yet, and later versions use the workflow's `groups` job. `cryptarch-kt` is still `publish = false`. docs.rs builds the documentation with all features
(see `[package.metadata.docs.rs]`).

## 8. Swift package (Mac only)

CI does not build the xcframework or the package (the `swift` job only runs the example, on an Intel macOS image:
the arm64 macOS pool has no capacity). SwiftPM needs a tag that
contains a `Package.swift`, so the Swift package ships with a release whose tag points at a commit
that has it: do this *before* step 5 for that release.

```sh
cd bindings
./swift/make-package.sh 0.1.0-alpha.2     # the version you are about to tag
```

It builds `CryptarchFFI.xcframework`, zips it, computes the SwiftPM checksum, copies the generated
`Cryptarch.swift` to `bindings/swift/Sources/Cryptarch/` and writes `Package.swift` at the repository
root with the release URL and checksum. Open a PR with those two files and merge it, tag that commit
(step 5), and when the Release workflow has made the draft, upload **the same zip** (the checksum only
fits those exact bytes):

```sh
gh release upload v0.1.0-alpha.2 bindings/target/xcframework/CryptarchFFI.xcframework.zip
```

People then add it with `.package(url: "https://github.com/omnarchon/cryptarch", from: "0.1.0-alpha.2")`
(or `exact:`). The package declares iOS 15 and macOS 12, which is what Xcode 27 can build for. Tested on this
Mac with a local copy of the package: it builds for macOS, the iOS simulator (arm64 and x86_64) and iOS
devices, and the quick start in the README runs against it.

## 9. Not set up yet

* macOS C libraries, and Windows or Linux ARM builds.
* A real-device test of the Android library, and arm64 or 32-bit ARM runs (the CI emulators are x86_64).

## Android library (AAR) and Maven Central

`bindings/android/` is a Gradle project that packs the native library (`arm64-v8a`, `armeabi-v7a`,
`x86_64`), the generated Kotlin and a JNA dependency into `cryptarch-release.aar`. The `android` job
in the Bindings workflow builds it on every change and checks its contents and that the 64-bit
libraries are 16 KB aligned (the 32-bit one is not, and does not need to be). Locally:
`cd bindings && ./android/build-aar.sh`. The version is read from `bindings/Cargo.toml`.

The `android-emulator` job runs the instrumented tests (`bindings/android/cryptarch/src/androidTest`, the same
checks as `bindings/kotlin/Example.kt`) on x86_64 emulators: API 30 and API 35 with 16 KB pages, where the test
asserts the page size. Not covered: real devices, and the arm64 and 32-bit ARM libraries.

**One-time setup (the maintainer's, nothing here can be done for you):**

1. An account at <https://central.sonatype.com> (Sonatype Central Portal).
2. A verified namespace. `io.github.omnarchon` is verified by creating a public GitHub repository
   with the name the portal shows you; delete it afterwards. The coordinates are then
   `io.github.omnarchon:cryptarch-android`.
3. A GPG key for signing. Make it with the GitHub no-reply address as its email, not a work or personal
   one: the address is public on the keyserver. Publish its public half to `keyserver.ubuntu.com`
   (`keys.openpgp.org` hides a user ID until its email is verified, which a no-reply address cannot do).
   Export the private half as ASCII (`gpg --armor --export-secret-keys <id>`) and keep it, and its
   passphrase, out of the repository.
4. A user token from the portal (Account, Generate User Token): a username and a password.

5. In the repository, Settings, Environments, New environment `maven-central`: tick "Required
   reviewers" (yourself) and under "Deployment branches and tags" allow only `main`. Add four
   environment secrets (type them into the GitHub page, never into a chat or a file in the repository):

   | Secret | Value |
   |---|---|
   | `MAVEN_CENTRAL_USERNAME` | the portal token's username half |
   | `MAVEN_CENTRAL_PASSWORD` | the portal token's password half |
   | `SIGNING_KEY` | the whole ASCII-armoured private key (on a Mac: `pbcopy < private-key.asc`, then paste) |
   | `SIGNING_KEY_PASSWORD` | the key's passphrase |

**For each release (from GitHub Actions):** Actions, "Publish Android (Maven Central)", Run workflow
on `main`, tag `v0.1.0-alpha.2` (the tag must be a commit on `main` and match `bindings/Cargo.toml`).
Approve the deployment when GitHub asks. The workflow builds the AAR from the tag with the same
toolchain as the Release workflow, checks its contents and 16 KB alignment, and only then, in its
last step, reads the secrets to sign and upload. It uploads an **unreleased** deployment: open
<https://central.sonatype.com/publishing/deployments>, check the files, and press Publish. A version on
Maven Central can never be changed or removed, so check first. Maven versions are independent of git
tags, but keep them equal to the crate's.

The AAR is rebuilt by this workflow. For 0.1.0-alpha.2 the result was byte-identical to the one attached
to the GitHub release (same SHA-256), but that is not guaranteed: compare the checksums after a publish.
Only the release file carries the build attestation.

**Locally (not recommended):** needs JDK 17, Gradle 9, `cargo-ndk`, the Rust Android targets and an
NDK 28 or newer (an older NDK builds the 64-bit libraries without 16 KB alignment unless you set
`RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"`). Export the four values as
`ORG_GRADLE_PROJECT_mavenCentralUsername`, `…Password`, `…signingInMemoryKey`, `…signingInMemoryKeyPassword`,
run `./android/build-aar.sh`, then in `bindings/android`:
`gradle --no-daemon -PVERSION_NAME=<version> :cryptarch:publishToMavenCentral`.

## Publishing `cryptarch-groups`

Decided: it is published as an alpha. Its README says what an alpha user accepts: the draft cipher suites'
code points are provisional, so groups made by one release may not interoperate with another (SPEC §28.2), and
nothing is audited.

**First version, by hand** (crates.io cannot set up trusted publishing before the crate exists). Make a token at
<https://crates.io/settings/tokens> with only the `publish-new` scope, restricted to the crate name
`cryptarch-groups`, expiring in a day, and type it into your own terminal only:

```sh
git clone --branch cryptarch-groups-v0.1.0-alpha.2 https://github.com/omnarchon/cryptarch ~/cryptarch-groups-publish
cd ~/cryptarch-groups-publish/groups
read -rs CARGO_REGISTRY_TOKEN && export CARGO_REGISTRY_TOKEN
cargo publish --dry-run --locked
cargo publish --locked
unset CARGO_REGISTRY_TOKEN        # then delete the token on crates.io
```

`0.1.0-alpha.2` was published this way on 26 Dec 2026 (the tag `cryptarch-groups-v0.1.0-alpha.2`, commit `6cef6ae`).

**Later versions**, through the workflow. One-time set-up: on crates.io, `cryptarch-groups`, Settings, Trusted
Publishing: owner `omnarchon`, repository `cryptarch`, workflow `publish-registries.yml`, environment `crates-io`.
Then bump `version` in `groups/Cargo.toml`, merge, tag the merge commit `cryptarch-groups-v<version>` (annotated; the
Release workflow only reacts to `v*` tags, so it does not start), and run *Publish to crates.io and npm* from `main`
with `which` = `groups` and `tag` = that tag.

The `groups` job is weaker than the `crates` job, and says so: the Release workflow does not build `cryptarch-groups`,
so there is no earlier build to compare with. It refuses unless the tag is on `main`, its version matches
`groups/Cargo.toml`, and the CI jobs `groups (stable)` and `groups (1.91)` passed on the tagged commit; then it packages
and publishes that commit itself. It has not been run yet: the first run is its test. Needs Rust 1.91, so the
`groups (1.91)` job is the one to watch.

## Publishing `cryptarch-kt` (not decided yet)

`publish = false`. It is key transparency (not Kotlin), a verifier for a log server that does not exist, with a
prototype wire format (SPEC §27.10) and no review. Publish it when someone builds on it or the format is frozen.
When decided: remove `publish = false`, run `cargo package` from `kt/`, and publish by hand the first time.

## 10. Publish the GitHub release

Open the draft, read the notes, check the file list and `SHA256SUMS`, keep **pre-release**
ticked, and publish. The "Experimental. Not audited." warning is already the first line.

## 11. After publishing

* In an empty directory, install each thing from its registry and run the README example:
  `cargo add cryptarch --version 0.1.0-alpha`, the npm package, the C tarball.
* If something is wrong: `cargo yank --version 0.1.0-alpha cryptarch` and
  `npm deprecate "@omnarchon/cryptarch@0.1.0-alpha" "reason"`, then publish a fixed
  `-alpha.2`. Report security problems through [`SECURITY.md`](SECURITY.md).
* Start the next `[Unreleased]` section in the CHANGELOG.
