#!/bin/sh
# Build the Android library (an AAR): the native library for three ABIs, the generated
# Kotlin, then Gradle. Run from anywhere; the result is
#   bindings/android/cryptarch/build/outputs/aar/cryptarch-release.aar
#
# Needs: a Rust toolchain with the Android targets, cargo-ndk, the Android NDK
# (ANDROID_NDK_HOME), the Android SDK (ANDROID_HOME) and Gradle 9 (or GRADLE=...).
# Publishing to Maven Central is a separate step, see RELEASING.md.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.."                                   # bindings/
GRADLE=${GRADLE:-gradle}

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
echo "version $version"

rm -rf android/cryptarch/src/main/jniLibs android/cryptarch/src/main/kotlin
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o android/cryptarch/src/main/jniLibs \
  build -p cryptarch-uniffi --release --locked
cargo run -q -p cryptarch-uniffi --features cli --bin uniffi-bindgen --release -- \
  generate --library android/cryptarch/src/main/jniLibs/arm64-v8a/libcryptarch_uniffi.so \
  --language kotlin --no-format --out-dir android/cryptarch/src/main/kotlin

cd android
"$GRADLE" --no-daemon -PVERSION_NAME="$version" :cryptarch:assembleRelease
ls -l cryptarch/build/outputs/aar/
