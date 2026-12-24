#!/bin/sh
# Build the library, generate Swift, compile and run swift/main.swift.
# Works on macOS (Xcode command-line tools) and on Linux with a Swift toolchain.
set -eu
cd "$(dirname "$0")/.."
OUT=target/swift
case "$(uname)" in Darwin) LIB=libcryptarch_uniffi.dylib ;; *) LIB=libcryptarch_uniffi.so ;; esac
cargo build -p cryptarch-uniffi --release
rm -rf "$OUT" && mkdir -p "$OUT"
cargo run -q -p cryptarch-uniffi --features cli --bin uniffi-bindgen --release -- \
  generate --library "target/release/$LIB" --language swift --no-format --out-dir "$OUT/src"
# The generated module map is named for an Xcode framework; for swiftc,
# expose the FFI header as a plain module.
printf 'module CryptarchFFI {\n  header "CryptarchFFI.h"\n  export *\n}\n' > "$OUT/src/module.modulemap"
swiftc -O -module-name CryptarchExample -I "$OUT/src" -L target/release -lcryptarch_uniffi \
  "$OUT/src/Cryptarch.swift" swift/main.swift -o "$OUT/example"
case "$(uname)" in
  Darwin) DYLD_LIBRARY_PATH=target/release "$OUT/example" ;;
  *) LD_LIBRARY_PATH=target/release "$OUT/example" ;;
esac
