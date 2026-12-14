#!/bin/sh
# Build the library, generate Swift, compile and run swift/main.swift.
# Works on macOS (Xcode command-line tools) and on Linux with a Swift toolchain.
set -eu
cd "$(dirname "$0")/.."
OUT=target/swift
case "$(uname)" in Darwin) LIB=libpqratchet_uniffi.dylib ;; *) LIB=libpqratchet_uniffi.so ;; esac
cargo build -p pqratchet-uniffi --release
rm -rf "$OUT" && mkdir -p "$OUT"
cargo run -q -p pqratchet-uniffi --features cli --bin uniffi-bindgen --release -- \
  generate --library "target/release/$LIB" --language swift --no-format --out-dir "$OUT/src"
# The generated module map is named for an Xcode framework; for swiftc,
# expose the FFI header as a plain module.
printf 'module PQRatchetFFI {\n  header "PQRatchetFFI.h"\n  export *\n}\n' > "$OUT/src/module.modulemap"
swiftc -O -module-name PQRatchetExample -I "$OUT/src" -L target/release -lpqratchet_uniffi \
  "$OUT/src/PQRatchet.swift" swift/main.swift -o "$OUT/example"
case "$(uname)" in
  Darwin) DYLD_LIBRARY_PATH=target/release "$OUT/example" ;;
  *) LD_LIBRARY_PATH=target/release "$OUT/example" ;;
esac
