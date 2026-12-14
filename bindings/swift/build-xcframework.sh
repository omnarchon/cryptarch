#!/bin/sh
# Build PQRatchetFFI.xcframework (iOS device, iOS simulator, macOS) and the
# Swift source to add next to it in an Xcode project or Swift package.
# Run on macOS with Xcode. Output: bindings/target/xcframework/.
set -eu
cd "$(dirname "$0")/.."
TARGETS="aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin"
rustup target add $TARGETS
for t in $TARGETS; do cargo build -p pqratchet-uniffi --release --target "$t"; done

OUT=target/xcframework
rm -rf "$OUT" && mkdir -p "$OUT/headers" "$OUT/lib"
cargo run -q -p pqratchet-uniffi --features cli --bin uniffi-bindgen --release -- \
  generate --library target/aarch64-apple-darwin/release/libpqratchet_uniffi.dylib \
  --language swift --no-format --out-dir "$OUT/gen"
cp "$OUT/gen/PQRatchetFFI.h" "$OUT/headers/"
cp "$OUT/gen/PQRatchetFFI.modulemap" "$OUT/headers/module.modulemap"
cp "$OUT/gen/PQRatchet.swift" "$OUT/"

# Fat libraries for the simulator and macOS slices.
lipo -create target/aarch64-apple-ios-sim/release/libpqratchet_uniffi.a \
  target/x86_64-apple-ios/release/libpqratchet_uniffi.a -output "$OUT/lib/ios-sim.a"
lipo -create target/aarch64-apple-darwin/release/libpqratchet_uniffi.a \
  target/x86_64-apple-darwin/release/libpqratchet_uniffi.a -output "$OUT/lib/macos.a"

xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libpqratchet_uniffi.a -headers "$OUT/headers" \
  -library "$OUT/lib/ios-sim.a" -headers "$OUT/headers" \
  -library "$OUT/lib/macos.a" -headers "$OUT/headers" \
  -output "$OUT/PQRatchetFFI.xcframework"
echo "Built $OUT/PQRatchetFFI.xcframework and $OUT/PQRatchet.swift"
