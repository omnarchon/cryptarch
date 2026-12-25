#!/bin/sh
# Release-day helper for the Swift package (run on a Mac with Xcode).
#
#   ./swift/make-package.sh 0.1.0-alpha.1        (from bindings/)
#
# Builds CryptarchFFI.xcframework, zips it, computes the checksum SwiftPM needs, copies the
# generated Cryptarch.swift into bindings/swift/Sources/Cryptarch/, and writes ../Package.swift
# from Package.swift.in with the release URL and the checksum. Then it prints what to do next.
# Nothing is committed, tagged or uploaded here.
set -eu
VERSION=${1:?usage: make-package.sh <version, e.g. 0.1.0-alpha.1>}
TAG="v$VERSION"
cd "$(dirname "$0")/.."

./swift/build-xcframework.sh

OUT=target/xcframework
ZIP="$OUT/CryptarchFFI.xcframework.zip"
rm -f "$ZIP"
# ditto keeps the layout SwiftPM expects (the .xcframework folder at the top of the zip).
(cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent CryptarchFFI.xcframework CryptarchFFI.xcframework.zip)
SUM=$(swift package compute-checksum "$ZIP")

mkdir -p swift/Sources/Cryptarch
cp "$OUT/Cryptarch.swift" swift/Sources/Cryptarch/Cryptarch.swift
sed -e "s#@TAG@#$TAG#g" -e "s#@CHECKSUM@#$SUM#g" swift/Package.swift.in > ../Package.swift

echo
echo "Zip:      bindings/$ZIP ($(wc -c < "$ZIP") bytes)"
echo "Checksum: $SUM"
echo "Wrote:    Package.swift and bindings/swift/Sources/Cryptarch/Cryptarch.swift"
echo
echo "Next: commit those two (in a PR), tag $TAG on that commit, let the Release workflow"
echo "make the draft, then upload THIS zip (the checksum is only valid for these exact bytes):"
echo "  gh release upload $TAG bindings/$ZIP"
