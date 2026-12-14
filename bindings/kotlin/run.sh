#!/bin/sh
# Build the library, generate Kotlin, compile and run kotlin/Example.kt.
# Needs: kotlinc on PATH (or KOTLINC=...), a JDK, and JNA (JNA_JAR=...).
set -eu
cd "$(dirname "$0")/.."
KOTLINC=${KOTLINC:-kotlinc}
: "${JNA_JAR:?set JNA_JAR to a jna-5.x.jar}"
OUT=target/kotlin
cargo build -p pqratchet-uniffi --release
cargo run -q -p pqratchet-uniffi --features cli --bin uniffi-bindgen --release -- \
  generate --library target/release/libpqratchet_uniffi.so --language kotlin --no-format --out-dir "$OUT/src"
"$KOTLINC" -nowarn "$OUT/src/dev/pqratchet/pqratchet.kt" kotlin/Example.kt -cp "$JNA_JAR" -include-runtime -d "$OUT/example.jar"
java -Djna.library.path=target/release -cp "$OUT/example.jar:$JNA_JAR" ExampleKt
