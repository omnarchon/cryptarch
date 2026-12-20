#!/bin/sh
# Build the C ABI (debug + release) into a scratch target dir and run every attack.
# usage: run.sh [scratch-dir]   (needs clang; no installs)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
T=${1:-${TMPDIR:-/tmp}/ffi-attack-target}; mkdir -p "$T"
export ASAN_OPTIONS=detect_leaks=0   # LeakSanitizer is unsupported on macOS arm64
( cd "$HERE/../../bindings" && CARGO_TARGET_DIR="$T" cargo build -p pqratchet-c && CARGO_TARGET_DIR="$T" cargo build -p pqratchet-c --release )
CC="clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -I$HERE -I$HERE/../../bindings/c/include"
for n in 1 2 4 5; do $CC "$HERE/attack$n.c" "$T/debug/libpqratchet.a" -lpthread -lm -o "$T/attack$n"; "$T/attack$n"; done
$CC "$HERE/attack3.c" "$T/release/libpqratchet.a" -lpthread -lm -o "$T/attack3"; "$T/attack3" 20000 1
( cd "$HERE/leakcheck" && CARGO_TARGET_DIR="$T/leak" cargo test -- --test-threads=1 --nocapture )
