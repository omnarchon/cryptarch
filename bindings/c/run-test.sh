#!/bin/sh
# Build the static library and run tests/flow.c against it, with
# AddressSanitizer and LeakSanitizer (so a missing free in the API fails).
set -eu
cd "$(dirname "$0")/.."
CC=${CC:-cc}
cargo build -p cryptarch-c --release
mkdir -p target/c
"$CC" -std=c11 -Wall -Wextra -Werror -pedantic -g -fsanitize=address,undefined \
  -Ic/include c/tests/flow.c target/release/libcryptarch.a -lpthread -ldl -lm -o target/c/flow
./target/c/flow
