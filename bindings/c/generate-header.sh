#!/bin/sh
# Regenerate include/cryptarch.h from src/lib.rs (needs cbindgen 0.29).
set -eu
cd "$(dirname "$0")"
cbindgen --config cbindgen.toml --crate cryptarch-c --output include/cryptarch.h
