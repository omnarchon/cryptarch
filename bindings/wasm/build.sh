#!/bin/sh
# Build the npm package into bindings/wasm/pkg (browser ES module, with
# TypeScript types) and a Node.js build into bindings/wasm/pkg-node.
# Needs: the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.130
# (the exact version pinned in Cargo.toml). wasm-opt is used if installed.
set -eu
cd "$(dirname "$0")/.."
cargo build -p pqratchet-wasm --target wasm32-unknown-unknown --profile wasm-release
WASM=target/wasm32-unknown-unknown/wasm-release/pqratchet_wasm.wasm
rm -rf wasm/pkg wasm/pkg-node
wasm-bindgen --remove-name-section --remove-producers-section --target web --out-dir wasm/pkg --out-name pqratchet "$WASM"
wasm-bindgen --remove-name-section --remove-producers-section --target nodejs --out-dir wasm/pkg-node --out-name pqratchet "$WASM"
if command -v wasm-opt >/dev/null 2>&1; then
  for d in wasm/pkg wasm/pkg-node; do
    wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int "$d/pqratchet_bg.wasm" -o "$d/pqratchet_bg.wasm"
  done
fi
cp wasm/js/indexeddb-store.js wasm/js/indexeddb-store.d.ts wasm/pkg/
cp wasm/npm/package.json wasm/npm/README.md wasm/pkg/
echo "pkg/pqratchet_bg.wasm: $(wc -c < wasm/pkg/pqratchet_bg.wasm) bytes"
