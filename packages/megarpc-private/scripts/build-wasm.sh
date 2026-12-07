#!/bin/sh
# Builds the Rust client (crates/private-wasm) for Node and for browsers into ./wasm.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/../.." && pwd)
for target in nodejs:node web:web; do
  wasm-pack build "$root/crates/private-wasm" --release --target "${target%%:*}" \
    --out-dir "$here/wasm/${target##*:}" --out-name megarpc_private --no-pack
done
# wasm-pack's Node output is CommonJS, its web output ES modules; this package is ESM.
echo '{ "type": "commonjs" }' > "$here/wasm/node/package.json"
echo '{ "type": "module" }' > "$here/wasm/web/package.json"
