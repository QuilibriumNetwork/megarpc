#!/bin/sh
# Rebuilds the mock system contracts' runtime bytecode, which the end-to-end
# tests put in their chain's genesis. Needs solc 0.8.28 on PATH (or
# SOLC=/path/to/solc).
set -eu
cd "$(dirname "$0")"
"${SOLC:-solc}" --evm-version cancun --optimize --bin-runtime --overwrite -o build GnosisMocks.sol
