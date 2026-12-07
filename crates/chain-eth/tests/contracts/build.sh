#!/bin/sh
# Rebuilds the fixture bytecode the end-to-end tests deploy.
# Needs solc 0.8.28 on PATH (or SOLC=/path/to/solc).
set -eu
cd "$(dirname "$0")"
"${SOLC:-solc}" --evm-version cancun --optimize --bin --overwrite -o build Fixtures.sol
