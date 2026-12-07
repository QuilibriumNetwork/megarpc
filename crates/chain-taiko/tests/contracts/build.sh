#!/bin/sh
# Rebuilds the mock Inbox's runtime bytecode, which the driver's end-to-end
# test puts in its L1's genesis. Needs solc 0.8.28 on PATH (or
# SOLC=/path/to/solc).
set -eu
cd "$(dirname "$0")"
"${SOLC:-solc}" --evm-version cancun --optimize --bin-runtime --overwrite -o build MockInbox.sol
