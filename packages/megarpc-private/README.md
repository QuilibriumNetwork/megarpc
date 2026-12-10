# @megarpc/private

Private queries to megarpc, as an EIP-1193 provider and a viem transport.

- **Balances, nonces and token holdings** (`eth_getBalance` and `eth_getTransactionCount` at
  `latest`/`safe`/`finalized`, `megarpc_getBalance`, `megarpc_getTokens`, `megarpc_getNFTs`,
  `megarpc_getHoldings`, and `eth_call` of an ERC-20 `balanceOf` the holdings list) are read by
  PIR: megarpc answers without learning which address was asked about, only a bucket of them.
- **Everything else** (calls, gas estimates, sends, receipts, logs) is sent to megarpc in the
  clear, each request with an anonymous token: megarpc sees the request, not who sent it.
- **Public data** (`eth_chainId`, `eth_blockNumber`, `net_version`, `megarpc_listChains`) needs no
  token.

All of this assumes the transport is an **anonymous network** (Quilibrium's onion routing), so
megarpc can't tell who asks or which requests come from the same wallet. `directHttp` hides
nothing; the provider refuses to use it unless `allowDirect` is set (local testing).

What megarpc can still learn, and under which assumptions: `docs/plans/private-queries.md` §2.
Everything here is post-quantum: sntrup761, Falcon-512, lattice PIR and hash-based tokens.

Every private answer is checked against the table root megarpc signs for its block (pinned
Falcon-512 key) before it is used; a failed check is reported as an error, never retried.

## Use

```ts
import { createPrivateProvider } from "@megarpc/private";
import { privateTransport } from "@megarpc/private/viem";
import { createPublicClient } from "viem";

const provider = createPrivateProvider({
  chainId: 1,
  verifyingKey,              // megarpc's verifying.key, pinned
  transport: onionTransport, // a PrivateTransport over the anonymous network
  issuance: issuerTransport, // authenticated connection for token issuance
  apiKey,
});
provider.startRefilling(60_000); // keep tokens proved in the background
const client = createPublicClient({ chain: mainnet, transport: privateTransport(provider) });
await client.getBalance({ address });
```

With ethers: `new BrowserProvider(provider)`.

Keep `provider.exportState()` (registrations, tokens and their secrets) between sessions, as a
secret, and pass it back as `state`.

## Build and try it

```sh
npm run build:wasm   # the Rust client, for Node and browsers (needs wasm-pack)
npm install && npm run build
# in the repo root: cargo run -p megarpc -- -config configs/dev-private.yaml
npm run example:viem
npm run example:ethers
npm run smoke        # a wallet's day: balance, nonce, deploy, mint, call, estimate, send, receipt
```

In a browser: the endpoint allows any origin (requests are sealed and carry no credentials), so a
page on any site can use it. `npm run test:browser` serves this package on its own origin and runs
the web build in headless Chrome against a test endpoint on another one:

```sh
# in the repo root (prints its URL, key and holder as a JSON line):
cargo run --release -p megarpc-private --features testing --example test-endpoint -- 127.0.0.1:18549
MEGARPC_TEST_URL=http://127.0.0.1:18549 MEGARPC_TEST_KEY=<hex> MEGARPC_TEST_API_KEY=test-key \
MEGARPC_TEST_HOLDER=<holder> npm run test:browser
```

Elsewhere: `crates/private-proxy` is a loopback JSON-RPC endpoint for desktop and server SDKs;
`packages/megarpc-private-swift` and `packages/megarpc-private-android` answer in process on phones.

## License

Apache-2.0 (`LICENSE`), as are the Rust crates it builds on. megarpc's server is AGPL-3.0.
