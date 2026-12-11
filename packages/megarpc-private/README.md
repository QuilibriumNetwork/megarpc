# @megarpc/private

Private queries to megarpc, as an EIP-1193 provider and a viem transport.

- **Balances, nonces and token holdings** (`eth_getBalance` and `eth_getTransactionCount` at
  `latest`/`safe`/`finalized`, `megarpc_getBalance`, `megarpc_getTokens`, `megarpc_getNFTs`,
  `megarpc_getHoldings`, and `eth_call` of ERC-20 and ERC-721 `balanceOf`, ERC-1155
  `balanceOf(owner, id)` and `ownerOf` when the holdings list the contract or item) are read by
  PIR: megarpc answers without learning which address was asked about, only a bucket of them.
  Holdings come with each token's name, symbol and decimals, and each NFT's `tokenUri`, so
  showing them needs no second request to megarpc. Fetch what a `tokenUri` points to over the
  anonymous network too: its host learns that someone looked at that item, and an item has one
  owner. Every address registers the same (its account and one row of holdings); an address
  holding more than a row (a few thousand tokens) reads the rest under a second registration of
  its own, and one holding more than megarpc keeps privately has its holdings requests sent in
  the clear.
- **Everything else** (calls, gas estimates, sends, receipts, logs) is sent to megarpc in the
  clear, each request with an anonymous token: megarpc sees the request, not who sent it.
- **Public data** (`eth_chainId`, `eth_blockNumber`, `net_version`, `megarpc_listChains`) needs no
  token.
- **The provider's own status** (`megarpc_privateStatus`, or `provider.status(address?)`) is
  answered locally: nothing is sent and nothing spent.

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

To show whether private queries can go out yet, ask `provider.status(address)`: tokens ready and
waiting, `readyBy` (when waiting tokens become usable at the latest, in unix seconds), and for the
address whether it's registered (its lookups spend no token) and `canQuery`. It reads only the
provider's own state, so it sends nothing and spends nothing. A fresh provider's first tokens are
usable once megarpc's issuance epoch closes (10 minutes by default) and a refill proves them.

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
