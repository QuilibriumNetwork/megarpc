# MegarpcPrivate (Swift)

megarpc's private queries inside an iOS or macOS app, with no local server: the Rust client
(`crates/private-mobile`, through UniFFI) answers JSON-RPC in process.

- **Balances, nonces and token holdings** are read by PIR: megarpc answers without learning
  which address was asked about, only a bucket of them. Every address registers the same (its
  account and one row of holdings); an address holding more than a row reads the rest under a
  second registration of its own, and one holding more than megarpc keeps privately has its
  holdings requests sent in the clear.
- **Everything else** goes to megarpc in the clear, each request with an anonymous token.
- Every private answer is checked against the table root megarpc signs (a pinned Falcon-512 key)
  before it is used.

All of this assumes the transport is an anonymous network, so megarpc can't tell who asks.
`URLSessionTransport` (and the built-in transport used when none is given) reaches megarpc
directly, which hides nothing; the client refuses it unless `allowDirect` is set (testing).

## Use

```swift
import MegarpcPrivate

let client = try PrivateClient(
    config: PrivateClientConfig(
        chainId: 1, endpoint: "https://megarpc.example:8549", verifyingKey: pinnedKey,
        apiKey: apiKey, allowDirect: false, poolTarget: 16,
        jitterMinMs: 20, jitterMaxMs: 250, oneShot: false),
    transport: onionTransport,   // your anonymous network, implementing PrivateTransport
    issuance: issuerTransport)   // an authenticated connection for token issuance
```

Then any of:

- **SDKs built on `URLSession`, unchanged:** `PrivateRPC.install(client)` and point them at
  `PrivateRPC.url` (`https://private-rpc.megarpc.invalid/`). A `URLProtocol` answers that URL
  inside the app; nothing resolves or connects to it. For sessions with their own configuration,
  build it with `PrivateRPC.configuration(.default)`.
- **One method:** `try await PrivateRPC.request("eth_getBalance", [address, "latest"])`.
- **A whole JSON-RPC body:** `await client.handleJson(body)`.

Keep tokens ready in the background (`try await client.refill()` every minute or so; never on
demand for a waiting request), and keep `client.exportState()` (registrations, tokens and their
secrets) in the Keychain between launches, restoring it with `importState`.

`try client.status(address: address)` says whether private queries can go out yet (tokens ready
and waiting, `readyBy`, and for the address `registered` and `canQuery`), from the client's own
state: it sends nothing and spends nothing. `megarpc_privateStatus` answers the same over JSON-RPC.

## Build and test

```sh
sh scripts/build.sh   # the XCFramework (iOS, iOS Simulator, macOS) and the Swift bindings

# in the repo root, a test endpoint (prints its URL, key and holder as a JSON line):
cargo run --release -p megarpc-private --features testing --example test-endpoint -- 127.0.0.1:18549

MEGARPC_TEST_URL=http://127.0.0.1:18549 MEGARPC_TEST_KEY=<hex> MEGARPC_TEST_API_KEY=test-key \
MEGARPC_TEST_HOLDER=<holder> swift test
# on a simulator: xcodebuild test -scheme MegarpcPrivate -destination 'platform=iOS Simulator,…'
# with the same variables prefixed TEST_RUNNER_
```

On a physical device, start the endpoint on an address the device can reach
(`-- 0.0.0.0:18549`) and pass the Mac's LAN address as `MEGARPC_TEST_URL`.

## License

Apache-2.0 (`LICENSE`), as are the Rust crates it builds on. megarpc's server is AGPL-3.0.
