# megarpc-private (Android)

megarpc's private queries inside an Android app, with no local server: the Rust client
(`crates/private-mobile`, through UniFFI and JNA) answers JSON-RPC in process.

- **Balances, nonces and token holdings** are read by PIR: megarpc answers without learning
  which address was asked about, only a bucket of them. Every address registers the same (its
  account and one row of holdings); an address holding more than a row reads the rest under a
  second registration of its own, and one holding more than megarpc keeps privately has its
  holdings requests sent in the clear.
- **Everything else** goes to megarpc in the clear, each request with an anonymous token.
- Every private answer is checked against the table root megarpc signs (a pinned Falcon-512 key)
  before it is used.

All of this assumes the transport is an anonymous network, so megarpc can't tell who asks.
`OkHttpTransport` (and the built-in transport used when none is given) reaches megarpc directly,
which hides nothing; the client refuses it unless `allowDirect` is set (testing).

## Use

```kotlin
val client = PrivateClient(
    PrivateClientConfig(
        chainId = 1uL, endpoint = "https://megarpc.example:8549", verifyingKey = pinnedKey,
        apiKey = apiKey, allowDirect = false, poolTarget = 16u,
        jitterMinMs = 20u, jitterMaxMs = 250u, oneShot = false,
    ),
    onionTransport,   // your anonymous network, implementing PrivateTransport
    issuerTransport,  // an authenticated connection for token issuance
)
```

Then any of:

- **SDKs built on OkHttp, unchanged:** `PrivateRpc.okHttp(client)` (or add `PrivateInterceptor`
  to your own builder) and point them at `PrivateRpc.URL`
  (`https://private-rpc.megarpc.invalid/`). The interceptor answers that URL before OkHttp
  connects anywhere. web3j: `Web3j.build(HttpService(PrivateRpc.URL, PrivateRpc.okHttp(client)))`.
- **One method:** `client.request("eth_getBalance", """["$address", "latest"]""")`.
- **A whole JSON-RPC body:** `client.handleJson(body)`.

The client's calls are `suspend` functions. Keep tokens ready in the background (`client.refill()`
every minute or so, e.g. from WorkManager; never on demand for a waiting request), and keep
`client.exportState()` (registrations, tokens and their secrets) encrypted with the Android
Keystore between launches, restoring it with `importState`.

`client.status(address)` says whether private queries can go out yet (tokens ready and waiting,
`readyBy`, and for the address `registered` and `canQuery`), from the client's own state: it sends
nothing and spends nothing. `megarpc_privateStatus` answers the same over JSON-RPC.

Versions: OkHttp 4.12 (OkHttp 5 needs compileSdk 37, past what Android Gradle plugin 8.13
supports); the tests use web3j 4.12.3 (web3j 5 brings Jackson 3, which doesn't dex at minSdk 24,
and 6 brings OkHttp 5).

## Build and test

```sh
sh scripts/build.sh   # the Rust library for arm64-v8a and x86_64 (NDK), and the Kotlin bindings
gradle :megarpc-private:assembleRelease

# in the repo root, a test endpoint (prints its URL, key and holder as a JSON line):
cargo run --release -p megarpc-private --features testing --example test-endpoint -- 127.0.0.1:18549

gradle :megarpc-private:assembleDebugAndroidTest
adb install -r -t megarpc-private/build/outputs/apk/androidTest/debug/megarpc-private-debug-androidTest.apk
adb shell am instrument -w -e key <hex> -e holder <holder> -e url http://10.0.2.2:18549 \
  megarpc.privateclient.test/androidx.test.runner.AndroidJUnitRunner
adb logcat -d -s megarpc:I   # the timing line
```

`10.0.2.2` is the host as seen from the emulator. On a physical phone, `adb reverse tcp:18549
tcp:18549` and pass `-e url http://127.0.0.1:18549`. The device must be unlocked once after boot
(instrumentation can't start while its storage is still locked).

## License

Apache-2.0 (`LICENSE`), as are the Rust crates it builds on. megarpc's server is AGPL-3.0.
