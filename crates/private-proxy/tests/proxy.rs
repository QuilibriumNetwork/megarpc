//! The proxy as an SDK sees it: plain JSON-RPC over HTTP on a loopback port, answered privately.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::Address;
use megarpc_private::testing::TestEndpoint;
use megarpc_private_client::{Client, ClientConfig, DirectHttp, NativePlatform};
use serde_json::{Value, json};

async fn rpc(url: &str, body: Value) -> Value {
    reqwest::Client::new().post(url).json(&body).send().await.unwrap().json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn sdks_get_private_answers_from_plain_json_rpc() {
    let endpoint = TestEndpoint::start(31337).await;
    let (alice, token) = (Address::repeat_byte(1), Address::repeat_byte(0xa0));
    endpoint.block(1, &[(alice, 1_000, 4)], &[(alice, token, 250)]).await;

    let mut cfg = ClientConfig::new(31337, endpoint.verifying_key.clone());
    cfg.allow_direct = true;
    cfg.jitter = (Duration::ZERO, Duration::ZERO);
    cfg.api_key = Some(endpoint.api_key.clone());
    cfg.pool_target = 8;
    let client =
        Arc::new(Client::new(cfg, Arc::new(DirectHttp::new(&endpoint.url)), None, Arc::new(NativePlatform)).unwrap());
    client.refill().await.unwrap();
    endpoint.close_issuance();
    client.refill().await.unwrap();

    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let (addr, _task) = megarpc_private_proxy::serve(client, "127.0.0.1:0".parse().unwrap(), stopped).await.unwrap();
    let url = format!("http://{addr}");

    // what any SDK sends: its own ids come back
    let r = rpc(
        &url,
        json!({ "jsonrpc": "2.0", "id": 41, "method": "eth_getBalance", "params": [format!("{alice:?}"), "latest"] }),
    )
    .await;
    assert_eq!(r, json!({ "jsonrpc": "2.0", "id": 41, "result": "0x3e8" }));
    let batch = rpc(
        &url,
        json!([
            { "jsonrpc": "2.0", "id": "a", "method": "eth_getTransactionCount", "params": [format!("{alice:?}"), "latest"] },
            { "jsonrpc": "2.0", "id": "b", "method": "eth_chainId", "params": [] },
            { "jsonrpc": "2.0", "id": "c", "method": "megarpc_getTokens", "params": { "chainId": 31337, "owner": format!("{alice:?}") } },
            { "jsonrpc": "2.0", "id": "d", "method": "eth_gasPrice", "params": [] },
        ]),
    )
    .await;
    assert_eq!(batch[0], json!({ "jsonrpc": "2.0", "id": "a", "result": "0x4" }));
    assert_eq!(batch[1], json!({ "jsonrpc": "2.0", "id": "b", "result": "0x7a69" }));
    assert_eq!(batch[2]["result"][0]["balance"], "250");
    // a visible request reached megarpc's JSON-RPC (the test endpoint echoes it)
    assert_eq!(batch[3]["result"], json!({ "chain": 31337, "method": "eth_gasPrice" }));
    // the proxy says what it can do itself
    let r = rpc(&url, json!({ "jsonrpc": "2.0", "id": 7, "method": "megarpc_privateStatus", "params": { "address": format!("{alice:?}") } })).await;
    assert_eq!((r["id"].clone(), r["result"]["poolTarget"].clone()), (json!(7), json!(8)));
    assert_eq!(
        (r["result"]["address"]["registered"].clone(), r["result"]["address"]["canQuery"].clone()),
        (json!(true), json!(true))
    );
    // malformed input gets JSON-RPC errors
    let bad = reqwest::Client::new().post(&url).body("{").send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(bad["error"]["code"], -32700);

    // it won't listen beyond this machine
    let (_s, r) = tokio::sync::watch::channel(false);
    let client = Arc::new(
        Client::new(
            ClientConfig::new(1, endpoint.verifying_key.clone()),
            Arc::new(DirectHttp::new(&endpoint.url)),
            None,
            Arc::new(NativePlatform),
        )
        .unwrap(),
    );
    assert!(megarpc_private_proxy::serve(client, "0.0.0.0:0".parse().unwrap(), r).await.is_err());
}
