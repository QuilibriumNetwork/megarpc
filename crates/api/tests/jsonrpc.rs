mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use common::*;

async fn rpc_at(path: &str, body: Value) -> Value {
    let f = fixture();
    let req =
        Request::post(path).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
    let resp = megarpc_api::jsonrpc::router(f.svc.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn rpc(method: &str, params: Value) -> Value {
    rpc_at("/1", json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params })).await
}

#[tokio::test]
async fn eth_methods_use_the_chain_in_the_path() {
    let r = rpc("eth_getBalance", json!(["0x1111111111111111111111111111111111111111", "latest"])).await;
    assert_eq!(r, json!({ "jsonrpc": "2.0", "id": 7, "result": "0xde0b6b3a7640000" }));
    assert_eq!(rpc("eth_chainId", json!([])).await["result"], "0x1");
    assert_eq!(rpc("eth_blockNumber", json!([])).await["result"], "0x3");
}

#[tokio::test]
async fn a_single_chain_is_the_default() {
    let r = rpc_at("/", json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [] })).await;
    assert_eq!(r["result"], "0x1");
}

#[tokio::test]
async fn eth_call_answers_balance_of_from_the_index_and_runs_other_calls() {
    let data = format!("0x70a08231{:0>64}", "1111111111111111111111111111111111111111");
    let r =
        rpc("eth_call", json!([{ "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": data }, "latest"])).await;
    assert_eq!(r["result"], format!("0x{:064x}", 700));

    let r =
        rpc("eth_call", json!([{ "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "input": "0x06fdde03" }])).await;
    assert_eq!(r["result"], "0x2a", "run against the chain's state");

    let r = rpc("eth_call", json!([{ "to": "0x000000000000000000000000000000000000dEaD", "data": "0x" }])).await;
    assert_eq!(r["error"], json!({ "code": 3, "message": "execution reverted", "data": "0xdead" }));

    let r =
        rpc("eth_call", json!([{ "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": "0x70a08231" }])).await;
    assert_eq!(r["error"]["code"], -32602);
}

#[tokio::test]
async fn megarpc_methods_take_object_or_array_params() {
    let p = json!({ "chainId": 1, "owner": "0x2222222222222222222222222222222222222222" });
    let as_object = rpc("megarpc_getTokens", p.clone()).await;
    let as_array = rpc("megarpc_getTokens", json!([p])).await;
    assert_eq!(as_object, as_array);
    assert_eq!(
        as_object["result"],
        json!([
            { "tokenAddress": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "tokenType": "erc20", "balance": "300" },
            { "tokenAddress": "0x76BE3b62873462d2142405439777e971754E8E77", "tokenType": "erc1155", "balance": "10", "tokenId": "3" },
        ])
    );

    let r =
        rpc("megarpc_getNFTs", json!({ "chainId": 1, "owner": "0x2222222222222222222222222222222222222222" })).await;
    assert_eq!(r["result"][0]["tokenId"], "7");

    let r = rpc(
        "megarpc_getTransfers",
        json!({ "chainId": 1, "address": "0x1111111111111111111111111111111111111111", "direction": "outgoing", "tokenType": "erc20" }),
    )
    .await;
    assert_eq!(r["result"].as_array().unwrap().len(), 1);
    assert_eq!(r["result"][0]["value"], "300");

    let r = rpc(
        "megarpc_getTokenMetadata",
        json!({ "chainId": 1, "tokenAddress": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" }),
    )
    .await;
    assert_eq!(
        r["result"],
        json!({ "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "name": "USD Coin", "symbol": "USDC", "decimals": 6, "type": "erc20" })
    );

    let r = rpc("megarpc_getSyncStatus", json!({ "chainId": 1 })).await;
    assert_eq!(r["result"], json!({ "chainId": 1, "lastBlock": 3, "targetBlock": 3, "isSyncing": false }));

    let r = rpc("megarpc_listChains", json!([])).await;
    assert_eq!(r["result"][0]["adapter"], "ethereum");
    assert_eq!(r["result"][0]["healthDetail"], "indexed 3");
}

#[tokio::test]
async fn null_results_keep_the_result_key() {
    let r = rpc(
        "megarpc_getTokenMetadata",
        json!({ "chainId": 1, "tokenAddress": "0x2222222222222222222222222222222222222222" }),
    )
    .await;
    assert_eq!(r, json!({ "jsonrpc": "2.0", "id": 7, "result": null }));
}

#[tokio::test]
async fn batches_and_errors() {
    let r = rpc_at(
        "/1",
        json!([
            { "jsonrpc": "2.0", "id": 1, "method": "eth_chainId" },
            { "jsonrpc": "2.0", "id": 2, "method": "eth_nope" },
        ]),
    )
    .await;
    assert_eq!(r[0]["result"], "0x1");
    assert_eq!(r[1]["error"]["code"], -32601);

    let r =
        rpc("megarpc_getTokens", json!({ "chainId": 10, "owner": "0x2222222222222222222222222222222222222222" })).await;
    assert_eq!(r["error"], json!({ "code": -32602, "message": "chain 10 not found" }));

    let f = fixture();
    let router = megarpc_api::jsonrpc::router(f.svc.clone());
    let resp = router.clone().oneshot(Request::post("/").body(Body::from("{nope")).unwrap()).await.unwrap();
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body, json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "parse error" } }));
    let resp =
        router.oneshot(Request::builder().method(Method::GET).uri("/").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}
