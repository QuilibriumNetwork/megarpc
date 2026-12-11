mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use common::*;

async fn get(path: &str) -> (StatusCode, Value) {
    let f = fixture();
    let resp = megarpc_api::rest::router(f.svc.clone())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

const ALICE_HEX: &str = "0x1111111111111111111111111111111111111111";
const BOB_HEX: &str = "0x2222222222222222222222222222222222222222";

#[tokio::test]
async fn health_and_chains() {
    assert_eq!(get("/health").await, (StatusCode::OK, json!({ "status": "ok" })));
    let (status, body) = get("/v1/chains").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "chains": [{
            "chain_id": 1, "name": "Ethereum", "adapter": "ethereum",
            "is_healthy": true, "health_detail": "indexed 3", "last_block": 3, "is_syncing": false,
        }]})
    );
}

#[tokio::test]
async fn native_balance_reports_the_block_it_was_read_at() {
    let (status, body) = get(&format!("/v1/1/address/{ALICE_HEX}/balance")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "chain_id": 1, "address": ALICE_HEX, "balance": "1000000000000000000", "block_number": 3 })
    );
}

#[tokio::test]
async fn tokens_include_state_queried_and_erc1155_holdings() {
    let (_, body) = get(&format!("/v1/1/address/{ALICE_HEX}/tokens")).await;
    assert_eq!(
        body["tokens"],
        json!([
            { "token_address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "token_type": "erc20", "balance": "700" },
            { "token_address": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84", "token_type": "erc20", "balance": "101" },
        ])
    );
    let (_, body) = get(&format!("/v1/1/address/{BOB_HEX}/tokens")).await;
    assert_eq!(
        body["tokens"],
        json!([
            { "token_address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "token_type": "erc20", "balance": "300" },
            { "token_address": "0x76BE3b62873462d2142405439777e971754E8E77", "token_type": "erc1155", "balance": "10", "token_id": "3" },
        ])
    );
}

#[tokio::test]
async fn nfts() {
    let (_, body) = get(&format!("/v1/1/address/{BOB_HEX}/nfts")).await;
    assert_eq!(
        body,
        json!({ "chain_id": 1, "owner": BOB_HEX, "nfts": [
            { "token_address": "0x06012c8cf97BEaD5deAe237070F9587f8E7A266d", "token_id": "7", "block_number": 3 },
        ]})
    );
}

#[tokio::test]
async fn transfers_are_filtered_and_counted() {
    let (_, body) = get(&format!("/v1/1/address/{ALICE_HEX}/transfers")).await;
    assert_eq!(body["total"], 5);
    let blocks: Vec<u64> =
        body["transfers"].as_array().unwrap().iter().map(|t| t["block_number"].as_u64().unwrap()).collect();
    assert_eq!(blocks, vec![3, 2, 2, 1, 1], "newest first");
    assert_eq!(
        body["transfers"][0],
        json!({
            "block_number": 3,
            "tx_hash": format!("0x{}", "30".repeat(32)),
            "from": ALICE_HEX,
            "to": BOB_HEX,
            "token_address": "0x06012c8cf97BEaD5deAe237070F9587f8E7A266d",
            "value": "1",
            "token_type": "erc721",
            "timestamp": 1_700_000_036,
            "token_id": "7",
        })
    );

    let (_, body) =
        get(&format!("/v1/1/address/{ALICE_HEX}/transfers?token_type=erc20&direction=incoming&limit=1")).await;
    assert_eq!(body["total"], 2);
    assert_eq!(body["transfers"].as_array().unwrap().len(), 1);
    let (_, body) = get(&format!("/v1/1/address/{ALICE_HEX}/transfers?from_block=2&to_block=2")).await;
    assert_eq!(body["total"], 2);
    let (_, body) =
        get(&format!("/v1/1/address/{ALICE_HEX}/transfers?token_address=0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"))
            .await;
    assert_eq!(body["total"], 2);
    let (status, _) = get(&format!("/v1/1/address/{ALICE_HEX}/transfers?token_address=nope")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(&format!("/v1/1/address/{ALICE_HEX}/transfers?limit=lots")).await;
    assert_eq!(status, StatusCode::OK, "a malformed limit is ignored, as in Go");
}

#[tokio::test]
async fn portfolio_uses_snake_case_and_decimal_strings() {
    let (_, body) = get(&format!("/v1/1/address/{ALICE_HEX}/portfolio")).await;
    assert_eq!(body["native_balance"], "1000000000000000000");
    assert_eq!(body["block_number"], 3);
    assert_eq!(body["tokens"][0]["balance"], "700");
    assert_eq!(body["nfts"], json!([]), "empty lists are [] not null");
}

#[tokio::test]
async fn token_metadata() {
    let (status, body) = get("/v1/1/token/0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "chain_id": 1,
            "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "name": "USD Coin",
            "symbol": "USDC",
            "decimals": 6,
            "token_type": "erc20",
            "total_supply": "1000000",
            "logo_uri": "",
            "resolved_at": 1_700_000_000,
        })
    );
    let (status, body) = get(&format!("/v1/1/token/{BOB_HEX}")).await;
    assert_eq!((status, body), (StatusCode::NOT_FOUND, json!({ "error": "token metadata not found" })));
}

#[tokio::test]
async fn a_token_whose_balance_of_answers_garbage_reads_as_none() {
    // USDC answered from state, where its contract returns one byte
    let f = fixture();
    f.store.hot().set_balance_source(USDC, megarpc_store::BalanceSource::StateQuery).unwrap();
    let tokens = f.svc.tokens_for_owner(CHAIN, BOB).await.unwrap();
    assert!(tokens.iter().all(|t| t.token_address != USDC), "{tokens:?}");
    assert!(tokens.iter().any(|t| t.token_address == ITEMS), "the rest of the holdings stay");
    assert_eq!(f.svc.erc20_balance(CHAIN, BOB, USDC).await.unwrap(), alloy_primitives::U256::ZERO);
}

#[tokio::test]
async fn an_erc1155_answered_from_state_reads_its_balance_of() {
    use alloy_primitives::U256;
    let f = fixture();
    let three = U256::from(3);
    assert_eq!(f.svc.erc1155_balance(CHAIN, BOB, ITEMS, three).await.unwrap(), U256::from(10), "from the logs");
    f.store.hot().set_balance_source(ITEMS, megarpc_store::BalanceSource::StateQuery).unwrap();
    assert_eq!(f.svc.erc1155_balance(CHAIN, BOB, ITEMS, three).await.unwrap(), U256::from(12), "from state");
    let tokens = f.svc.tokens_for_owner(CHAIN, BOB).await.unwrap();
    let items: Vec<_> = tokens.iter().filter(|t| t.token_address == ITEMS).map(|t| (t.token_id, t.balance)).collect();
    assert_eq!(items, vec![(Some(three), U256::from(12))]);
}

#[tokio::test]
async fn single_balances_and_owners() {
    let (_, body) = get(&format!("/v1/1/token/0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/balance/{BOB_HEX}")).await;
    assert_eq!(body["balance"], "300");
    let (_, body) = get(&format!("/v1/1/token/0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84/balance/{ALICE_HEX}")).await;
    assert_eq!(body["balance"], "101", "state-queried token");
    let (_, body) = get("/v1/1/nft/0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/7/owner").await;
    assert_eq!(
        body,
        json!({ "chain_id": 1, "token_address": "0x06012c8cf97BEaD5deAe237070F9587f8E7A266d", "token_id": "7", "owner": BOB_HEX })
    );
    let (_, body) = get("/v1/1/nft/0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/8/owner").await;
    assert_eq!(body["owner"], "0x0000000000000000000000000000000000000000");
    let (_, body) = get(&format!("/v1/1/erc1155/0x76BE3b62873462d2142405439777e971754E8E77/3/balance/{BOB_HEX}")).await;
    assert_eq!(body["balance"], "10");
}

#[tokio::test]
async fn bad_requests() {
    assert_eq!(get(&format!("/v1/x/address/{ALICE_HEX}/balance")).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get("/v1/1/address/0x12/balance").await.0, StatusCode::BAD_REQUEST);
    let (status, body) = get(&format!("/v1/10/address/{ALICE_HEX}/balance")).await;
    assert_eq!((status, body), (StatusCode::NOT_FOUND, json!({ "error": "chain 10 not found" })));
    assert_eq!(get("/v1/1/nft/0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/0x7/owner").await.0, StatusCode::BAD_REQUEST);
}
