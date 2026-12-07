//! Compares the Rust APIs with responses recorded from the Go version
//! (`tools/go-export`) over the same fixture. Every field the Go version
//! returned must come back the same; the Rust version may add fields. The
//! responses whose format was deliberately fixed are checked separately.

mod common;

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use megarpc_api::grpc::GrpcApi;
use megarpc_api::grpc::pb::{self, balance_service_server::BalanceService, chain_service_server::ChainService};
use megarpc_api::grpc::pb::{token_service_server::TokenService, transfer_service_server::TransferService};
use serde::Deserialize;
use serde_json::{Value, json};
use tower::ServiceExt;

use common::*;

#[derive(Deserialize)]
struct Golden {
    surface: String,
    request: Value,
    #[serde(default)]
    status: u16,
    body: Value,
}

fn goldens() -> Vec<Golden> {
    serde_json::from_str(include_str!("fixtures/go-goldens.json")).unwrap()
}

/// Whether every value in `go` appears, the same, in `rust`.
fn covers(rust: &Value, go: &Value, path: &str, diffs: &mut Vec<String>) {
    match (go, rust) {
        (Value::Object(g), Value::Object(r)) => {
            for (k, gv) in g {
                match r.get(k) {
                    Some(rv) => covers(rv, gv, &format!("{path}.{k}"), diffs),
                    None => diffs.push(format!("{path}.{k}: missing (go: {gv})")),
                }
            }
        }
        (Value::Array(g), Value::Array(r)) if g.len() == r.len() => {
            for (i, (gv, rv)) in g.iter().zip(r).enumerate() {
                covers(rv, gv, &format!("{path}[{i}]"), diffs);
            }
        }
        _ if go == rust => {}
        _ => diffs.push(format!("{path}: rust {rust}, go {go}")),
    }
}

/// Holdings lists now include ERC-1155 positions, which the Go version
/// never listed. Drops them (inside `tokens` lists and the
/// `megarpc_getTokens` result) so the rest can be compared.
fn without_erc1155_holdings(v: &mut Value, holdings: bool) {
    const ITEMS_HEX: &str = "0x76BE3b62873462d2142405439777e971754E8E77";
    match v {
        Value::Array(items) => {
            if holdings {
                items.retain(|item| {
                    let is_1155 = |k: &str| item.get(k).is_some_and(|t| t == "erc1155" || t == 3);
                    let token = |k: &str| item.get(k).is_some_and(|t| t == ITEMS_HEX);
                    !(is_1155("token_type") || is_1155("tokenType") || token("tokenAddress") || token("token_address"))
                });
            }
            for item in items {
                without_erc1155_holdings(item, false);
            }
        }
        Value::Object(map) => {
            let is_tokens_result = map.get("jsonrpc").is_some() && map.get("result").is_some_and(Value::is_array);
            for (k, child) in map.iter_mut() {
                without_erc1155_holdings(child, k == "tokens" || (is_tokens_result && k == "result"));
            }
        }
        _ => {}
    }
}

/// Responses whose format was fixed on purpose.
const CHANGED_REST: &[&str] = &[
    // Portfolio holdings and token metadata were raw Go structs (PascalCase,
    // numeric big ints, null lists); now snake_case DTOs.
    "/portfolio",
    "/v1/1/token/0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
];

async fn rust_rest(f: &Fixture, path: &str) -> (u16, Value) {
    let resp = megarpc_api::rest::router(f.svc.clone())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap())
}

async fn rust_jsonrpc(f: &Fixture, body: &Value) -> Value {
    let req = Request::post("/").header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
    let resp = megarpc_api::jsonrpc::router(f.svc.clone()).oneshot(req).await.unwrap();
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn rust_graphql(f: &Fixture, body: &Value) -> Value {
    let resp = megarpc_api::graphql::schema(f.svc.clone()).execute(body["query"].as_str().unwrap()).await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    json!({ "data": resp.data })
}

async fn rust_grpc(f: &Fixture, method: &str, r: &Value) -> Value {
    let api = GrpcApi::new(f.svc.clone());
    let s = |k: &str| r[k].as_str().unwrap_or_default().to_owned();
    let chain_id = r["chain_id"].as_u64().unwrap_or_default();
    let out = match method {
        "GetNativeBalance" => serde_json::to_value(
            api.get_native_balance(tonic::Request::new(pb::GetNativeBalanceRequest {
                chain_id,
                address: s("address"),
            }))
            .await
            .unwrap()
            .into_inner(),
        ),
        "GetERC20Balance" => serde_json::to_value(
            api.get_erc20_balance(tonic::Request::new(pb::GetErc20BalanceRequest {
                chain_id,
                owner: s("owner"),
                token_address: s("token_address"),
            }))
            .await
            .unwrap()
            .into_inner(),
        ),
        "GetERC721Owner" => serde_json::to_value(
            api.get_erc721_owner(tonic::Request::new(pb::GetErc721OwnerRequest {
                chain_id,
                token_address: s("token_address"),
                token_id: s("token_id"),
            }))
            .await
            .unwrap()
            .into_inner(),
        ),
        "GetERC1155Balance" => serde_json::to_value(
            api.get_erc1155_balance(tonic::Request::new(pb::GetErc1155BalanceRequest {
                chain_id,
                owner: s("owner"),
                token_address: s("token_address"),
                token_id: s("token_id"),
            }))
            .await
            .unwrap()
            .into_inner(),
        ),
        "GetTokensForOwner" => serde_json::to_value(
            api.get_tokens_for_owner(tonic::Request::new(pb::GetTokensForOwnerRequest { chain_id, owner: s("owner") }))
                .await
                .unwrap()
                .into_inner(),
        ),
        "GetNFTsForOwner" => serde_json::to_value(
            api.get_nf_ts_for_owner(tonic::Request::new(pb::GetNfTsForOwnerRequest { chain_id, owner: s("owner") }))
                .await
                .unwrap()
                .into_inner(),
        ),
        "GetTokenMetadata" => serde_json::to_value(
            api.get_token_metadata(tonic::Request::new(pb::GetTokenMetadataRequest {
                chain_id,
                token_address: s("token_address"),
            }))
            .await
            .unwrap()
            .into_inner(),
        ),
        "GetTransfers" => serde_json::to_value(
            api.get_transfers(tonic::Request::new(pb::GetTransfersRequest {
                chain_id,
                address: s("address"),
                limit: r["limit"].as_i64().unwrap_or_default() as i32,
                offset: r["offset"].as_i64().unwrap_or_default() as i32,
                direction: s("direction"),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner(),
        ),
        "GetSyncStatus" => serde_json::to_value(
            api.get_sync_status(tonic::Request::new(pb::GetSyncStatusRequest { chain_id, ..Default::default() }))
                .await
                .unwrap()
                .into_inner(),
        ),
        "ListChains" => serde_json::to_value(
            api.list_chains(tonic::Request::new(pb::ListChainsRequest {})).await.unwrap().into_inner(),
        ),
        other => panic!("no golden handler for {other}"),
    };
    out.unwrap()
}

#[tokio::test]
async fn rust_matches_the_go_goldens() {
    let f = golden_fixture();
    let mut diffs = Vec::new();
    let mut compared = 0;
    for g in goldens() {
        let (label, rust, go) = match g.surface.as_str() {
            "rest" => {
                let path = g.request.as_str().unwrap();
                if CHANGED_REST.iter().any(|c| path.contains(c)) {
                    continue;
                }
                let (status, body) = rust_rest(&f, path).await;
                if status != g.status {
                    diffs.push(format!("rest {path}: status {status}, go {}", g.status));
                }
                (format!("rest {path}"), body, g.body)
            }
            "jsonrpc" => {
                let method = g.request["method"].as_str().unwrap().to_owned();
                (format!("jsonrpc {method}"), rust_jsonrpc(&f, &g.request).await, g.body)
            }
            "graphql" => (format!("graphql {}", g.request["query"]), rust_graphql(&f, &g.request).await, g.body),
            "grpc" => {
                let method = g.request["method"].as_str().unwrap().to_owned();
                (format!("grpc {method}"), rust_grpc(&f, &method, &g.request["request"]).await, g.body)
            }
            other => panic!("unknown surface {other}"),
        };
        compared += 1;
        let mut rust = rust;
        without_erc1155_holdings(&mut rust, false);
        let mut d = Vec::new();
        covers(&rust, &go, "", &mut d);
        diffs.extend(d.into_iter().map(|d| format!("{label}: {d}")));
    }
    assert!(compared >= 40, "only {compared} goldens compared");
    assert!(diffs.is_empty(), "differences from the Go version:\n{}", diffs.join("\n"));
}

#[tokio::test]
async fn deliberately_changed_responses() {
    let f = golden_fixture();
    let go: Vec<Golden> = goldens();
    let go_body = |suffix: &str| {
        go.iter().find(|g| g.request.as_str().is_some_and(|p| p.ends_with(suffix))).unwrap().body.clone()
    };

    // Portfolio: Go leaked raw structs; the values are the same.
    let alice = "/v1/1/address/0x1111111111111111111111111111111111111111/portfolio";
    let (_, rust) = rust_rest(&f, alice).await;
    let go_portfolio = go_body("/portfolio");
    assert_eq!(go_portfolio["tokens"][0]["Balance"], json!(700));
    assert_eq!(rust["tokens"][0]["balance"], "700");
    assert_eq!(go_portfolio["nfts"], Value::Null);
    assert_eq!(rust["nfts"], json!([]));
    assert_eq!(rust["native_balance"], go_portfolio["native_balance"]);

    // Token metadata: same values, snake_case with string big ints.
    let (_, rust) = rust_rest(&f, "/v1/1/token/0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").await;
    let go_meta = go_body("/v1/1/token/0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    assert_eq!((go_meta["Symbol"].clone(), go_meta["TotalSupply"].clone()), (json!("USDC"), json!(1_000_000)));
    assert_eq!((rust["symbol"].clone(), rust["total_supply"].clone()), (json!("USDC"), json!("1000000")));
}
