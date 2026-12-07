//! The chain-neutral queries, over the EVM fixture and two non-EVM chains (Bitcoin regtest, Kaspa),
//! through all four transports.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::{B256, I256, U256};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use megarpc_api::grpc::GrpcApi;
use megarpc_api::grpc::pb::{self, chain_service_server::ChainService, holdings_service_server::HoldingsService};
use megarpc_api::{ChainData, ChainEntry};
use megarpc_store::HoldingsStore;
use megarpc_types::{
    AccountId, Activity, AssetId, AssetInfo, ChainId, HoldingChange, HoldingsBlock, InscriptionId, OutPoint, RuneId,
    SyncState, Ticker, Utxo,
};
use serde_json::{Value, json};
use tower::ServiceExt;

use common::*;

const BTC: ChainId = ChainId::BITCOIN_REGTEST;
const BTC_ID: &str = "bip122:0f9188f13cb7b2c71f2a335e3a4fc328";
const KAS_ADDRESS: &str = "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj";
const INSCRIPTION_TXID: &str = "9999999999999999999999999999999999999999999999999999999999999999";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A pay-to-witness-key-hash script.
fn p2wpkh(byte: u8) -> AccountId {
    AccountId::new([&[0x00, 0x14], [byte; 20].as_slice()].concat())
}

fn alice() -> AccountId {
    p2wpkh(0xa1)
}

fn bob() -> AccountId {
    p2wpkh(0xb2)
}

fn address(account: &AccountId) -> String {
    megarpc_ids::format_account(BTC, account)
}

fn utxo(tx: u8, index: u32, account: &AccountId, value: u64, coinbase: bool) -> Utxo {
    Utxo {
        outpoint: OutPoint { txid: B256::repeat_byte(tx), index },
        account: account.clone(),
        value,
        height: 1,
        coinbase,
        covenant: None,
    }
}

fn rune() -> AssetId {
    AssetId::Rune(RuneId { block: 840_000, tx: 3 })
}

fn inscription() -> AssetId {
    AssetId::Inscription(InscriptionId { txid: B256::repeat_byte(0x99), index: 0 })
}

fn activity(tx: u8, tx_index: u32, account: &AccountId, asset: AssetId, received: u64, sent: u64) -> Activity {
    Activity {
        txid: B256::repeat_byte(tx),
        tx_index,
        account: account.clone(),
        asset,
        received: U256::from(received),
        sent: U256::from(sent),
    }
}

fn delta(account: &AccountId, asset: AssetId, d: i64) -> HoldingChange {
    HoldingChange::Delta { account: account.clone(), asset, delta: I256::try_from(d).unwrap() }
}

/// Block 1 pays alice a coinbase and 7,000 sats, and etches a rune and an inscription to her;
/// block 2 spends the 7,000 to bob (400 back to alice) and hands bob the inscription.
fn bitcoin(dir: &std::path::Path) -> ChainEntry {
    let store = HoldingsStore::open(dir.join("bitcoin"), BTC, 8, Duration::from_secs(30 * 86_400)).unwrap();
    let (a, b) = (alice(), bob());
    let t = now();
    let b1 = HoldingsBlock {
        number: 1,
        hash: B256::repeat_byte(0xf1),
        parent_hash: B256::ZERO,
        timestamp: t - 600,
        created: vec![utxo(1, 0, &a, 50_000, true), utxo(2, 1, &a, 7_000, false)],
        changes: vec![delta(&a, rune(), 1_000), delta(&a, inscription(), 1)],
        assets: vec![(rune(), AssetInfo { name: "UNCOMMON•GOODS".into(), symbol: "⧉".into(), decimals: 0 })],
        activity: vec![
            activity(1, 0, &a, AssetId::Native, 50_000, 0),
            activity(2, 1, &a, AssetId::Native, 7_000, 0),
            activity(2, 1, &a, rune(), 1_000, 0),
        ],
        ..Default::default()
    };
    let b2 = HoldingsBlock {
        number: 2,
        hash: B256::repeat_byte(0xf2),
        parent_hash: b1.hash,
        timestamp: t - 300,
        spent: vec![utxo(2, 1, &a, 7_000, false)],
        created: vec![utxo(3, 0, &b, 6_500, false), utxo(3, 1, &a, 400, false)],
        changes: vec![delta(&a, inscription(), -1), delta(&b, inscription(), 1)],
        activity: vec![activity(3, 0, &a, AssetId::Native, 400, 7_000), activity(3, 0, &b, AssetId::Native, 6_500, 0)],
        ..Default::default()
    };
    let state = SyncState { chain_id: BTC, last_block: 2, last_hash: b2.hash, ..Default::default() };
    store.apply_blocks(&[b1, b2], &state, 0, t).unwrap();
    ChainEntry {
        chain_id: BTC,
        name: "Bitcoin Regtest".into(),
        family: "bitcoin".into(),
        data: ChainData::Holdings(Arc::new(store)),
        backend: idle_backend(),
        node_rpc: None,
    }
}

/// One output and some KRC-20 to a Kaspa address.
fn kaspa(dir: &std::path::Path) -> ChainEntry {
    let store = HoldingsStore::open(dir.join("kaspa"), ChainId::KASPA, 8, Duration::from_secs(86_400)).unwrap();
    let k = megarpc_ids::parse_account(ChainId::KASPA, KAS_ADDRESS).unwrap();
    let nacho = AssetId::Krc20(Ticker::new("nacho").unwrap());
    let b1 = HoldingsBlock {
        number: 77,
        hash: B256::repeat_byte(0x77),
        timestamp: now(),
        created: vec![Utxo {
            outpoint: OutPoint { txid: B256::repeat_byte(0x0b), index: 0 },
            account: k.clone(),
            value: 1_000_000_000,
            height: 77,
            coinbase: false,
            covenant: None,
        }],
        changes: vec![delta(&k, nacho.clone(), 50_000_000_000)],
        assets: vec![(nacho, AssetInfo { name: "NACHO".into(), symbol: "NACHO".into(), decimals: 8 })],
        ..Default::default()
    };
    let state = SyncState { chain_id: ChainId::KASPA, last_block: 77, ..Default::default() };
    store.apply_blocks(&[b1], &state, 0, now()).unwrap();
    ChainEntry {
        chain_id: ChainId::KASPA,
        name: "Kaspa".into(),
        family: "kaspa".into(),
        data: ChainData::Holdings(Arc::new(store)),
        backend: idle_backend(),
        node_rpc: None,
    }
}

fn fixture() -> MultiFixture {
    multichain_fixture(|dir| vec![bitcoin(dir), kaspa(dir)])
}

async fn get(f: &MultiFixture, path: &str) -> (StatusCode, Value) {
    let resp = megarpc_api::rest::router(f.svc.clone())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn rpc(f: &MultiFixture, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let req = Request::post("/").header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
    let resp = megarpc_api::jsonrpc::router(f.svc.clone()).oneshot(req).await.unwrap();
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn graphql(f: &MultiFixture, query: &str) -> Value {
    let resp = megarpc_api::graphql::schema(f.svc.clone()).execute(query).await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    serde_json::to_value(resp.data).unwrap()
}

#[tokio::test]
async fn chains_are_listed_by_number_or_caip2_id() {
    let f = fixture();
    let (_, body) = get(&f, "/v1/chains").await;
    let ids: Vec<_> = body["chains"].as_array().unwrap().iter().map(|c| c["chain_id"].clone()).collect();
    assert_eq!(ids, [json!(1), json!(BTC_ID), json!("kaspa:mainnet")]);
    assert_eq!(body["chains"][2]["last_block"], 77);

    let r = rpc(&f, "megarpc_listChains", json!([])).await;
    assert_eq!(r["result"][1]["chainId"], BTC_ID);
    let r = rpc(&f, "megarpc_getSyncStatus", json!({ "chainId": "kaspa:mainnet" })).await;
    assert_eq!((r["result"]["chainId"].clone(), r["result"]["lastBlock"].clone()), (json!("kaspa:mainnet"), json!(77)));

    let data = graphql(&f, "{ chains { chainId chain } }").await;
    assert_eq!(data["chains"][0], json!({ "chainId": 1, "chain": "eip155:1" }));
    assert_eq!(data["chains"][2], json!({ "chainId": 0, "chain": "kaspa:mainnet" }));

    // gRPC names a chain outside the EVM in `chain`, leaving the EVM's messages as they were.
    let api = GrpcApi::new(f.svc.clone());
    let chains = api.list_chains(tonic::Request::new(pb::ListChainsRequest {})).await.unwrap().into_inner().chains;
    assert_eq!((chains[0].chain_id, chains[0].chain.as_str()), (1, ""));
    assert_eq!((chains[1].chain_id, chains[1].chain.as_str()), (0, BTC_ID));
    let status = api
        .get_sync_status(tonic::Request::new(pb::GetSyncStatusRequest {
            chain: "kaspa:mainnet".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((status.chain.as_str(), status.last_block), ("kaspa:mainnet", 77));
}

#[tokio::test]
async fn rest_serves_bitcoin_holdings_utxos_activity_and_owners() {
    let f = fixture();
    let alice = address(&alice());
    let (status, body) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/holdings")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "chain_id": BTC_ID,
            "address": alice,
            "block_number": 2,
            "holdings": [
                { "asset": format!("{BTC_ID}/slip44:1"), "kind": "native", "amount": "50400" },
                {
                    "asset": format!("{BTC_ID}/rune:840000.3"), "kind": "rune", "amount": "1000",
                    "name": "UNCOMMON•GOODS", "symbol": "⧉", "decimals": 0,
                },
            ],
        })
    );

    let (_, body) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/balance")).await;
    assert_eq!((body["balance"].clone(), body["asset"].clone()), (json!("50400"), json!(format!("{BTC_ID}/slip44:1"))));
    // ord's form of the rune id is accepted.
    let (_, body) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/balance?asset=rune:840000:3")).await;
    assert_eq!(body["balance"], "1000");

    let (_, body) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/utxos")).await;
    let utxos = body["utxos"].as_array().unwrap();
    assert_eq!(utxos.len(), 2);
    assert_eq!(
        utxos[0],
        json!({ "txid": "01".repeat(32), "index": 0, "value": "50000", "height": 1, "coinbase": true })
    );
    assert_eq!(body["next"], Value::Null);
    let (_, page) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/utxos?limit=1")).await;
    let next = page["next"].as_str().unwrap().to_owned();
    assert_eq!(next, format!("{}:0", "01".repeat(32)));
    let (_, rest) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/utxos?limit=1&after={next}")).await;
    assert_eq!(
        (rest["utxos"][0]["txid"].clone(), rest["utxos"][0]["value"].clone()),
        (json!("03".repeat(32)), json!("400"))
    );

    let (_, body) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/activity")).await;
    assert_eq!((body["window_seconds"].clone(), body["since_block"].clone()), (json!(30 * 86_400), json!(0)));
    let entries: Vec<_> = body["activity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (e["block_number"].as_u64().unwrap(), e["asset"].as_str().unwrap().rsplit_once('/').unwrap().1.to_owned())
        })
        .collect();
    let names = |v: &[(u64, &str)]| v.iter().map(|(b, a)| (*b, (*a).to_owned())).collect::<Vec<_>>();
    assert_eq!(entries, names(&[(2, "slip44:1"), (1, "slip44:1"), (1, "rune:840000.3"), (1, "slip44:1")]));
    assert_eq!(
        (body["activity"][0]["received"].clone(), body["activity"][0]["sent"].clone()),
        (json!("400"), json!("7000"))
    );
    let (_, page) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/activity?limit=1")).await;
    assert_eq!(page["next"], "2:0");
    let (_, older) = get(&f, &format!("/v1/{BTC_ID}/address/{alice}/activity?before=2:0")).await;
    assert_eq!(older["activity"].as_array().unwrap().len(), 3);

    let (_, body) = get(&f, &format!("/v1/{BTC_ID}/owner/inscription:{INSCRIPTION_TXID}i0")).await;
    assert_eq!(body["owner"], address(&bob()));
}

#[tokio::test]
async fn the_evm_chain_answers_the_chain_neutral_queries_too() {
    let f = fixture();
    let alice = "0x1111111111111111111111111111111111111111";
    let (_, body) = get(&f, &format!("/v1/1/address/{alice}/holdings")).await;
    let holdings = body["holdings"].as_array().unwrap();
    assert_eq!(holdings[0], json!({ "asset": "eip155:1/slip44:60", "kind": "native", "amount": ONE_ETH.to_string() }));
    let usdc = holdings.iter().find(|h| h["asset"] == format!("eip155:1/erc20:{USDC}")).unwrap();
    assert_eq!((usdc["symbol"].clone(), usdc["decimals"].clone()), (json!("USDC"), json!(6)));
    let (_, body) = get(&f, &format!("/v1/eip155:1/address/{alice}/balance?asset=erc20:{USDC}")).await;
    assert_eq!(body["asset"], format!("eip155:1/erc20:{USDC}"));

    // Without `asset`, an EVM chain's balance is the Go version's response, as before.
    let (_, body) = get(&f, &format!("/v1/1/address/{alice}/balance")).await;
    // (Compared as a set: serde_json keeps insertion order when a workspace crate asks it to.)
    assert_eq!(
        body.as_object().unwrap().keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>(),
        ["address", "balance", "block_number", "chain_id"].into()
    );
}

#[tokio::test]
async fn each_query_names_what_it_cant_answer() {
    let f = fixture();
    let alice = address(&alice());
    for (path, status) in [
        // EVM-only routes on Bitcoin.
        (format!("/v1/{BTC_ID}/address/{alice}/tokens"), StatusCode::BAD_REQUEST),
        (format!("/v1/{BTC_ID}/address/{alice}/transfers"), StatusCode::BAD_REQUEST),
        // An address of another network, and nonsense.
        (format!("/v1/{BTC_ID}/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa/holdings"), StatusCode::BAD_REQUEST),
        (format!("/v1/kaspa:mainnet/address/{alice}/holdings"), StatusCode::BAD_REQUEST),
        // UTXOs and activity are the non-EVM chains'; a rune isn't an item with an owner.
        ("/v1/1/address/0x1111111111111111111111111111111111111111/utxos".to_owned(), StatusCode::BAD_REQUEST),
        ("/v1/1/address/0x1111111111111111111111111111111111111111/activity".to_owned(), StatusCode::BAD_REQUEST),
        (format!("/v1/{BTC_ID}/owner/rune:840000.3"), StatusCode::BAD_REQUEST),
        (format!("/v1/{BTC_ID}/address/{alice}/balance?asset=erc20:{USDC}"), StatusCode::BAD_REQUEST),
        // A chain this deployment doesn't run, and one megarpc doesn't know.
        (format!("/v1/{}/address/{alice}/holdings", ChainId::BITCOIN), StatusCode::NOT_FOUND),
        (format!("/v1/cosmos:cosmoshub-4/address/{alice}/holdings"), StatusCode::BAD_REQUEST),
    ] {
        let (got, body) = get(&f, &path).await;
        assert_eq!(got, status, "{path}: {body}");
        assert!(body["error"].is_string(), "{path}: {body}");
    }
}

#[tokio::test]
async fn json_rpc_and_graphql_serve_kaspa() {
    let f = fixture();
    let r = rpc(&f, "megarpc_getHoldings", json!({ "chainId": "kaspa:mainnet", "address": KAS_ADDRESS })).await;
    assert_eq!(
        r["result"],
        json!({
            "chainId": "kaspa:mainnet",
            "address": KAS_ADDRESS,
            "blockNumber": 77,
            "holdings": [
                { "asset": "kaspa:mainnet/slip44:111111", "kind": "native", "amount": "1000000000" },
                {
                    "asset": "kaspa:mainnet/krc20:nacho", "kind": "krc20", "amount": "50000000000",
                    "name": "NACHO", "symbol": "NACHO", "decimals": 8,
                },
            ],
        })
    );
    let r = rpc(&f, "megarpc_getUtxos", json!([{ "chainId": "kaspa:mainnet", "address": KAS_ADDRESS }])).await;
    assert_eq!(r["result"]["utxos"][0]["txid"], "0b".repeat(32));
    let r = rpc(
        &f,
        "megarpc_getBalance",
        json!({ "chainId": "kaspa:mainnet", "address": KAS_ADDRESS, "asset": "krc20:NACHO" }),
    )
    .await;
    assert_eq!(r["result"]["balance"], "50000000000");
    let r = rpc(&f, "megarpc_getActivity", json!({ "chainId": BTC_ID, "address": address(&bob()) })).await;
    assert_eq!(
        (r["result"]["activity"][0]["txIndex"].clone(), r["result"]["windowSeconds"].clone()),
        (json!(0), json!(2_592_000))
    );
    let r = rpc(
        &f,
        "megarpc_getAssetOwner",
        json!({ "chainId": BTC_ID, "asset": format!("inscription:{INSCRIPTION_TXID}i0") }),
    )
    .await;
    assert_eq!(r["result"]["owner"], address(&bob()));
    // The EVM's methods refuse other chains with a reason.
    let r = rpc(&f, "megarpc_getTokens", json!({ "chainId": "kaspa:mainnet", "owner": KAS_ADDRESS })).await;
    assert_eq!(r["error"]["code"], -32602);

    let data = graphql(
        &f,
        &format!(
            r#"{{ holdings(chain: "kaspa:mainnet", address: "{KAS_ADDRESS}") {{ chain blockNumber holdings {{ asset kind amount decimals }} }}
                 utxos(chain: "{BTC_ID}", address: "{}", limit: 1) {{ utxos {{ txid value coinbase }} next }}
                 activity(chain: "{BTC_ID}", address: "{}") {{ sinceBlock activity {{ blockNumber sent }} }}
                 assetOwner(chain: "{BTC_ID}", asset: "inscription:{INSCRIPTION_TXID}i0") {{ owner }}
                 balance(chain: "1", address: "0x1111111111111111111111111111111111111111") {{ asset balance }} }}"#,
            address(&alice()),
            address(&alice()),
        ),
    )
    .await;
    assert_eq!(
        data["holdings"]["holdings"][1],
        json!({ "asset": "kaspa:mainnet/krc20:nacho", "kind": "krc20", "amount": "50000000000", "decimals": 8 })
    );
    assert_eq!(data["utxos"]["utxos"][0], json!({ "txid": "01".repeat(32), "value": "50000", "coinbase": true }));
    assert_eq!(data["utxos"]["next"], format!("{}:0", "01".repeat(32)));
    assert_eq!(data["activity"]["activity"][0], json!({ "blockNumber": 2, "sent": "7000" }));
    assert_eq!(data["assetOwner"]["owner"], address(&bob()));
    assert_eq!(data["balance"], json!({ "asset": "eip155:1/slip44:60", "balance": ONE_ETH.to_string() }));
}

#[tokio::test]
async fn grpc_serves_holdings() {
    let f = fixture();
    let api = GrpcApi::new(f.svc.clone());
    let alice = address(&alice());
    let h = api
        .get_holdings(tonic::Request::new(pb::GetHoldingsRequest { chain: BTC_ID.into(), address: alice.clone() }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(h.holdings.iter().map(|a| a.kind.as_str()).collect::<Vec<_>>(), ["native", "rune"]);
    assert_eq!(h.holdings[1].name.as_deref(), Some("UNCOMMON•GOODS"));
    let b = api
        .get_balance(tonic::Request::new(pb::GetBalanceRequest {
            chain: BTC_ID.into(),
            address: alice.clone(),
            asset: String::new(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(b.balance, "50400");
    let u = api
        .get_utxos(tonic::Request::new(pb::GetUtxosRequest {
            chain: BTC_ID.into(),
            address: alice.clone(),
            limit: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((u.utxos.len(), u.utxos[0].value, u.next.is_empty()), (1, 50_000, false));
    let a = api
        .get_activity(tonic::Request::new(pb::GetActivityRequest {
            chain: BTC_ID.into(),
            address: alice.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(a.activity.len(), 4);
    let o = api
        .get_asset_owner(tonic::Request::new(pb::GetAssetOwnerRequest {
            chain: BTC_ID.into(),
            asset: format!("{BTC_ID}/inscription:{INSCRIPTION_TXID}i0"),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(o.owner, address(&bob()));
    let err = api
        .get_utxos(tonic::Request::new(pb::GetUtxosRequest {
            chain: "1".into(),
            address: format!("{ALICE}"),
            ..Default::default()
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn an_inscriptions_content_is_served_as_inscribed() {
    let f = fixture();
    let path = format!("/v1/{BTC_ID}/content/inscription:{INSCRIPTION_TXID}i0");
    let resp = megarpc_api::rest::router(f.svc.clone())
        .oneshot(Request::get(&path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/plain;charset=utf-8");
    assert_eq!(&resp.into_body().collect().await.unwrap().to_bytes()[..], b"hello");
    let (status, _) = get(&f, &format!("/v1/{BTC_ID}/content/inscription:{}i0", "88".repeat(32))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(&f, &format!("/v1/{BTC_ID}/content/rune:840000.3")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a rune has no content");

    let v = rpc(
        &f,
        "megarpc_getContent",
        json!({ "chainId": BTC_ID, "asset": format!("inscription:{INSCRIPTION_TXID}i0") }),
    )
    .await;
    assert_eq!(v["result"]["contentType"], "text/plain;charset=utf-8", "{v}");
    assert_eq!(v["result"]["body"], "aGVsbG8=");
}
