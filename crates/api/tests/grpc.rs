mod common;

use std::time::Duration;

use alloy_primitives::{B256, U256};
use futures::StreamExt;
use megarpc_api::grpc::GrpcApi;
use megarpc_api::grpc::pb::{self, balance_service_server::BalanceService, chain_service_server::ChainService};
use megarpc_api::grpc::pb::{token_service_server::TokenService, transfer_service_server::TransferService};
use megarpc_types::{TokenType, Transfer};
use tonic::{Code, Request};

use common::*;

fn api() -> (Fixture, GrpcApi) {
    let f = fixture();
    let api = GrpcApi::new(f.svc.clone());
    (f, api)
}

#[tokio::test]
async fn balances() {
    let (_f, api) = api();
    let r = api
        .get_native_balance(Request::new(pb::GetNativeBalanceRequest { chain_id: 1, address: format!("{ALICE}") }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((r.balance.as_str(), r.block_number), ("1000000000000000000", 3));

    let r = api
        .get_erc20_balance(Request::new(pb::GetErc20BalanceRequest {
            chain_id: 1,
            owner: format!("{BOB}"),
            token_address: format!("{USDC}"),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.balance, "300");

    let err = api
        .get_erc721_owner(Request::new(pb::GetErc721OwnerRequest {
            chain_id: 1,
            token_address: format!("{KITTY}"),
            token_id: "x".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn tokens_and_metadata() {
    let (_f, api) = api();
    let r = api
        .get_tokens_for_owner(Request::new(pb::GetTokensForOwnerRequest { chain_id: 1, owner: format!("{BOB}") }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.tokens.len(), 2);
    assert_eq!((r.tokens[1].token_type, r.tokens[1].token_id.as_str()), (TokenType::Erc1155 as i32, "3"));

    let r = api
        .get_token_metadata(Request::new(pb::GetTokenMetadataRequest { chain_id: 1, token_address: format!("{USDC}") }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.metadata.unwrap().total_supply, "1000000");
    let err = api
        .get_token_metadata(Request::new(pb::GetTokenMetadataRequest { chain_id: 1, token_address: format!("{BOB}") }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
}

#[tokio::test]
async fn transfers_honor_filters_and_report_totals() {
    let (_f, api) = api();
    let req = |token_type: Option<i32>, from_block: Option<u64>| pb::GetTransfersRequest {
        chain_id: 1,
        address: format!("{ALICE}"),
        token_type,
        from_block,
        limit: 1,
        ..Default::default()
    };
    let r = api.get_transfers(Request::new(req(None, None))).await.unwrap().into_inner();
    assert_eq!((r.transfers.len(), r.total), (1, 5));
    // An explicit native filter (0) differs from no filter.
    let r = api.get_transfers(Request::new(req(Some(0), None))).await.unwrap().into_inner();
    assert_eq!(r.total, 0);
    let r = api.get_transfers(Request::new(req(Some(TokenType::Erc721 as i32), Some(3)))).await.unwrap().into_inner();
    assert_eq!(r.total, 1);
    assert_eq!(r.transfers[0].token_id, "7");
}

#[tokio::test]
async fn sync_status_and_chains() {
    let (_f, api) = api();
    let r = api
        .get_sync_status(Request::new(pb::GetSyncStatusRequest { chain_id: 1, ..Default::default() }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((r.last_block, r.is_syncing), (3, false));
    assert_eq!(r.last_hash, format!("{:#x}", B256::with_last_byte(3)));
    let err = api
        .get_sync_status(Request::new(pb::GetSyncStatusRequest { chain_id: 10, ..Default::default() }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    let r = api.list_chains(Request::new(pb::ListChainsRequest {})).await.unwrap().into_inner();
    assert_eq!((r.chains[0].name.as_str(), r.chains[0].health_detail.as_str()), ("Ethereum", "indexed 3"));
}

#[tokio::test]
async fn stream_transfers_delivers_published_transfers_for_the_address() {
    let (f, api) = api();
    let mut stream = api
        .stream_transfers(Request::new(pb::StreamTransfersRequest { chain_id: 1, address: format!("{BOB}") }))
        .await
        .unwrap()
        .into_inner();
    let t =
        |to| Transfer { chain_id: CHAIN, block_number: 4, from: ALICE, to, value: U256::from(9), ..Default::default() };
    f.svc.publish_transfers(CHAIN, &[t(ALICE), t(BOB)]);
    let got = tokio::time::timeout(Duration::from_secs(5), stream.next()).await.unwrap().unwrap().unwrap();
    assert_eq!((got.block_number, got.value.as_str()), (4, "9"));
    assert_eq!(got.to, format!("{BOB}"), "only transfers involving the address");
}

#[tokio::test]
async fn all_listeners_serve_together() {
    let f = fixture();
    let cfg = megarpc_config::ApiConfig {
        grpc: megarpc_config::ListenerConfig { enabled: true, address: "127.0.0.1:0".into() },
        rest: megarpc_config::ListenerConfig { enabled: true, address: "127.0.0.1:0".into() },
        jsonrpc: megarpc_config::JsonRpcConfig { enabled: true, address: "127.0.0.1:0".into(), default_chain_id: None },
        graphql: megarpc_config::ListenerConfig { enabled: false, address: String::new() },
    };
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handle = megarpc_api::serve(&cfg, f.svc.clone(), rx).await.unwrap();
    assert!(handle.addr("graphql").is_none());

    let grpc = handle.addr("grpc").unwrap();
    let mut client = pb::chain_service_client::ChainServiceClient::connect(format!("http://{grpc}")).await.unwrap();
    let chains = client.list_chains(pb::ListChainsRequest {}).await.unwrap().into_inner();
    assert_eq!(chains.chains.len(), 1);

    let rest = handle.addr("rest").unwrap();
    let mut conn = tokio::net::TcpStream::connect(rest).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    conn.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200") && resp.ends_with(r#"{"status":"ok"}"#), "{resp}");

    tx.send(true).unwrap();
    handle.wait().await.unwrap();
}
