use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use alloy_primitives::{Address, Bytes, U256, address};
use alloy_sol_types::SolValue;
use async_trait::async_trait;
use megarpc_store::ChainStore;
use megarpc_types::{BackendError, BlockRef, CallOutcome, ChainId, ContractCaller, TokenType};

use super::{ChainHandle, MetadataQueue, QueueConfig, Request};
use crate::{Fetcher, resolve_nft, resolve_token};

const CHAIN: ChainId = ChainId::evm(1);
const USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const MKR: Address = address!("0x9f8F72aA9304c8B593d555F12eF6589cC3A579A2");
const NFT: Address = address!("0x06012c8cf97BEaD5deAe237070F9587f8E7A266d");
const MULTI: Address = address!("0x76BE3b62873462d2142405439777e971754E8E77");

/// Answers view calls by selector for a few known contracts.
struct FakeChain {
    uri: String,
    fail_first: AtomicU32,
}

#[async_trait]
impl ContractCaller for FakeChain {
    async fn call(&self, to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        if self.fail_first.load(Ordering::SeqCst) > 0 {
            self.fail_first.fetch_sub(1, Ordering::SeqCst);
            return Err(BackendError::Unavailable("syncing".into()));
        }
        let selector: [u8; 4] = data[..4].try_into().unwrap();
        let ok = |b: Vec<u8>| Ok(CallOutcome::Success(b.into()));
        match (to, selector) {
            (USDC, [0x06, 0xfd, 0xde, 0x03]) => ok("USD Coin".to_owned().abi_encode()),
            (USDC, [0x95, 0xd8, 0x9b, 0x41]) => ok("USDC".to_owned().abi_encode()),
            (USDC, [0x31, 0x3c, 0xe5, 0x67]) => ok(U256::from(6).abi_encode()),
            (USDC, [0x18, 0x16, 0x0d, 0xdd]) => ok(U256::from(1_000_000u64).abi_encode()),
            // MKR returns bytes32 for name and symbol.
            (MKR, [0x06, 0xfd, 0xde, 0x03]) => ok(padded(b"Maker")),
            (MKR, [0x95, 0xd8, 0x9b, 0x41]) => ok(padded(b"MKR")),
            (MKR, [0x31, 0x3c, 0xe5, 0x67]) => ok(U256::from(18).abi_encode()),
            (NFT, [0xc8, 0x7b, 0x56, 0xdd]) => ok(self.uri.clone().abi_encode()),
            (MULTI, [0x0e, 0x89, 0x34, 0x1c]) => ok(format!("{}/{{id}}.json", self.uri).abi_encode()),
            _ => Ok(CallOutcome::Revert(Bytes::new())),
        }
    }
}

fn padded(s: &[u8]) -> Vec<u8> {
    let mut out = s.to_vec();
    out.resize(32, 0);
    out
}

fn chain(uri: &str) -> Arc<FakeChain> {
    Arc::new(FakeChain { uri: uri.to_owned(), fail_first: AtomicU32::new(0) })
}

fn fetcher() -> Fetcher {
    Fetcher::new("https://ipfs.io/ipfs/", Duration::from_secs(5))
}

#[tokio::test]
async fn resolves_erc20_metadata() {
    let c = chain("");
    let meta = resolve_token(c.as_ref(), CHAIN, USDC, TokenType::Erc20, BlockRef::IndexedHead).await.unwrap();
    assert_eq!((meta.name.as_str(), meta.symbol.as_str(), meta.decimals), ("USD Coin", "USDC", 6));
    assert_eq!(meta.total_supply, Some(U256::from(1_000_000u64)));
    assert!(meta.resolved_at > 0);
}

#[tokio::test]
async fn reads_bytes32_names_and_tolerates_missing_functions() {
    let c = chain("");
    let meta = resolve_token(c.as_ref(), CHAIN, MKR, TokenType::Erc20, BlockRef::IndexedHead).await.unwrap();
    assert_eq!((meta.name.as_str(), meta.symbol.as_str(), meta.decimals), ("Maker", "MKR", 18));
    assert_eq!(meta.total_supply, None, "reverted totalSupply stays empty");
}

#[tokio::test]
async fn backend_failures_are_errors_not_empty_metadata() {
    let c = chain("");
    c.fail_first.store(1, Ordering::SeqCst);
    assert!(resolve_token(c.as_ref(), CHAIN, USDC, TokenType::Erc20, BlockRef::IndexedHead).await.is_err());
}

async fn serve_json() -> String {
    use axum::Router;
    use axum::routing::get;
    let app = Router::new()
        .route(
            "/kitty",
            get(|| async { r#"{"name":"Kitty 7","image":"ipfs://img","attributes":[{"trait":"fancy"}]}"# }),
        )
        .route(
            "/multi/{file}",
            get(|axum::extract::Path(file): axum::extract::Path<String>| async move {
                format!(r#"{{"name":"{file}","image_url":"https://img"}}"#)
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn resolves_nft_metadata_from_token_uris() {
    let base = serve_json().await;
    let c = chain(&format!("{base}/kitty"));
    let meta = resolve_nft(c.as_ref(), &fetcher(), CHAIN, NFT, TokenType::Erc721, U256::from(7), BlockRef::IndexedHead)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((meta.name.as_str(), meta.image_uri.as_str()), ("Kitty 7", "ipfs://img"));
    assert_eq!(meta.attributes_json, r#"[{"trait":"fancy"}]"#);

    // ERC-1155 `{id}` substitution: 64 lowercase hex digits.
    let c = chain(&format!("{base}/multi"));
    let meta =
        resolve_nft(c.as_ref(), &fetcher(), CHAIN, MULTI, TokenType::Erc1155, U256::from(255), BlockRef::IndexedHead)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(meta.name, format!("{:064x}.json", 255));
    assert_eq!(meta.image_uri, "https://img");

    let none =
        resolve_nft(c.as_ref(), &fetcher(), CHAIN, USDC, TokenType::Erc721, U256::from(1), BlockRef::IndexedHead)
            .await
            .unwrap();
    assert!(none.is_none(), "no tokenURI");
}

#[tokio::test]
async fn the_queue_resolves_retries_and_stores() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
    let c = chain("data:application/json,%7B%22name%22%3A%22Kitty%22%7D");
    c.fail_first.store(1, Ordering::SeqCst); // first attempt fails, the retry succeeds
    let queue = MetadataQueue::start(
        QueueConfig { workers: 2, queue_size: 16, max_retries: 2, retry_interval: Duration::from_millis(10) },
        HashMap::from([(CHAIN, ChainHandle { caller: c.clone(), store: store.clone() })]),
        fetcher(),
    );
    assert!(queue.enqueue(Request { chain_id: CHAIN, token: USDC, token_type: TokenType::Erc20, token_id: None }));
    assert!(queue.enqueue(Request {
        chain_id: CHAIN,
        token: NFT,
        token_type: TokenType::Erc721,
        token_id: Some(U256::from(7))
    }));
    assert!(queue.enqueue(Request {
        chain_id: ChainId::evm(999),
        token: USDC,
        token_type: TokenType::Erc20,
        token_id: None
    }));
    queue.shutdown().await;

    let meta = store.cold().token_metadata(USDC).unwrap().unwrap();
    assert_eq!(meta.symbol, "USDC");
    assert_eq!(store.cold().nft_metadata(NFT, U256::from(7)).unwrap().unwrap().name, "Kitty");
}
