//! The private endpoint end to end over HTTP, against a real store and a simulated node: tokens
//! issued and proved, queries registered and uploaded in chunks, PIR lookups compared with the
//! source, updates and reverts followed, and the client's guarantees checked.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use alloy_sol_types::SolValue;
use async_trait::async_trait;
use megarpc_config::PrivateConfig;
use megarpc_private::{ChainTables, PrivateService, RpcHandler, ServerKeys, TableSettings};
use megarpc_private_client::proto::tables::HoldingKind;
use megarpc_private_client::proto::wire::ErrorKind;
use megarpc_private_client::{Client, ClientConfig, DirectHttp, Error, NativePlatform, Platform, Transport};
use megarpc_store::ChainStore;
use megarpc_types::{
    AccountSource, AccountView, BackendError, BalanceDelta, BlockRef, CallOutcome, ChainId, ContractCaller,
    IndexedBlock, ScanEnd, SyncState, TokenMetadata, TokenType,
};
use serde_json::json;

const CHAIN: u64 = 31337;

/// A node whose state the test sets block by block.
#[derive(Default)]
struct FakeNode {
    accounts: Mutex<HashMap<Address, AccountView>>,
    changed: Mutex<BTreeMap<u64, Vec<Address>>>,
}

impl FakeNode {
    fn set(&self, block: u64, address: Address, view: AccountView) {
        self.accounts.lock().unwrap().insert(address, view);
        self.changed.lock().unwrap().entry(block).or_default().push(address);
    }
}

impl AccountSource for FakeNode {
    fn scan(
        &self,
        after: Option<B256>,
        visit: &mut dyn FnMut(B256, AccountView) -> bool,
    ) -> Result<ScanEnd, BackendError> {
        let first_block = self.changed.lock().unwrap().keys().last().copied().unwrap_or(0);
        // in key order, as a node's hashed state is
        let mut all: Vec<(B256, AccountView)> =
            self.accounts.lock().unwrap().iter().map(|(a, v)| (alloy_primitives::keccak256(a), v.clone())).collect();
        all.sort_by_key(|(k, _)| *k);
        for (key, view) in all {
            if after.is_some_and(|after| key <= after) {
                continue;
            }
            if !visit(key, view) {
                return Ok(ScanEnd { first_block, finished: false });
            }
        }
        Ok(ScanEnd { first_block, finished: true })
    }

    fn state_block(&self) -> Result<u64, BackendError> {
        Ok(self.changed.lock().unwrap().keys().last().copied().unwrap_or(0))
    }

    fn changed(&self, number: u64) -> Result<Option<Vec<Address>>, BackendError> {
        Ok(Some(self.changed.lock().unwrap().get(&number).cloned().unwrap_or_default()))
    }

    fn account(&self, address: Address, _at: B256) -> Result<Option<AccountView>, BackendError> {
        Ok(self.accounts.lock().unwrap().get(&address).cloned())
    }
}

/// Token contracts with no metadata and NFT URIs for every id (ERC-1155's as a template).
struct Contracts;

#[async_trait]
impl ContractCaller for Contracts {
    async fn call(&self, _to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        let uri = match data.get(..4) {
            Some([0xc8, 0x7b, 0x56, 0xdd]) => format!("ipfs://QmCollection/{}", U256::from_be_slice(&data[4..36])),
            Some([0x0e, 0x89, 0x34, 0x1c]) => "https://items.example/{id}.json".to_owned(),
            _ => return Ok(CallOutcome::Revert(Bytes::new())),
        };
        Ok(CallOutcome::Success((uri,).abi_encode_params().into()))
    }
}

/// Answers visible requests with what it was asked, to show it arrived.
struct Echo;

#[async_trait]
impl RpcHandler for Echo {
    async fn handle(&self, chain_id: u64, body: String) -> String {
        let req: serde_json::Value = serde_json::from_str(&body).unwrap();
        json!({ "jsonrpc": "2.0", "id": req["id"], "result": { "chain": chain_id, "method": req["method"] } })
            .to_string()
    }
}

/// A transport that records what it carries.
struct Recording {
    inner: DirectHttp,
    sizes: Mutex<Vec<usize>>,
    infos: AtomicUsize,
}

impl Recording {
    /// Requests sent so far, of either kind.
    fn sent(&self) -> usize {
        self.sizes.lock().unwrap().len() + self.infos.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl Transport for Recording {
    async fn post(&self, body: Vec<u8>, unlinkable: bool) -> megarpc_private_client::Result<Vec<u8>> {
        self.sizes.lock().unwrap().push(body.len());
        self.inner.post(body, unlinkable).await
    }

    async fn info(&self) -> megarpc_private_client::Result<Vec<u8>> {
        self.infos.fetch_add(1, Ordering::Relaxed);
        self.inner.info().await
    }

    fn is_anonymous(&self) -> bool {
        false
    }
}

fn erc20(owner: Address, token: Address, amount: i64, block: u64) -> BalanceDelta {
    BalanceDelta {
        chain_id: ChainId::evm(CHAIN),
        owner,
        token_address: token,
        token_id: None,
        token_type: TokenType::Erc20,
        delta: I256::try_from(amount).unwrap(),
        block_number: block,
    }
}

fn nft(owner: Address, token: Address, id: u64, delta: i64, block: u64) -> BalanceDelta {
    BalanceDelta {
        chain_id: ChainId::evm(CHAIN),
        owner,
        token_address: token,
        token_id: Some(U256::from(id)),
        token_type: TokenType::Erc721,
        delta: I256::try_from(delta).unwrap(),
        block_number: block,
    }
}

fn item(owner: Address, token: Address, id: u64, amount: i64, block: u64) -> BalanceDelta {
    BalanceDelta { token_type: TokenType::Erc1155, ..nft(owner, token, id, amount, block) }
}

fn block(number: u64, deltas: Vec<BalanceDelta>) -> IndexedBlock {
    IndexedBlock {
        chain_id: ChainId::evm(CHAIN),
        number,
        hash: B256::repeat_byte(number as u8),
        parent_hash: B256::repeat_byte(number.wrapping_sub(1) as u8),
        timestamp: 1_000 + number,
        transfers: Vec::new(),
        deltas,
    }
}

fn state(b: &IndexedBlock) -> SyncState {
    SyncState {
        chain_id: ChainId::evm(CHAIN),
        last_block: b.number,
        last_hash: b.hash,
        last_update: b.timestamp,
        start_block: 0,
        target_block: b.number,
        is_syncing: false,
    }
}

fn eoa(balance: u64, nonce: u64) -> AccountView {
    AccountView { nonce, balance: U256::from(balance), code_hash: None }
}

struct Harness {
    _dir: tempfile::TempDir,
    store: Arc<ChainStore>,
    node: Arc<FakeNode>,
    tables: Arc<ChainTables>,
    service: Arc<PrivateService>,
    url: String,
    verifying_key: Vec<u8>,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(ChainStore::open(ChainId::evm(CHAIN), dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
    let node = Arc::new(FakeNode::default());
    let mut cfg = PrivateConfig { enabled: true, data_dir: dir.path().join("private"), ..Default::default() };
    cfg.issuance.api_keys = vec!["wallet-key".to_owned()];
    cfg.issuance.batch = 4;
    let keys = ServerKeys::load_or_create(&cfg.data_dir.join("keys"), 86_400, now_secs()).unwrap();
    let tables = Arc::new(ChainTables::new(
        CHAIN,
        TableSettings {
            accounts: true,
            holdings: true,
            max_bins_log2: 5,
            stash_bytes: 4096,
            dir: dir.path().join("tables"),
            checkpoint_every: megarpc_private::chain::CHECKPOINT_EVERY,
        },
        store.clone(),
        Some(node.clone() as Arc<dyn AccountSource>),
        Arc::new(Contracts),
        keys.signer.clone(),
    ));
    let service = Arc::new(PrivateService::open(&cfg, keys, vec![tables.clone()], Some(Arc::new(Echo))).unwrap());
    let verifying_key = service.verifying_key();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let (addr, _task) = megarpc_private::serve("127.0.0.1:0", service.clone(), rx).await.unwrap();
    Harness { _dir: dir, store, node, tables, service, url: format!("http://{addr}"), verifying_key, _shutdown: tx }
}

impl Harness {
    fn client(&self, allow_direct: bool) -> (Client, Arc<Recording>) {
        self.client_on(allow_direct, Arc::new(NativePlatform))
    }

    /// A client whose clock (and randomness) is `platform`'s.
    fn client_on(&self, allow_direct: bool, platform: Arc<dyn Platform>) -> (Client, Arc<Recording>) {
        let transport = Arc::new(Recording {
            inner: DirectHttp::new(&self.url),
            sizes: Mutex::new(Vec::new()),
            infos: AtomicUsize::new(0),
        });
        let mut cfg = ClientConfig::new(CHAIN, self.verifying_key.clone());
        cfg.allow_direct = allow_direct;
        cfg.jitter = (Duration::ZERO, Duration::ZERO);
        cfg.api_key = Some("wallet-key".to_owned());
        cfg.pool_target = 24;
        let client = Client::new(cfg, transport.clone(), None, platform).unwrap();
        (client, transport)
    }

    /// Issues tokens, closes the epoch, proves them.
    async fn fund(&self, client: &Client) {
        client.refill().await.unwrap();
        self.service.tokens().close_now(now()).unwrap();
        client.refill().await.unwrap();
        assert!(client.tokens_ready() >= 24, "{} tokens", client.tokens_ready());
    }

    /// Feeds the store's change log to the tables, as the follower does.
    async fn follow(&self, seq: &mut u64) {
        let (events, next) = self.store.hot().changes_since(*seq, usize::MAX).unwrap().unwrap();
        *seq = next;
        assert!(self.tables.apply(events, next).await.unwrap(), "followed without a rebuild");
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// The machine's clock, or a time the test sets (when not zero).
#[derive(Default)]
struct Clock {
    at: AtomicU64,
}

#[async_trait]
impl Platform for Clock {
    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }

    fn now(&self) -> u64 {
        match self.at.load(Ordering::Relaxed) {
            0 => now(),
            at => at,
        }
    }

    fn random(&self, out: &mut [u8]) {
        NativePlatform.random(out);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_is_local_and_says_when_a_lookup_can_go_out() {
    let h = harness().await;
    let (alice, bob) = (Address::repeat_byte(1), Address::repeat_byte(2));
    h.node.set(1, alice, eoa(1_000, 1));
    let b1 = block(1, vec![]);
    h.store.apply(std::slice::from_ref(&b1), &state(&b1), 0).unwrap();
    h.tables.build_all().await.unwrap();
    let (client, transport) = h.client(true);

    let s = client.status(Some(alice));
    assert_eq!((s.tokens_ready, s.tokens_waiting, s.pool_target, s.ready_by), (0, 0, 24, None));
    assert!(!s.address.unwrap().can_query);

    // issued: waiting for their epoch to close, which it does within its length
    let before = now();
    client.refill().await.unwrap();
    let s = client.status(None);
    assert_eq!((s.tokens_ready, s.tokens_waiting), (0, 24));
    let epoch = PrivateConfig::default().issuance.epoch.as_secs();
    assert!((before + epoch..=now() + epoch).contains(&s.ready_by.unwrap()), "{:?}", s.ready_by);

    // proved
    h.service.tokens().close_now(now()).unwrap();
    client.refill().await.unwrap();
    let s = client.status(Some(alice));
    assert_eq!((s.tokens_ready, s.tokens_waiting, s.ready_by), (24, 0, None));
    let a = s.address.unwrap();
    assert_eq!((a.registered, a.lookups_left, a.expires_at, a.can_query), (false, None, None, true));

    // the first lookup registers alice with a token; lookups under the registration spend none
    client.account(alice).await.unwrap();
    client.account(alice).await.unwrap();
    let s = client.status(Some(alice));
    assert_eq!(s.tokens_ready, 23);
    let a = s.address.unwrap();
    assert!(a.registered && a.can_query);
    assert_eq!(a.lookups_left, Some(PrivateConfig::default().lookups_per_registration - 2));
    assert!(a.expires_at.unwrap() > now());

    // asking sends nothing and spends nothing, over JSON-RPC too
    let sent = transport.sent();
    let r = client.request("megarpc_privateStatus", json!({ "address": format!("{alice:?}") })).await.unwrap();
    assert_eq!(
        (r["chainId"].clone(), r["tokensReady"].clone(), r["tokensWaiting"].clone()),
        (json!(CHAIN), json!(23), json!(0))
    );
    assert_eq!(
        (r["address"]["address"].clone(), r["address"]["registered"].clone()),
        (json!(alice.to_checksum(None)), json!(true))
    );
    assert_eq!(r["address"]["canQuery"], json!(true));
    let r = client.request("megarpc_privateStatus", json!([format!("{bob:?}")])).await.unwrap();
    assert_eq!((r["address"]["registered"].clone(), r["address"]["canQuery"].clone()), (json!(false), json!(true)));
    let r = client.request("megarpc_privateStatus", json!([])).await.unwrap();
    assert_eq!((r["readyBy"].clone(), r["address"].clone()), (json!(null), json!(null)));
    let invalid = client.request("megarpc_privateStatus", json!({ "address": "0x12" })).await.unwrap_err();
    assert_eq!(invalid.code, -32602);
    assert_eq!(transport.sent(), sent, "the status is answered here");
    assert_eq!(client.tokens_ready(), 23);

    // out of tokens, alice can still be read and bob can't
    while client.tokens_ready() > 0 {
        client.request("eth_estimateGas", json!([{}])).await.unwrap();
    }
    assert!(client.status(Some(alice)).address.unwrap().can_query);
    assert!(!client.status(Some(bob)).address.unwrap().can_query);
    assert_eq!(client.account(alice).await.unwrap().balance, U256::from(1_000));
    assert!(matches!(client.account(bob).await, Err(Error::NoTokens)));

    // a client that may not use this transport can't query, whatever it holds
    let (refused, _) = h.client(false);
    refused.import_state(&client.export_state().unwrap()).unwrap();
    assert!(!refused.status(Some(alice)).address.unwrap().can_query);
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_tokens_are_neither_ready_nor_sent() {
    let h = harness().await;
    let clock = Arc::new(Clock::default());
    let (client, transport) = h.client_on(true, clock.clone());
    client.refill().await.unwrap();
    let closed = now();
    h.service.tokens().close_now(closed).unwrap();
    client.refill().await.unwrap();
    let expires = closed + PrivateConfig::default().issuance.token_validity.as_secs();
    let saved = client.export_state().unwrap();

    // until a minute before they expire they're spent; within it they aren't
    clock.at.store(expires - 61, Ordering::Relaxed);
    assert_eq!(client.status(None).tokens_ready, 24);
    clock.at.store(expires - 60, Ordering::Relaxed);
    assert_eq!((client.tokens_ready(), client.status(None).tokens_ready), (0, 0));
    let sent = transport.sent();
    let e = client.request("eth_estimateGas", json!([{}])).await.unwrap_err();
    assert!(e.message.contains("no tokens ready"), "{e:?}");
    assert_eq!(transport.sent(), sent, "no expired token was sent");

    // a state carried over keeps their expiry
    let (restored, _) = h.client_on(true, clock.clone());
    restored.import_state(&saved).unwrap();
    assert_eq!(restored.tokens_ready(), 0);
    clock.at.store(0, Ordering::Relaxed);
    assert_eq!(restored.tokens_ready(), 24);
}

#[tokio::test(flavor = "multi_thread")]
async fn private_lookups_match_the_source_and_follow_blocks() {
    let h = harness().await;
    let people: Vec<Address> = (1..=40u8).map(Address::repeat_byte).collect();
    let (token_a, token_b, collection) =
        (Address::repeat_byte(0xa0), Address::repeat_byte(0xb0), Address::repeat_byte(0xc0));

    // block 1: balances for everyone, tokens for a few, and one owner with three pages
    for (i, p) in people.iter().enumerate() {
        h.node.set(1, *p, eoa(1_000 + i as u64, i as u64));
    }
    let whale = people[0];
    let items = Address::repeat_byte(0xd0);
    let mut deltas = vec![
        erc20(people[1], token_a, 500, 1),
        erc20(people[2], token_b, 7, 1),
        nft(people[1], collection, 9, 1, 1),
        item(people[1], items, 7, 4, 1),
    ];
    deltas.extend((0..40u8).map(|i| erc20(whale, Address::repeat_byte(i + 0x10), 1 + i64::from(i), 1)));
    // an owner too large for a row (rows of four bins here)
    let collector = people[5];
    deltas.extend((0..1_000u64).map(|i| nft(collector, collection, 1_000 + i, 1, 1)));
    let b1 = block(1, deltas);
    h.store.apply(std::slice::from_ref(&b1), &state(&b1), 0).unwrap();
    // one token's metadata is in the store; the rest are read from their contracts (which have none)
    h.store
        .cold()
        .set_token_metadata(&TokenMetadata {
            chain_id: ChainId::evm(CHAIN),
            address: token_a,
            name: "Token A".into(),
            symbol: "TKA".into(),
            decimals: 6,
            token_type: TokenType::Erc20,
            resolved_at: 1,
            ..Default::default()
        })
        .unwrap();
    let mut seq = h.store.hot().change_seq();
    h.tables.build_all().await.unwrap();

    let (client, transport) = h.client(true);
    h.fund(&client).await;

    // every account
    for (i, p) in people.iter().enumerate().step_by(7) {
        let a = client.account(*p).await.unwrap();
        assert_eq!((a.balance, a.nonce, a.block_number), (U256::from(1_000 + i as u64), i as u64, 1), "{p}");
    }
    let nobody = Address::repeat_byte(0xee);
    assert_eq!(client.account(nobody).await.unwrap().balance, U256::ZERO);
    // every lookup request has one size, whatever the record
    let sizes = transport.sizes.lock().unwrap().clone();
    let lookups: Vec<usize> = sizes.iter().copied().filter(|&s| s < 4096).collect();
    assert!(lookups.windows(2).all(|w| w[0] == w[1]), "lookup sizes {lookups:?}");

    // holdings, including the owner of three pages (all in its row)
    let (holdings, _) = client.holdings(whale).await.unwrap();
    assert_eq!(holdings.len(), 40);
    assert!(holdings.iter().all(|h| h.kind == HoldingKind::Erc20));
    let whale_registrations = client.registrations().iter().filter(|r| r.0 == whale).count();
    assert_eq!(whale_registrations, 1, "an account and a row");
    // the owner too large for a row: its tail's rows under a registration of their own
    let (held, _) = client.holdings(collector).await.unwrap();
    assert_eq!(held.len(), 1_000);
    assert!(held.iter().all(|h| h.uri == Some(format!("ipfs://QmCollection/{}", U256::from_be_slice(&h.id)))));
    let theirs: Vec<_> = client.registrations().into_iter().filter(|r| r.0 == collector).collect();
    assert_eq!(theirs.len(), 2, "its row's, and its tail's");
    assert_ne!((theirs[0].1, theirs[0].2), (theirs[1].1, theirs[1].2), "pseudonyms and secrets of their own");
    let tokens = client.tokens_ready();
    assert_eq!(client.holdings(collector).await.unwrap().0.len(), 1_000);
    assert_eq!(client.tokens_ready(), tokens, "read again under both registrations, no token spent");
    let (h1, _) = client.holdings(people[1]).await.unwrap();
    assert_eq!(h1.len(), 3);
    let tokens = h.store.hot().tokens_for_owner(people[1]).unwrap();
    assert_eq!(
        U256::from_be_slice(&h1.iter().find(|h| h.kind == HoldingKind::Erc20).unwrap().amount),
        tokens[0].balance
    );

    // the JSON-RPC router answers as megarpc's API does
    let r = client.request("eth_getBalance", json!([format!("{:?}", people[3]), "latest"])).await.unwrap();
    assert_eq!(r, json!(format!("{:#x}", 1_003u64)));
    let r = client.request("eth_getTransactionCount", json!([format!("{:?}", people[3])])).await.unwrap();
    assert_eq!(r, json!("0x3"));
    let r = client
        .request("megarpc_getTokens", json!({ "chainId": CHAIN, "owner": format!("{:?}", people[1]) }))
        .await
        .unwrap();
    let token = json!({ "tokenAddress": token_a.to_checksum(None), "tokenType": "erc20", "balance": "500",
        "name": "Token A", "symbol": "TKA", "decimals": 6 });
    let item = json!({ "tokenAddress": items.to_checksum(None), "tokenType": "erc1155", "tokenId": "7", "balance": "4",
        "name": "", "symbol": "", "decimals": 0, "tokenUri": format!("https://items.example/{:064x}.json", 7) });
    assert_eq!(r, json!([token, item]));
    let r = client
        .request("megarpc_getNFTs", json!({ "chainId": CHAIN, "owner": format!("{:?}", people[1]) }))
        .await
        .unwrap();
    assert_eq!(
        r,
        json!([{ "tokenAddress": collection.to_checksum(None), "tokenId": "9", "blockNumber": 1, "name": "", "symbol": "", "decimals": 0,
            "tokenUri": "ipfs://QmCollection/9" }])
    );
    let r = client
        .request("megarpc_getHoldings", json!({ "chainId": CHAIN, "address": format!("{:?}", people[1]) }))
        .await
        .unwrap();
    let held = &r["holdings"];
    assert_eq!(
        (held[1]["asset"].clone(), held[1]["symbol"].clone(), held[1]["decimals"].clone()),
        (json!(format!("eip155:{CHAIN}/erc20:{}", token_a.to_checksum(None))), json!("TKA"), json!(6))
    );
    assert_eq!(
        (held[2]["kind"].clone(), held[3]["kind"].clone(), held[3]["name"].clone()),
        (json!("erc1155"), json!("erc721"), json!(""))
    );
    assert_eq!(held[0].get("symbol"), None, "the native balance has no token metadata");
    let call = json!([{ "to": format!("{token_a:?}"), "data": format!("0x70a08231{:0>64}", alloy_primitives::hex::encode(people[1])) }, "latest"]);
    let r = client.request("eth_call", call).await.unwrap();
    assert_eq!(r, json!(format!("0x{:064x}", 500)));
    // NFT calls about holdings the client can read are answered from them, spending no token
    let tokens = client.tokens_ready();
    let call = |to: Address, data: String| json!([{ "to": format!("{to:?}"), "data": data }, "latest"]);
    let owner = format!("{:0>64}", alloy_primitives::hex::encode(people[1]));
    let uint = |n: u64| format!("{n:064x}");
    let r = client.request("eth_call", call(collection, format!("0x70a08231{owner}"))).await.unwrap();
    assert_eq!(r, json!(format!("0x{}", uint(1))), "ERC-721 balanceOf: one of the collection");
    let r = client.request("eth_call", call(items, format!("0x00fdd58e{owner}{}", uint(7)))).await.unwrap();
    assert_eq!(r, json!(format!("0x{}", uint(4))), "ERC-1155 balanceOf: four of item 7");
    let r = client.request("eth_call", call(items, format!("0x00fdd58e{owner}{}", uint(8)))).await.unwrap();
    assert_eq!(r, json!(format!("0x{}", uint(0))), "and none of item 8");
    let r = client.request("eth_call", call(collection, format!("0x6352211e{}", uint(9)))).await.unwrap();
    assert_eq!(r, json!(format!("0x{owner}")), "ownerOf: an address this client looked up");
    assert_eq!(client.tokens_ready(), tokens, "answered privately");
    // an item none of them holds goes out as a visible request
    let r = client.request("eth_call", call(collection, format!("0x6352211e{}", uint(10)))).await.unwrap();
    assert_eq!(r, json!({ "chain": CHAIN, "method": "eth_call" }));
    assert_eq!(client.tokens_ready(), tokens - 1);
    // visible and public requests reach megarpc's JSON-RPC
    let tokens_before = client.tokens_ready();
    let r = client.request("eth_estimateGas", json!([{}])).await.unwrap();
    assert_eq!(r, json!({ "chain": CHAIN, "method": "eth_estimateGas" }));
    assert_eq!(client.tokens_ready(), tokens_before - 1, "a visible request spends a token");
    let r = client.request("eth_blockNumber", json!([])).await.unwrap();
    assert_eq!(r, json!({ "chain": CHAIN, "method": "eth_blockNumber" }));
    assert_eq!(client.tokens_ready(), tokens_before - 1, "a public one doesn't");
    assert_eq!(client.request("eth_chainId", json!([])).await.unwrap(), json!(format!("{CHAIN:#x}")));

    // block 2 changes a balance, a nonce and a holding; the tables follow
    h.node.set(2, people[3], eoa(5, 9));
    let b2 = block(2, vec![erc20(people[1], token_a, -100, 2), erc20(people[3], token_a, 100, 2)]);
    h.store.apply(std::slice::from_ref(&b2), &state(&b2), 0).unwrap();
    h.follow(&mut seq).await;
    let a = client.account(people[3]).await.unwrap();
    assert_eq!((a.balance, a.nonce, a.block_number), (U256::from(5), 9, 2));
    let (h3, block_number) = client.holdings(people[3]).await.unwrap();
    assert_eq!((h3.len(), U256::from_be_slice(&h3[0].amount), block_number), (1, U256::from(100), 2));

    // block 2 is reverted: its changes are gone
    h.node.set(2, people[3], eoa(1_003, 3));
    let mut s1 = state(&b1);
    s1.last_block = 1;
    h.store.revert(&[2], &s1).unwrap();
    h.follow(&mut seq).await;
    let a = client.account(people[3]).await.unwrap();
    assert_eq!((a.balance, a.nonce, a.block_number), (U256::from(1_003), 3, 1));
    assert!(client.holdings(people[3]).await.unwrap().0.is_empty());

    // a new layout (a rebuild) ends registrations; the client registers again and still reads
    let before = client.tokens_ready();
    h.tables.build_all().await.unwrap();
    assert_eq!(client.account(people[3]).await.unwrap().balance, U256::from(1_003));
    assert!(client.tokens_ready() < before, "re-registering spent a token");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_fails_closed_and_shares_nothing_between_addresses() {
    use megarpc_private_client::proto::token::{self, Secret, Tree};
    use megarpc_private_client::proto::wire::{Reply, Request};

    let h = harness().await;
    let (alice, bob) = (Address::repeat_byte(1), Address::repeat_byte(2));
    h.node.set(1, alice, eoa(10, 1));
    h.node.set(1, bob, eoa(20, 2));
    let b1 = block(1, vec![]);
    h.store.apply(std::slice::from_ref(&b1), &state(&b1), 0).unwrap();
    h.tables.build_all().await.unwrap();

    // a direct connection isn't anonymous: private and visible requests refuse it
    let (closed, transport) = h.client(false);
    assert!(matches!(closed.account(alice).await, Err(Error::NotAnonymous)));
    assert!(closed.request("eth_estimateGas", json!([])).await.is_err());
    assert!(transport.sizes.lock().unwrap().is_empty(), "nothing was sent");

    let (client, _) = h.client(true);
    h.fund(&client).await;
    // keep a copy of the tokens before any is spent
    let saved = client.export_state().unwrap();
    assert_eq!(client.account(alice).await.unwrap().balance, U256::from(10));
    assert_eq!(client.account(bob).await.unwrap().balance, U256::from(20));
    // two addresses: two pseudonyms and two RLWE secrets
    let regs = client.registrations();
    assert_eq!(regs.len(), 2);
    assert_ne!(regs[0].1, regs[1].1, "pseudonyms");
    assert_ne!(regs[0].2, regs[1].2, "secrets");

    // a token spends once: a copy of the client spending the same tokens is refused
    let (copy, _) = h.client(true);
    copy.import_state(&saved).unwrap();
    // the original spent its last two tokens registering alice and bob; the copy holds them
    let refused = copy.request("eth_gasPrice", json!([])).await.unwrap_err();
    assert!(refused.message.contains("TokenSpent"), "{}", refused.message);

    // a token proved against a root megarpc never published is refused
    let secret = Secret::from_randomness([5; 32]);
    let own = Tree::from_leaves([secret.leaf()]).unwrap();
    let forged = token::prove(&secret, &own.path(0).unwrap(), &own.root(), [6; 32]).unwrap();
    let reply = h.service.dispatch(Request::Rpc { token: forged.clone(), chain_id: CHAIN, body: "{}".into() }).await;
    assert!(matches!(reply, Reply::Error { kind: ErrorKind::TokenRootUnknown, .. }), "{reply:?}");
    // a corrupted proof against a real root is refused
    let roots = client.roots().await.unwrap();
    let mut corrupt = forged;
    corrupt.root = roots.roots[0].root;
    let reply = h.service.dispatch(Request::Rpc { token: corrupt, chain_id: CHAIN, body: "{}".into() }).await;
    assert!(matches!(reply, Reply::Error { kind: ErrorKind::TokenInvalid, .. }), "{reply:?}");
    // public requests are only the public methods
    let reply = h
        .service
        .dispatch(Request::Public { chain_id: CHAIN, body: json!({ "id": 1, "method": "eth_getBalance" }).to_string() })
        .await;
    assert!(matches!(reply, Reply::Error { kind: ErrorKind::BadRequest, .. }), "{reply:?}");
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
