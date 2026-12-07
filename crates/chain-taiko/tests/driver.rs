//! End to end: Taiko's driver deriving blocks from L1, in process.
//!
//! The L1 is an embedded Ethereum dev chain (reth's, mined on each
//! transaction) with a mock Inbox in its genesis (`contracts/MockInbox.sol`,
//! with the real Inbox's event ABI). The driver reads it through the node's
//! in-process RPC, as it reads a co-deployed Ethereum chain. A beacon API
//! stub serves the manifest blobs. The L2 is a Taiko devnet node with
//! megarpc's indexer, kept by `driver::spawn` exactly as `launch` keeps a
//! configured chain.
//!
//! Two proposals are posted, the second after the first is finalized on L1.
//! Every block they describe must be derived and built with its
//! transactions, recorded with its L1 origin and proposal, and indexed; the
//! L1-finalized block must become the node's finalized block.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_consensus::{SidecarBuilder, SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::BlockNumberOrTag;
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip4844::Blob;
use alloy_genesis::GenesisAccount;
use alloy_network::TxSignerSync;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, hex};
use alloy_provider::{Provider, RootProvider};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, sol};
use axum::extract::{RawQuery, State};
use axum::routing::get;
use megarpc_chain_taiko::driver::{self, DriverSetup, L1Source};
use megarpc_config::Config;
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, ChainId};
use protocol::shasta::BlobCoder;
use protocol::shasta::constants::{calculate_next_block_eip4396_base_fee_for_parent, min_base_fee_for_chain};
use protocol::shasta::manifest::{BlockManifest, DerivationSourceManifest};
use protocol::shasta::{
    AnchorTxConstructor, AnchorV4Input, PayloadAttributesInput, build_payload_attributes_with_id,
    calculate_shasta_mix_hash, encode_extra_data, encode_transactions,
};
use reth_chainspec::{ChainSpec, DEV};
use serde_json::{Value, json};
use taiko_driver::preconf_ingress_sync::PreconfIngressSync;
use taiko_driver::{DriverConfig, PreconfPayload, PreconfSubmissionOutcome};
use taiko_rpc::SubscriptionSource;
use taiko_rpc::client::ClientConfig;

const L2: u64 = 167001;
const L1_CHAIN: u64 = 1337;
const INBOX: Address = address!("0x00000000000000000000000000000000000ffb01");
const COINBASE: Address = address!("0x00000000000000000000000000000000c0ffee01");
const RECIPIENT: Address = address!("0x00000000000000000000000000000000000beef1");
/// Where the preconfirmed block's transfer goes, and the proposed block's instead.
const PRECONF_RECIPIENT: Address = address!("0x00000000000000000000000000000000000beef2");
/// Anvil's first key: funded on reth's dev chain and on Taiko's devnet.
const KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const SENT: u64 = 1_000_000_000_000_000;
/// The devnet genesis gas limit, which manifests keep (the anchor's million is added on top).
const GAS_LIMIT: u64 = 15_000_000;

sol! {
    function propose(bytes32 blobHash, uint8 basefeeSharingPctg);
    function finalize(uint48 id, bytes32 blockHash);
}

fn inbox_code() -> Bytes {
    let path = format!("{}/tests/contracts/build/MockInbox.bin-runtime", env!("CARGO_MANIFEST_DIR"));
    hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap().into()
}

/// reth's dev chain with the mock Inbox in its genesis.
fn l1_spec() -> Arc<ChainSpec> {
    let mut spec = (**DEV).clone();
    spec.genesis.alloc.insert(INBOX, GenesisAccount::default().with_code(Some(inbox_code())));
    let header = reth_chainspec::make_genesis_header(&spec.genesis, &spec.hardforks);
    spec.genesis_header = reth_primitives_traits::SealedHeader::seal_slow(header);
    Arc::new(spec)
}

fn config(chain_id: u64, dir: &std::path::Path, head: &str) -> eyre::Result<megarpc_config::ChainConfig> {
    // The registry knows public networks; the test chains reuse their families' entries.
    let registered = if chain_id == L2 { 167000 } else { chain_id };
    let cfg = Config::parse(&format!(
        "chains:\n  - chain_id: {registered}\n    enabled: true\n    execution:\n      datadir: {}\n      discovery: false\n      p2p_port: 0\n      head:\n        source: {head}\n\
         storage:\n  pebble:\n    data_dir: {}\n  sqlite:\n    path: {}\n",
        dir.join("reth").display(),
        dir.join("hot").display(),
        dir.join("cold.db").display(),
    ))?;
    let mut chain = cfg.enabled_chains().next().expect("one chain").clone();
    chain.chain_id = ChainId::evm(chain_id);
    Ok(chain)
}

/// A beacon API serving the blobs it is given: genesis at 0 and one-second
/// slots, so a timestamp is its slot. The driver checks every blob against
/// the versioned hash it asked for.
async fn beacon(blobs: Arc<Mutex<HashMap<B256, Blob>>>) -> eyre::Result<url::Url> {
    async fn blobs_handler(
        State(blobs): State<Arc<Mutex<HashMap<B256, Blob>>>>,
        RawQuery(query): RawQuery,
    ) -> axum::Json<Value> {
        let blobs = blobs.lock().unwrap();
        let data: Vec<String> = query
            .unwrap_or_default()
            .split('&')
            .filter_map(|pair| pair.strip_prefix("versioned_hashes="))
            .filter_map(|hash| hash.parse::<B256>().ok())
            .filter_map(|hash| blobs.get(&hash))
            .map(|blob| hex::encode_prefixed(blob.as_slice()))
            .collect();
        axum::Json(json!({ "data": data }))
    }
    let app = axum::Router::new()
        .route(
            "/eth/v1/beacon/genesis",
            get(|| async {
                axum::Json(json!({ "data": {
                    "genesis_time": "0",
                    "genesis_validators_root": B256::ZERO,
                    "genesis_fork_version": "0x00000000",
                } }))
            }),
        )
        .route(
            "/eth/v1/config/spec",
            get(|| async { axum::Json(json!({ "data": { "SECONDS_PER_SLOT": "1", "SLOTS_PER_EPOCH": "32" } })) }),
        )
        .route("/eth/v1/beacon/blobs/{slot}", get(blobs_handler))
        .with_state(blobs);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(format!("http://{addr}").parse()?)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn sign(key: &PrivateKeySigner, chain_id: u64, nonce: u64, to: Address, value: u64, input: Bytes) -> TxEnvelope {
    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 200_000,
        max_fee_per_gas: 100_000_000_000,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(to),
        value: U256::from(value),
        input,
        ..Default::default()
    };
    let signature = key.sign_transaction_sync(&mut tx).unwrap();
    TxEnvelope::Eip1559(tx.into_signed(signature))
}

/// Sends an L1 transaction and waits for its receipt; returns its block number.
async fn send_l1(l1: &RootProvider, tx: TxEnvelope) -> eyre::Result<u64> {
    let hash = *l1.send_raw_transaction(&tx.encoded_2718()).await?.tx_hash();
    for _ in 0..200 {
        if let Some(receipt) = l1.get_transaction_receipt(hash).await? {
            assert!(receipt.status(), "L1 transaction {hash} reverted");
            return Ok(receipt.block_number.expect("mined"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eyre::bail!("L1 transaction {hash} was not mined")
}

/// Waits until the L2 node's head reaches `number`.
async fn wait_for(l2: &RootProvider, number: u64) -> eyre::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        if l2.get_block_number().await? >= number {
            return Ok(());
        }
        if tokio::time::Instant::now() > deadline {
            eyre::bail!("L2 head {} after two minutes, waiting for {number}", l2.get_block_number().await?);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A manifest of `count` blocks after `parent_timestamp`, anchored to L1
/// block `anchor`, each sending `SENT` to `RECIPIENT`; puts its blob in the
/// beacon stub and returns the blob's versioned hash.
fn manifest(
    key: &PrivateKeySigner,
    first_nonce: u64,
    count: u64,
    parent_timestamp: u64,
    anchor: u64,
    blobs: &Mutex<HashMap<B256, Blob>>,
) -> B256 {
    let start = (now() - 60).max(parent_timestamp + 1);
    let manifest = DerivationSourceManifest {
        blocks: (0..count)
            .map(|i| BlockManifest {
                timestamp: start + i,
                coinbase: COINBASE,
                anchor_block_number: anchor,
                gas_limit: GAS_LIMIT,
                transactions: vec![sign(key, L2, first_nonce + i, RECIPIENT, SENT, Bytes::new())],
            })
            .collect(),
    };
    let sidecar: alloy_consensus::BlobTransactionSidecar =
        SidecarBuilder::<BlobCoder>::from_slice(&manifest.encode_and_compress().unwrap()).build().unwrap();
    assert_eq!(sidecar.blobs.len(), 1);
    let hash = sidecar.versioned_hashes().next().unwrap();
    blobs.lock().unwrap().insert(hash, sidecar.blobs[0]);
    hash
}

#[tokio::test(flavor = "multi_thread")]
async fn driver_derives_proposals_from_l1_in_process() -> eyre::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir()?;
    let key: PrivateKeySigner = KEY.parse()?;

    // L1: the Ethereum dev chain, with the mock Inbox.
    let l1_dir = dir.path().join("l1");
    let l1_chain = config(L1_CHAIN, &l1_dir, "dev")?;
    let l1_store = Arc::new(ChainStore::open(ChainId::evm(L1_CHAIN), l1_dir.join("hot"), l1_dir.join("cold.db"), 8)?);
    let l1_node = megarpc_chain_eth::launch_with_spec(&l1_chain, l1_spec(), l1_store, None).await?;
    let l1_rpc = l1_node.rpc.clone().expect("the Ethereum node serves in-process RPC");
    let l1 = l1_rpc.provider();
    let mut l1_nonce = 0;

    // The beacon API stub.
    let blobs = Arc::new(Mutex::new(HashMap::new()));
    let beacon = beacon(blobs.clone()).await?;

    // L2: the Taiko devnet node, kept by the driver.
    let l2_dir = dir.path().join("l2");
    let l2_chain = config(L2, &l2_dir, "native")?;
    let l2_store = Arc::new(ChainStore::open(ChainId::evm(L2), l2_dir.join("hot"), l2_dir.join("cold.db"), 8)?);
    let started = megarpc_chain_taiko::start(&l2_chain, l2_store.clone(), None).await?;
    let l2 = started.rpc.provider();
    let auth = started.auth.provider();
    driver::spawn(DriverSetup {
        chain_id: L2,
        inbox: INBOX,
        l2: started.rpc.clone(),
        l2_auth: started.auth.clone(),
        l1: L1Source::Node(l1_rpc.clone()),
        beacon,
        blob_server: None,
        preconf: None,
        status: started.launched.status.clone(),
    });

    // Proposal 1: three blocks. A proposal must anchor to an L1 block after
    // its parent's anchor (genesis's is 0) and before the block proposing it.
    send_l1(&l1, sign(&key, L1_CHAIN, l1_nonce, RECIPIENT, 1, Bytes::new())).await?;
    l1_nonce += 1;
    let anchor = l1.get_block_number().await?;
    let blob = manifest(&key, 0, 3, 0, anchor, &blobs);
    let input = Bytes::from(proposeCall { blobHash: blob, basefeeSharingPctg: 75 }.abi_encode());
    let proposed_at = send_l1(&l1, sign(&key, L1_CHAIN, l1_nonce, INBOX, 0, input)).await?;
    l1_nonce += 1;
    wait_for(&l2, 3).await?;

    for number in 1..=3u64 {
        let block = l2.get_block_by_number(BlockNumberOrTag::Number(number)).full().await?.expect("derived");
        assert_eq!(block.header.beneficiary, COINBASE);
        assert_eq!(block.transactions.len(), 2, "block {number}: the anchor and the transfer");
        assert_eq!(&block.header.extra_data[..], &[75, 0, 0, 0, 0, 0, 1], "base fee share and proposal id");
        let origin: Value = l2.raw_request("taiko_l1OriginByID".into(), (U256::from(number),)).await?;
        assert_eq!(origin["l2BlockHash"], json!(block.header.hash), "block {number}'s L1 origin");
        assert_eq!(origin["l1BlockHeight"], json!(U256::from(proposed_at)));
    }
    let last: Option<U256> = auth.raw_request("taikoAuth_lastBlockIDByBatchID".into(), (U256::from(1),)).await?;
    assert_eq!(last, Some(U256::from(3)));
    let head_origin: Value = l2.raw_request("taiko_headL1Origin".into(), ()).await?;
    assert_eq!(head_origin["blockId"], json!(U256::from(3)));

    // L1 finalizes proposal 1; proposal 2 (two blocks) carries that finality.
    let third = l2.get_block_by_number(BlockNumberOrTag::Number(3)).await?.expect("block 3");
    let input = Bytes::from(
        finalizeCall { id: alloy_primitives::aliases::U48::from(1), blockHash: third.header.hash }.abi_encode(),
    );
    send_l1(&l1, sign(&key, L1_CHAIN, l1_nonce, INBOX, 0, input)).await?;
    l1_nonce += 1;
    let anchor = l1.get_block_number().await?;
    let blob = manifest(&key, 3, 2, third.header.timestamp, anchor, &blobs);
    let input = Bytes::from(proposeCall { blobHash: blob, basefeeSharingPctg: 75 }.abi_encode());
    send_l1(&l1, sign(&key, L1_CHAIN, l1_nonce, INBOX, 0, input)).await?;
    wait_for(&l2, 5).await?;

    let fifth = l2.get_block_by_number(BlockNumberOrTag::Number(5)).full().await?.expect("block 5");
    assert_eq!(&fifth.header.extra_data[..], &[75, 0, 0, 0, 0, 0, 2]);
    let last: Option<U256> = auth.raw_request("taikoAuth_lastBlockIDByBatchID".into(), (U256::from(2),)).await?;
    assert_eq!(last, Some(U256::from(5)));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let finalized = l2.get_block_by_number(BlockNumberOrTag::Finalized).await?;
        if finalized.is_some_and(|b| b.header.hash == third.header.hash) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the L1-finalized block 3 never became finalized on L2");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Indexed, with the transfers' balance.
    let launched = started.launched;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while launched.status.indexed() < 5 {
        assert!(tokio::time::Instant::now() < deadline, "indexed {} of 5 blocks", launched.status.indexed());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let balance = launched.backend.native_balance(RECIPIENT, BlockRef::IndexedHead).await?;
    assert_eq!(balance.balance, U256::from(5 * SENT));
    let (hash, _) = l2_store.hot().block_hash(5)?.expect("block 5 indexed");
    assert_eq!(hash, fifth.header.hash);

    launched.shutdown().await;
    l1_node.shutdown().await;
    Ok(())
}

/// A preconfirmed block is imported and indexed at once, and when L1 then
/// proposes a different block at its height, the driver replaces it and the
/// index follows the reorg: the tip is the chain as Taiko's sequencers see
/// it, revised when L1 disagrees.
#[tokio::test(flavor = "multi_thread")]
async fn preconfirmed_blocks_are_indexed_then_reorged_by_l1() -> eyre::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir()?;
    let key: PrivateKeySigner = KEY.parse()?;

    let l1_dir = dir.path().join("l1");
    let l1_chain = config(L1_CHAIN, &l1_dir, "dev")?;
    let l1_store = Arc::new(ChainStore::open(ChainId::evm(L1_CHAIN), l1_dir.join("hot"), l1_dir.join("cold.db"), 8)?);
    let l1_node = megarpc_chain_eth::launch_with_spec(&l1_chain, l1_spec(), l1_store, None).await?;
    let l1_rpc = l1_node.rpc.clone().expect("the Ethereum node serves in-process RPC");
    let l1 = l1_rpc.provider();
    let blobs = Arc::new(Mutex::new(HashMap::new()));
    let beacon = beacon(blobs.clone()).await?;

    let l2_dir = dir.path().join("l2");
    let l2_chain = config(L2, &l2_dir, "native")?;
    let l2_store = Arc::new(ChainStore::open(ChainId::evm(L2), l2_dir.join("hot"), l2_dir.join("cold.db"), 8)?);
    let started = megarpc_chain_taiko::start(&l2_chain, l2_store.clone(), None).await?;
    let l2 = started.rpc.provider();
    let launched = started.launched;

    // The driver with preconfirmation ingress, as the gossip importer runs it.
    let config = DriverConfig::new(
        ClientConfig {
            l1_provider_source: SubscriptionSource::Provider(l1.clone()),
            l2_provider: started.rpc.provider(),
            l2_auth_provider: started.auth.provider(),
            inbox_address: INBOX,
        },
        Duration::from_secs(1),
        beacon,
        None,
        None,
        true,
    )
    .with_beacon_sync_from_peers();
    let mut sync = PreconfIngressSync::start(&config).await.map_err(|e| eyre::eyre!("{e}"))?;
    tokio::time::timeout(Duration::from_secs(60), sync.wait_preconf_ingress_ready())
        .await?
        .map_err(|e| eyre::eyre!("{e}"))?;

    // An L1 block to anchor to.
    send_l1(&l1, sign(&key, L1_CHAIN, 0, RECIPIENT, 1, Bytes::new())).await?;
    let anchor_number = l1.get_block_number().await?;
    let anchor_block = l1.get_block_by_number(BlockNumberOrTag::Number(anchor_number)).await?.expect("anchor");

    // The sequencer's block 1: the anchor, then a transfer to PRECONF_RECIPIENT.
    let genesis = l2.get_block_by_number(BlockNumberOrTag::Number(0)).await?.expect("genesis");
    let base_fee = calculate_next_block_eip4396_base_fee_for_parent(
        0,
        genesis.header.gas_limit,
        genesis.header.gas_used,
        genesis.header.timestamp,
        genesis.header.base_fee_per_gas,
        genesis.header.timestamp,
        min_base_fee_for_chain(L2),
    )
    .expect("genesis base fee");
    let anchor = AnchorTxConstructor::new(l2.clone(), *sync.client().shasta.anchor.address())
        .await
        .map_err(|e| eyre::eyre!("{e}"))?;
    let anchor_tx = anchor
        .assemble_anchor_v4_tx(
            genesis.header.hash,
            AnchorV4Input {
                anchor_block_number: anchor_number,
                anchor_block_hash: anchor_block.header.hash,
                anchor_state_root: anchor_block.header.state_root,
                l2_height: 1,
                base_fee: U256::from(base_fee),
            },
        )
        .await
        .map_err(|e| eyre::eyre!("{e}"))?;
    let transfer = sign(&key, L2, 0, PRECONF_RECIPIENT, SENT, Bytes::new());
    let payload = build_payload_attributes_with_id(
        PayloadAttributesInput {
            beneficiary: COINBASE,
            timestamp: now() - 60,
            mix_hash: calculate_shasta_mix_hash(B256::from(genesis.header.difficulty.to_be_bytes::<32>()), 1),
            gas_limit: GAS_LIMIT + 1_000_000,
            tx_list: Some(encode_transactions(&[anchor_tx, transfer])),
            extra_data: encode_extra_data(75, 1),
            base_fee_per_gas: U256::from(base_fee),
            block_number: 1,
            l1_block_height: None,
            l1_block_hash: None,
            is_forced_inclusion: false,
            signature: [0u8; 65],
            parent_beacon_block_root: None,
            anchor_transaction: None,
        },
        &genesis.header.hash,
    );
    let outcome = sync
        .event_syncer()
        .submit_preconfirmation_payload(PreconfPayload::new(payload, genesis.header.hash))
        .await
        .map_err(|e| eyre::eyre!("{e}"))?;
    let PreconfSubmissionOutcome::Inserted { block_hash: preconfirmed } = outcome else {
        eyre::bail!("preconfirmation not inserted: {outcome:?}");
    };
    assert_eq!(l2.get_block_number().await?, 1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while launched.status.indexed() < 1 {
        assert!(tokio::time::Instant::now() < deadline, "the preconfirmed block was not indexed");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let balance = launched.backend.native_balance(PRECONF_RECIPIENT, BlockRef::IndexedHead).await?;
    assert_eq!(balance.balance, U256::from(SENT), "indexed as soon as it is preconfirmed");
    assert_eq!(l2_store.hot().block_hash(1)?.expect("indexed").0, preconfirmed);

    // L1 proposes a different block 1: the transfer goes to RECIPIENT instead.
    let blob = manifest(&key, 0, 1, genesis.header.timestamp, anchor_number, &blobs);
    let input = Bytes::from(proposeCall { blobHash: blob, basefeeSharingPctg: 75 }.abi_encode());
    send_l1(&l1, sign(&key, L1_CHAIN, 1, INBOX, 0, input)).await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let proposed = loop {
        let block = l2.get_block_by_number(BlockNumberOrTag::Number(1)).await?.expect("block 1");
        if block.header.hash != preconfirmed {
            break block.header.hash;
        }
        assert!(tokio::time::Instant::now() < deadline, "L1's block 1 never replaced the preconfirmed one");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while l2_store.hot().block_hash(1)?.map(|(hash, _)| hash) != Some(proposed) {
        assert!(tokio::time::Instant::now() < deadline, "the index never followed the reorg");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let reverted = launched.backend.native_balance(PRECONF_RECIPIENT, BlockRef::IndexedHead).await?;
    assert_eq!(reverted.balance, U256::ZERO, "the preconfirmed transfer is reverted");
    let credited = launched.backend.native_balance(RECIPIENT, BlockRef::IndexedHead).await?;
    assert_eq!(credited.balance, U256::from(SENT), "the proposed transfer is indexed");
    let origin: Value = l2.raw_request("taiko_l1OriginByID".into(), (U256::from(1),)).await?;
    assert_eq!(origin["l2BlockHash"], json!(proposed));

    sync.handle_mut().abort();
    launched.shutdown().await;
    l1_node.shutdown().await;
    Ok(())
}
