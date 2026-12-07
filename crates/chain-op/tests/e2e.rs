//! End to end: an op-reth node with megarpc's indexer installed, on a test chain with every OP
//! fork to Lagoon active from genesis, the `L1Block` predeploy (Jovian's, as the Jovian upgrade
//! deploys it) and an L1 info deposit opening every block, as derivation opens them:
//!
//! - a transaction pays its priority fee to the sequencer fee vault (the coinbase) and its base
//!   fee to the base fee vault; nothing is burned;
//! - it pays an L1 data fee to the L1 fee vault and an operator fee to the operator fee vault,
//!   from the L1 info the block's deposit set;
//! - a deposit buys no gas and mints its `mint` to its sender.
//!
//! Every block must reconcile: the transfers, the fees and the mints explain every balance change.

use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::{Header, Sealed};
use alloy_eips::Encodable2718;
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B64, B256, Bytes, TxKind, U256, address, keccak256};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_signer_local::PrivateKeySigner;
use kona_protocol::L1BlockInfoJovian;
use megarpc_api::{ChainData, ChainEntry, QueryService};
use megarpc_chain_op::OpFamily;
use megarpc_index::PipelineConfig;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, ChainBackend, ChainId};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit, encode_jovian_extra_data};
use op_alloy_rpc_types_engine::OpPayloadAttributes;
use op_revm::constants::{BASE_FEE_RECIPIENT, L1_BLOCK_CONTRACT, L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT};
use reth_chainspec::{BaseFeeParams, EthChainSpec};
use reth_db::mdbx::DatabaseArguments;
use reth_db::{DatabaseEnv, init_db};
use reth_e2e_test_utils::node::NodeTestContext;
use reth_e2e_test_utils::transaction::TransactionTestContext;
use reth_e2e_test_utils::wallet::Wallet;
use reth_node_builder::components::NodeComponentsBuilder;
use reth_node_builder::{Node, NodeAdapter, NodeBuilder, NodeHandle, RethFullAdapter};
use reth_node_core::args::{DatadirArgs, RpcServerArgs};
use reth_node_core::node_config::NodeConfig;
use reth_optimism_chainspec::{OpChainSpec, OpChainSpecBuilder};
use reth_optimism_node::{OpNode, args::RollupArgs};
use reth_optimism_payload_builder::OpPayloadAttrs;
use reth_primitives_traits::SealedHeader;
use reth_provider::{AccountReader, HeaderProvider, StateProviderFactory};
use reth_rpc_eth_api::helpers::EthTransactions;
use reth_tasks::{RayonConfig, Runtime, RuntimeBuilder, RuntimeConfig, TokioConfig};

/// The sequencer fee vault: OP blocks' coinbase.
const SEQUENCER_FEE_VAULT: Address = address!("0x4200000000000000000000000000000000000011");
const DEPOSITOR: Address = address!("0xDeaDDEaDDeAdDeAdDEAdDEaddeAddEAdDEAd0001");
const GWEI: u64 = 1_000_000_000;
const ETH: u128 = 1_000_000_000_000_000_000;
/// The L1 info every block's deposit sets: mainnet-like fee scalars, and an operator fee.
const L1_BASE_FEE: u64 = 20 * GWEI;
const BLOB_BASE_FEE: u128 = 3 * GWEI as u128;
const BASE_FEE_SCALAR: u32 = 1368;
const BLOB_BASE_FEE_SCALAR: u32 = 810_949;
const OPERATOR_FEE_SCALAR: u32 = 7;
const OPERATOR_FEE_CONSTANT: u64 = 5_000;

/// The `L1Block` predeploy's code: the Jovian upgrade's deployment, without its constructor (which
/// only returns the code).
fn l1_block_code() -> Bytes {
    let creation = kona_hardforks::Jovian::l1_block_deployment_bytecode();
    // PUSH2 <length> DUP1 PUSH2 <offset> PUSH1 0 CODECOPY PUSH1 0 RETURN INVALID
    assert_eq!((creation[18], creation[22], creation[31]), (0x61, 0x61, 0xfe), "the constructor's shape");
    let length = u16::from_be_bytes([creation[19], creation[20]]) as usize;
    let offset = u16::from_be_bytes([creation[23], creation[24]]) as usize;
    creation.slice(offset..offset + length)
}

fn spec() -> Arc<OpChainSpec> {
    let mut genesis: Genesis =
        serde_json::from_str(include_str!("../../../vendor/optimism/op-reth/crates/node/tests/assets/genesis.json"))
            .unwrap();
    // Jovian's base fee rules apply from the first block.
    genesis.extra_data = encode_jovian_extra_data(B64::ZERO, BaseFeeParams::optimism(), 0).unwrap();
    genesis.base_fee_per_gas = Some(GWEI.into());
    genesis.alloc.insert(L1_BLOCK_CONTRACT, GenesisAccount::default().with_code(Some(l1_block_code())));
    Arc::new(OpChainSpecBuilder::optimism_sepolia().genesis(genesis).lagoon_activated().build())
}

/// The block's L1 info deposit, as derivation makes it (Jovian's format).
fn l1_info_deposit(number: u64, timestamp: u64) -> Bytes {
    let info = L1BlockInfoJovian::new(
        number,
        timestamp,
        L1_BASE_FEE,
        keccak256(number.to_be_bytes()),
        0,
        address!("0xba7c4e5000000000000000000000000000000000"),
        BLOB_BASE_FEE,
        BLOB_BASE_FEE_SCALAR,
        BASE_FEE_SCALAR,
        OPERATOR_FEE_SCALAR,
        OPERATOR_FEE_CONSTANT,
        L1BlockInfoJovian::DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
    );
    deposit(TxDeposit {
        source_hash: keccak256([b"l1 info".as_slice(), &timestamp.to_be_bytes()].concat()),
        from: DEPOSITOR,
        to: TxKind::Call(L1_BLOCK_CONTRACT),
        mint: U256::ZERO,
        value: U256::ZERO,
        gas_limit: 1_000_000,
        is_system_transaction: false,
        input: info.encode_calldata(),
    })
}

fn deposit(tx: TxDeposit) -> Bytes {
    OpTxEnvelope::Deposit(Sealed::new(tx)).encoded_2718().into()
}

/// The payload attributes of the block at `timestamp`: its L1 info deposit, then `deposits`.
fn attributes(timestamp: u64, deposits: &[Bytes]) -> OpPayloadAttrs {
    let mut transactions = vec![l1_info_deposit(timestamp, timestamp)];
    transactions.extend(deposits.iter().cloned());
    OpPayloadAttrs(OpPayloadAttributes {
        payload_attributes: alloy_rpc_types_engine::PayloadAttributes {
            timestamp,
            prev_randao: B256::ZERO,
            suggested_fee_recipient: SEQUENCER_FEE_VAULT,
            withdrawals: Some(vec![]),
            parent_beacon_block_root: Some(B256::ZERO),
            slot_number: None,
            target_gas_limit: None,
        },
        transactions: Some(transactions),
        no_tx_pool: None,
        gas_limit: Some(30_000_000),
        eip_1559_params: Some(B64::ZERO),
        min_base_fee: Some(0),
    })
}

type Db = Arc<DatabaseEnv>;
type Types = RethFullAdapter<Db, OpNode>;
type Components = <<OpNode as Node<Types>>::ComponentsBuilder as NodeComponentsBuilder<Types>>::Components;
type TestNode = NodeTestContext<NodeAdapter<Types, Components>, <OpNode as Node<Types>>::AddOns>;

struct Account {
    signer: PrivateKeySigner,
    nonce: u64,
}

impl Account {
    fn new(chain: ChainId, index: u32) -> Self {
        let wallet = Wallet::new(index as usize + 1).with_chain_id(chain.eip155().expect("an EVM chain"));
        Self { signer: wallet.wallet_gen().remove(index as usize), nonce: 0 }
    }

    fn address(&self) -> Address {
        self.signer.address()
    }

    async fn send(&mut self, h: &Harness, to: Address, value: u128, input: impl Into<Bytes>) -> B256 {
        let req = TransactionRequest {
            from: Some(self.address()),
            to: Some(TxKind::Call(to)),
            value: Some(U256::from(value)),
            input: TransactionInput::new(input.into()),
            nonce: Some(self.nonce),
            chain_id: h.chain.eip155(),
            gas: Some(100_000),
            max_fee_per_gas: Some(20 * GWEI as u128),
            max_priority_fee_per_gas: Some(GWEI as u128),
            ..Default::default()
        };
        self.nonce += 1;
        let raw = TransactionTestContext::sign_tx_bytes(self.signer.clone(), req).await;
        h.node.rpc.inject_tx(raw).await.expect("pool accepts transaction")
    }
}

struct Harness {
    chain: ChainId,
    node: TestNode,
    runtime: Runtime,
    status: Arc<ChainStatus>,
    store: Arc<ChainStore>,
    svc: QueryService,
    /// The deposits the next block carries after its L1 info deposit.
    deposits: Arc<std::sync::Mutex<Vec<Bytes>>>,
}

/// A chain that starts from a state, as OP Mainnet starts from Bedrock's: the dump of it, and the
/// header it is the state of.
struct StateStart {
    dump: std::path::PathBuf,
    transition: SealedHeader,
}

async fn start(spec: &Arc<OpChainSpec>, dir: &std::path::Path) -> eyre::Result<Harness> {
    start_from(spec, dir, None).await
}

async fn start_from(
    spec: &Arc<OpChainSpec>,
    dir: &std::path::Path,
    state: Option<StateStart>,
) -> eyre::Result<Harness> {
    let chain = ChainId::evm(spec.chain().id());
    let store = Arc::new(ChainStore::open(chain, dir.join("hot"), dir.join("cold.db"), 8)?);
    let threads = Some(2);
    let runtime = RuntimeBuilder::new(
        RuntimeConfig::default().with_tokio(TokioConfig::with_worker_threads(2)).with_rayon(RayonConfig {
            cpu_threads: threads,
            rpc_threads: threads,
            storage_threads: threads,
            proof_storage_worker_threads: threads,
            proof_account_worker_threads: threads,
            prewarming_threads: threads,
            bal_streaming_threads: threads,
            state_trie_overlay_worker_threads: threads,
            ..Default::default()
        }),
    )
    .build()?;
    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family: Arc::new(OpFamily::new(spec.clone())),
        store: store.clone(),
        pipeline: PipelineConfig {
            start_block: state.as_ref().map_or(0, |s| s.transition.number),
            ..PipelineConfig::new(chain)
        },
        status: status.clone(),
        trace: true,
        reports: None,
    };
    let mut config = NodeConfig::new(spec.clone())
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_datadir_args(DatadirArgs { datadir: dir.join("node").into(), ..Default::default() });
    config.debug.startup_sync_state_idle = true;
    let db = init_db(config.datadir().db(), DatabaseArguments::test())?;
    if let Some(StateStart { dump, transition }) = state {
        megarpc_chain_op::bedrock::import(&config, &db, &runtime, Some(&dump), transition)?;
    }

    let NodeHandle { node, node_exit_future: _ } = NodeBuilder::new(config)
        .with_database(Arc::new(db))
        .with_launch_context(runtime.clone())
        .node(OpNode::new(RollupArgs::default()))
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    let backend: Arc<dyn ChainBackend> =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let svc = QueryService::new(
        vec![ChainEntry {
            chain_id: chain,
            name: "test".into(),
            family: "op-stack".into(),
            data: ChainData::Evm(store.clone()),
            backend,
            node_rpc: None,
        }],
        None,
    );
    let deposits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let next = deposits.clone();
    let node = NodeTestContext::new(node, move |timestamp| {
        let deposits = std::mem::take(&mut *next.lock().unwrap());
        attributes(timestamp, &deposits)
    })
    .await?;
    Ok(Harness { chain, node, runtime, status, store, svc, deposits })
}

impl Harness {
    fn head(&self) -> (u64, B256) {
        let state = self.store.hot().sync_state().unwrap().unwrap_or_default();
        (state.last_block, state.last_hash)
    }

    /// Shuts the node down, so no thread of it outlives the test (and the process's teardown of
    /// its databases).
    async fn stop(self) -> eyre::Result<()> {
        if let Some(done) = self.node.inner.add_ons_handle.engine_shutdown.shutdown() {
            tokio::time::timeout(Duration::from_secs(10), done).await??;
        }
        let runtime = self.runtime.clone();
        drop(self);
        tokio::task::spawn_blocking(move || {
            runtime.graceful_shutdown_with_timeout(Duration::from_secs(10));
            runtime.shutdown_timeout(Duration::from_secs(10));
        })
        .await?;
        Ok(())
    }

    /// Mines a block with the pool's transactions and `deposits` after its L1 info deposit.
    async fn mine(&mut self, deposits: Vec<Bytes>) -> eyre::Result<u64> {
        *self.deposits.lock().unwrap() = deposits;
        let payload = self.node.advance_block().await?;
        let hash = payload.block().hash();
        let failed = || self.status.error().map(|e| panic!("indexer stopped: {e}"));
        wait("indexed head", || failed().is_none() && self.head().1 == hash).await?;
        let number = self.head().0;
        wait("trace worker", || failed().is_none() && self.store.trace_cursor().unwrap() >= number).await?;
        Ok(number)
    }

    async fn native(&self, owner: Address, at: u64) -> U256 {
        self.svc.native_balance(self.chain, owner, BlockRef::Number(at)).await.unwrap().balance
    }

    /// The L1 data fee and operator fee the node's RPC reports for a transaction.
    async fn receipt_fees(&self, hash: B256) -> (U256, U256) {
        let receipt: serde_json::Value = self
            .node
            .rpc
            .inner
            .eth_api()
            .transaction_receipt(hash)
            .await
            .ok()
            .flatten()
            .map(|r| serde_json::to_value(r).unwrap())
            .expect("a receipt");
        let field = |name: &str| {
            receipt[name]
                .as_str()
                .map_or(U256::ZERO, |hex| U256::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap())
        };
        let operator_fee = U256::from(receipt_gas(&receipt)) * field("operatorFeeScalar") * U256::from(100)
            + field("operatorFeeConstant");
        (field("l1Fee"), operator_fee)
    }
}

fn receipt_gas(receipt: &serde_json::Value) -> u64 {
    u64::from_str_radix(receipt["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

async fn wait(what: &str, mut done: impl FnMut() -> bool) -> eyre::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !done() {
        if tokio::time::Instant::now() > deadline {
            eyre::bail!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn op_fees_and_deposits_reconcile() -> eyre::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir()?;
    let spec = spec();
    let mut h = start(&spec, dir.path()).await?;
    let mut alice = Account::new(h.chain, 0);
    let bob = Account::new(h.chain, 1).address();
    let carol = address!("0xca401000000000000000000000000000000000c1");

    // Block 1: two payments, one with calldata that doesn't compress (a larger L1 data fee than
    // Fjord's minimum, which the plain payment pays).
    let pay = alice.send(&h, bob, ETH, Bytes::new()).await;
    let data: Vec<u8> = (0u64..20).flat_map(|i| keccak256(i.to_be_bytes()).0).collect();
    let pay_with_data = alice.send(&h, bob, ETH, data).await;
    let b1 = h.mine(Vec::new()).await?;

    // The vaults hold exactly the fees the node's receipts report.
    let (l1_a, op_a) = h.receipt_fees(pay).await;
    let (l1_b, op_b) = h.receipt_fees(pay_with_data).await;
    assert!(l1_b > l1_a && l1_a > U256::ZERO, "L1 data fees {l1_a} and {l1_b}");
    assert_eq!(h.native(L1_FEE_RECIPIENT, b1).await, l1_a + l1_b);
    assert!(op_a > U256::ZERO);
    assert_eq!(h.native(OPERATOR_FEE_RECIPIENT, b1).await, op_a + op_b);
    assert!(h.native(BASE_FEE_RECIPIENT, b1).await > U256::ZERO, "the base fee is paid to its vault");
    assert!(h.native(SEQUENCER_FEE_VAULT, b1).await > U256::ZERO, "the priority fee is paid to the coinbase");

    // Block 2: a user deposit from an account with no balance: it mints 5 ETH to Carol, who sends
    // 1 ETH of it to Bob, paying no gas.
    let user_deposit = deposit(TxDeposit {
        source_hash: keccak256(b"user deposit"),
        from: carol,
        to: TxKind::Call(bob),
        mint: U256::from(5 * ETH),
        value: U256::from(ETH),
        gas_limit: 100_000,
        is_system_transaction: false,
        input: Bytes::new(),
    });
    let b2 = h.mine(vec![user_deposit]).await?;
    assert_eq!(h.native(carol, b2).await, U256::from(4 * ETH));

    // Block 3: only the L1 info deposit.
    let _b3 = h.mine(Vec::new()).await?;

    // Every block reconciled: transfers, the gas, L1 and operator fees, and the mint explain every
    // balance change.
    assert_eq!(h.store.cold().mismatch_count()?, 0);
    h.stop().await
}

/// A chain started from a state dump, as OP Mainnet starts from Bedrock: the test chain's genesis
/// state moved into a dump, imported at block 3 (blocks 1 and 2 placeholders), and the node
/// builds and indexes the blocks after it on that state.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_started_from_a_state_dump_runs_and_reconciles() -> eyre::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir()?;
    let full = spec();
    let genesis = full.genesis_header().clone();
    let transition = SealedHeader::seal_slow(Header { number: 3, ..genesis });

    let dump = dir.path().join("state.jsonl");
    let mut lines = vec![serde_json::json!({ "root": transition.state_root }).to_string()];
    for (address, account) in &full.genesis().alloc {
        let mut line = serde_json::to_value(account)?;
        line["address"] = serde_json::to_value(address)?;
        lines.push(line.to_string());
    }
    std::fs::write(&dump, lines.join("\n") + "\n")?;
    // The same chain with no genesis state: its state is the dump's.
    let mut stateless = (*full).clone();
    stateless.inner.genesis.alloc.clear();
    let spec = Arc::new(stateless);

    let mut h = start_from(&spec, dir.path(), Some(StateStart { dump, transition: transition.clone() })).await?;
    // The transition block is safe and final, as the consensus client says once it starts.
    let updated = h
        .node
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(alloy_rpc_types_engine::ForkchoiceState::same_hash(transition.hash()), None)
        .await?;
    assert!(updated.is_valid(), "{updated:?}");
    let mut alice = Account::new(h.chain, 0);
    let bob = Account::new(h.chain, 1).address();
    let before = h.node.inner.provider.latest()?.basic_account(&bob)?.expect("bob is in the dump").balance;

    alice.send(&h, bob, ETH, Bytes::new()).await;
    let b4 = h.mine(Vec::new()).await?;
    assert_eq!(b4, 4, "the first block after the imported state");
    let parent = h.node.inner.provider.sealed_header(3)?.expect("the transition header");
    assert_eq!(parent.hash(), transition.hash());
    assert_eq!(h.native(bob, b4).await, before + U256::from(ETH));
    assert!(h.native(L1_FEE_RECIPIENT, b4).await > U256::ZERO, "the dump's L1Block predeploy charges L1 fees");
    let _b5 = h.mine(Vec::new()).await?;
    assert_eq!(h.store.cold().mismatch_count()?, 0);
    h.stop().await
}
