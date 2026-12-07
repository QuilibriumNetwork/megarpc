//! End to end: a Gnosis node with megarpc's indexer installed, on a test
//! chain that runs Gnosis's rules over an Osaka (and an Amsterdam) genesis with mock system
//! contracts (`contracts/GnosisMocks.sol`):
//!
//! - base and blob fees go to the fee collector, not burned;
//! - the block reward contract mints xDAI to the author and to receivers
//!   queued by its `bridge` (as bridged DAI);
//! - withdrawals credit no xDAI; the deposit contract accrues GNO, paid
//!   (with a Transfer event) when claimed in a transaction.
//!
//! Every block must reconcile, including the reward contract's mints.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, hex};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, sol};
use megarpc_api::{ChainData, ChainEntry, QueryService};
use megarpc_chain_gnosis::chainspec::GnosisParams;
use megarpc_chain_gnosis::{GnosisChainSpec, GnosisFamily, GnosisNode};
use megarpc_index::PipelineConfig;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, CallOutcome, ChainBackend, ChainId};
use reth_e2e_test_utils::node::NodeTestContext;
use reth_e2e_test_utils::transaction::TransactionTestContext;
use reth_e2e_test_utils::wallet::Wallet;
use reth_e2e_test_utils::{eth_payload_attributes, test_chain_spec};
use reth_ethereum::chainspec::EthereumHardfork;
use reth_ethereum::node::builder::components::NodeComponentsBuilder;
use reth_ethereum::node::builder::{Node, NodeAdapter, NodeBuilder, NodeHandle, RethFullAdapter};
use reth_ethereum::node::core::args::{DatadirArgs, RpcServerArgs};
use reth_ethereum::node::core::node_config::NodeConfig;
use reth_ethereum::provider::db::mdbx::DatabaseArguments;
use reth_ethereum::provider::db::{DatabaseEnv, init_db};
use reth_ethereum::provider::{AccountReader, StateProviderFactory};
use reth_ethereum::tasks::{RayonConfig, Runtime, RuntimeBuilder, RuntimeConfig, TokioConfig};

/// The test chain spec uses mainnet's chain ID.
const CHAIN: ChainId = ChainId::evm(1);
const AUTHOR: Address = address!("0xfee0000000000000000000000000000000000001");
const VALIDATOR: Address = address!("0xd00d000000000000000000000000000000000001");
const COLLECTOR: Address = address!("0x1559000000000000000000000000000000000000");
const REWARD: Address = address!("0x2000000000000000000000000000000000000001");
const DEPOSIT: Address = address!("0xb97036A26259B7147018913bD58a774cf91acf25");
const SYSTEM: Address = address!("0xfffffffffffffffffffffffffffffffffffffffe");
const GWEI: u64 = 1_000_000_000;
const ETH: u128 = 1_000_000_000_000_000_000;
/// Gwei withdrawn to `VALIDATOR` in every block.
const WITHDRAWN_GWEI: u64 = 32_000;

sol! {
    interface IReward {
        function bridge(address receiver, uint256 amount);
    }
    interface IDeposit {
        function claimWithdrawal(address owner);
        function withdrawableAmount(address owner) returns (uint256);
        function withdrawalCalls() returns (uint256);
        function balanceOf(address owner) returns (uint256);
    }
}

fn runtime_code(name: &str) -> Bytes {
    let path = format!("{}/tests/contracts/build/{name}.bin-runtime", env!("CARGO_MANIFEST_DIR"));
    hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap().into()
}

/// `fork` from genesis, with Gnosis's rules and the mock system contracts.
fn spec(fork: EthereumHardfork) -> Arc<GnosisChainSpec> {
    let mut eth = (*test_chain_spec(fork)).clone();
    for (address, name) in [(REWARD, "MockBlockReward"), (DEPOSIT, "MockDeposit")] {
        eth.genesis.alloc.insert(address, GenesisAccount::default().with_code(Some(runtime_code(name))));
    }
    // The genesis header commits to the alloc.
    let header = reth_ethereum::chainspec::make_genesis_header(&eth.genesis, &eth.hardforks);
    eth.genesis_header = reth_ethereum::primitives::SealedHeader::seal_slow(header);
    let gnosis = GnosisParams {
        fee_collector: Some((0, COLLECTOR)),
        blob_fees_collected_from: Some(0),
        block_reward_contracts: vec![(1, REWARD)],
        withdrawal_contract: Some(DEPOSIT),
        ..Default::default()
    };
    Arc::new(GnosisChainSpec::from_ethereum(&eth, gnosis))
}

type Db = Arc<DatabaseEnv>;
type Types = RethFullAdapter<Db, GnosisNode>;
type Components = <<GnosisNode as Node<Types>>::ComponentsBuilder as NodeComponentsBuilder<Types>>::Components;
type TestNode = NodeTestContext<NodeAdapter<Types, Components>, <GnosisNode as Node<Types>>::AddOns>;

struct Account {
    signer: PrivateKeySigner,
    nonce: u64,
}

impl Account {
    fn new(index: u32) -> Self {
        Self { signer: Wallet::new(index as usize + 1).wallet_gen().remove(index as usize), nonce: 0 }
    }

    fn address(&self) -> Address {
        self.signer.address()
    }

    async fn send(&mut self, node: &TestNode, to: Address, value: u128, input: impl Into<Bytes>) -> B256 {
        let req = TransactionRequest {
            from: Some(self.address()),
            to: Some(TxKind::Call(to)),
            value: Some(U256::from(value)),
            input: TransactionInput::new(input.into()),
            nonce: Some(self.nonce),
            chain_id: CHAIN.eip155(),
            // Enough for new storage under Amsterdam's state gas (EIP-8037).
            gas: Some(2_000_000),
            max_fee_per_gas: Some(20 * GWEI as u128),
            max_priority_fee_per_gas: Some(GWEI as u128),
            ..Default::default()
        };
        self.nonce += 1;
        let raw = TransactionTestContext::sign_tx_bytes(self.signer.clone(), req).await;
        node.rpc.inject_tx(raw).await.expect("pool accepts transaction")
    }
}

struct Harness {
    node: TestNode,
    runtime: Runtime,
    status: Arc<ChainStatus>,
    store: Arc<ChainStore>,
    svc: QueryService,
}

async fn start(spec: &Arc<GnosisChainSpec>, datadir: &Path, stores: &Path) -> eyre::Result<Harness> {
    let store = Arc::new(ChainStore::open(CHAIN, stores.join("hot"), stores.join("cold.db"), 8)?);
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
        family: Arc::new(GnosisFamily::new(spec.clone())),
        store: store.clone(),
        pipeline: PipelineConfig::new(CHAIN),
        status: status.clone(),
        trace: true,
        reports: None,
    };
    let mut config = NodeConfig::new(spec.clone())
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_datadir_args(DatadirArgs { datadir: datadir.to_path_buf().into(), ..Default::default() });
    config.debug.startup_sync_state_idle = true;
    let db = init_db(config.datadir().db(), DatabaseArguments::test())?;

    let NodeHandle { node, node_exit_future: _ } = NodeBuilder::new(config)
        .with_database(Arc::new(db))
        .with_launch_context(runtime.clone())
        .node(GnosisNode::default())
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    let backend: Arc<dyn ChainBackend> =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let svc = QueryService::new(
        vec![ChainEntry {
            chain_id: CHAIN,
            name: "test".into(),
            family: "gnosis".into(),
            data: ChainData::Evm(store.clone()),
            backend,
            node_rpc: None,
        }],
        None,
    );
    let attributes_spec = spec.clone();
    let node = NodeTestContext::new(node, move |timestamp| {
        let mut attributes = eth_payload_attributes(&*attributes_spec, timestamp);
        attributes.suggested_fee_recipient = AUTHOR;
        attributes.withdrawals = Some(vec![alloy_eips::eip4895::Withdrawal {
            index: timestamp,
            validator_index: 7,
            address: VALIDATOR,
            amount: WITHDRAWN_GWEI,
        }]);
        attributes
    })
    .await?;
    Ok(Harness { node, runtime, status, store, svc })
}

impl Harness {
    fn head(&self) -> (u64, B256) {
        let state = self.store.hot().sync_state().unwrap().unwrap_or_default();
        (state.last_block, state.last_hash)
    }

    /// Shuts the node down, so no thread of it outlives the test (and the
    /// process's teardown of its databases).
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

    async fn mine(&mut self) -> eyre::Result<u64> {
        let payload = self.node.advance_block().await?;
        let hash = payload.0.block().hash();
        let failed = || self.status.error().map(|e| panic!("indexer stopped: {e}"));
        wait("indexed head", || failed().is_none() && self.head().1 == hash).await?;
        let number = self.head().0;
        wait("trace worker", || failed().is_none() && self.store.trace_cursor().unwrap() >= number).await?;
        Ok(number)
    }

    async fn native(&self, owner: Address, at: u64) -> U256 {
        self.svc.native_balance(CHAIN, owner, BlockRef::Number(at)).await.unwrap().balance
    }

    async fn call(&self, to: Address, data: Vec<u8>) -> U256 {
        let CallOutcome::Success(out) = self.svc.call(CHAIN, to, data.into(), BlockRef::IndexedHead).await.unwrap()
        else {
            panic!("call reverted")
        };
        U256::from_be_slice(&out)
    }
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
async fn gnosis_rules_execute_and_reconcile() -> eyre::Result<()> {
    gnosis_rules_execute_and_reconcile_under(EthereumHardfork::Osaka).await
}

/// The same with Glamsterdam's rules under Gnosis's: block access lists
/// must cover the fee collector's credits, the reward mints and the
/// deposit contract's withdrawal calls.
#[tokio::test(flavor = "multi_thread")]
async fn gnosis_rules_execute_and_reconcile_under_amsterdam() -> eyre::Result<()> {
    gnosis_rules_execute_and_reconcile_under(EthereumHardfork::Amsterdam).await
}

async fn gnosis_rules_execute_and_reconcile_under(fork: EthereumHardfork) -> eyre::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir()?;
    let spec = spec(fork);
    let mut h = start(&spec, &dir.path().join("node"), &dir.path().join("stores")).await?;
    let mut alice = Account::new(0);
    let bob = Account::new(1).address();
    let carol = address!("0xca401000000000000000000000000000000000c1");

    // Block 1: a payment, and DAI bridged to Carol.
    alice.send(&h.node, bob, ETH, Bytes::new()).await;
    alice
        .send(&h.node, REWARD, 0, IReward::bridgeCall { receiver: carol, amount: U256::from(5 * ETH) }.abi_encode())
        .await;
    let b1 = h.mine().await?;

    // The author's reward and the bridged xDAI were minted after the
    // block's transactions.
    assert_eq!(h.native(carol, b1).await, U256::from(5 * ETH));
    let author = h.native(AUTHOR, b1).await;
    assert!(author >= U256::from(ETH), "author got the block reward: {author}");
    // The base fees went to the collector rather than being burned.
    assert!(h.native(COLLECTOR, b1).await > U256::ZERO);
    // The withdrawal credited no xDAI; the deposit contract owes GNO.
    assert_eq!(h.native(VALIDATOR, b1).await, U256::ZERO);
    let owed = h.call(DEPOSIT, IDeposit::withdrawableAmountCall { owner: VALIDATOR }.abi_encode()).await;
    assert_eq!(owed, U256::from(WITHDRAWN_GWEI) * U256::from(GWEI) / U256::from(32));
    // AuRa's system calls left the system account in the state.
    let provider = h.node.inner.provider.latest()?;
    assert!(provider.basic_account(&SYSTEM)?.is_some(), "the system account exists");

    // Block 2: no transactions; the withdrawal call still runs (and every
    // block mints the author's reward).
    let b2 = h.mine().await?;
    let calls = h.call(DEPOSIT, IDeposit::withdrawalCallsCall {}.abi_encode()).await;
    assert_eq!(calls, U256::from(b2), "one withdrawal call per block");

    // Block 3: the validator's GNO is claimed in a transaction, which the
    // token index sees. The claim runs before block 3's own withdrawal, so
    // it pays out blocks 1 and 2.
    alice.send(&h.node, DEPOSIT, 0, IDeposit::claimWithdrawalCall { owner: VALIDATOR }.abi_encode()).await;
    let _b3 = h.mine().await?;
    let gno = h.store.hot().erc20_balance(VALIDATOR, DEPOSIT)?;
    assert_eq!(gno, U256::from(2 * WITHDRAWN_GWEI) * U256::from(GWEI) / U256::from(32));
    assert_eq!(gno, h.call(DEPOSIT, IDeposit::balanceOfCall { owner: VALIDATOR }.abi_encode()).await);

    // Every block reconciled: transfers, fees to author and collector, and
    // the reward contract's mints explain every balance change.
    assert_eq!(h.store.cold().mismatch_count()?, 0);
    h.stop().await
}
