//! End to end: a reth Ethereum node with megarpc's indexer installed,
//! driven block by block through the engine API on an Osaka test chain.
//!
//! The fixtures in `contracts/` cover ERC-20, ERC-721 and ERC-1155 tokens,
//! a token that changes balances without events, and a contract that moves
//! ETH from inside calls (including a reverted call, a CREATE with value
//! and self-destructs). Every block must reconcile: each account's native
//! balance change equals what its transfers, fees, tips and withdrawals
//! explain.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, hex};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, sol};
use megarpc_api::{ChainData, ChainEntry, QueryService};
use megarpc_chain_eth::EthFamily;
use megarpc_index::PipelineConfig;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::{BalanceSource, ChainStore};
use megarpc_types::{BlockRef, CallOutcome, ChainBackend, ChainId, TokenType, Transfer, TransferKind, TransferQuery};
use reth_e2e_test_utils::node::NodeTestContext;
use reth_e2e_test_utils::transaction::TransactionTestContext;
use reth_e2e_test_utils::wallet::Wallet;
use reth_e2e_test_utils::{eth_payload_attributes, test_chain_spec};
use reth_ethereum::chainspec::{ChainSpec, EthereumHardfork};
use reth_ethereum::node::EthereumNode;
use reth_ethereum::node::api::PayloadTypes;
use reth_ethereum::node::builder::components::NodeComponentsBuilder;
use reth_ethereum::node::builder::{Node, NodeAdapter, NodeBuilder, NodeHandle, RethFullAdapter};
use reth_ethereum::node::core::args::{DatadirArgs, RpcServerArgs};
use reth_ethereum::node::core::node_config::NodeConfig;
use reth_ethereum::provider::db::mdbx::DatabaseArguments;
use reth_ethereum::provider::db::{DatabaseEnv, init_db};
use reth_ethereum::rpc::types::engine::ForkchoiceState;
use reth_ethereum::tasks::{RayonConfig, Runtime, RuntimeBuilder, RuntimeConfig, TokioConfig};

/// The test chain spec uses mainnet's chain ID.
const CHAIN: ChainId = ChainId::evm(1);
const FEE_RECIPIENT: Address = address!("0xfee0000000000000000000000000000000000001");
const VALIDATOR: Address = address!("0xd00d000000000000000000000000000000000001");
const GWEI: u64 = 1_000_000_000;
const ETH: u128 = 1_000_000_000_000_000_000;

sol! {
    interface IToken {
        function mint(address to, uint256 amount);
        function transfer(address to, uint256 amount) returns (bool);
        function balanceOf(address owner) returns (uint256);
    }
    interface ISilent {
        function airdrop(address to, uint256 amount);
    }
    interface INft {
        function mint(address to, uint256 id);
        function transferFrom(address from, address to, uint256 id);
    }
    interface IMulti {
        function mint(address to, uint256 id, uint256 value);
        function safeTransferFrom(address from, address to, uint256 id, uint256 value, bytes data);
    }
    interface ISplitter {
        function split(address a, address b);
        function failedForward(address to);
        function spawn() returns (address);
        function spawnAndBurn();
        function destroy(address to);
    }
}

fn code(hex_text: &str) -> Bytes {
    hex::decode(hex_text.trim()).expect("fixture bytecode is hex").into()
}

type Db = Arc<DatabaseEnv>;
type Types = RethFullAdapter<Db, EthereumNode>;
type Components = <<EthereumNode as Node<Types>>::ComponentsBuilder as NodeComponentsBuilder<Types>>::Components;
type TestNode = NodeTestContext<NodeAdapter<Types, Components>, <EthereumNode as Node<Types>>::AddOns>;
type Payload = <<EthereumNode as reth_ethereum::node::api::NodeTypes>::Payload as PayloadTypes>::BuiltPayload;

/// A funded test account that tracks its nonce.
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

    /// Signs a transaction with a 1 gwei tip, and gas enough for a
    /// deployment under Amsterdam's state gas (EIP-8037).
    async fn tx(&mut self, to: Option<Address>, value: u128, input: impl Into<Bytes>) -> Bytes {
        let req = TransactionRequest {
            from: Some(self.address()),
            to: Some(to.map_or(TxKind::Create, TxKind::Call)),
            value: Some(U256::from(value)),
            input: TransactionInput::new(input.into()),
            nonce: Some(self.nonce),
            chain_id: CHAIN.eip155(),
            gas: Some(8_000_000),
            max_fee_per_gas: Some(20 * GWEI as u128),
            max_priority_fee_per_gas: Some(GWEI as u128),
            ..Default::default()
        };
        self.nonce += 1;
        TransactionTestContext::sign_tx_bytes(self.signer.clone(), req).await
    }

    /// Deploys a contract, returning its address.
    async fn deploy(&mut self, node: &TestNode, bytecode: &str) -> Address {
        let address = self.address().create(self.nonce);
        let raw = self.tx(None, 0, code(bytecode)).await;
        node.rpc.inject_tx(raw).await.expect("pool accepts deployment");
        address
    }

    async fn send(&mut self, node: &TestNode, to: Address, value: u128, input: impl Into<Bytes>) -> B256 {
        let raw = self.tx(Some(to), value, input).await;
        node.rpc.inject_tx(raw).await.expect("pool accepts transaction")
    }
}

/// A running node with its indexer, stores and API service.
struct Harness {
    node: TestNode,
    runtime: Runtime,
    status: Arc<ChainStatus>,
    store: Arc<ChainStore>,
    svc: QueryService,
    backend: Arc<dyn ChainBackend>,
}

fn spec() -> Arc<ChainSpec> {
    test_chain_spec(EthereumHardfork::Osaka)
}

async fn start(spec: &Arc<ChainSpec>, datadir: &Path, stores: &Path) -> eyre::Result<Harness> {
    let store = Arc::new(ChainStore::open(CHAIN, stores.join("hot"), stores.join("cold.db"), 8)?);
    // The node gets its own tokio runtime, so stopping it drops every task
    // and with them every handle on its databases and our stores.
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
        family: Arc::new(EthFamily::new(spec.clone())),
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
        .node(EthereumNode::default())
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    let backend: Arc<dyn ChainBackend> =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let svc = QueryService::new(
        vec![ChainEntry {
            chain_id: CHAIN,
            name: "test".into(),
            family: "ethereum".into(),
            data: ChainData::Evm(store.clone()),
            backend: backend.clone(),
            node_rpc: None,
        }],
        None,
    );
    let attributes_spec = spec.clone();
    let node = NodeTestContext::new(node, move |timestamp| {
        let mut attributes = eth_payload_attributes(&*attributes_spec, timestamp);
        attributes.suggested_fee_recipient = FEE_RECIPIENT;
        // A consensus-layer withdrawal in every block.
        attributes.withdrawals = Some(vec![alloy_eips::eip4895::Withdrawal {
            index: timestamp,
            validator_index: 7,
            address: VALIDATOR,
            amount: 1_000,
        }]);
        attributes
    })
    .await?;
    Ok(Harness { node, runtime, status, store, svc, backend })
}

impl Harness {
    fn head(&self) -> (u64, B256) {
        let state = self.store.hot().sync_state().unwrap().unwrap_or_default();
        (state.last_block, state.last_hash)
    }

    /// Builds a block from the pool and makes it the head.
    async fn mine(&mut self) -> eyre::Result<Payload> {
        let payload = self.node.advance_block().await?;
        self.wait_indexed(payload.block().hash()).await?;
        Ok(payload)
    }

    /// Waits until the indexer has applied the block `hash` as its head and
    /// the trace worker has caught up with it.
    async fn wait_indexed(&self, hash: B256) -> eyre::Result<()> {
        let failed = || self.status.error().map(|e| panic!("indexer stopped: {e}"));
        wait("indexed head", || failed().is_none() && self.head().1 == hash).await?;
        let number = self.head().0;
        wait("trace worker", || failed().is_none() && self.store.trace_cursor().unwrap() >= number).await
    }

    fn erc20(&self, owner: Address, token: Address) -> U256 {
        self.store.hot().erc20_balance(owner, token).unwrap()
    }

    async fn native(&self, owner: Address) -> U256 {
        self.svc.native_balance(CHAIN, owner, BlockRef::IndexedHead).await.unwrap().balance
    }

    async fn history(&self, owner: Address, token_type: TokenType) -> Vec<Transfer> {
        let q = TransferQuery { token_type: Some(token_type), ..Default::default() };
        self.svc.transfers(CHAIN, owner, q).await.unwrap().transfers
    }

    fn mismatches(&self) -> u64 {
        self.store.cold().mismatch_count().unwrap()
    }

    /// Stops the node without flushing the blocks it holds in memory, as a
    /// crash would.
    async fn crash(self) -> eyre::Result<()> {
        let runtime = self.runtime.clone();
        drop(self);
        tokio::task::spawn_blocking(move || runtime.shutdown_timeout(Duration::from_secs(10))).await?;
        Ok(())
    }

    /// The node's canonical head.
    fn node_head(&self) -> (u64, B256) {
        use reth_ethereum::provider::BlockNumReader;
        let number = self.node.inner.provider.best_block_number().unwrap();
        (number, self.node.block_hash(number))
    }

    /// Our ERC-20 balance agrees with the token contract's `balanceOf` at
    /// the indexed head.
    async fn assert_erc20_matches_state(&self, owner: Address, token: Address) {
        let data = IToken::balanceOfCall { owner }.abi_encode().into();
        let CallOutcome::Success(out) = self.svc.call(CHAIN, token, data, BlockRef::IndexedHead).await.unwrap() else {
            panic!("balanceOf reverted")
        };
        assert_eq!(self.erc20(owner, token), U256::from_be_slice(&out), "index and state disagree");
    }

    /// Flushes the node to disk and stops it, releasing its databases.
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
}

/// Copies a stopped node's datadir (or stores) for the next launch. reth's
/// engine and persistence threads are OS threads that can outlive the
/// node's runtime for a while, holding its databases open; a copy is what
/// a restarted process would find on disk, crash or not.
///
/// Those threads may still be writing (a RocksDB flush or compaction adds
/// files and rewrites its manifest), and a copy taken file by file across
/// such a write isn't any state the disk was ever in. So the copy waits for
/// the directory to stop changing, and is retaken if it changed meanwhile.
fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    for _ in 0..50 {
        let before = settled(from)?;
        if to.exists() {
            std::fs::remove_dir_all(to)?;
        }
        copy_tree(from, to)?;
        if snapshot(from)? == before {
            return Ok(());
        }
    }
    Err(std::io::Error::other(format!("{} kept changing", from.display())))
}

/// Every file under `dir` with its size and modification time.
fn snapshot(dir: &Path) -> std::io::Result<Vec<(std::path::PathBuf, u64, std::time::SystemTime)>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            files.extend(snapshot(&entry.path())?);
        } else {
            let meta = entry.metadata()?;
            files.push((entry.path(), meta.len(), meta.modified()?));
        }
    }
    files.sort();
    Ok(files)
}

/// `dir`'s snapshot once two taken 200 ms apart agree (or after 30 s).
fn settled(dir: &Path) -> std::io::Result<Vec<(std::path::PathBuf, u64, std::time::SystemTime)>> {
    let mut last = snapshot(dir)?;
    for _ in 0..150 {
        std::thread::sleep(Duration::from_millis(200));
        let now = snapshot(dir)?;
        if now == last {
            break;
        }
        last = now;
    }
    Ok(last)
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if entry.file_name() != "LOCK" && entry.file_name() != "lock" {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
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

/// Builds a block on `parent` from whatever is in the pool, without making
/// it canonical.
async fn build_on(h: &mut Harness, parent: B256) -> eyre::Result<Payload> {
    let payload = h.node.build_payload_on(parent).await?;
    h.node.submit_payload(payload.clone()).await?;
    Ok(payload)
}

async fn make_head(h: &Harness, hash: B256) -> eyre::Result<()> {
    let state =
        ForkchoiceState { head_block_hash: hash, safe_block_hash: B256::ZERO, finalized_block_hash: B256::ZERO };
    let status = h.node.inner.add_ons_handle.beacon_engine_handle.fork_choice_updated(state, None).await?;
    eyre::ensure!(status.is_valid(), "forkchoice to {hash} not valid: {status:?}");
    Ok(())
}

/// Re-traces block 2: its balance changes are the node's, and they only add
/// up with the internal transfers the trace found.
async fn reconciliation_is_not_vacuous(h: &Harness, spec: &Arc<ChainSpec>) -> eyre::Result<()> {
    use megarpc_index::{parse, reconcile};
    use megarpc_node_core::{Family, trace_block};
    use reth_ethereum::provider::{BlockReader, TransactionVariant};

    let provider = &h.node.inner.provider;
    let block = provider.recovered_block(2.into(), TransactionVariant::WithHash)?.expect("block 2");
    let family = EthFamily::new(spec.clone());
    let traced = trace_block(&family, provider, &h.node.inner.evm_config, &block)?;
    assert_eq!(traced.internal.len(), 2, "the split's two sends: {:?}", traced.internal);

    for diff in &traced.block.account_diffs {
        let before = h.svc.native_balance(CHAIN, diff.address, BlockRef::Number(1)).await?.balance;
        let after = h.svc.native_balance(CHAIN, diff.address, BlockRef::Number(2)).await?.balance;
        assert_eq!((diff.before, diff.after), (before, after), "{}", diff.address);
    }
    assert!(traced.block.account_diffs.iter().any(|d| d.address == FEE_RECIPIENT));
    assert!(traced.block.account_diffs.iter().any(|d| d.address == VALIDATOR));

    let attribution = family.attribution().expect("Ethereum attributes its system changes");
    let mismatches = |internal: &[megarpc_types::InternalTransfer]| {
        let transfers = parse::transfers(&traced.block, &Default::default(), internal);
        let explained = reconcile::explained_changes(&traced.block, &transfers, attribution.as_ref());
        reconcile::reconcile(&traced.block, &explained)
    };
    assert!(mismatches(&traced.internal).is_empty());
    assert_eq!(mismatches(&[]).len(), 3, "the splitter, Bob and Carol don't add up without the trace");
    Ok(())
}

struct Contracts {
    token: Address,
    silent: Address,
    nft: Address,
    multi: Address,
    splitter: Address,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indexes_executes_traces_and_reorgs() -> eyre::Result<()> {
    indexes_executes_traces_and_reorgs_under(EthereumHardfork::Osaka).await
}

/// The same under Glamsterdam's rules, where value transfers also log a
/// `Transfer` (EIP-7708), a self-destruct keeps its balance (EIP-8246), and
/// new storage costs state gas (EIP-8037).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indexes_executes_traces_and_reorgs_under_amsterdam() -> eyre::Result<()> {
    indexes_executes_traces_and_reorgs_under(EthereumHardfork::Amsterdam).await
}

async fn indexes_executes_traces_and_reorgs_under(fork: EthereumHardfork) -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    let spec = test_chain_spec(fork);
    let mut h = start(&spec, &dir.path().join("node"), &dir.path().join("stores")).await?;
    let genesis = h.node.block_hash(0);
    h.node.update_forkchoice(genesis, genesis).await?;

    let (mut alice, mut bob, carol) = (Account::new(0), Account::new(1), Account::new(2));

    // Block 1: deploy the fixtures.
    let c = Contracts {
        token: alice.deploy(&h.node, include_str!("contracts/build/TestToken.bin")).await,
        silent: alice.deploy(&h.node, include_str!("contracts/build/SilentMintToken.bin")).await,
        nft: alice.deploy(&h.node, include_str!("contracts/build/TestNFT.bin")).await,
        multi: alice.deploy(&h.node, include_str!("contracts/build/TestMulti.bin")).await,
        splitter: alice.deploy(&h.node, include_str!("contracts/build/Splitter.bin")).await,
    };
    let b1 = h.mine().await?;
    assert_eq!(b1.block().body().transactions.len(), 5);

    // Block 2: token activity and native transfers, direct and internal.
    alice
        .send(&h.node, c.token, 0, IToken::mintCall { to: alice.address(), amount: U256::from(1_000) }.abi_encode())
        .await;
    alice
        .send(&h.node, c.token, 0, IToken::transferCall { to: bob.address(), amount: U256::from(300) }.abi_encode())
        .await;
    alice.send(&h.node, c.nft, 0, INft::mintCall { to: alice.address(), id: U256::from(7) }.abi_encode()).await;
    alice
        .send(
            &h.node,
            c.nft,
            0,
            INft::transferFromCall { from: alice.address(), to: bob.address(), id: U256::from(7) }.abi_encode(),
        )
        .await;
    alice
        .send(
            &h.node,
            c.multi,
            0,
            IMulti::mintCall { to: alice.address(), id: U256::from(1), value: U256::from(50) }.abi_encode(),
        )
        .await;
    alice
        .send(
            &h.node,
            c.multi,
            0,
            IMulti::safeTransferFromCall {
                from: alice.address(),
                to: carol.address(),
                id: U256::from(1),
                value: U256::from(20),
                data: Bytes::new(),
            }
            .abi_encode(),
        )
        .await;
    alice.send(&h.node, carol.address(), ETH, Bytes::new()).await;
    alice
        .send(&h.node, c.splitter, 1_000, ISplitter::splitCall { a: bob.address(), b: carol.address() }.abi_encode())
        .await;
    alice.send(&h.node, c.splitter, 5, ISplitter::failedForwardCall { to: bob.address() }.abi_encode()).await;
    alice
        .send(&h.node, c.silent, 0, ISilent::airdropCall { to: alice.address(), amount: U256::from(100) }.abi_encode())
        .await;
    alice
        .send(&h.node, c.silent, 0, IToken::transferCall { to: bob.address(), amount: U256::from(40) }.abi_encode())
        .await;
    let b2 = h.mine().await?;
    assert_eq!(b2.block().body().transactions.len(), 11);

    // Block 3: value into a new contract, a burn, and a self-destruct that
    // (from Cancun) only sends the balance on.
    alice.send(&h.node, c.splitter, 3, ISplitter::spawnCall {}.abi_encode()).await;
    alice.send(&h.node, c.splitter, 2, ISplitter::spawnAndBurnCall {}.abi_encode()).await;
    bob.send(&h.node, c.splitter, 0, ISplitter::destroyCall { to: carol.address() }.abi_encode()).await;
    let b3 = h.mine().await?;
    assert_eq!(b3.block().body().transactions.len(), 3);

    // Token balances from logs.
    assert_eq!(h.erc20(alice.address(), c.token), U256::from(700));
    assert_eq!(h.erc20(bob.address(), c.token), U256::from(300));
    assert_eq!(h.store.hot().erc721_owner(c.nft, U256::from(7))?, Some(bob.address()));
    assert_eq!(h.store.hot().erc1155_balance(alice.address(), c.multi, U256::from(1))?, U256::from(30));
    assert_eq!(h.store.hot().erc1155_balance(carol.address(), c.multi, U256::from(1))?, U256::from(20));

    // The silent token's logs say Alice sent 40 she never received, so its
    // balances come from state.
    assert_eq!(h.store.hot().balance_source(c.silent)?, BalanceSource::StateQuery);
    assert_eq!(h.svc.erc20_balance(CHAIN, alice.address(), c.silent).await?, U256::from(60));
    assert_eq!(h.svc.erc20_balance(CHAIN, bob.address(), c.silent).await?, U256::from(40));

    // Contract calls run against the node's state at the indexed head.
    let call = h
        .svc
        .call(CHAIN, c.token, IToken::balanceOfCall { owner: bob.address() }.abi_encode().into(), BlockRef::IndexedHead)
        .await?;
    assert_eq!(call, CallOutcome::Success(U256::from(300).to_be_bytes::<32>().to_vec().into()));
    let before = h
        .svc
        .call(CHAIN, c.token, IToken::balanceOfCall { owner: bob.address() }.abi_encode().into(), BlockRef::Number(1))
        .await?;
    assert_eq!(before, CallOutcome::Success(U256::ZERO.to_be_bytes::<32>().to_vec().into()));

    // Native balances are the node's.
    let at = h.svc.native_balance(CHAIN, VALIDATOR, BlockRef::IndexedHead).await?;
    assert_eq!((at.balance, at.block_number), (U256::from(3 * 1_000 * GWEI), 3));

    // Native history: the direct send, the split's two internal transfers,
    // nothing from the reverted forward, the CREATE's value, the burn.
    let carol_native = h.history(carol.address(), TokenType::Native).await;
    let kinds: Vec<_> = carol_native.iter().map(|t| (t.kind, t.value)).collect();
    assert!(kinds.contains(&(TransferKind::TxValue, U256::from(ETH))));
    assert!(kinds.contains(&(TransferKind::Internal, U256::from(500))), "{kinds:?}");
    assert!(kinds.contains(&(TransferKind::Internal, U256::from(5))), "destroy sent the forward's 5 wei on: {kinds:?}");
    let bob_internal: Vec<_> = h
        .history(bob.address(), TokenType::Native)
        .await
        .into_iter()
        .filter(|t| t.kind == TransferKind::Internal)
        .collect();
    assert_eq!(bob_internal.len(), 1, "the reverted forward moved nothing: {bob_internal:?}");
    let splitter_native = h.history(c.splitter, TokenType::Native).await;
    assert!(splitter_native.iter().any(|t| t.kind == TransferKind::Internal && t.value == U256::from(3)));
    let funded: Vec<_> = splitter_native
        .iter()
        .filter(|t| t.kind == TransferKind::Internal && t.from == c.splitter && t.value == U256::from(2))
        .collect();
    assert_eq!(funded.len(), 1, "the burned child received 2 wei: {splitter_native:?}");
    let child = funded[0].to;
    let child_native = h.history(child, TokenType::Native).await;
    let burned = child_native.iter().any(|t| t.kind == TransferKind::Burn && t.value == U256::from(2));
    // From Amsterdam (EIP-8246) the destroyed child keeps its balance.
    assert_eq!(burned, fork != EthereumHardfork::Amsterdam, "{child_native:?}");

    // Every account in every block reconciles: transfers, fees, the fee
    // recipient's tips and the withdrawals explain every balance change.
    assert_eq!(h.mismatches(), 0);
    reconciliation_is_not_vacuous(&h, &spec).await?;

    // A sibling of block 4 replaces it.
    let head = b3.block().hash();
    let sibling = build_on(&mut h, head).await?;
    bob.send(&h.node, c.token, 0, IToken::transferCall { to: carol.address(), amount: U256::from(100) }.abi_encode())
        .await;
    let original = build_on(&mut h, head).await?;
    assert_eq!((original.block().number, sibling.block().number), (4, 4));
    assert_ne!(original.block().hash(), sibling.block().hash());

    make_head(&h, original.block().hash()).await?;
    h.wait_indexed(original.block().hash()).await?;
    assert_eq!(h.erc20(carol.address(), c.token), U256::from(100));

    make_head(&h, sibling.block().hash()).await?;
    h.wait_indexed(sibling.block().hash()).await?;
    assert_eq!(h.erc20(carol.address(), c.token), U256::ZERO, "the reorg undid the transfer");
    assert_eq!(h.erc20(bob.address(), c.token), U256::from(300));
    assert!(h.history(carol.address(), TokenType::Erc20).await.is_empty());
    assert_eq!(h.mismatches(), 0);

    // The transfer is back in the pool and lands in block 5.
    let b5 = h.mine().await?;
    assert_eq!((b5.block().number, b5.block().body().transactions.len()), (5, 1));
    assert_eq!(h.erc20(carol.address(), c.token), U256::from(100));
    assert_eq!(h.native(VALIDATOR).await, U256::from(5 * 1_000 * GWEI));
    assert_eq!(h.mismatches(), 0);

    h.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resumes_backfills_and_repairs_after_restarts() -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    let spec = spec();
    let life = |n: u32| (dir.path().join(format!("node-{n}")), dir.path().join(format!("stores-{n}")));
    let (datadir, stores) = life(1);
    let mut h = start(&spec, &datadir, &stores).await?;
    let genesis = h.node.block_hash(0);
    h.node.update_forkchoice(genesis, genesis).await?;
    let mut alice = Account::new(0);
    let carol = Account::new(2);
    let token = alice.deploy(&h.node, include_str!("contracts/build/TestToken.bin")).await;
    h.mine().await?;
    for i in 0..3u64 {
        alice
            .send(&h.node, token, 0, IToken::mintCall { to: carol.address(), amount: U256::from(i + 1) }.abi_encode())
            .await;
        h.mine().await?;
    }
    assert_eq!(h.head().0, 4);
    h.stop().await?;

    // The same stores resume where they left off: nothing is replayed.
    let (next_datadir, next_stores) = life(2);
    copy_dir(&datadir, &next_datadir)?;
    copy_dir(&stores, &next_stores)?;
    let (datadir, stores) = (next_datadir, next_stores);
    let mut h = start(&spec, &datadir, &stores).await?;
    let head = h.node.block_hash(4);
    make_head(&h, head).await?;
    alice.send(&h.node, token, 0, IToken::mintCall { to: carol.address(), amount: U256::from(10) }.abi_encode()).await;
    h.mine().await?;
    assert_eq!(h.head().0, 5);
    assert_eq!(h.erc20(carol.address(), token), U256::from(16));
    assert_eq!(h.history(carol.address(), TokenType::Erc20).await.len(), 4);
    h.assert_erc20_matches_state(carol.address(), token).await;

    // The node crashes holding blocks we already indexed. On restart it
    // reports them reverted (from its extension WAL) before going on.
    alice.send(&h.node, token, 0, IToken::mintCall { to: carol.address(), amount: U256::from(100) }.abi_encode()).await;
    h.mine().await?;
    alice
        .send(&h.node, token, 0, IToken::mintCall { to: carol.address(), amount: U256::from(1_000) }.abi_encode())
        .await;
    h.mine().await?;
    assert_eq!((h.head().0, h.erc20(carol.address(), token)), (7, U256::from(1_116)));
    h.crash().await?;

    let (next_datadir, next_stores) = life(3);
    copy_dir(&datadir, &next_datadir)?;
    copy_dir(&stores, &next_stores)?;
    let (datadir, stores) = (next_datadir, next_stores);
    let mut h = start(&spec, &datadir, &stores).await?;
    let node_head = h.node_head();
    assert!(node_head.0 < 7, "the crash lost unpersisted blocks (node head {node_head:?})");
    make_head(&h, node_head.1).await?;
    wait("revert to the node's head", || {
        assert!(h.status.error().is_none(), "indexer stopped: {:?}", h.status.error());
        h.head() == node_head
    })
    .await
    .map_err(|e| eyre::eyre!("{e}: indexed {:?}, node {node_head:?}", h.head()))?;
    h.assert_erc20_matches_state(carol.address(), token).await;
    // The lost mints went back to the pool when the node lost them... or
    // not at all; either way new blocks index on top of the node's head.
    alice.nonce = {
        use reth_ethereum::provider::{AccountReader, StateProviderFactory};
        h.node.inner.provider.latest()?.basic_account(&alice.address())?.map_or(0, |a| a.nonce)
    };
    alice.send(&h.node, token, 0, IToken::mintCall { to: carol.address(), amount: U256::from(5) }.abi_encode()).await;
    h.mine().await?;
    assert_eq!(h.head().0, node_head.0 + 1);
    h.assert_erc20_matches_state(carol.address(), token).await;
    let indexed = h.head();
    let transfers = h.history(carol.address(), TokenType::Erc20).await;
    assert!(transfers.iter().all(|t| t.block_number <= indexed.0), "no history from lost blocks");
    assert_eq!(h.mismatches(), 0);
    h.stop().await?;

    // Fresh stores on the same node: the node backfills every block.
    let (next_datadir, fresh) = life(4);
    copy_dir(&datadir, &next_datadir)?;
    let h = start(&spec, &next_datadir, &fresh).await?;
    h.wait_indexed(indexed.1).await?;
    h.assert_erc20_matches_state(carol.address(), token).await;
    assert_eq!(h.history(carol.address(), TokenType::Erc20).await.len(), transfers.len());
    assert_eq!(h.mismatches(), 0);
    h.stop().await?;

    // A crash after the hot store committed the last two blocks but before
    // the cold store did: the history repairs itself when the stores reopen.
    let base = indexed.0 - 2;
    let (_, crashed) = life(5);
    copy_dir(&stores, &crashed)?;
    let stores = crashed;
    {
        let store = ChainStore::open(CHAIN, stores.join("hot"), stores.join("cold.db"), 8)?;
        let hash = store.hot().block_hash(base)?.expect("block indexed").0;
        store.cold().delete_above(base, (base, hash))?;
    }
    let store = ChainStore::open(CHAIN, stores.join("hot"), stores.join("cold.db"), 8)?;
    assert_eq!(store.cold().cursor()?, Some(indexed));
    let q = TransferQuery { token_type: Some(TokenType::Erc20), ..Default::default() };
    assert_eq!(store.cold().transfers(carol.address(), &q)?.total, transfers.len() as u64);
    Ok(())
}

/// A free TCP/UDP port for a node's p2p listener.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_following_another_over_rpc_indexes_the_same_chain() -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    let spec = spec();
    let mut leader = start(&spec, &dir.path().join("leader"), &dir.path().join("leader-stores")).await?;
    let genesis = leader.node.block_hash(0);
    leader.node.update_forkchoice(genesis, genesis).await?;
    let mut alice = Account::new(0);
    let carol = Account::new(2);
    let token = alice.deploy(&leader.node, include_str!("contracts/build/TestToken.bin")).await;
    leader.mine().await?;
    for i in 1..=5u64 {
        alice
            .send(&leader.node, token, 0, IToken::mintCall { to: carol.address(), amount: U256::from(i) }.abi_encode())
            .await;
        alice.send(&leader.node, carol.address(), 1_000, Bytes::new()).await;
        leader.mine().await?;
    }
    let leader_head = leader.head();
    assert_eq!(leader_head.0, 6);

    // The follower starts from genesis, takes the leader's heads from its
    // RPC, and fetches the blocks it's missing from the same RPC.
    let follower_dir = dir.path().join("follower");
    let yaml = format!(
        r#"
chains:
  - chain_id: 1
    enabled: true
    poll_interval: 200ms
    trace_native: true
    execution:
      datadir: {datadir}
      p2p_port: {port}
      discovery: false
      head:
        source: rpc_follow
        rpcs: ["{rpc}"]
"#,
        datadir = follower_dir.join("reth").display(),
        port = free_port(),
        rpc = leader.node.rpc_url(),
    );
    let config = megarpc_config::Config::parse(&yaml)?;
    let chain = config.chains.into_iter().next().expect("one chain");
    let store = Arc::new(ChainStore::open(CHAIN, follower_dir.join("hot"), follower_dir.join("cold.db"), 8)?);
    let follower = megarpc_chain_eth::launch_with_spec(&chain, spec.clone(), store.clone(), None).await?;

    wait("follower indexes the leader's head", || {
        assert!(follower.status.error().is_none(), "follower stopped: {:?}", follower.status.error());
        store.hot().sync_state().unwrap().is_some_and(|s| (s.last_block, s.last_hash) == leader_head)
    })
    .await?;
    wait("follower traces the leader's head", || store.trace_cursor().unwrap() >= leader_head.0).await?;

    assert_eq!(store.hot().erc20_balance(carol.address(), token)?, leader.erc20(carol.address(), token));
    assert_eq!(store.hot().erc20_balance(carol.address(), token)?, U256::from(15));
    let q = TransferQuery::default();
    let ours = store.cold().transfers(carol.address(), &q)?;
    let theirs = leader.store.cold().transfers(carol.address(), &q)?;
    assert_eq!(ours.total, 10);
    assert_eq!(ours, theirs, "both nodes index the same history");
    assert_eq!(store.cold().mismatch_count()?, 0);
    assert!(follower.backend.health().healthy, "{:?}", follower.backend.health());
    let balance = follower.backend.native_balance(carol.address(), BlockRef::IndexedHead).await?;
    assert_eq!(balance.balance, leader.native(carol.address()).await);

    follower.shutdown().await;
    leader.stop().await
}

/// A lite node from a snapshot: a chain with token activity is indexed as an archive node, its
/// stopped datadir packaged as a reth snapshot by reth's own tool, and a fresh megarpc node in
/// minimal mode started from that snapshot. Its state root is recomputed and checked, every
/// receipt checked against its block and replayed into balances, and once the node's chain passes
/// the snapshot's block, indexing resumes. Every holding equals the archive index's, and history
/// starts after the snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lite_node_from_a_snapshot_has_the_archive_indexs_balances() -> eyre::Result<()> {
    use alloy_provider::Provider;
    use clap::Parser;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(std::env::var("LITE_LOG").unwrap_or_else(|_| "warn".into()))
        .with_test_writer()
        .try_init();

    let dir = tempfile::tempdir()?;
    let spec = spec();
    let mut h = start(&spec, &dir.path().join("node"), &dir.path().join("stores")).await?;
    let genesis = h.node.block_hash(0);
    h.node.update_forkchoice(genesis, genesis).await?;
    let (mut alice, mut bob, carol) = (Account::new(0), Account::new(1), Account::new(2));

    let token = alice.deploy(&h.node, include_str!("contracts/build/TestToken.bin")).await;
    let nft = alice.deploy(&h.node, include_str!("contracts/build/TestNFT.bin")).await;
    let multi = alice.deploy(&h.node, include_str!("contracts/build/TestMulti.bin")).await;
    h.mine().await?;
    alice
        .send(&h.node, token, 0, IToken::mintCall { to: alice.address(), amount: U256::from(1_000) }.abi_encode())
        .await;
    alice
        .send(&h.node, token, 0, IToken::transferCall { to: bob.address(), amount: U256::from(300) }.abi_encode())
        .await;
    alice.send(&h.node, nft, 0, INft::mintCall { to: alice.address(), id: U256::from(7) }.abi_encode()).await;
    alice.send(&h.node, nft, 0, INft::mintCall { to: alice.address(), id: U256::from(9) }.abi_encode()).await;
    alice
        .send(
            &h.node,
            multi,
            0,
            IMulti::mintCall { to: alice.address(), id: U256::from(1), value: U256::from(50) }.abi_encode(),
        )
        .await;
    h.mine().await?;
    // the same NFT changes hands twice in the next block, and twice more across blocks
    let to_bob = INft::transferFromCall { from: alice.address(), to: bob.address(), id: U256::from(7) }.abi_encode();
    alice.send(&h.node, nft, 0, to_bob).await;
    bob.send(&h.node, token, 0, IToken::transferCall { to: carol.address(), amount: U256::from(100) }.abi_encode())
        .await;
    let multi_to_carol = IMulti::safeTransferFromCall {
        from: alice.address(),
        to: carol.address(),
        id: U256::from(1),
        value: U256::from(20),
        data: Bytes::new(),
    };
    alice.send(&h.node, multi, 0, multi_to_carol.abi_encode()).await;
    h.mine().await?;
    bob.send(
        &h.node,
        nft,
        0,
        INft::transferFromCall { from: bob.address(), to: carol.address(), id: U256::from(7) }.abi_encode(),
    )
    .await;
    h.mine().await?;
    let (snapshot_block, _) = h.head();

    // what the archive index holds
    let people = [alice.address(), bob.address(), carol.address()];
    let erc20: Vec<U256> = people.iter().map(|p| h.erc20(*p, token)).collect();
    let owners: Vec<Option<Address>> =
        [7u64, 9].iter().map(|id| h.store.hot().erc721_owner(nft, U256::from(*id)).unwrap()).collect();
    let multis: Vec<U256> =
        people.iter().map(|p| h.store.hot().erc1155_balance(*p, multi, U256::from(1)).unwrap()).collect();
    assert_eq!(erc20, vec![U256::from(700), U256::from(200), U256::from(100)]);
    assert_eq!(owners, vec![Some(carol.address()), Some(alice.address())]);
    assert_eq!(multis, vec![U256::from(30), U256::ZERO, U256::from(20)]);
    h.stop().await?;

    // the stopped node's datadir as a reth snapshot
    let source = dir.path().join("source");
    copy_dir(&dir.path().join("node"), &source)?;
    let out = dir.path().join("snapshot");
    reth_cli_commands::download::manifest_cmd::SnapshotManifestCommand::try_parse_from([
        "snapshot-manifest",
        "--source-datadir",
        &source.to_string_lossy(),
        "--output-dir",
        &out.to_string_lossy(),
        "--chain-id",
        "1",
        "--block",
        &snapshot_block.to_string(),
    ])?
    .execute()?;

    // a lite node from it
    let lite = dir.path().join("lite");
    let config = format!(
        "chains:\n  - chain_id: 1\n    enabled: true\n    execution:\n      datadir: \"{}\"\n      mode: minimal\n      p2p_port: 31411\n      head: {{ source: dev }}\n      snapshot: {{ manifest: \"{}\" }}\n",
        lite.display(),
        out.join("manifest.json").display()
    );
    let config = megarpc_config::Config::parse(&config)?;
    let stores = dir.path().join("lite-stores");
    let store = Arc::new(ChainStore::open(CHAIN, stores.join("hot"), stores.join("cold.db"), 8)?);
    store.set_history_window(config.chains[0].history_window());
    let launched = megarpc_chain_eth::launch_with_spec(&config.chains[0], spec.clone(), store.clone(), None).await?;
    assert!(lite.join(megarpc_chain_eth::snapshot::MARKER).exists(), "the snapshot's state was checked and installed");

    // the seed waits for the node's chain to pass the snapshot: a transaction makes the dev miner
    // build a block
    let rpc = launched.rpc.clone().expect("the node's RPC").provider();
    // the install has the node rebuild a stage (transaction lookup) first, and the dev miner only
    // builds once the node isn't syncing
    for _ in 0..600 {
        if matches!(rpc.syncing().await?, alloy_rpc_types_eth::SyncStatus::None) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let raw =
        alice.tx(Some(token), 0, IToken::transferCall { to: bob.address(), amount: U256::from(1) }.abi_encode()).await;
    let _pending = rpc.send_raw_transaction(&raw).await?;
    let passed = wait("the lite index past the snapshot", || {
        if let Some(e) = launched.status.error() {
            panic!("indexer stopped: {e}");
        }
        store.hot().sync_state().unwrap().is_some_and(|s| s.last_block > snapshot_block)
    })
    .await;
    if let Err(e) = passed {
        let best = rpc.get_block_number().await;
        panic!(
            "{e}: head problem {:?}, seed cursor {:?}, sync state {:?}, node block {best:?}, snapshot block {snapshot_block}",
            launched.status.head_problem(),
            store.seed_cursor(),
            store.hot().sync_state(),
        );
    }

    let state = store.hot().sync_state()?.unwrap();
    assert_eq!(state.start_block, snapshot_block, "indexing starts at the snapshot");
    let lite_erc20: Vec<U256> = people.iter().map(|p| store.hot().erc20_balance(*p, token).unwrap()).collect();
    assert_eq!(lite_erc20, vec![erc20[0] - U256::from(1), erc20[1] + U256::from(1), erc20[2]]);
    let lite_owners: Vec<Option<Address>> =
        [7u64, 9].iter().map(|id| store.hot().erc721_owner(nft, U256::from(*id)).unwrap()).collect();
    assert_eq!(lite_owners, owners);
    let lite_multis: Vec<U256> =
        people.iter().map(|p| store.hot().erc1155_balance(*p, multi, U256::from(1)).unwrap()).collect();
    assert_eq!(lite_multis, multis);
    // history starts after the snapshot: bob's only transfer is the new block's
    let bob_history = store.cold().transfers(bob.address(), &TransferQuery::default())?;
    assert!(bob_history.transfers.iter().all(|t| t.block_number > snapshot_block), "{:?}", bob_history.transfers);
    assert!(!bob_history.transfers.is_empty());
    launched.shutdown().await;
    Ok(())
}

/// The private tables on a real node and index: every account the node holds is in the accounts
/// table as the node has it, PIR lookups over HTTP return the node's balances and nonces and the
/// index's holdings (the same as `megarpc_getHoldings`, a token whose balances come from state
/// included), and the tables follow new blocks and a reorg.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_tables_match_the_node_and_the_index() -> eyre::Result<()> {
    use megarpc_private::{ChainTables, PrivateService, ServerKeys, TableSettings, chain::account_value};
    use megarpc_private_client::proto::tables::{TableKind, account_key};
    use megarpc_private_client::{Client, ClientConfig, DirectHttp, NativePlatform};
    use megarpc_types::AssetId;

    let dir = tempfile::tempdir()?;
    let spec = spec();
    let mut h = start(&spec, &dir.path().join("node"), &dir.path().join("stores")).await?;
    let genesis = h.node.block_hash(0);
    h.node.update_forkchoice(genesis, genesis).await?;
    let (mut alice, mut bob, carol) = (Account::new(0), Account::new(1), Account::new(2));
    let c = Contracts {
        token: alice.deploy(&h.node, include_str!("contracts/build/TestToken.bin")).await,
        silent: alice.deploy(&h.node, include_str!("contracts/build/SilentMintToken.bin")).await,
        nft: alice.deploy(&h.node, include_str!("contracts/build/TestNFT.bin")).await,
        multi: alice.deploy(&h.node, include_str!("contracts/build/TestMulti.bin")).await,
        splitter: alice.deploy(&h.node, include_str!("contracts/build/Splitter.bin")).await,
    };
    h.mine().await?;
    let mint = |to: Address, amount: u64| IToken::mintCall { to, amount: U256::from(amount) }.abi_encode();
    alice.send(&h.node, c.token, 0, mint(alice.address(), 1_000)).await;
    alice
        .send(&h.node, c.token, 0, IToken::transferCall { to: bob.address(), amount: U256::from(300) }.abi_encode())
        .await;
    alice.send(&h.node, c.nft, 0, INft::mintCall { to: bob.address(), id: U256::from(7) }.abi_encode()).await;
    alice
        .send(
            &h.node,
            c.multi,
            0,
            IMulti::mintCall { to: carol.address(), id: U256::from(1), value: U256::from(50) }.abi_encode(),
        )
        .await;
    alice
        .send(&h.node, c.silent, 0, ISilent::airdropCall { to: alice.address(), amount: U256::from(100) }.abi_encode())
        .await;
    alice
        .send(&h.node, c.silent, 0, IToken::transferCall { to: bob.address(), amount: U256::from(40) }.abi_encode())
        .await;
    alice.send(&h.node, carol.address(), ETH, Bytes::new()).await;
    h.mine().await?;
    assert_eq!(h.store.hot().balance_source(c.silent)?, BalanceSource::StateQuery);

    // the endpoint, its tables following the index
    let mut cfg =
        megarpc_config::PrivateConfig { enabled: true, data_dir: dir.path().join("private"), ..Default::default() };
    cfg.issuance.api_keys = vec!["k".into()];
    cfg.issuance.batch = 8;
    let keys = ServerKeys::load_or_create(&cfg.data_dir.join("keys"), 86_400, now_secs())?;
    let accounts = h.backend.accounts().expect("a reth node lists its accounts");
    let tables = Arc::new(ChainTables::new(
        1,
        TableSettings {
            accounts: true,
            holdings: true,
            max_bins_log2: 6,
            stash_bytes: 4096,
            dir: dir.path().join("tables"),
            checkpoint_every: megarpc_private::chain::CHECKPOINT_EVERY,
        },
        h.store.clone(),
        Some(accounts.clone()),
        h.backend.clone(),
        keys.signer.clone(),
    ));
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(tables.clone().run(stopped.clone()));
    let service = Arc::new(PrivateService::open(&cfg, keys, vec![tables.clone()], None)?);
    let (addr, _task) = megarpc_private::serve("127.0.0.1:0", service.clone(), stopped).await?;
    let at_head = |tables: &ChainTables, head: u64| {
        TableKind::ALL.iter().all(|k| tables.table(*k).is_some_and(|t| t.block().0 == head))
    };
    wait("private tables built", || at_head(&tables, h.head().0)).await?;

    // every account the node holds at the head, as it holds it: its persisted state (which lags
    // the head) with every account changed since read at the head
    let table = tables.table(TableKind::Accounts).unwrap();
    let mut expected = std::collections::HashMap::new();
    let persisted = accounts
        .scan(None, &mut |key, view| {
            if let Ok(Some(value)) = account_value(&view) {
                expected.insert(key.0, value);
            }
            true
        })?
        .first_block;
    let (head, head_hash) = h.head();
    for n in persisted + 1..=head {
        for a in accounts.changed(n)?.expect("recent change sets") {
            let key = account_key(&a.0.0);
            match accounts.account(a, head_hash)?.map(|v| account_value(&v)).transpose()?.flatten() {
                Some(value) => expected.insert(key, value),
                None => expected.remove(&key),
            };
        }
    }
    assert!(expected.len() > 10, "{} accounts", expected.len());
    for (key, value) in &expected {
        assert_eq!(table.get(key)?.as_ref(), Some(value), "account {}", B256::from(*key));
    }
    assert_eq!(table.len(), expected.len());

    let mut client_cfg = ClientConfig::new(1, service.verifying_key());
    client_cfg.allow_direct = true;
    client_cfg.jitter = (Duration::ZERO, Duration::ZERO);
    client_cfg.api_key = Some("k".into());
    client_cfg.pool_target = 32;
    let client =
        Client::new(client_cfg, Arc::new(DirectHttp::new(format!("http://{addr}"))), None, Arc::new(NativePlatform))?;
    client.refill().await?;
    service.tokens().close_now(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs())?;
    assert!(client.refill().await? >= 32);

    let everyone = [
        alice.address(),
        bob.address(),
        carol.address(),
        FEE_RECIPIENT,
        VALIDATOR,
        c.token,
        c.splitter,
        Address::repeat_byte(0x77),
    ];
    check_private(&h, &client, accounts.as_ref(), everyone.to_vec()).await;
    // the token whose balances move without events is read from state
    let (bob_holdings, _) = client.holdings(bob.address()).await?;
    assert!(bob_holdings.iter().any(|x| x.token == c.silent.0.0 && U256::from_be_slice(&x.amount) == U256::from(40)));
    let nft = AssetId::Erc721 { contract: c.nft, id: U256::from(7) };
    let balance = client
        .request(
            "megarpc_getBalance",
            serde_json::json!({ "chainId": 1, "address": format!("{:?}", bob.address()), "asset": megarpc_ids::format_asset(CHAIN, &nft) }),
        )
        .await
        .unwrap();
    assert_eq!(balance["balance"], "1");

    // a new block: the tables follow it
    bob.send(&h.node, carol.address(), ETH / 2, Bytes::new()).await;
    alice
        .send(&h.node, c.token, 0, IToken::transferCall { to: carol.address(), amount: U256::from(5) }.abi_encode())
        .await;
    let b3 = h.mine().await?;
    wait("tables at block 3", || at_head(&tables, 3)).await?;
    check_private(&h, &client, accounts.as_ref(), vec![alice.address(), bob.address(), carol.address(), FEE_RECIPIENT])
        .await;

    // a reorg: block 4 is replaced by a sibling, and its transfer is gone from the tables
    let parent = b3.block().hash();
    let sibling = build_on(&mut h, parent).await?;
    bob.send(&h.node, c.token, 0, IToken::transferCall { to: carol.address(), amount: U256::from(100) }.abi_encode())
        .await;
    let original = build_on(&mut h, parent).await?;
    make_head(&h, original.block().hash()).await?;
    h.wait_indexed(original.block().hash()).await?;
    wait("tables at the original block 4", || {
        tables.table(TableKind::Holdings).is_some_and(|t| t.block().1 == original.block().hash().0)
    })
    .await?;
    let carol_tokens = client
        .request("megarpc_getTokens", serde_json::json!({ "chainId": 1, "owner": format!("{:?}", carol.address()) }))
        .await
        .unwrap();
    assert!(carol_tokens.to_string().contains("\"105\""), "{carol_tokens}");
    make_head(&h, sibling.block().hash()).await?;
    h.wait_indexed(sibling.block().hash()).await?;
    wait("tables at the sibling", || {
        tables.table(TableKind::Holdings).is_some_and(|t| t.block().1 == sibling.block().hash().0)
    })
    .await?;
    let carol_tokens = client
        .request("megarpc_getTokens", serde_json::json!({ "chainId": 1, "owner": format!("{:?}", carol.address()) }))
        .await
        .unwrap();
    assert!(carol_tokens.to_string().contains("\"5\""), "the reorg undid the transfer: {carol_tokens}");
    check_private(&h, &client, accounts.as_ref(), vec![alice.address(), bob.address(), carol.address(), FEE_RECIPIENT])
        .await;
    assert!(table.get(&account_key(&bob.address().0.0))?.is_some());

    h.stop().await
}

/// Private lookups of `who` against the node's accounts and `megarpc_getHoldings`.
async fn check_private(
    h: &Harness,
    client: &megarpc_private_client::Client,
    accounts: &dyn megarpc_types::AccountSource,
    who: Vec<Address>,
) {
    let (head, head_hash) = h.head();
    for a in who {
        let private = client.account(a).await.unwrap();
        let node = accounts.account(a, head_hash).unwrap().unwrap_or_default();
        assert_eq!((private.balance, private.nonce, private.block_number), (node.balance, node.nonce, head), "{a}");
        // holdings as megarpc_getHoldings has them (assets and amounts, in order)
        let json = client
            .request("megarpc_getHoldings", serde_json::json!({ "chainId": 1, "address": format!("{a:?}") }))
            .await
            .unwrap();
        let api = h.svc.holdings(CHAIN, &megarpc_types::AccountId::evm(a)).await.unwrap();
        let private_assets: Vec<(String, String)> = json["holdings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (v["asset"].as_str().unwrap().to_owned(), v["amount"].as_str().unwrap().to_owned()))
            .collect();
        let api_assets: Vec<(String, String)> =
            api.holdings.iter().map(|x| (megarpc_ids::format_asset(CHAIN, &x.asset), x.amount.to_string())).collect();
        assert_eq!(private_assets, api_assets, "{a}");
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
