//! The Ethereum family: an embedded reth Ethereum node with megarpc's
//! indexer installed as an execution extension.
//!
//! [`launch`] starts the node for one configured chain (mainnet, Sepolia,
//! Hoodi, or reth's dev chain) and returns its state backend for the API.
//! The node follows the chain head from the configured source: the beacon
//! light client for `helios`, an execution RPC for `rpc_follow`, a local
//! miner for `dev`.

pub mod snapshot;

use std::sync::{Arc, OnceLock};

use evm2::block::ethereum::dao_fork::{DAO_HARDFORK_ACCOUNTS, DAO_HARDFORK_BENEFICIARY};
use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, ExecutionConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_index::attribution::{DaoFork, EthereumAttribution, FamilyAttribution};
use megarpc_lightclient::{MainnetConsensusSpec, Network};
use megarpc_node_core::engine::FetchPayload;
use megarpc_node_core::head::{self, HeadSources};
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_node_core::{ChainStatus, Family, InProcessRpc, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use megarpc_types::ChainId;
use reth_ethereum::EthPrimitives;
use reth_ethereum::chainspec::{
    ChainSpec, DEV, EthChainSpec, EthereumHardfork, EthereumHardforks, HOODI, MAINNET, SEPOLIA,
};
use reth_ethereum::node::EthEngineTypes;
use reth_ethereum::node::EthereumNode;
use reth_ethereum::node::api::PayloadTypes;
use reth_ethereum::node::builder::{NodeBuilder, NodeHandle};
use reth_ethereum::primitives::SealedBlock;
use reth_ethereum::rpc::types::engine::ExecutionData;
use reth_rpc_builder::{RethRpcModule, RpcModuleSelection};
use tokio::sync::mpsc;

/// The Ethereum family's rules for one chain spec.
pub struct EthFamily {
    spec: Arc<ChainSpec>,
    attribution: Arc<EthereumAttribution>,
}

impl EthFamily {
    pub fn new(spec: Arc<ChainSpec>) -> Self {
        let block = |fork: EthereumHardfork| spec.ethereum_fork_activation(fork).block_number();
        let dao = block(EthereumHardfork::Dao).map(|block| DaoFork {
            block,
            drain: DAO_HARDFORK_ACCOUNTS.to_vec(),
            refund: DAO_HARDFORK_BENEFICIARY,
        });
        let attribution = EthereumAttribution {
            byzantium_block: block(EthereumHardfork::Byzantium).unwrap_or(u64::MAX),
            constantinople_block: block(EthereumHardfork::Constantinople).unwrap_or(u64::MAX),
            dao,
        };
        Self { spec, attribution: Arc::new(attribution) }
    }

    pub fn spec(&self) -> &Arc<ChainSpec> {
        &self.spec
    }
}

impl Family for EthFamily {
    type Primitives = EthPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.spec.chain().id())
    }

    fn blob_params(&self, timestamp: u64) -> Option<alloy_eips::eip7840::BlobParams> {
        self.spec.blob_params_at_timestamp(timestamp)
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }
}

/// The chain spec reth uses for a configured Ethereum chain.
pub fn chain_spec(chain_id: ChainId) -> eyre::Result<Arc<ChainSpec>> {
    Ok(match chain_id.eip155() {
        Some(1) => MAINNET.clone(),
        Some(11155111) => SEPOLIA.clone(),
        Some(560048) => HOODI.clone(),
        Some(1337) => DEV.clone(),
        _ => bail!("chain {chain_id} is not an Ethereum network this build knows"),
    })
}

/// Checks that the configured head sources are ones an Ethereum node can
/// follow.
fn check_head(exec: &ExecutionConfig) -> eyre::Result<()> {
    if exec.head.source == HeadSourceKind::Native {
        bail!("Ethereum has no in-process consensus; use helios, rpc_follow, target or dev");
    }
    Ok(())
}

/// Starts an Ethereum chain's node with its indexer.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    launch_with_spec(chain, chain_spec(chain.chain_id)?, store, reports).await
}

/// [`launch`] on a given chain spec (a test chain, say).
pub async fn launch_with_spec(
    chain: &ChainConfig,
    spec: Arc<ChainSpec>,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    check_head(exec)?;
    // an empty datadir with a snapshot configured is installed from it first
    let seed = snapshot::bootstrap(exec, &spec).await?;
    let mut config = launch::node_config(chain, exec, spec.clone())?;
    if let Some(plan) = seed.as_ref().filter(|s| s.apply) {
        use megarpc_node_core::seed;
        if seed::holds_receipts(&store)? {
            // the seed reads every receipt up to the snapshot's block; `Before(0)` prunes none
            config.pruning.receipts_before = Some(0);
            tracing::info!(chain = %chain.chain_id, "keeping every receipt until the seed is done");
        }
        if let Some(from) = seed::history_hold(&store, plan, |head| snapshot::slots_since(&exec.datadir, head))? {
            seed::hold_history(&mut config.pruning, &*spec, from);
            tracing::info!(chain = %chain.chain_id, block = from,
                "keeping the node's history from the index's head until the index catches up; it is pruned from \
                 the node's first start after that");
        }
    }
    let family = Arc::new(EthFamily::new(config.chain.clone()));
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;

    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family,
        store: store.clone(),
        pipeline: launch::pipeline_config(chain),
        status: status.clone(),
        trace: chain.trace_native,
        reports,
    };

    // The node's standard RPC and its `debug_` methods, for a co-deployed L2 to read its L1
    // through (kona reads L1 receipts with `debug_getRawReceipts`). In process only.
    let rpc = Arc::new(OnceLock::new());
    let captured = rpc.clone();
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(EthereumNode::default())
        .install_exex("megarpc", move |ctx| setup.start_seeded(ctx, seed))
        .extend_rpc_modules(move |ctx| {
            let modules = RpcModuleSelection::Selection(
                [RethRpcModule::Eth, RethRpcModule::Net, RethRpcModule::Web3, RethRpcModule::Debug].into(),
            );
            let _ = captured.set(InProcessRpc::new(ctx.registry.module_for(&modules)));
            Ok(())
        })
        .launch_with_debug_capabilities()
        .await?;

    let sources = HeadSources { beacon: chain.chain_id.eip155().and_then(Network::for_chain), fetch: fetch_payload };
    head::drive_head::<_, MainnetConsensusSpec>(
        chain,
        exec,
        &status,
        node.add_ons_handle.beacon_engine_handle.clone(),
        sources,
    )?;

    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, head = exec.head.source.as_str(), "Ethereum node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node).with_rpc(rpc.get().cloned()))
}

/// Fetches a block by hash from untrusted RPCs as an engine payload.
fn fetch_payload(rpc: JsonRpc) -> FetchPayload<ExecutionData> {
    Arc::new(move |hash| {
        let rpc = rpc.clone();
        Box::pin(async move {
            let Some(block) =
                rpc.call::<alloy_rpc_types_eth::Block>("eth_getBlockByHash", serde_json::json!([hash, true])).await?
            else {
                return Ok(None);
            };
            let block: reth_ethereum::Block = block.into_consensus().convert_transactions();
            Ok(Some(<EthEngineTypes as PayloadTypes>::block_to_payload(SealedBlock::seal_slow(block), None)))
        })
    })
}
