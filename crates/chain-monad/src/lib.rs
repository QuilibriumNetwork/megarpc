//! Monad for megarpc: an embedded reth node executing Monad as category-labs' monad v0.16.7 does
//! (`category/execution/monad`, GPL-3.0), its blocks taken from consensus (category-labs' monad-bft
//! v0.16.7, GPL-3.0).
//!
//! Monad is Ethereum's EVM (Cancun, then Prague and Osaka) where a transaction pays for its whole
//! gas limit, accounts keep a reserve balance, cold state access costs more, staking is a native
//! contract driven by system transactions, and from MIP-8 storage is committed in pages
//! ([`chainspec`]).

pub mod chainspec;
pub mod config;
pub mod consensus;
pub mod driver;
pub mod engine;
pub mod evm;
pub mod executor;
mod family;
pub mod migrate;
pub mod node;
pub mod p2p;
pub mod page;
mod payload;
pub mod reserve;
pub mod root;
pub mod spec;
pub mod staking;

use std::sync::Arc;

use alloy_primitives::B256;
use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_ethereum_primitives::EthPrimitives;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_provider::providers::{BlockchainProvider, ProviderNodeTypes};
use reth_provider::{DatabaseProviderFactory, StorageSettingsCache};
use reth_storage_api::BlockNumReader;
use tokio::sync::mpsc;

use crate::chainspec::Revision;

pub use family::{MonadAttribution, MonadFamily};
pub use node::MonadNode;
pub use spec::MonadChainSpec;

/// Starts a Monad node with its indexer, fed the finalized chain from the chain's RPCs
/// (`head.source: rpc_follow`, from `head.rpcs` or the chain's RPC).
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let id = chain.chain_id.eip155().ok_or_else(|| eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
    let spec = MonadChainSpec::for_chain(id)
        .ok_or_else(|| eyre!("chain {} is not a Monad network this build knows", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source != HeadSourceKind::RpcFollow {
        bail!("Monad follows its RPCs' finalized chain (head.source rpc_follow), not {}", exec.head.source.as_str());
    }
    let mut endpoints = exec.head.rpcs.clone();
    if endpoints.is_empty() {
        endpoints.push(chain.rpc_url.clone());
    }

    let mut config = launch::node_config(chain, exec, spec.clone())?;
    // Monad has no devp2p network.
    config.network.discovery.disable_discovery = true;
    // MIP-8: the EVM reads slots from plain state while hashed storage holds pages (reth's v1
    // layout), and every block is persisted as it lands with the trie at the database's tip, so
    // TEN's parent reaches disk and leaves memory when the state moves into pages.
    config.storage.v2 = false;
    config.engine.persistence_threshold = 0;
    config.engine.num_state_masking_blocks = 0;
    config.engine.memory_block_buffer_target = Some(0);
    let family = Arc::new(MonadFamily::new(spec.monad.clone()));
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
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(MonadNode)
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    if node.provider.database_provider_ro()?.cached_storage_settings().use_hashed_state() {
        bail!(
            "this Monad database uses reth's v2 storage layout, but MIP-8's pages need v1 (slots in plain \
             state): remove {} and sync again",
            exec.datadir.display()
        );
    }
    let next = node.provider.best_block_number()? + 1;
    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    let rpc = JsonRpc::new(endpoints);
    let ten = spec.monad.first_block(Revision::Ten);
    let pages: Arc<dyn driver::PageMove> = Arc::new(NodePages(node.provider.clone()));
    tokio::spawn(async move {
        if let Err(e) = driver::run(engine, rpc, next, ten, pages).await {
            tracing::error!(error = %format!("{e:#}"), "the Monad driver stopped");
        }
    });

    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, from = next, "Monad node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node))
}

/// The node's database for MIP-8's move into pages.
struct NodePages<N: ProviderNodeTypes>(BlockchainProvider<N>);

impl<N> driver::PageMove for NodePages<N>
where
    N: ProviderNodeTypes<Primitives = EthPrimitives> + 'static,
{
    fn persisted(&self) -> eyre::Result<u64> {
        Ok(self.0.database_provider_ro()?.best_block_number()?)
    }

    fn in_memory(&self) -> usize {
        self.0.canonical_in_memory_state().canonical_chain().count()
    }

    fn migrated(&self) -> eyre::Result<bool> {
        Ok(root::migrated(self.0.database_provider_ro()?.tx_ref())?)
    }

    fn migrate(&self) -> eyre::Result<B256> {
        migrate::migrate(|| self.0.database_provider_rw())
    }
}
