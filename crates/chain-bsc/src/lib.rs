//! BNB Smart Chain for megarpc: an embedded reth node executing BSC with Parlia's rules on evm2,
//! ported from reth-bsc v0.1.4-hotfix (MIT, `LICENSE-reth-bsc`), which follows bsc (bnb-chain/bsc,
//! LGPL-3.0), syncing from bsc's peers and following the blocks they announce. Its system
//! contracts' bytecodes (`system_contracts/`) are reth-bsc's.
//!
//! Parlia's rules differ from Ethereum's in where fees go and the system transactions that pay
//! validators and switch their set ([`executor`]), in BSC's precompiles ([`precompiles`],
//! [`lightclient`]), in its forks ([`chainspec`], [`evm`]), and in its blocks: sealed by the
//! validator in turn ([`parlia`], [`snapshots`], [`consensus`]), gossiped with their blobs
//! ([`primitives`], [`network`]).

pub mod blacklist;
mod cas20;
pub mod chainspec;
pub mod config;
pub mod consensus;
pub mod engine;
pub mod evm;
pub mod executor;
mod family;
pub mod head;
pub mod lightclient;
pub mod network;
pub mod node;
pub mod parlia;
mod patches;
mod payload;
pub mod payment_lane;
pub mod precompiles;
pub mod primitives;
pub mod snapshots;
pub mod spec;
pub mod system_contracts;

use std::sync::{Arc, Mutex};

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::engine::drive;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_builder::{NodeBuilder, NodeHandle};
use tokio::sync::mpsc;

pub use family::{BscAttribution, BscFamily};
pub use node::BscNode;
pub use spec::BscChainSpec;

/// Starts a BSC chain's node with its indexer.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let id = chain.chain_id.eip155().ok_or_else(|| eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
    let spec = BscChainSpec::for_chain(id)
        .ok_or_else(|| eyre!("chain {} is not a BSC network this build knows", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let follows_peers = match exec.head.source {
        HeadSourceKind::Native => true,
        HeadSourceKind::Target => false,
        other => bail!("BSC follows its peers' announcements (head.source native) or a target, not {}", other.as_str()),
    };
    let config = launch::node_config(chain, exec, spec.clone())?;
    let family = Arc::new(BscFamily::new(spec.clone()));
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
    let (to_head, from_peers) = mpsc::unbounded_channel();
    let node_types = BscNode { announcements: Arc::new(Mutex::new(Some(to_head))), snapshots: Default::default() };
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(node_types.clone())
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;
    if follows_peers {
        let snapshots = node_types.snapshots.get().cloned().ok_or_else(|| eyre!("the node made no Parlia state"))?;
        let blocks = head::AnnouncedBlocks::default();
        let heads = head::announced_heads(from_peers, snapshots, blocks.clone());
        tokio::spawn(drive(node.add_ons_handle.beacon_engine_handle.clone(), heads, Some(blocks.fetcher())));
    }
    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, head = exec.head.source.as_str(), "BSC node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node))
}
