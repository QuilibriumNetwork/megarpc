//! Polygon PoS for megarpc: an embedded reth node executing Polygon with Bor's rules (ported from
//! 0xPolygon/bor, LGPL-3.0), following Heimdall's milestones (Heimdall v2, its consensus layer) and
//! syncing blocks from Bor's peers.
//!
//! Bor's rules differ from Ethereum's in where fees go and what the EVM logs ([`executor`],
//! [`logs`]), in its EVM's forks ([`evm`]), in the sprint-start system calls that commit
//! validator spans and Ethereum's state syncs from Heimdall ([`heimdall`]), and from Madhugiri in
//! the state-sync transaction that carries them ([`primitives`]). Its headers are sealed by the
//! span's producer ([`bor`], [`consensus`]).

pub mod bor;
pub mod chainspec;
pub mod codec;
pub mod config;
pub mod consensus;
pub mod engine;
pub mod evm;
pub mod executor;
mod family;
pub mod heimdall;
pub mod logs;
pub mod node;
mod payload;
pub mod pool;
pub mod primitives;
pub mod rpc;
pub mod spec;
pub mod syncs;

use std::sync::Arc;
use std::time::Duration;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::engine::{Heads, drive};
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_builder::{NodeBuilder, NodeHandle};
use tokio::sync::{mpsc, watch};

pub use family::{PolygonAttribution, PolygonFamily};
pub use node::PolygonNode;
pub use spec::PolygonChainSpec;

use crate::heimdall::{BlockingHeimdall, HeimdallClient};

/// How often the node asks Heimdall for its latest milestone (they come about a block apart).
const MILESTONE_POLL: Duration = Duration::from_secs(2);

/// The Heimdall API a chain uses: its config's, or its network's public one.
pub fn heimdall_url(chain: &ChainConfig) -> eyre::Result<String> {
    if let Some(url) = chain.polygon.as_ref().and_then(|p| p.heimdall.clone()) {
        return Ok(url);
    }
    match chain.chain_id.eip155() {
        Some(137) => Ok(heimdall::MAINNET_API.to_owned()),
        Some(80_002) => Ok(heimdall::AMOY_API.to_owned()),
        _ => bail!("chain {} needs polygon.heimdall", chain.chain_id),
    }
}

/// Heads from Heimdall's milestones: each milestone's block as head, safe and finalized (Bor's
/// finality).
pub fn milestone_heads(client: HeimdallClient) -> watch::Receiver<Option<Heads>> {
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        let mut last = None;
        loop {
            match client.latest_milestone().await {
                Ok(milestone) if last != Some(milestone.hash) => {
                    last = Some(milestone.hash);
                    let hash = milestone.hash;
                    tracing::debug!(block = milestone.end_block, %hash, "Heimdall milestone");
                    if tx.send(Some(Heads { head: hash, safe: hash, finalized: hash })).is_err() {
                        return;
                    }
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "reading Heimdall's latest milestone"),
            }
            tokio::time::sleep(MILESTONE_POLL).await;
        }
    });
    rx
}

/// Starts a Polygon chain's node with its indexer.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let id = chain.chain_id.eip155().ok_or_else(|| eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
    let spec = PolygonChainSpec::for_chain(id)?
        .ok_or_else(|| eyre!("chain {} is not a Polygon PoS network this build knows", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let follows_milestones = match exec.head.source {
        HeadSourceKind::Native => true,
        HeadSourceKind::Target => false,
        other => {
            bail!("Polygon follows Heimdall's milestones (head.source native) or a target, not {}", other.as_str())
        }
    };
    let config = launch::node_config(chain, exec, spec.clone())?;
    let syncs = syncs::SyncLogs::new(spec.bor.clone(), store.clone());
    let family = Arc::new(PolygonFamily::new(spec.bor.clone(), Some(syncs.clone())));
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;
    let heimdall = HeimdallClient::new(heimdall_url(chain)?);

    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family,
        store: store.clone(),
        pipeline: launch::pipeline_config(chain),
        status: status.clone(),
        trace: chain.trace_native,
        reports,
    };
    let node_types = PolygonNode {
        heimdall: Arc::new(BlockingHeimdall::new(heimdall.clone(), tokio::runtime::Handle::current())),
        state_syncs: Some(syncs.sink()),
    };

    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(node_types)
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    if follows_milestones {
        tokio::spawn(drive(node.add_ons_handle.beacon_engine_handle.clone(), milestone_heads(heimdall), None));
    }

    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, head = exec.head.source.as_str(), "Polygon node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node))
}
