//! The Avalanche C-Chain for megarpc: an embedded reth node executing the C-Chain as avalanchego
//! v1.15.3 does (coreth's rules as libevm hooks, `graft/coreth`, LGPL-3.0; the SAE VM, `vms/saevm`,
//! BSD-3), fed the accepted chain by [`driver`].
//!
//! The C-Chain is Ethereum's EVM with atomic transactions (AVAX moved between the C-Chain and the
//! P- and X-Chains, carried in a block's ext data and applied after its transactions,
//! [`atomic`]), multicoin balances and storage keys partitioned to hold them ([`evm`]), Warp
//! messages ([`warp`]), and from Helicon (ACP-194) execution decoupled from consensus: headers
//! commit to an earlier block's state and its fees come from a gas clock ([`gastime`],
//! [`clocks`], [`root`]).
//!
//! Account leaves carry coreth's held-asset flag as a fifth field, which needs alloy-trie's
//! process-wide always-extended switch (vendor/alloy-trie): an Avalanche node runs in a process
//! of its own among reth chains.

pub mod atomic;
pub mod chainspec;
pub mod clocks;
pub mod codec;
pub mod config;
pub mod consensus;
pub mod driver;
pub mod engine;
pub mod evm;
pub mod executor;
mod family;
pub mod gastime;
pub mod header;
pub mod ids;
pub mod node;
pub mod p2p;
mod payload;
pub mod primitives;
pub mod root;
mod rpc;
pub mod spec;
pub mod warp;

use std::sync::Arc;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_storage_api::{BlockHashReader, BlockNumReader};
use tokio::sync::mpsc;

pub use family::{AvalancheAttribution, AvalancheFamily};
pub use node::AvalancheNode;
pub use spec::AvalancheChainSpec;

use crate::clocks::{GasClocks, StoreClocks};

/// The P-Chain API a network's validator set comes from by default.
fn default_p_chain(network_id: u32) -> Option<&'static str> {
    match network_id {
        1 => Some("https://api.avax.network/ext/bc/P"),
        5 => Some("https://api.avax-test.network/ext/bc/P"),
        _ => None,
    }
}

/// A network's bootstrappers (avalanchego's `genesis/bootstrappers.json`).
fn bootstrappers(network_id: u32) -> eyre::Result<Vec<(p2p::identity::NodeId, std::net::SocketAddr)>> {
    #[derive(serde::Deserialize)]
    struct Bootstrapper {
        id: String,
        ip: String,
    }
    let all: std::collections::HashMap<String, Vec<Bootstrapper>> =
        serde_json::from_str(include_str!("data/bootstrappers.json"))?;
    let name = match network_id {
        1 => "mainnet",
        5 => "fuji",
        _ => return Ok(Vec::new()),
    };
    all.get(name).into_iter().flatten().map(|b| Ok((p2p::identity::parse_node_id(&b.id)?, b.ip.parse()?))).collect()
}

/// Starts a C-Chain node with its indexer, following the accepted chain as Avalanche's validators
/// report it over p2p, syncing from them when far behind (`head.source: native`), or from the
/// chain's RPCs (`rpc_follow`, from `head.rpcs`).
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let id = chain.chain_id.eip155().ok_or_else(|| eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
    let spec = AvalancheChainSpec::for_chain(id)?
        .ok_or_else(|| eyre!("chain {} is not a C-Chain network this build knows", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let p2p = match exec.head.source {
        HeadSourceKind::Native => true,
        HeadSourceKind::RpcFollow => false,
        other => bail!(
            "the C-Chain follows its validators (head.source native) or RPCs (rpc_follow), not {}",
            other.as_str()
        ),
    };
    let mut endpoints = exec.head.rpcs.clone();
    if endpoints.is_empty() {
        endpoints.push(chain.rpc_url.clone());
    }
    // Every account leaf carries coreth's held-asset flag (the config keeps other reth chains out
    // of this process).
    alloy_trie::set_always_extended(true);

    let mut config = launch::node_config(chain, exec, spec.clone())?;
    // The C-Chain has no devp2p network.
    config.network.discovery.disable_discovery = true;
    let clocks: Arc<dyn GasClocks> = Arc::new(StoreClocks::new(store.clone()));
    let family = Arc::new(AvalancheFamily::new(spec.avalanche.clone(), Some(clocks.clone())));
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
        .node(AvalancheNode { clocks })
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    let next = node.provider.best_block_number()? + 1;
    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    let avalanche = spec.avalanche.clone();
    if p2p {
        let section = chain.avalanche.clone().unwrap_or_default();
        let p_chain = match section.p_chain.clone() {
            Some(url) => url,
            None => default_p_chain(avalanche.network_id)
                .ok_or_else(|| eyre!("chain {} needs avalanche.p_chain", chain.chain_id))?
                .to_owned(),
        };
        let identity = Arc::new(p2p::identity::Identity::load_or_generate(&exec.datadir.join("avalanche"))?);
        tracing::info!(node_id = %p2p::identity::node_id_string(&identity.node_id), "joining Avalanche's network");
        let upgrade = avalanche.fork_time(chainspec::Fork::Helicon).unwrap_or_default();
        let network = p2p::network::Network::new(identity, avalanche.network_id, upgrade)?;
        network.add_known(bootstrappers(avalanche.network_id)?);
        let client = reqwest::Client::builder().user_agent("curl/8").build()?;
        let validators = p2p::follower::current_validators(&client, &p_chain).await?;
        let max = section.max_peers.unwrap_or(validators.weights.len() + 64);
        let wanted: std::collections::HashSet<_> = validators.weights.keys().copied().collect();
        tokio::spawn(network.clone().maintain(max, move |id| wanted.contains(id)));
        let follower = p2p::follower::Follower {
            network,
            chain_id: avalanche.blockchain_id,
            threshold: section.threshold.unwrap_or(0.5),
        };
        let sync_store: Arc<dyn p2p::sync::SyncStore> = Arc::new(p2p::sync::StoreSync::new(store.clone()));
        let provider = node.provider.clone();
        let canonical = move |n| Ok(provider.block_hash(n)?);
        tokio::spawn(async move {
            if let Err(e) = driver::run_p2p(avalanche, engine, follower, p_chain, sync_store, canonical, next).await {
                tracing::error!(error = %format!("{e:#}"), "the C-Chain follower stopped");
            }
        });
    } else {
        let source = driver::RpcBlocks::new(JsonRpc::new(endpoints));
        tokio::spawn(async move {
            if let Err(e) = driver::run(avalanche, engine, source, next).await {
                tracing::error!(error = %format!("{e:#}"), "the C-Chain driver stopped");
            }
        });
    }

    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, from = next, "C-Chain node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node))
}
