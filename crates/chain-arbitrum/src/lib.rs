//! Arbitrum One: ArbOS's state transition on reth, from Nitro v2.0.8 (Apache-2.0) and the Arbitrum
//! geth fork (LGPL-3.0), and the ArbOS versions after them.

pub mod arbos;
pub mod assertions;
pub mod blobs;
pub mod codec;
mod compress;
/// Brotli as Nitro decompresses (for tools reading Stylus programs).
pub use compress::brotli_decompress as compress_brotli_decompress;
pub use compress::brotli_fast_len as compress_brotli_fast_len;
pub mod config;
pub mod consensus;
pub mod driver;
pub mod engine;
pub mod eth_api;
pub mod evm;
pub mod executor;
mod family;
pub mod feed;
pub mod follower;
pub mod genesis;
pub mod inbox;
pub mod l1;
pub mod message;
pub mod multigas;
pub mod nitro_genesis;
pub mod node;
mod payload;
pub mod pool;
pub mod precompiles;
pub mod primitives;
pub mod produce;
pub mod receipt;
pub mod rpc;
pub mod snapshot;
pub mod spec;
pub mod stylus;
pub mod tx;
pub mod tx_env;

use std::sync::Arc;
use std::time::Duration;

use eyre::{WrapErr, bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_provider::BlockNumReader;
use tokio::sync::mpsc;

pub use family::{ArbAttribution, ArbFamily};
pub use node::ArbNode;
pub use spec::ArbChainSpec;

use crate::executor::LedgerSink;

/// How often the dev chain makes a block.
const DEV_BLOCK_INTERVAL: Duration = Duration::from_secs(1);

pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let id = chain.chain_id.eip155().ok_or_else(|| eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
    let spec = ArbChainSpec::for_chain(id)
        .ok_or_else(|| eyre!("chain {} is not an Arbitrum network this build knows", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let source = exec.head.source;
    let l1_rpc = exec.l1.as_ref().and_then(|l1| l1.rpc.clone());
    match (source, spec.nitro_genesis.is_some()) {
        (HeadSourceKind::RpcFollow, _) | (HeadSourceKind::Dev, false) => {}
        (HeadSourceKind::Native, true) if l1_rpc.is_some() => {}
        (HeadSourceKind::Native, true) => {
            bail!("head.source native follows the inbox on Ethereum: set execution.l1.rpc")
        }
        (HeadSourceKind::Native, false) => bail!("head.source native is for Arbitrum One"),
        (HeadSourceKind::Dev, true) => bail!("head.source dev is for the dev chain ({})", genesis::DEV_CHAIN_ID),
        (other, _) => bail!(
            "Arbitrum follows its inbox on L1 (head.source native), RPCs (rpc_follow) or runs the dev chain, not {}",
            other.as_str()
        ),
    }

    let mut config = launch::node_config(chain, exec, spec.clone())?;
    // Arbitrum's nodes don't gossip blocks.
    config.network.discovery.disable_discovery = true;
    let ledger = LedgerSink::default();
    let family = Arc::new(ArbFamily::new(id, ledger.clone()));
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;
    if let Some(nitro) = &spec.nitro_genesis {
        nitro_genesis::import(&config, &database, &runtime, exec.state_dump.as_deref(), nitro.clone())?;
        if let Some(legacy) = &exec.legacy {
            nitro_genesis::import_legacy(&config, &database, &runtime, legacy, store.clone(), nitro).await?;
        }
    }

    let mut pipeline = launch::pipeline_config(chain);
    // Arbitrum One's history in the node starts at Nitro's genesis; megarpc's before it (Classic)
    // comes from the legacy import.
    let first_state = spec.first_state().number;
    pipeline.start_block = pipeline.start_block.max(first_state);
    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family,
        store: store.clone(),
        pipeline,
        status: status.clone(),
        trace: chain.trace_native,
        reports,
    };
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(ArbNode { ledger: Some(ledger) })
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    let next = node.provider.best_block_number()? + 1;
    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    // The driver is what feeds the node: when it stops, so does the node (see `exit` below).
    let driver: tokio::task::JoinHandle<eyre::Result<()>> = match source {
        HeadSourceKind::Dev => {
            let provider = node.provider.clone();
            tokio::spawn(async move { driver::dev(engine, provider, id, DEV_BLOCK_INTERVAL).await })
        }
        HeadSourceKind::Native => {
            let provider = node.provider.clone();
            let l1 = JsonRpc::new([l1_rpc.expect("checked above")]);
            // Batches are blobs from Atlas (March 2024): the beacon API and a blob server.
            let url = |value: Option<&String>, key: &str| {
                value.map(|v| v.parse::<reqwest::Url>().wrap_err_with(|| format!("execution.l1.{key}"))).transpose()
            };
            let l1_config = exec.l1.as_ref();
            let blobs = blobs::BlobSource::new(
                url(l1_config.and_then(|l1| l1.beacon.as_ref()), "beacon")?,
                url(l1_config.and_then(|l1| l1.blob_server.as_ref()), "blob_server")?,
            );
            if !blobs.is_configured() {
                tracing::warn!(
                    "no execution.l1.beacon: the node stops at Arbitrum One's first blob batch (March 2024)"
                );
            }
            let checkpoints = exec.datadir.join("arbitrum-inbox-checkpoints.bin");
            let genesis_block = spec.first_state().number;
            tokio::spawn(async move {
                driver::native(
                    engine,
                    provider,
                    id,
                    l1,
                    follower::InboxConfig::arbitrum_one(),
                    blobs,
                    checkpoints,
                    genesis_block,
                    Some(feed::ARBITRUM_ONE_FEED.to_owned()),
                )
                .await
            })
        }
        _ => {
            let mut endpoints = exec.head.rpcs.clone();
            if endpoints.is_empty() {
                endpoints.push(chain.rpc_url.clone());
            }
            let rpc = JsonRpc::new(endpoints);
            tokio::spawn(async move { driver::rpc_follow(engine, rpc, next).await })
        }
    };
    let exit = async move {
        tokio::select! {
            stopped = node_exit_future => stopped,
            driven = driver => {
                let error = match driven {
                    Ok(Ok(())) => eyre!("the driver ended"),
                    Ok(Err(e)) => e,
                    Err(e) => eyre!("the driver panicked: {e}"),
                };
                tracing::error!(error = %format!("{error:#}"), "the Arbitrum driver stopped");
                Err(error.wrap_err("the Arbitrum driver stopped"))
            }
        }
    };

    // Arbitrum One's Classic blocks have no state in the node.
    let backend = Arc::new(
        RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone())
            .with_first_state(first_state),
    );
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, head = source.as_str(), from = next, "Arbitrum node running");
    Ok(Launched::new(backend, indexing_caller, status, exit, runtime, node))
}
