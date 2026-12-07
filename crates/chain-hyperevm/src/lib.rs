//! HyperEVM, Hyperliquid's EVM (chain 999; testnet 998), for megarpc. User transactions run under
//! Cancun's rules without blobs; HyperCore adds system transactions (its HYPE and token credits,
//! before the block's own) and read precompiles (its state, answered from what hl-node recorded).
//! An embedded reth node executes the blocks hl-node's archive records ([`node`]).

pub mod executor;
pub mod node;
pub mod precompiles;
pub mod record;
pub mod spec;

use std::path::PathBuf;
use std::sync::Arc;

use alloy_primitives::B256;
use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_chainspec::EthChainSpec;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_storage_api::{BlockHashReader, BlockNumReader};
use tokio::sync::mpsc;

use crate::node::data::BlockData;
use crate::node::driver::{Links, Sources};
use crate::node::s3::{Credentials, S3Archive};
use crate::node::source::LocalFiles;
use crate::node::{HyperFamily, HyperNode};
use crate::spec::Network;

/// HyperEVM mainnet's chain id.
pub const HYPEREVM_MAINNET: u64 = 999;
/// HyperEVM testnet's chain id.
pub const HYPEREVM_TESTNET: u64 = 998;

/// What the chain's data rests on beyond the node's checks, as its health says.
pub const TRUST: &str = "HyperCore's credits and read-precompile answers as hl-node's block archive records them";

/// Starts a HyperEVM node with its indexer, its blocks from hl-node's block archive
/// (`execution.archive`: an hl-node's local files and/or the S3 archive; `head.source: native`).
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let id = chain.chain_id.eip155().ok_or_else(|| eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
    let network = Network::by_chain_id(id).ok_or_else(|| eyre!("chain {} isn't a HyperEVM network", chain.chain_id))?;
    let spec = node::chainspec::node_spec(&network)?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source != HeadSourceKind::Native {
        bail!("HyperEVM's blocks come from hl-node's block archive (head.source native), not {}", exec.head.source.as_str());
    }
    let archive = exec.archive.clone().ok_or_else(|| eyre!("HyperEVM needs execution.archive"))?;
    let s3 = if archive.s3 {
        let credentials = Credentials::from_env().ok_or_else(|| {
            eyre!("execution.archive.s3: the bucket is requester-pays; set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
        })?;
        let bucket = archive.s3_bucket.clone().unwrap_or_else(|| {
            if network.is_mainnet() { "hl-mainnet-evm-blocks" } else { "hl-testnet-evm-blocks" }.to_owned()
        });
        let region = archive.s3_region.clone().unwrap_or_else(|| "ap-northeast-1".to_owned());
        Some(S3Archive::new(bucket, region, credentials))
    } else {
        None
    };
    let sources = Sources { local: archive.local.clone().map(|root: PathBuf| LocalFiles::new(root)), s3 };
    let links = Links {
        client: reqwest::Client::new(),
        url: archive.info_api.clone().unwrap_or_else(|| node::links::default_info_api(&network).to_owned()),
        links: None,
    };

    let mut config = launch::node_config(chain, exec, spec.clone())?;
    // HyperEVM has no devp2p network.
    config.network.discovery.disable_discovery = true;
    let data = BlockData::open(store.clone()).map_err(|e| eyre!(e))?;
    let family = Arc::new(HyperFamily::new(id, data.clone()));
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;

    let status = Arc::new(ChainStatus::new(0));
    status.set_trust(TRUST);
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
        .node(HyperNode { network, data: data.clone() })
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch()
        .await?;

    let best = node.provider.best_block_number()?;
    let parent: B256 = if best == 0 {
        spec.genesis_hash()
    } else {
        node.provider.block_hash(best)?.ok_or_else(|| eyre!("the node has no hash for its block {best}"))?
    };
    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    let driver_status = status.clone();
    tokio::spawn(async move {
        if let Err(e) = node::driver::run(engine, sources, network, data, links, best + 1, parent, driver_status.clone()).await {
            tracing::error!(error = %format!("{e:#}"), "the HyperEVM driver stopped");
            driver_status.set_head_problem(Some(format!("the driver stopped: {e:#}")));
        }
    });

    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    tracing::info!(chain = %chain.chain_id, from = best + 1, "HyperEVM node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node))
}
