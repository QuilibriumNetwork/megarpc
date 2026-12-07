//! The Gnosis family: an embedded reth node executing Gnosis Chain with its
//! own rules, from its AuRa-sealed genesis through the merge to today.
//!
//! Gnosis's execution rules differ from Ethereum's in where fees go (a fee
//! collector, not a burn), how xDAI is minted (a block reward contract
//! answers whom to credit after every block) and how withdrawals are paid
//! (in GNO, by the deposit contract). Before the merge its blocks were
//! sealed by AuRa validators, so its headers carry a step and signature
//! where Ethereum's carry a mix hash and nonce ([`GnosisHeader`]).
//!
//! The rules come from Gnosis's specs and from Nethermind and Erigon
//! (LGPL-3.0).

mod aura;
pub mod chainspec;
pub mod consensus;
pub mod engine;
pub mod evm;
mod family;
pub mod header;
pub mod node;
pub mod payload;
pub mod primitives;
mod rpc;

use std::sync::Arc;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_lightclient::GnosisConsensusSpec;
use megarpc_node_core::engine::FetchPayload;
use megarpc_node_core::head::{self, HeadSources};
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_node_core::{ChainStatus, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_primitives_traits::SealedBlock;
use tokio::sync::mpsc;

pub use chainspec::{GnosisChainSpec, GnosisParams};
pub use family::{GnosisAttribution, GnosisFamily};
pub use header::{AuraSeal, GnosisHeader};
pub use node::GnosisNode;
pub use primitives::{GnosisBlock, GnosisPrimitives};

/// Starts a Gnosis chain's node with its indexer.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let spec = chainspec::for_chain(chain.chain_id)
        .ok_or_else(|| eyre!("chain {} is not a Gnosis network this build knows", chain.chain_id))?;
    launch_with_spec(chain, spec, store, reports).await
}

/// [`launch`] on a given chain spec (a test chain, say).
pub async fn launch_with_spec(
    chain: &ChainConfig,
    spec: Arc<GnosisChainSpec>,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Launched> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source == HeadSourceKind::Native {
        bail!("Gnosis has no in-process consensus; use helios, rpc_follow, target or dev");
    }
    let config = launch::node_config(chain, exec, spec)?;
    let family = Arc::new(GnosisFamily::new(config.chain.clone()));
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
        .node(GnosisNode)
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .launch_with_debug_capabilities()
        .await?;

    let sources = HeadSources {
        beacon: chain.chain_id.eip155().and_then(megarpc_lightclient::Network::for_chain),
        fetch: fetch_payload,
    };
    head::drive_head::<_, GnosisConsensusSpec>(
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
    tracing::info!(chain = %chain.chain_id, head = exec.head.source.as_str(), "Gnosis node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node))
}

/// Fetches a block by hash from untrusted RPCs as an engine payload.
fn fetch_payload(rpc: JsonRpc) -> FetchPayload<alloy_rpc_types_engine::ExecutionData> {
    Arc::new(move |hash| {
        let rpc = rpc.clone();
        Box::pin(async move {
            let Some(block) =
                rpc.call::<alloy_rpc_types_eth::Block>("eth_getBlockByHash", serde_json::json!([hash, true])).await?
            else {
                return Ok(None);
            };
            let block = engine::from_ethereum(block.into_consensus().convert_transactions());
            Ok(Some(<engine::GnosisEngineTypes as reth_payload_primitives::PayloadTypes>::block_to_payload(
                SealedBlock::seal_slow(block),
                None,
            )))
        })
    })
}
