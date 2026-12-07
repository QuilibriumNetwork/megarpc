//! Starting Mantle mainnet: the embedded [`MantleNode`] with megarpc's indexer ([`MantleFamily`]).
//!
//! The node starts from the state of a v2 block (`execution.state_block`, its state
//! from `execution.state_dump`: a reth datadir, an op-geth chaindata or a dump; see
//! [`crate::node::anchor`]), and megarpc's history through that
//! block comes from the legacy import (`execution.legacy`, [`crate::legacy`]). The node follows
//! L2 RPCs' heads (`head.source: rpc_follow`) and takes the blocks from them too (Mantle publishes
//! no bootnodes), from the v2 genesis on, or follows L1 (`native`): kona with Mantle's deposits,
//! L1 info, system config, blob format (from Everest) and Arsia upgrade (megarpc's additions to
//! the vendored kona, from mantle-v2's op-node and kona, MIT) derives the blocks from Mantle's
//! batches, and the node builds them. Before its blob era (mainnet's from 2026-01-21, Mantle
//! Sepolia's from 2025-12-08) Mantle's batches were in Mantle DA and then EigenDA, which no longer
//! serve them ([`kona_protocol::mantle_da`]): a native node starts after that era, or earlier with
//! sources that still have them (`execution.l1.mantle_da`, [`crate::da`]). Blobs older than the beacon nodes keep (about 18 days) come from Mantle's DA
//! indexer, which serves the beacon blob API: `execution.l1.beacon: https://da-indexer-api.mantle.xyz`
//! (Mantle Sepolia's: `https://da-indexer-api.sepolia.mantle.xyz`). Mantle mainnet (5000) and
//! Mantle Sepolia (5003, on Ethereum Sepolia) are both run.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::engine::{FetchPayload, drive};
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::{JsonRpc, follow_rpc};
use megarpc_node_core::{ChainStatus, InProcessRpc, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_api::PayloadTypes;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_primitives_traits::SealedBlock;
use reth_rpc_builder::RpcModuleSelection;
use tokio::sync::mpsc;

use crate::executor::{MANTLE_MAINNET, MANTLE_SEPOLIA};
use crate::family::MantleFamily;
use crate::node::engine::MantleEngineTypes;
use crate::node::{MantleNode, anchor};
use crate::tx::MantleTxEnvelope;

/// Mantle's sequencer, where the node's eth API forwards submitted transactions.
const fn sequencer(chain_id: u64) -> &'static str {
    if chain_id == MANTLE_SEPOLIA { "https://rpc.sepolia.mantle.xyz" } else { "https://rpc.mantle.xyz" }
}

/// The L2 block from which Mantle's batches were EigenDA's rather than Mantle DA's (op-node
/// v1.1.1's `EigenDaUpgradeHeight`).
const fn eigenda_upgrade_height(chain_id: u64) -> u64 {
    if chain_id == MANTLE_SEPOLIA { 9_525_400 } else { 77_118_600 }
}

/// Whether a native node can start from `anchor`: from Mantle's blob era on (its blocks after the
/// last EigenDA calldata batch) with nothing more; before it, with sources for what follows the
/// anchor: Mantle's DA indexer, or the chain's EigenDA source (mainnet's references are by
/// commitment, an eigenda proxy's; Mantle Sepolia's by batch header hash, EigenDA V1's
/// disperser's), and before the EigenDA era also a Mantle DA source (the indexer or DataLayr's
/// retriever).
fn check_native_anchor(
    chain_id: u64,
    anchor: &reth_primitives_traits::SealedHeader<alloy_consensus::Header>,
    config: Option<&megarpc_config::MantleDaConfig>,
) -> Result<(), String> {
    let eras = kona_protocol::mantle_da::mantle_da_eras(chain_id).ok_or("not a Mantle chain")?;
    if anchor.timestamp > eras.last_calldata_reference {
        return Ok(());
    }
    let missing = |what: &str| {
        format!(
            "it's before Mantle's blob era (batches after {}), whose earlier batches only {what} still has; derive from a later block, or follow L2 RPCs (head source rpc_follow)",
            eras.last_calldata_reference
        )
    };
    let config = config.ok_or_else(|| missing("a source in execution.l1.mantle_da"))?;
    let eigenda = config.indexer.is_some()
        || if chain_id == MANTLE_SEPOLIA { config.eigenda_disperser.is_some() } else { config.eigenda_proxy.is_some() };
    if !eigenda {
        return Err(missing(if chain_id == MANTLE_SEPOLIA {
            "Mantle's DA indexer or EigenDA V1's disperser (execution.l1.mantle_da.indexer or eigenda_disperser)"
        } else {
            "Mantle's DA indexer or an eigenda proxy (execution.l1.mantle_da.indexer or eigenda_proxy)"
        }));
    }
    if anchor.number < eigenda_upgrade_height(chain_id) && config.indexer.is_none() && config.datalayr_retriever.is_none() {
        return Err(missing("Mantle's DA indexer or DataLayr's retriever (execution.l1.mantle_da.indexer or datalayr_retriever)"));
    }
    Ok(())
}

/// Fetches a block by hash from untrusted RPCs as an engine payload (the engine checks it).
fn fetch_payload(rpc: JsonRpc) -> FetchPayload<<MantleEngineTypes as PayloadTypes>::ExecutionData> {
    Arc::new(move |hash| {
        let rpc = rpc.clone();
        Box::pin(async move {
            let Some(block) = rpc
                .call::<alloy_rpc_types_eth::Block<op_alloy_rpc_types::Transaction<MantleTxEnvelope>>>(
                    "eth_getBlockByHash",
                    serde_json::json!([hash, true]),
                )
                .await?
            else {
                return Ok(None);
            };
            let block: crate::node::MantleBlock = block.map_transactions(|tx| tx.inner.inner.into_inner()).into_consensus();
            Ok(Some(<MantleEngineTypes as PayloadTypes>::block_to_payload(SealedBlock::seal_slow(block), None)))
        })
    })
}

/// Starts Mantle's node with its indexer and its head source. `l1` is the co-deployed Ethereum
/// node when `execution.l1.chain_id` names one.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    l1: Option<megarpc_chain_op::L1Node>,
) -> eyre::Result<Launched> {
    let id = chain.evm_chain_id()?;
    if id != MANTLE_MAINNET && id != MANTLE_SEPOLIA {
        bail!("chain {}: megarpc runs Mantle mainnet (5000) and Mantle Sepolia (5003)", chain.chain_id);
    }
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let source = exec.head.source;
    match source {
        HeadSourceKind::RpcFollow | HeadSourceKind::Target | HeadSourceKind::Native => {}
        HeadSourceKind::Dev => bail!("a Mantle node builds no blocks: no dev mode"),
        HeadSourceKind::Helios => bail!("a Mantle chain follows L2 RPCs (head source rpc_follow), not helios"),
    }
    let state_block =
        exec.state_block.ok_or_else(|| eyre!("chain {}: execution.state_block is required", chain.chain_id))?;
    let rpcs = if exec.head.rpcs.is_empty() { chain.rpc_endpoints.clone() } else { exec.head.rpcs.clone() };
    let rpc = JsonRpc::new(rpcs);
    let anchor = anchor::header(id, &exec.datadir, &rpc, state_block).await?;
    let spec = crate::node::spec::spec(id, anchor.clone());
    // (checked before the node starts)
    let native = if source == HeadSourceKind::Native {
        let mantle_da_config = exec.l1.as_ref().and_then(|l1| l1.mantle_da.as_ref());
        check_native_anchor(id, &anchor, mantle_da_config)
            .map_err(|e| eyre!("chain {}: execution.state_block {}: {e}", chain.chain_id, anchor.number))?;
        let mantle_da = mantle_da_config.map(crate::da::MantleDa::from_config).transpose()?.flatten();
        let rollup = crate::node::spec::rollup_config(id).ok_or_else(|| eyre!("no rollup config for Mantle {id}"))?;
        let l1_chain = crate::node::spec::l1_config(id).ok_or_else(|| eyre!("no L1 config for Mantle {id}'s L1"))?;
        let l1_section = exec.l1.as_ref();
        let beacon = l1_section
            .and_then(|l1| l1.beacon.as_deref())
            .ok_or_else(|| eyre!("kona needs execution.l1.beacon to read Mantle's blob batches"))?
            .parse()
            .map_err(|e| eyre!("execution.l1.beacon: {e}"))?;
        let l1_rpc = l1_section.and_then(|l1| l1.rpc.clone());
        let l1 = match (l1, l1_rpc) {
            (Some(megarpc_chain_op::L1Node { rpc: Some(rpc), .. }), _) => megarpc_chain_op::driver::L1Source::Node(rpc),
            (Some(_), _) => bail!("the co-deployed L1 serves no in-process RPC"),
            (None, Some(rpc)) => {
                megarpc_chain_op::driver::L1Source::Rpc(rpc.parse().map_err(|e| eyre!("execution.l1.rpc: {e}"))?)
            }
            (None, None) => bail!("kona needs execution.l1: a co-deployed Ethereum chain_id or an rpc"),
        };
        let network = megarpc_chain_op::driver::network_settings(id, exec.preconf.as_ref(), exec, &exec.datadir)?;
        Some((rollup, l1_chain, l1, beacon, network, mantle_da))
    } else {
        None
    };

    let config = launch::node_config(chain, exec, spec.clone())?;
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;
    anchor::ensure_state(&config, &database, &runtime, exec.state_dump.as_deref(), anchor.clone())?;
    if let Some(legacy) = &exec.legacy {
        anchor::import_legacy(&config, &database, &runtime, &anchor, legacy, store.clone()).await?;
    }

    let mut pipeline = launch::pipeline_config(chain);
    // The node runs the blocks after the anchor; megarpc's history through it comes from the
    // legacy import.
    pipeline.start_block = pipeline.start_block.max(anchor.number + 1);
    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family: Arc::new(MantleFamily::new(id)),
        store: store.clone(),
        pipeline,
        status: status.clone(),
        trace: chain.trace_native,
        reports,
    };
    let modules = Arc::new(OnceLock::new());
    let captured = modules.clone();
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(MantleNode { sequencer: Some(sequencer(id).to_owned()) })
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .extend_rpc_modules(move |ctx| {
            let public = ctx.registry.module_for(&RpcModuleSelection::Standard);
            // the authenticated methods without the `eth_` ones they share with the standard module
            let mut engine = public.clone();
            let mut auth = ctx.auth_module.module_mut().clone();
            for method in public.method_names() {
                auth.remove_method(method);
            }
            engine.merge(auth)?;
            let _ = captured.set((InProcessRpc::new(public), InProcessRpc::new(engine)));
            Ok(())
        })
        .launch_with_debug_capabilities()
        .await?;

    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    let (public_rpc, engine_rpc) =
        modules.get().cloned().ok_or_else(|| eyre!("the node's RPC modules were not set up"))?;
    match source {
        HeadSourceKind::RpcFollow => {
            let heads = follow_rpc(rpc.clone(), Duration::from_millis(500));
            tokio::spawn(drive(engine, heads, Some(fetch_payload(rpc))));
        }
        HeadSourceKind::Native => {
            let (rollup, l1_chain, l1, beacon, network, mantle_da) = native.expect("set for native");
            tracing::info!(chain = %chain.chain_id, "kona: Mantle's derivation from L1");
            megarpc_chain_op::driver::spawn(megarpc_chain_op::driver::DriverSetup {
                rollup,
                l1_chain,
                l1,
                beacon,
                l2: engine_rpc,
                network,
                status: status.clone(),
                extensions: kona_derive::DeriveExtensions { mantle_da, ..Default::default() },
            });
        }
        _ => {}
    }
    tracing::info!(chain = %chain.chain_id, head = source.as_str(), anchor = anchor.number, "Mantle node running");
    Ok(Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node).with_rpc(Some(public_rpc)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use megarpc_config::MantleDaConfig;

    fn anchor(number: u64, timestamp: u64) -> reth_primitives_traits::SealedHeader<alloy_consensus::Header> {
        reth_primitives_traits::SealedHeader::seal_slow(alloy_consensus::Header { number, timestamp, ..Default::default() })
    }

    #[test]
    fn native_anchors_need_sources_before_the_blob_era() {
        let blob_era = anchor(90_500_000, 1_769_000_000);
        assert!(check_native_anchor(MANTLE_MAINNET, &blob_era, None).is_ok());
        // Everest-era mainnet: EigenDA by commitment
        let everest = anchor(80_000_000, 1_748_000_000);
        assert!(check_native_anchor(MANTLE_MAINNET, &everest, None).is_err());
        let proxy = MantleDaConfig { eigenda_proxy: Some("https://proxy".into()), ..Default::default() };
        assert!(check_native_anchor(MANTLE_MAINNET, &everest, Some(&proxy)).is_ok());
        let disperser = MantleDaConfig { eigenda_disperser: Some("https://d".into()), ..Default::default() };
        assert!(check_native_anchor(MANTLE_MAINNET, &everest, Some(&disperser)).is_err());
        // the v2 genesis: Mantle DA too
        let genesis = anchor(61_171_946, 1_710_000_000);
        assert!(check_native_anchor(MANTLE_MAINNET, &genesis, Some(&proxy)).is_err());
        let indexer = MantleDaConfig { indexer: Some("https://indexer".into()), ..Default::default() };
        assert!(check_native_anchor(MANTLE_MAINNET, &genesis, Some(&indexer)).is_ok());
        // Mantle Sepolia's EigenDA era: by batch header hash
        let sepolia = anchor(12_000_000, 1_730_000_000);
        assert!(check_native_anchor(MANTLE_SEPOLIA, &sepolia, Some(&proxy)).is_err());
        assert!(check_native_anchor(MANTLE_SEPOLIA, &sepolia, Some(&disperser)).is_ok());
        assert!(check_native_anchor(MANTLE_SEPOLIA, &anchor(40_000_000, 1_766_000_000), None).is_ok());
    }
}
