//! Starting a Base chain: the embedded [`BaseNode`] with megarpc's indexer, as chain-op starts an
//! OP Stack chain (the indexer's family is OP's: Base's fees and L1 data fee are OP's).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::engine::drive;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::{JsonRpc, follow_rpc};
use megarpc_node_core::{ChainStatus, InProcessRpc, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_api::ConsensusEngineHandle;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_optimism_node::OpEngineTypes;
use reth_optimism_node::args::RollupArgs;
use reth_rpc_builder::RpcModuleSelection;
use tokio::sync::mpsc;

use crate::node::BaseNode;

/// A started Base node.
#[doc(hidden)]
pub struct Started {
    pub launched: Launched,
    /// The node's standard methods (`eth_`, `net_`, `web3_`).
    pub rpc: InProcessRpc,
    /// The node's engine API with the `eth_` methods a consensus client reads.
    pub engine_rpc: InProcessRpc,
    pub engine: ConsensusEngineHandle<OpEngineTypes>,
}

/// The node's rollup settings: transactions sent to it are forwarded to Base's sequencer (the
/// superchain registry's, as chain-op reads it).
fn rollup_args(chain_id: u64) -> RollupArgs {
    let sequencer =
        kona_registry::OPCHAINS.get(&chain_id).map(|chain| chain.sequencer_rpc.clone()).filter(|url| !url.is_empty());
    RollupArgs { sequencer, ..Default::default() }
}

/// The node's arguments with the chain's flashblocks stream (`execution.flashblocks`), if any.
fn node_args(chain_id: u64, exec: &megarpc_config::ExecutionConfig) -> eyre::Result<RollupArgs> {
    let mut args = rollup_args(chain_id);
    if let Some(flashblocks) = &exec.flashblocks {
        args.flashblocks_url = Some(
            flashblocks.url.parse().map_err(|e| eyre::eyre!("execution.flashblocks.url {}: {e}", flashblocks.url))?,
        );
        args.flashblock_consensus = flashblocks.consensus;
    }
    Ok(args)
}

#[doc(hidden)]
pub async fn start(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Started> {
    let id = chain.evm_chain_id()?;
    let spec = crate::spec::chain_spec(id).ok_or_else(|| eyre!("chain {} isn't a Base chain", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;

    let mut config = launch::node_config(chain, exec, spec.clone())?;
    if chain.bootnodes.is_empty() {
        // (op-reth's spec would answer OP's bootnodes)
        let peers = base_common_chains::ChainConfig::by_chain_id(id)
            .map(|c| c.bootnodes.execution)
            .unwrap_or_default()
            .iter()
            .map(|b| b.parse().map_err(|e| eyre!("Base bootnode {b}: {e}")))
            .collect::<eyre::Result<Vec<_>>>()?;
        config.network.bootnodes = Some(peers);
    }
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;

    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family: Arc::new(megarpc_chain_op::OpFamily::new(spec.clone())),
        store: store.clone(),
        pipeline: launch::pipeline_config(chain),
        status: status.clone(),
        trace: chain.trace_native,
        reports,
    };
    let modules = Arc::new(OnceLock::new());
    let captured = modules.clone();
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(BaseNode::new(node_args(id, exec)?))
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .extend_rpc_modules(move |ctx| {
            let public = ctx.registry.module_for(&RpcModuleSelection::Standard);
            // the authenticated methods without the `eth_` ones they share with the standard
            // module, which a merge would reject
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

    let (rpc, engine_rpc) = modules.get().cloned().ok_or_else(|| eyre!("the node's RPC modules were not set up"))?;
    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    let launched =
        Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node).with_rpc(Some(rpc.clone()));
    Ok(Started { launched, rpc, engine_rpc, engine })
}

/// Starts a Base chain's node with its indexer and its head source. `l1` is the co-deployed
/// Ethereum node when `execution.l1.chain_id` names one.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    l1: Option<megarpc_chain_op::L1Node>,
) -> eyre::Result<Launched> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let source = exec.head.source;
    if source == HeadSourceKind::Helios {
        bail!("a Base chain follows L1 (head source native) or L2 RPCs, not helios");
    }
    let id = chain.evm_chain_id()?;
    // (checked before the node starts)
    let native = if source == HeadSourceKind::Native {
        let config = base_common_chains::ChainConfig::by_chain_id(id)
            .ok_or_else(|| eyre!("no rollup config known for chain {}", chain.chain_id))?;
        let rollup = config.rollup_config();
        let l1_chain = base_common_chains::L1_CONFIGS
            .get(&rollup.l1_chain_id)
            .cloned()
            .ok_or_else(|| eyre!("no L1 config known for L1 chain {}", rollup.l1_chain_id))?;
        let l1_section = exec.l1.as_ref();
        let beacon = l1_section
            .and_then(|l1| l1.beacon.as_deref())
            .ok_or_else(|| eyre!("base-consensus needs execution.l1.beacon to read the batches' blobs"))?
            .parse()
            .map_err(|e| eyre!("execution.l1.beacon: {e}"))?;
        let l1_rpc = l1_section.and_then(|l1| l1.rpc.clone());
        let l1 = match (l1, l1_rpc) {
            (Some(megarpc_chain_op::L1Node { rpc: Some(rpc), .. }), _) => crate::driver::L1Source::Node(rpc),
            (Some(_), _) => bail!("the co-deployed L1 serves no in-process RPC"),
            (None, Some(rpc)) => {
                crate::driver::L1Source::Rpc(rpc.parse().map_err(|e| eyre!("execution.l1.rpc: {e}"))?)
            }
            (None, None) => bail!("base-consensus needs execution.l1: a co-deployed Ethereum chain_id or an rpc"),
        };
        let network = crate::driver::network_settings(exec.preconf.as_ref(), exec, &exec.datadir)?;
        Some((rollup, l1_chain, l1, beacon, network))
    } else {
        None
    };
    let Started { launched, engine, engine_rpc, .. } = start(chain, store, reports).await?;
    match source {
        HeadSourceKind::Native => {
            let (rollup, l1_chain, l1, beacon, network) = native.expect("set for native");
            if !exec.head.rpcs.is_empty() {
                tracing::warn!(chain = %chain.chain_id, "head.rpcs are not followed: base-consensus keeps the head");
            }
            tracing::info!(chain = %chain.chain_id, "base-consensus: derivation from L1 and the sequencer's gossip");
            crate::driver::spawn(crate::driver::DriverSetup {
                rollup,
                l1_chain,
                l1,
                beacon,
                l2: engine_rpc,
                network,
                checkpoint: exec.datadir.join("base-consensus").join("checkpoint.redb"),
                status: launched.status.clone(),
            });
        }
        HeadSourceKind::RpcFollow => {
            let heads = follow_rpc(JsonRpc::new(exec.head.rpcs.clone()), Duration::from_millis(500));
            // blocks come from peers: the engine fetches what it's missing
            tokio::spawn(drive(engine, heads, None));
        }
        HeadSourceKind::Target | HeadSourceKind::Dev | HeadSourceKind::Helios => {}
    }
    tracing::info!(chain = %chain.chain_id, head = source.as_str(), "Base node running");
    Ok(launched)
}
