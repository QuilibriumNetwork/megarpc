//! Starting a Celo chain: the embedded [`CeloNode`] with megarpc's indexer ([`CeloFamily`]).
//!
//! Celo mainnet's node starts from the Cel2 cutover's state ([`crate::node::cel2`]), and its
//! history before the cutover (Celo L1's) comes from the legacy import ([`crate::legacy`],
//! `execution.legacy`); Celo Sepolia's node starts from its L2 genesis. The node follows L2 RPCs'
//! heads (`head.source: rpc_follow`) and fetches the blocks from Celo's peers, or follows L1
//! (`native`): kona derives the blocks from Celo's batches, EigenDA certificates resolved by
//! megarpc's EigenDA layer ([`crate::derive`]; Celo Sepolia's old payloads from Celo's hosted
//! proxy), and the node builds them.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::engine::drive;
use megarpc_chain_op::driver;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::{JsonRpc, follow_rpc};
use megarpc_node_core::{ChainStatus, InProcessRpc, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use reth_node_api::ConsensusEngineHandle;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_rpc_builder::RpcModuleSelection;
use tokio::sync::mpsc;

use crate::chainspec::{CELO_MAINNET, CeloChain};
use crate::family::CeloFamily;
use crate::node::engine::CeloEngineTypes;
use crate::node::{CeloNode, cel2};

/// Celo's sequencer, where the node's eth API forwards submitted transactions.
fn sequencer(chain_id: u64) -> Option<String> {
    (chain_id == CELO_MAINNET).then(|| "https://cel2-sequencer.celo.org".to_owned())
}

/// A started Celo node.
#[doc(hidden)]
pub struct Started {
    pub launched: Launched,
    /// The node's standard methods (`eth_`, `net_`, `web3_`).
    pub rpc: InProcessRpc,
    /// The node's engine API with the `eth_` methods a consensus client reads.
    pub engine_rpc: InProcessRpc,
    pub engine: ConsensusEngineHandle<CeloEngineTypes>,
}

#[doc(hidden)]
pub async fn start(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Started> {
    let id = chain.evm_chain_id()?;
    let celo = CeloChain::for_chain(id).ok_or_else(|| eyre!("chain {} isn't a Celo chain", chain.chain_id))?;
    let spec = crate::node::spec::chain_spec(id)?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;

    let mut config = launch::node_config(chain, exec, spec.clone())?;
    if chain.bootnodes.is_empty() {
        config.network.bootnodes = Some(crate::node::spec::bootnodes(id)?);
    }
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;
    let mainnet = id == CELO_MAINNET;
    if mainnet {
        cel2::ensure_state(&config, &database, &runtime, exec.state_dump.as_deref())?;
        if let Some(legacy) = &exec.legacy {
            cel2::import_legacy(&config, &database, &runtime, legacy, store.clone()).await?;
        }
    }

    let mut pipeline = launch::pipeline_config(chain);
    if mainnet {
        // The node's history starts at the cutover; megarpc's before it comes from the legacy
        // import.
        pipeline.start_block = pipeline.start_block.max(cel2::CEL2_BLOCK);
    }
    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family: Arc::new(CeloFamily::new(spec.clone(), celo.addresses)),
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
        .node(CeloNode { sequencer: sequencer(id) })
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
            // kona parses blocks as OP's types: its view leaves out CIP-64 transactions
            crate::derive::kona_block_view(&mut engine, public.clone())?;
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

/// Starts a Celo chain's node with its indexer and its head source. `l1` is the co-deployed
/// Ethereum node when `execution.l1.chain_id` names one.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    l1: Option<megarpc_chain_op::L1Node>,
) -> eyre::Result<Launched> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let source = exec.head.source;
    let id = chain.evm_chain_id()?;
    match source {
        HeadSourceKind::RpcFollow | HeadSourceKind::Target | HeadSourceKind::Native => {}
        HeadSourceKind::Dev => bail!("a Celo node builds no blocks of its own: no dev mode"),
        HeadSourceKind::Helios => bail!("a Celo chain follows L1 (head source native) or L2 RPCs, not helios"),
    }
    // (checked before the node starts)
    let native = if source == HeadSourceKind::Native {
        let rollup = crate::node::spec::rollup_config(id)?;
        let l1_chain = kona_registry::L1_CONFIGS
            .get(&rollup.l1_chain_id)
            .cloned()
            .ok_or_else(|| eyre!("no L1 config known for L1 chain {}", rollup.l1_chain_id))?;
        let l1_section = exec.l1.as_ref();
        // (kona's pipeline opens the beacon API; Celo's batches are calldata, never blobs)
        let beacon = l1_section
            .and_then(|l1| l1.beacon.as_deref())
            .ok_or_else(|| eyre!("kona needs execution.l1.beacon"))?
            .parse()
            .map_err(|e| eyre!("execution.l1.beacon: {e}"))?;
        let l1_rpc = l1_section.and_then(|l1| l1.rpc.clone());
        let l1 = match (l1, l1_rpc) {
            (Some(megarpc_chain_op::L1Node { rpc: Some(rpc), .. }), _) => driver::L1Source::Node(rpc),
            (Some(_), _) => bail!("the co-deployed L1 serves no in-process RPC"),
            (None, Some(rpc)) => driver::L1Source::Rpc(rpc.parse().map_err(|e| eyre!("execution.l1.rpc: {e}"))?),
            (None, None) => bail!("kona needs execution.l1: a co-deployed Ethereum chain_id or an rpc"),
        };
        let extensions = crate::derive::extensions(&rollup, &l1, exec.datadir.join("eigenda"))?;
        let network = driver::network_settings(id, exec.preconf.as_ref(), exec, &exec.datadir)?;
        Some((rollup, l1_chain, l1, beacon, network, extensions))
    } else {
        None
    };
    let Started { launched, engine, engine_rpc, .. } = start(chain, store, reports).await?;
    match source {
        HeadSourceKind::Native => {
            let (rollup, l1_chain, l1, beacon, network, extensions) = native.expect("set for native");
            if !exec.head.rpcs.is_empty() {
                tracing::warn!(chain = %chain.chain_id, "head.rpcs are not followed: kona keeps the head");
            }
            tracing::info!(chain = %chain.chain_id, "kona: derivation from L1 (EigenDA batches) and the sequencer's gossip");
            let status = launched.status.clone();
            driver::spawn(driver::DriverSetup {
                rollup,
                l1_chain,
                l1,
                beacon,
                l2: engine_rpc,
                network,
                status,
                extensions,
            });
        }
        HeadSourceKind::RpcFollow => {
            let heads = follow_rpc(JsonRpc::new(exec.head.rpcs.clone()), Duration::from_millis(500));
            // blocks come from peers: the engine fetches what it's missing
            tokio::spawn(drive(engine, heads, None));
        }
        HeadSourceKind::Target | HeadSourceKind::Dev | HeadSourceKind::Helios => {}
    }
    tracing::info!(chain = %chain.chain_id, head = source.as_str(), "Celo node running");
    Ok(launched)
}
