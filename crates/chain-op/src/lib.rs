//! The OP Stack family: an embedded op-reth node feeding megarpc's indexer, kept at the chain's tip
//! by kona, OP's consensus client, in process.
//!
//! OP's execution rules come from the vendored OP crates ported to the pin (reth v2.11 and evm2):
//! op-revm (the EVM: deposits, the L1 data and operator fees, the fee vaults, the precompile
//! sets), alloy-op-evm (the block executor, Lagoon's post-exec refunds included) and op-reth (the
//! node). `examples/replay.rs` checks them against real blocks.
//!
//! The chain's head comes from one of:
//!
//! - `native`: kona derives the chain from L1 (the co-deployed Ethereum node or an L1 RPC, with
//!   the L1 beacon API for blobs) and imports the blocks the sequencer gossips; see [`driver`].
//! - `rpc_follow`: L2 RPCs' heads, trusted; the node fetches the blocks from its devp2p peers.
//! - `target` and `dev`, as for every chain.

#[doc(hidden)]
pub mod bedrock;
pub mod state_copy;
pub mod driver;
mod family;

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
use megarpc_types::ContractCaller;
use reth_node_api::ConsensusEngineHandle;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_optimism_chainspec::{OP_MAINNET, OP_SEPOLIA, OpChainSpec, generated_chain_value_parser};
use reth_optimism_node::{OpEngineTypes, OpNode, args::RollupArgs};
use reth_rpc_builder::RpcModuleSelection;
use tokio::sync::mpsc;

pub use alloy_op_evm::{OpBlockExecutionCtx, OpBlockExecutorFactory, OpEvmFactory};
pub use alloy_op_hardforks::OpChainHardforks;
pub use family::{OpAttribution, OpFamily, l1_block_info, op_extra_fees};
pub use op_revm::{OpSpecId, OpTxEnvelope};

const OP_MAINNET_CHAIN_ID: u64 = 10;

/// The chain spec of an OP Stack chain in the superchain registry.
pub fn chain_spec(chain_id: u64) -> Option<Arc<OpChainSpec>> {
    match chain_id {
        OP_MAINNET_CHAIN_ID => return Some(OP_MAINNET.clone()),
        11155420 => return Some(OP_SEPOLIA.clone()),
        _ => {}
    }
    // The registry's identifier is `<environment>/<name>`; op-reth names its specs `<name>` on
    // mainnet and `<name>-<environment>` elsewhere.
    let chain = kona_registry::CHAINS.get_chain_by_id(chain_id)?;
    let (environment, name) = chain.identifier.split_once('/')?;
    let key = if environment == "mainnet" { name.to_owned() } else { format!("{name}-{environment}") };
    generated_chain_value_parser(&key).filter(|spec| reth_chainspec::EthChainSpec::chain(&**spec).id() == chain_id)
}

/// The rollup config kona derives an OP Stack chain with, from the superchain registry.
pub fn rollup_config(chain_id: u64) -> Option<kona_genesis::RollupConfig> {
    kona_registry::ROLLUP_CONFIGS.get(&chain_id).cloned()
}

/// The co-deployed L1 node: what kona reads L1 through.
#[derive(Clone)]
pub struct L1Node {
    pub caller: Arc<dyn ContractCaller>,
    pub rpc: Option<InProcessRpc>,
}

#[doc(hidden)]
pub struct Started {
    pub launched: Launched,
    /// The node's standard methods (`eth_`, `net_`, `web3_`).
    pub rpc: InProcessRpc,
    /// The node's engine API and the `eth_` methods kona reads: the standard methods with the
    /// authenticated ones.
    pub engine_rpc: InProcessRpc,
    engine: ConsensusEngineHandle<OpEngineTypes>,
}

/// The node's rollup settings: transactions sent to the node are forwarded to the chain's
/// sequencer, as an OP node forwards them.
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
    let spec = chain_spec(id)
        .ok_or_else(|| eyre!("chain {} is not an OP Stack chain in the superchain registry", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;

    let config = launch::node_config(chain, exec, spec.clone())?;
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;
    // (Config validation allows a state dump for OP Mainnet alone.)
    let op_mainnet = reth_chainspec::EthChainSpec::chain(&*spec).id() == OP_MAINNET_CHAIN_ID;
    if op_mainnet {
        bedrock::ensure_state(&config, &database, &runtime, exec.state_dump.as_deref())?;
        if let Some(legacy) = &exec.legacy {
            bedrock::import_legacy(&config, &database, &runtime, legacy, store.clone()).await?;
        }
    }

    let mut pipeline = launch::pipeline_config(chain);
    if op_mainnet {
        // The node's history starts at Bedrock; megarpc's before it comes from the legacy import.
        pipeline.start_block = pipeline.start_block.max(bedrock::BEDROCK_BLOCK);
    }
    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family: Arc::new(OpFamily::new(spec.clone())),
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
        .node(OpNode::new(node_args(id, exec)?))
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .extend_rpc_modules(move |ctx| {
            let public = ctx.registry.module_for(&RpcModuleSelection::Standard);
            // The authenticated methods without the `eth_` ones they share with the standard
            // module, which a merge would reject.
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
    // OP Mainnet's blocks before Bedrock have no state in the node.
    let first_state = if op_mainnet { bedrock::BEDROCK_BLOCK } else { 0 };
    let backend = Arc::new(
        RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone())
            .with_first_state(first_state),
    );
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    let launched =
        Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node).with_rpc(Some(rpc.clone()));
    Ok(Started { launched, rpc, engine_rpc, engine })
}

/// Starts an OP Stack chain's node with its indexer and its head source. `l1` is the co-deployed
/// Ethereum node when `execution.l1.chain_id` names one.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    l1: Option<L1Node>,
) -> eyre::Result<Launched> {
    let Started { launched, engine_rpc, engine, .. } = start(chain, store, reports).await?;
    let id = chain.evm_chain_id()?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let status = launched.status.clone();
    match exec.head.source {
        HeadSourceKind::Native => {
            let rollup =
                rollup_config(id).ok_or_else(|| eyre!("no rollup config known for chain {}", chain.chain_id))?;
            if rollup.is_alt_da_enabled() {
                bail!("chain {} uses alt-DA, which kona does not derive", chain.chain_id);
            }
            let l1_chain = kona_registry::L1_CONFIGS
                .get(&rollup.l1_chain_id)
                .cloned()
                .ok_or_else(|| eyre!("no L1 config known for L1 chain {}", rollup.l1_chain_id))?;
            let l1_section = exec.l1.as_ref();
            let beacon = l1_section
                .and_then(|l1| l1.beacon.as_deref())
                .ok_or_else(|| eyre!("kona needs execution.l1.beacon to read the batches' blobs"))?
                .parse()
                .map_err(|e| eyre!("execution.l1.beacon: {e}"))?;
            let l1_rpc = l1_section.and_then(|l1| l1.rpc.clone());
            let l1 = match (l1, l1_rpc) {
                (Some(L1Node { rpc: Some(rpc), .. }), _) => driver::L1Source::Node(rpc),
                (Some(_), _) => bail!("the co-deployed L1 serves no in-process RPC"),
                (None, Some(rpc)) => driver::L1Source::Rpc(rpc.parse().map_err(|e| eyre!("execution.l1.rpc: {e}"))?),
                (None, None) => bail!("kona needs execution.l1: a co-deployed Ethereum chain_id or an rpc"),
            };
            if !exec.head.rpcs.is_empty() {
                tracing::warn!(chain = %chain.chain_id, "head.rpcs are not followed: kona keeps the head");
            }
            let network = driver::network_settings(id, exec.preconf.as_ref(), exec, &exec.datadir)?;
            tracing::info!(chain = %chain.chain_id, "kona: derivation from L1 and the sequencer's gossip");
            driver::spawn(driver::DriverSetup { rollup, l1_chain, l1, beacon, l2: engine_rpc, network, status, extensions: Default::default() });
        }
        HeadSourceKind::RpcFollow => {
            let heads = follow_rpc(JsonRpc::new(exec.head.rpcs.clone()), Duration::from_secs(2));
            // Blocks come from peers: the engine fetches what it's missing.
            tokio::spawn(drive(engine, heads, None));
        }
        HeadSourceKind::Target | HeadSourceKind::Dev => {}
        HeadSourceKind::Helios => bail!("an OP Stack chain follows L1 (head source native) or L2 RPCs, not helios"),
    }

    tracing::info!(chain = %chain.chain_id, head = exec.head.source.as_str(), "OP Stack node running");
    Ok(launched)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every OP Stack chain megarpc knows has a chain spec and a rollup config.
    #[test]
    fn known_op_chains_resolve_to_their_specs() {
        use megarpc_config::registry::{REGISTRY, SUPERCHAIN, TEST_NETWORKS};
        let known = REGISTRY.iter().chain(TEST_NETWORKS).chain(SUPERCHAIN);
        let mut chains = 0;
        for chain in known.filter(|c| c.family == megarpc_config::Family::OpStack) {
            let id = chain.chain_id.eip155().expect("an EVM chain");
            let spec = chain_spec(id).unwrap_or_else(|| panic!("{} spec", chain.name));
            assert_eq!(reth_chainspec::EthChainSpec::chain(&*spec).id(), id, "{}", chain.name);
            assert!(rollup_config(id).is_some(), "{} rollup config", chain.name);
            chains += 1;
        }
        assert!(chains >= 40, "{chains} OP Stack chains");
        assert!(chain_spec(1).is_none(), "Ethereum is no OP Stack chain");
    }

    /// megarpc knows every chain op-reth has a spec for (the devnets aside), as an OP Stack chain
    /// or under a family of its own: a newer superchain registry can't leave one out.
    #[test]
    fn every_superchain_chain_is_known() {
        for chain in reth_optimism_chainspec::Superchain::ALL {
            let (name, environment) = (chain.name(), chain.environment());
            if environment.contains("devnet") {
                continue;
            }
            let key = if environment == "mainnet" { name.to_owned() } else { format!("{name}-{environment}") };
            let spec = generated_chain_value_parser(&key).unwrap_or_else(|| panic!("{key} spec"));
            let id = reth_chainspec::EthChainSpec::chain(&*spec).id();
            assert!(
                megarpc_config::registry::lookup(megarpc_types::ChainId::evm(id)).is_some(),
                "{key} (chain {id}) is unknown to megarpc's registry"
            );
        }
    }

    #[test]
    fn transactions_are_forwarded_to_the_sequencer() {
        assert_eq!(rollup_args(10).sequencer.as_deref(), Some("https://mainnet-sequencer.optimism.io"));
    }
}
