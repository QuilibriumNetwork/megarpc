//! The Taiko family: an embedded alethia-reth node (Taiko's reth, MIT,
//! ported to megarpc's reth pin in `vendor/alethia-reth`) with megarpc's
//! indexer installed.
//!
//! The node syncs from Taiko peers and executes every block from genesis.
//! Taiko's own driver ([`driver`]) keeps it at the tip: it syncs the node
//! to the L2 block Taiko's Inbox on Ethereum records as finalized, derives
//! the blocks proposed since from L1, and imports the blocks sequencers
//! gossip before proposing them. Without a beacon API for blobs, the node
//! follows the L1-finalized block only ([`head`]).

pub mod driver;
mod family;
pub mod head;

use std::sync::{Arc, OnceLock};

use alethia_reth_node::TaikoNode;
use alethia_reth_node::chainspec::spec::TaikoChainSpec;
use alethia_reth_node::chainspec::{TAIKO_DEVNET, TAIKO_HOODI, TAIKO_MAINNET};
use alethia_reth_node::db::tables::TaikoTables;
use alethia_reth_node::primitives::engine::TaikoEngineTypes;
use alethia_reth_node::rpc::eth::auth::{TaikoAuthExt, TaikoAuthExtApiServer};
use alethia_reth_node::rpc::eth::eth::{TaikoExt, TaikoExtApiServer};
use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::HandleReport;
use megarpc_node_core::engine::drive;
use megarpc_node_core::launch::{self, Launched};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_node_core::{ChainStatus, InProcessRpc, IndexerSetup, RethBackend};
use megarpc_store::ChainStore;
use megarpc_types::ContractCaller;
use reth_node_api::ConsensusEngineHandle;
use reth_node_builder::{FullNodeComponents, NodeBuilder, NodeHandle};
use reth_rpc_builder::RpcModuleSelection;
use tokio::sync::mpsc;

pub use family::{TaikoAttribution, TaikoFamily, base_fee_share_pctg};

/// Taiko's devp2p bootnodes (from taikoxyz/simple-taiko-node, MIT): the
/// clients carry none.
pub fn bootnodes(chain_id: u64) -> &'static [&'static str] {
    match chain_id {
        167000 => &[
            "enode://266a8e3b5e44201eca9c368d58aa59a7750295397e77d5b32aea2644f9962cbc4e1cb0543aab0480995a209408174413f65e5ce253d60bb83d22d3b8ab12eb89@34.142.239.251:30303",
            "enode://d94d78fa9c3be00d403788bcbcbfe7f99efb8db26b04b38100f520a38ee40a29b5f6b7ab01e4f8908e0683d3153fa840264500bc72c114c08b0eb770b6ce52f5@34.126.181.0:30303",
            "enode://27384375dbbfd8af5df71392fceb01b93cef1f674e4884fb481be145426f9ce5706941fd93928101a3079a52e621d8a42d266ab9165f4f960233adce22e905f8@34.21.195.34:30303",
        ],
        167013 => &[
            "enode://eb5079aae185d5d8afa01bfd2d349da5b476609aced2b57c90142556cf0ee4a152bcdd724627a7de97adfc2a68af5742a8f58781366e6a857d4bde98de6fe986@34.44.53.195:30303",
            "enode://dc1adc9fe0b23bcafb4a3929e14df0f020e0168886991ec26e6ca2fd8b86541f70edde6f0933b186f6e675b6ef5a7e0c7e9a96ffa3337c6afa28c10727b8a868@34.58.49.30:30303",
            "enode://44503022a2ba9d554dc25530917a887686174e100b02a988b8e79cc35d8f174140ae1e4809c3a4c8ee64a3dc51e8c57967f5ed6d9bf661c233e40a00657e121d@104.197.222.109:30303",
        ],
        _ => &[],
    }
}

/// The chain spec of a Taiko network this build knows.
pub fn chain_spec(chain_id: u64) -> Option<Arc<TaikoChainSpec>> {
    match chain_id {
        167000 => Some(TAIKO_MAINNET.clone()),
        167013 => Some(TAIKO_HOODI.clone()),
        // Taiko's devnet: no network to join, for tests.
        167001 => Some(TAIKO_DEVNET.clone()),
        _ => None,
    }
}

/// The co-deployed Ethereum chain a Taiko chain reads as its L1.
#[derive(Clone)]
pub struct L1Node {
    /// Contract calls at its finalized block.
    pub caller: Arc<dyn ContractCaller>,
    /// Its JSON-RPC, in process.
    pub rpc: Option<InProcessRpc>,
}

/// A Taiko node that is running, before anything drives its head.
#[doc(hidden)]
pub struct Started {
    pub launched: Launched,
    /// The node's `eth_`/`net_`/`web3_` and `taiko_` methods, in process.
    pub rpc: InProcessRpc,
    /// Its authenticated methods, in process: the engine API and `taikoAuth_`.
    pub auth: InProcessRpc,
    engine: ConsensusEngineHandle<TaikoEngineTypes>,
}

/// Starts a Taiko chain's node with its indexer, with nothing driving its
/// head yet ([`launch`] starts the head source too).
#[doc(hidden)]
pub async fn start(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
) -> eyre::Result<Started> {
    let id = chain.evm_chain_id()?;
    let spec =
        chain_spec(id).ok_or_else(|| eyre!("chain {} is not a Taiko network this build knows", chain.chain_id))?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;

    let mut chain = chain.clone();
    if chain.bootnodes.is_empty() {
        chain.bootnodes = bootnodes(id).iter().map(|b| (*b).to_owned()).collect();
    }
    let config = launch::node_config(&chain, exec, spec.clone())?;
    let database = launch::open_database_with::<_, TaikoTables>(&config)?;
    let runtime = launch::runtime(exec)?;

    let status = Arc::new(ChainStatus::new(0));
    let setup = IndexerSetup {
        family: Arc::new(TaikoFamily::new(spec.clone())),
        store: store.clone(),
        pipeline: launch::pipeline_config(&chain),
        status: status.clone(),
        trace: chain.trace_native,
        reports,
    };
    // The node's RPC modules, with Taiko's namespaces, for the driver to
    // call in process: `eth_`/`net_`/`web3_` and `taiko_`, and the
    // authenticated engine API and `taikoAuth_`.
    let modules = Arc::new(OnceLock::new());
    let captured = modules.clone();
    let NodeHandle { node, node_exit_future } = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(TaikoNode)
        .install_exex("megarpc", move |ctx| setup.start(ctx))
        .extend_rpc_modules(move |ctx| {
            let provider = ctx.node().provider().clone();
            let taiko = TaikoExt::new(provider.clone()).into_rpc();
            ctx.modules.merge_configured(taiko.clone())?;
            let taiko_auth = TaikoAuthExt::new(
                provider,
                ctx.node().pool().clone(),
                ctx.registry.eth_api().converter().clone(),
                ctx.node().evm_config().clone(),
            );
            ctx.auth_module.merge_auth_methods(taiko_auth.into_rpc())?;
            let mut public = ctx.registry.module_for(&RpcModuleSelection::Standard);
            public.merge(taiko)?;
            let auth = ctx.auth_module.module_mut().clone();
            let _ = captured.set((InProcessRpc::new(public), InProcessRpc::new(auth)));
            Ok(())
        })
        .launch_with_debug_capabilities()
        .await?;

    let (rpc, auth) = modules.get().cloned().ok_or_else(|| eyre!("the node's RPC modules were not set up"))?;
    let engine = node.add_ons_handle.beacon_engine_handle.clone();
    let backend =
        Arc::new(RethBackend::new(node.provider.clone(), node.evm_config.clone(), store.clone(), status.clone()));
    let indexing_caller =
        Arc::new(RethBackend::for_indexing(node.provider.clone(), node.evm_config.clone(), store, status.clone()));
    let launched =
        Launched::new(backend, indexing_caller, status, node_exit_future, runtime, node).with_rpc(Some(rpc.clone()));
    Ok(Started { launched, rpc, auth, engine })
}

/// Starts a Taiko chain's node with its indexer and its head source. `l1`
/// is the co-deployed Ethereum node when `execution.l1.chain_id` names one.
pub async fn launch(
    chain: &ChainConfig,
    store: Arc<ChainStore>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    l1: Option<L1Node>,
) -> eyre::Result<Launched> {
    let Started { launched, rpc, auth, engine } = start(chain, store, reports).await?;
    let id = chain.evm_chain_id()?;
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    let status = launched.status.clone();
    match exec.head.source {
        HeadSourceKind::Native => {
            let inbox = head::inbox(id).ok_or_else(|| eyre!("no Taiko Inbox known for chain {}", chain.chain_id))?;
            let l1_rpc = exec.l1.as_ref().and_then(|l1| l1.rpc.clone());
            match driver::blob_sources(exec)? {
                Some((beacon, blob_server)) => {
                    let l1 = match (l1, l1_rpc) {
                        (Some(L1Node { rpc: Some(rpc), .. }), _) => driver::L1Source::Node(rpc),
                        (Some(_), _) => bail!("the co-deployed L1 serves no in-process RPC"),
                        (None, Some(rpc)) => driver::L1Source::Rpc(rpc),
                        (None, None) => {
                            bail!("Taiko's driver needs execution.l1: a co-deployed Ethereum chain_id or an rpc")
                        }
                    };
                    if !exec.head.rpcs.is_empty() {
                        tracing::warn!(chain = %chain.chain_id, "head.rpcs are not followed: Taiko's driver keeps the head");
                    }
                    let preconf = driver::preconf_network(
                        id,
                        exec.preconf.as_ref(),
                        driver::preconf_port(exec.p2p_port),
                        &exec.datadir,
                    )?;
                    tracing::info!(
                        chain = %chain.chain_id,
                        preconfirmations = preconf.is_some(),
                        "Taiko driver: L1-finalized sync, then derivation from L1"
                    );
                    driver::spawn(driver::DriverSetup {
                        chain_id: id,
                        inbox,
                        l2: rpc,
                        l2_auth: auth,
                        l1,
                        beacon,
                        blob_server,
                        preconf,
                        status: status.clone(),
                    });
                }
                None => {
                    tracing::warn!(
                        chain = %chain.chain_id,
                        "no execution.l1.beacon to read blobs from: following the L1-finalized block only, about half an hour behind"
                    );
                    let l1 = match (l1, l1_rpc) {
                        (Some(l1), _) => head::L1::Node(l1.caller),
                        (None, Some(rpc)) => head::L1::Rpc(JsonRpc::new([rpc])),
                        (None, None) => {
                            bail!("Taiko's head needs execution.l1: a co-deployed Ethereum chain_id or an rpc")
                        }
                    };
                    let tip = (!exec.head.rpcs.is_empty()).then(|| JsonRpc::new(exec.head.rpcs.clone()));
                    let heads = head::follow(l1, inbox, tip, std::time::Duration::from_secs(12));
                    // Blocks come from peers: the engine fetches what it's missing.
                    tokio::spawn(drive(engine, heads, None));
                }
            }
        }
        HeadSourceKind::Target | HeadSourceKind::Dev => {}
        other => bail!("Taiko follows L1 (head source native), not {}", other.as_str()),
    }

    tracing::info!(chain = %chain.chain_id, head = exec.head.source.as_str(), "Taiko node running");
    Ok(launched)
}
