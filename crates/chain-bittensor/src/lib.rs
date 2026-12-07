//! Bittensor for megarpc: subtensor's node in process ([`node`]: Substrate's client running
//! subtensor v496's runtime, from subtensor's polkadot-sdk fork), its finalized chain followed into
//! the chain's holdings store for recent activity ([`follow`]), and holdings read from the node's
//! state as the runtime keeps them ([`holdings`]): TAO, and each subnet's alpha staked through each
//! hotkey. The chain's EVM is an EVM chain of its own ([`evm`]), indexed from the same blocks.

// Substrate's service and client errors are large; subtensor's workspace allows it too.
#![allow(clippy::result_large_err)]

pub mod evm;
pub mod follow;
pub mod holdings;
pub mod node;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use async_trait::async_trait;
use eyre::{WrapErr, eyre};
use futures::future::BoxFuture;
use megarpc_config::{BittensorSync, ChainConfig, HeadSourceKind};
use megarpc_index::{HandleReport, HoldingsConfig, HoldingsPipeline};
use megarpc_store::{ChainStore, HoldingsStore};
use megarpc_types::{
    Address, BackendError, BalanceAt, BlockRef, Bytes, CallOutcome, ChainBackend, ChainHealth, ChainId, ContractCaller,
};
use tokio::sync::{mpsc, watch};

pub use follow::{Follower, Progress};
pub use holdings::BittensorHoldings;
pub use node::{Node, NodeSettings, NodeStatus, Sync};

/// How long the follower waits when it is caught up.
const IDLE_WAIT: Duration = Duration::from_secs(1);

/// The chain's health, as the API reads it.
#[derive(Default)]
pub struct Status {
    problem: std::sync::Mutex<Option<String>>,
    caught_up: AtomicBool,
}

impl Status {
    fn set(&self, problem: Option<String>, caught_up: bool) {
        *self.problem.lock().expect("status") = problem;
        self.caught_up.store(caught_up, Ordering::Relaxed);
    }

    fn health(&self) -> ChainHealth {
        match self.problem.lock().expect("status").clone() {
            Some(detail) => ChainHealth { healthy: false, detail },
            None if !self.caught_up.load(Ordering::Relaxed) => {
                ChainHealth { healthy: false, detail: "catching up with the node".to_owned() }
            }
            None => ChainHealth { healthy: true, detail: String::new() },
        }
    }
}

struct Backend {
    chain: megarpc_types::ChainId,
    status: Arc<Status>,
}

#[async_trait]
impl ContractCaller for Backend {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Err(BackendError::Unavailable(format!("chain {}'s EVM isn't served as an EVM chain", self.chain)))
    }
}

#[async_trait]
impl ChainBackend for Backend {
    async fn native_balance(&self, _owner: Address, _at: BlockRef) -> Result<BalanceAt, BackendError> {
        Err(BackendError::Unavailable(format!("chain {}'s balances are in its holdings", self.chain)))
    }

    fn health(&self) -> ChainHealth {
        self.status.health()
    }
}

/// Where the EVM's index goes, when the chain indexes it.
pub struct EvmSetup {
    pub store: Arc<ChainStore>,
    /// Each applied segment's report (the tokens it touched, for metadata).
    pub reports: Option<mpsc::UnboundedSender<HandleReport>>,
}

/// The chain's EVM, as an EVM chain the API serves.
pub struct EvmChain {
    pub chain_id: ChainId,
    pub store: Arc<ChainStore>,
    pub backend: Arc<dyn ChainBackend>,
    pub caller: Arc<dyn ContractCaller>,
    /// The last block indexed (all final).
    pub safe: watch::Receiver<u64>,
}

/// A running Bittensor chain: its node and the follower indexing it.
pub struct Launched {
    pub backend: Arc<dyn ChainBackend>,
    pub evm: Option<EvmChain>,
    /// Resolves when the node or the follower stops on its own.
    pub exit: BoxFuture<'static, eyre::Result<()>>,
    stop: Arc<AtomicBool>,
    node: Arc<std::sync::Mutex<Option<Node>>>,
    follower: Option<JoinHandle<()>>,
}

impl Launched {
    pub fn node_status(&self) -> Option<NodeStatus> {
        self.node.lock().expect("node").as_ref().map(Node::status)
    }

    /// The running node's client and sync service (short-lived clones only).
    pub fn node_handles(&self) -> Option<node::Handles> {
        self.node.lock().expect("node").as_ref().and_then(Node::handles)
    }

    /// Stops the follower, then the node.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(f) = self.follower.take() {
            let _ = f.join();
        }
        if let Some(node) = self.node.lock().expect("node").take() {
            node.shutdown();
        }
    }
}

/// The node's settings from the chain's `execution` and `bittensor` sections.
pub fn settings(chain: &ChainConfig) -> eyre::Result<NodeSettings> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source != HeadSourceKind::Native {
        eyre::bail!("chain {}: a Bittensor node follows its own consensus (head.source native)", chain.chain_id);
    }
    let section = chain.bittensor.clone().unwrap_or_default();
    Ok(NodeSettings {
        chain_id: chain.chain_id,
        datadir: exec.datadir.clone(),
        sync: match section.sync() {
            BittensorSync::Full => Sync::Full,
            BittensorSync::Warp => Sync::Warp,
        },
        p2p_port: exec.p2p_port.unwrap_or(megarpc_config::BittensorSection::DEFAULT_P2P_PORT),
        bootnodes: chain.bootnodes.clone(),
        discovery: exec.discovery,
        in_peers: section.in_peers(),
        out_peers: section.out_peers(),
        threads: exec.threads.unwrap_or(4),
        trie_cache_mb: section.trie_cache_mb(),
    })
}

/// Starts the chain's node and its follower, and the EVM's index with `evm`.
pub fn launch(chain: &ChainConfig, store: Arc<HoldingsStore>, evm: Option<EvmSetup>) -> eyre::Result<Launched> {
    let settings = settings(chain)?;
    let evm_chain = match &evm {
        Some(_) if settings.sync != Sync::Full => {
            eyre::bail!("chain {}: the EVM's index needs bittensor.sync: full", chain.chain_id)
        }
        Some(_) => Some(
            evm::evm_chain_id(chain.chain_id)
                .ok_or_else(|| eyre!("chain {} has no EVM megarpc knows", chain.chain_id))?,
        ),
        None => None,
    };
    let tap = node::tap::Tap::new(evm.is_some());
    let node = Node::start(settings.clone(), tap.clone()).wrap_err("starting the Bittensor node")?;
    store.set_state_holdings(BittensorHoldings::new(node.cell()));
    let status = Arc::new(Status::default());
    status.set(Some("the node is starting".to_owned()), false);
    let pipeline = HoldingsPipeline::new(
        HoldingsConfig { finality_depth: chain.finality_depth(), ..HoldingsConfig::new(chain.chain_id) },
        store,
    );
    let (evm_index, evm) = match (evm, evm_chain) {
        (Some(setup), Some(evm_id)) => {
            let state = Arc::new(evm::EvmState::new(
                evm_id,
                node.cell(),
                setup.store.clone(),
                Arc::new(evm::EvmStatus::default()),
                status.clone(),
            ));
            let index = Arc::new(
                evm::EvmIndex::new(state.clone(), chain.finality_depth(), setup.reports)
                    .wrap_err("starting the EVM's index")?,
            );
            let chain = EvmChain {
                chain_id: evm_id,
                store: setup.store,
                backend: state.clone(),
                caller: state,
                safe: index.subscribe_applied(),
            };
            (Some(index), Some(chain))
        }
        _ => (None, None),
    };
    let follower = Follower::new(pipeline, tap, settings.sync, evm_index);
    let stop = Arc::new(AtomicBool::new(false));
    let cell = node.cell();
    let follower = {
        let (status, stop) = (status.clone(), stop.clone());
        std::thread::Builder::new()
            .name("bittensor-follower".to_owned())
            .spawn(move || follow_loop(&follower, &cell, &status, &stop))
            .wrap_err("starting the Bittensor follower")?
    };
    let node = Arc::new(std::sync::Mutex::new(Some(node)));
    let exit = {
        let (node, stop) = (node.clone(), stop.clone());
        Box::pin(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                if let Some(reason) = node.lock().expect("node").as_ref().and_then(Node::exit_reason) {
                    return Err(eyre!("the Bittensor node stopped: {reason}"));
                }
            }
        }) as BoxFuture<'static, eyre::Result<()>>
    };
    Ok(Launched {
        backend: Arc::new(Backend { chain: chain.chain_id, status }),
        evm,
        exit,
        stop,
        node,
        follower: Some(follower),
    })
}

/// The follower's loop: apply finalized blocks as the node finalizes them.
fn follow_loop(follower: &Follower, cell: &node::HandlesCell, status: &Status, stop: &AtomicBool) {
    let mut failures = 0u32;
    while !stop.load(Ordering::Relaxed) {
        let Some(node) = cell.get() else {
            status.set(Some("the node is starting".to_owned()), false);
            std::thread::sleep(IDLE_WAIT);
            continue;
        };
        match follower.step(&node) {
            Ok(Progress::Moved(_)) => {
                failures = 0;
                status.set(None, false);
            }
            Ok(Progress::CaughtUp) => {
                failures = 0;
                let synced = !sp_consensus::SyncOracle::is_major_syncing(&*node.sync);
                let problem = follower.undecoded().map(|b| {
                    format!("block {b}'s events don't decode with megarpc's runtime: its activity isn't indexed")
                });
                status.set(problem, synced);
                drop(node);
                std::thread::sleep(IDLE_WAIT);
            }
            Ok(Progress::Waiting) => {
                status.set(Some("the node is warp syncing".to_owned()), false);
                drop(node);
                std::thread::sleep(IDLE_WAIT);
            }
            Err(e) => {
                failures += 1;
                tracing::warn!(error = %e, failures, "the Bittensor follower failed a step");
                status.set(Some(e.to_string()), false);
                drop(node);
                std::thread::sleep(IDLE_WAIT * failures.min(30));
            }
        }
    }
}
