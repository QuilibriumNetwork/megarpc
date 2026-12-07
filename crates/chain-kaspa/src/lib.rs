//! Kaspa for megarpc: rusty-kaspa's node in process, pruned as it runs by default, and its selected
//! chain followed into the chain's holdings store: the unspent outputs and native balances by
//! address, exact from the pruning point's UTXO set onward, and a window of recent activity.
//!
//! KRC-20, which lives outside consensus, starts from Kasplex's snapshot and follows the same
//! chain blocks with Kasplex's own contracts (see [`krc20`]).

pub mod convert;
pub mod follow;
pub mod kcc20;
pub mod krc20;
pub mod node;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use async_trait::async_trait;
use eyre::{WrapErr, eyre};
use futures::future::BoxFuture;
use kaspa_consensus_notify::notification::Notification;
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{
    Address, BackendError, BalanceAt, BlockRef, Bytes, CallOutcome, ChainBackend, ChainHealth, ContractCaller,
};
use parking_lot::Mutex;

pub use follow::{FollowError, Follower};
pub use kcc20::{Combined, Kcc20, Kcc20Config, Kcc20Holdings};
pub use krc20::{Krc20, Krc20Config, Krc20Holdings};
pub use node::{KaspaNode, NodeSettings, network};

/// Chain blocks read per follower step.
const STEP_BLOCKS: usize = 1000;
/// How long the follower waits for the node's next sink change before looking anyway.
const IDLE_WAIT: Duration = Duration::from_secs(1);
/// How long before trying Kasplex's snapshot again after it failed (each try downloads it all).
const SNAPSHOT_RETRY: Duration = Duration::from_secs(300);
/// How often KRC-20's checkpoint is checked against Kasplex's API while following.
const AUDIT_EVERY: Duration = Duration::from_secs(600);

/// What the API reads about the chain: its health. (Its holdings are in its store; it has no
/// EVM state to read.)
#[derive(Default)]
pub struct Status {
    problem: Mutex<Option<String>>,
    caught_up: AtomicBool,
    /// KRC-20's state isn't Kasplex's (its checkpoint differs from Kasplex's API's).
    diverged: Mutex<Option<String>>,
}

impl Status {
    fn set(&self, problem: Option<String>, caught_up: bool) {
        *self.problem.lock() = problem;
        self.caught_up.store(caught_up, Ordering::Relaxed);
    }
}

struct Backend {
    chain: megarpc_types::ChainId,
    status: Arc<Status>,
}

#[async_trait]
impl ContractCaller for Backend {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Err(BackendError::Unavailable(format!("chain {} has no contracts to call", self.chain)))
    }
}

#[async_trait]
impl ChainBackend for Backend {
    async fn native_balance(&self, _owner: Address, _at: BlockRef) -> Result<BalanceAt, BackendError> {
        Err(BackendError::Unavailable(format!("chain {}'s balances are in its holdings", self.chain)))
    }

    fn health(&self) -> ChainHealth {
        if let Some(detail) = self.status.diverged.lock().clone() {
            return ChainHealth { healthy: false, detail };
        }
        match self.status.problem.lock().clone() {
            Some(detail) => ChainHealth { healthy: false, detail },
            None if !self.status.caught_up.load(Ordering::Relaxed) => {
                ChainHealth { healthy: false, detail: "catching up with the node".to_owned() }
            }
            None => ChainHealth { healthy: true, detail: String::new() },
        }
    }
}

/// A running Kaspa chain: its node and the follower indexing it.
pub struct Launched {
    pub backend: Arc<dyn ChainBackend>,
    /// Resolves when the node or the follower stops on its own.
    pub exit: BoxFuture<'static, eyre::Result<()>>,
    stop: Arc<AtomicBool>,
    node: Arc<Mutex<Option<KaspaNode>>>,
    follower: Option<JoinHandle<()>>,
}

/// What the node reports of itself.
#[derive(Clone, Copy, Debug)]
pub struct NodeStatus {
    pub peers: usize,
    pub ibd_running: bool,
    pub sink_blue_score: u64,
}

/// KRC-20's settings for a chain, if it follows KRC-20 (Kaspa chains do unless their `krc20`
/// section turns it off): Kasplex's endpoints, or the section's.
pub fn krc20_config(chain: &ChainConfig) -> eyre::Result<Option<Krc20Config>> {
    if !chain.krc20_enabled() {
        return Ok(None);
    }
    let section = chain.krc20.clone().unwrap_or_default();
    let mut config = match Krc20Config::kasplex(chain.chain_id) {
        Some(c) => c,
        None if section.seed.is_some() => {
            Krc20Config { chain_id: chain.chain_id, seed: String::new(), api: String::new() }
        }
        None => eyre::bail!("chain {}: Kasplex serves no KRC-20 snapshot for it; set krc20.seed", chain.chain_id),
    };
    if let Some(seed) = section.seed {
        config.seed = seed;
    }
    if let Some(api) = section.api {
        config.api = api;
    }
    Ok(Some(config))
}

/// KCC-20's settings for a chain, if it follows KCC-20 (Kaspa chains do unless their `kcc20`
/// section turns it off): the network's public REST API as its archive, or the section's.
pub fn kcc20_config(chain: &ChainConfig) -> Option<Kcc20Config> {
    if !chain.kcc20_enabled() {
        return None;
    }
    let mut config = Kcc20Config::public(chain.chain_id).unwrap_or(Kcc20Config { api: String::new() });
    if let Some(api) = chain.kcc20.as_ref().and_then(|k| k.api.clone()) {
        config.api = api;
    }
    Some(config)
}

impl Launched {
    /// The node's peers and sync, if it is running.
    pub fn node_status(&self) -> Option<NodeStatus> {
        let node = self.node.lock();
        let node = node.as_ref()?;
        let instance = node.consensus_manager.consensus();
        let session = futures::executor::block_on(instance.session_blocking());
        Some(NodeStatus {
            peers: node.flow_context.hub().active_peers_len(),
            ibd_running: node.flow_context.is_ibd_running(),
            sink_blue_score: session.get_sink_blue_score(),
        })
    }

    /// Stops the follower, then the node.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(follower) = self.follower.take() {
            let _ = follower.join();
        }
        if let Some(node) = self.node.lock().take() {
            node.shutdown();
        }
    }
}

/// The node's settings from the chain's `execution` section.
pub fn settings(chain: &ChainConfig) -> eyre::Result<NodeSettings> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source != HeadSourceKind::Native {
        eyre::bail!("chain {}: a Kaspa node follows its own consensus (head.source native)", chain.chain_id);
    }
    Ok(NodeSettings {
        network: network(chain.chain_id).ok_or_else(|| eyre!("chain {} isn't a Kaspa network", chain.chain_id))?,
        datadir: exec.datadir.clone(),
        p2p_port: exec.p2p_port,
        add_peers: chain.bootnodes.clone(),
        discovery: exec.discovery,
        async_threads: exec.threads.unwrap_or(4),
    })
}

/// Starts the chain's node and its follower.
pub fn launch(chain: &ChainConfig, store: Arc<HoldingsStore>) -> eyre::Result<Launched> {
    let settings = settings(chain)?;
    let node = KaspaNode::start(&settings)?;
    let status = Arc::new(Status::default());
    status.set(Some("the node is starting".to_owned()), false);
    let pipeline = HoldingsPipeline::new(
        HoldingsConfig { finality_depth: chain.finality_depth(), ..HoldingsConfig::new(chain.chain_id) },
        store,
    );
    let mut follower = Follower::new(pipeline, STEP_BLOCKS);
    let mut holdings: Vec<Arc<dyn megarpc_store::StateHoldings>> = Vec::new();
    if let Some(config) = krc20_config(chain)? {
        holdings.push(Krc20Holdings::new());
        follower = follower.with_krc20(Krc20::new(config).wrap_err("loading Kasplex's KRC-20 contracts")?);
    }
    if let Some(config) = kcc20_config(chain) {
        holdings.push(Kcc20Holdings::new());
        follower = follower.with_kcc20(Kcc20::new(config));
    }
    if !holdings.is_empty() {
        follower.store().set_state_holdings(Arc::new(Combined(holdings)));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let handles = Handles {
        consensus_manager: node.consensus_manager.clone(),
        rule_engine: node.mining_rule_engine.clone(),
        notifications: node.notifications.clone(),
    };
    let follower = {
        let (status, stop) = (status.clone(), stop.clone());
        std::thread::Builder::new()
            .name("kaspa-follower".to_owned())
            .spawn(move || follow(&follower, &handles, &status, &stop))
            .wrap_err("starting the Kaspa follower")?
    };
    let node = Arc::new(Mutex::new(Some(node)));
    let exit = {
        let (node, stop) = (node.clone(), stop.clone());
        Box::pin(async move {
            loop {
                tokio_sleep(Duration::from_secs(1)).await;
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                if node.lock().as_ref().is_none_or(KaspaNode::is_finished) {
                    return Err(eyre!("the Kaspa node stopped"));
                }
            }
        }) as BoxFuture<'static, eyre::Result<()>>
    };
    Ok(Launched {
        backend: Arc::new(Backend { chain: chain.chain_id, status }),
        exit,
        stop,
        node,
        follower: Some(follower),
    })
}

/// A sleep that needs no async runtime of its own.
async fn tokio_sleep(d: Duration) {
    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(d);
        let _ = tx.send(());
    });
    let _ = rx.await;
}

struct Handles {
    consensus_manager: Arc<kaspa_consensusmanager::ConsensusManager>,
    rule_engine: Arc<kaspa_p2p_mining::rule_engine::MiningRuleEngine>,
    notifications: async_channel::Receiver<Notification>,
}

enum Progress {
    /// Blocks applied or reverted: look again at once.
    Moved,
    /// Caught up with the node's sink.
    CaughtUp,
    /// The node is still syncing; the store waits to start.
    Syncing,
    /// The store needs Kasplex's KRC-20 snapshot (taken without holding the node's session).
    NeedsSnapshot,
}

/// The follower's loop: start the store once the node is synced, then follow its chain, waking
/// on each sink change.
fn follow(follower: &Follower, handles: &Handles, status: &Status, stop: &AtomicBool) {
    let mut failures = 0u32;
    let mut audited = std::time::Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if let Some(k) = follower.krc20()
            && audited.elapsed() >= AUDIT_EVERY
        {
            audited = std::time::Instant::now();
            audit_krc20(follower, k, status);
        }
        if drain(&handles.notifications) {
            tracing::warn!(chain = %follower.store().chain_id(), "the node's UTXO set was replaced: starting over");
            if let Err(e) = follower.store().clear() {
                status.set(Some(format!("clearing the store: {e}")), false);
            }
        }
        let instance = handles.consensus_manager.consensus();
        let session = futures::executor::block_on(instance.session_blocking());
        let result = (|| -> follow::Result<Progress> {
            if !follower.started()? {
                let synced = handles.rule_engine.is_nearly_synced(session.get_sink_daa_score_timestamp());
                if !synced || !session.is_pruning_utxoset_stable() {
                    return Ok(Progress::Syncing);
                }
                if follower.needs_snapshot()? {
                    return Ok(Progress::NeedsSnapshot);
                }
                follower.import(&*session)?;
                return Ok(Progress::Moved);
            }
            let report = follower.step(&*session)?;
            Ok(if report.applied + report.reverted == 0 { Progress::CaughtUp } else { Progress::Moved })
        })();
        drop(session);
        let result = match result {
            Ok(Progress::NeedsSnapshot) => {
                status.set(Some("downloading Kasplex's KRC-20 snapshot".to_owned()), false);
                follower.take_snapshot().map(|()| Progress::Moved)
            }
            other => other,
        };
        match result {
            Ok(Progress::Moved) => {
                failures = 0;
                status.set(None, false);
            }
            Ok(Progress::CaughtUp) => {
                failures = 0;
                status.set(None, true);
                wait(&handles.notifications, stop);
            }
            Ok(Progress::Syncing) => {
                status.set(Some("the node is syncing".to_owned()), false);
                wait(&handles.notifications, stop);
            }
            Ok(Progress::NeedsSnapshot) => unreachable!("taken above"),
            Err(e @ FollowError::Krc20(krc20::Error::Snapshot(_))) if !follower.started().unwrap_or(true) => {
                tracing::error!(chain = %follower.store().chain_id(), error = %e,
                    "Kasplex's KRC-20 snapshot can't be used; trying again in {}s", SNAPSHOT_RETRY.as_secs());
                status.set(Some(e.to_string()), false);
                sleep_unless_stopped(SNAPSHOT_RETRY, stop);
            }
            Err(FollowError::Unfollowable(why)) => {
                tracing::warn!(chain = %follower.store().chain_id(), %why, "starting over from the node's pruning point");
                if let Err(e) = follower.store().clear() {
                    status.set(Some(format!("clearing the store: {e}")), false);
                }
            }
            Err(e) => {
                failures += 1;
                tracing::error!(chain = %follower.store().chain_id(), error = %e, "following the chain failed");
                status.set(Some(e.to_string()), false);
                std::thread::sleep(Duration::from_secs(1 << failures.min(6)));
            }
        }
    }
}

/// Takes the pending notifications; true if one says the node's UTXO set was replaced.
fn drain(notifications: &async_channel::Receiver<Notification>) -> bool {
    let mut replaced = false;
    while let Ok(n) = notifications.try_recv() {
        replaced |= matches!(n, Notification::PruningPointUtxoSetOverride(_));
    }
    replaced
}

/// Compares KRC-20's checkpoint with Kasplex's API, flagging the chain unhealthy if they differ.
fn audit_krc20(follower: &Follower, k: &Krc20, status: &Status) {
    let chain = follower.store().chain_id();
    let head = match krc20::Head::load(follower.store()) {
        Ok(Some(head)) => head,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(%chain, error = %e, "reading the KRC-20 head");
            return;
        }
    };
    match krc20::audit::audit(k.config(), &head) {
        Ok(krc20::audit::Audit::Agrees { op_score }) => {
            tracing::info!(%chain, op = op_score, checkpoint = %head.checkpoint, "KRC-20's checkpoint is Kasplex's");
            *status.diverged.lock() = None;
        }
        Ok(krc20::audit::Audit::Pending) => {}
        Ok(krc20::audit::Audit::Diverged { op_score, ours, kasplex }) => {
            let detail =
                format!("KRC-20 differs from Kasplex at op {op_score}: checkpoint {ours}, Kasplex's {kasplex}");
            tracing::error!(%chain, "{detail}");
            *status.diverged.lock() = Some(detail);
        }
        Err(e) => tracing::warn!(%chain, error = %e, "checking KRC-20 against Kasplex's API"),
    }
}

fn sleep_unless_stopped(d: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(200);
    let mut waited = Duration::ZERO;
    while waited < d && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(step);
        waited += step;
    }
}

/// Waits for the node's next notification, for at most [`IDLE_WAIT`].
fn wait(notifications: &async_channel::Receiver<Notification>, stop: &AtomicBool) {
    let step = Duration::from_millis(20);
    let mut waited = Duration::ZERO;
    while waited < IDLE_WAIT && notifications.is_empty() && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(step);
        waited += step;
    }
}
