//! Bitcoin for megarpc: Bitcoin Core's validation in process (libbitcoinkernel, Core v32.1,
//! vendored with rust-bitcoinkernel), fed blocks by megarpc's own P2P client, and its active chain
//! followed from genesis into the chain's holdings store: unspent outputs and native balances by
//! address, and a window of recent activity.
//!
//! Every block is validated by Core's rules and indexed once; the kernel then prunes it (down
//! to Core's minimum of 550 MiB of block files by default), so what stays is Core's chainstate
//! (the UTXO set) and megarpc's index. At each height Core's source commits to a UTXO set hash
//! for, the store's set is checked against it.
//!
//! On top: Ordinals inscriptions and Runes as ord indexes them ([`ord`], [`runes`]), and BRC-20
//! with BRC2.0 as OPI does ([`brc20`]), whose Bitcoin lookups a transaction index answers
//! ([`txindex`]).

pub mod blocks;
pub mod brc20;
pub mod content;
pub mod convert;
pub mod follow;
pub mod kernel;
pub mod network;
pub mod ord;
pub mod p2p;
pub mod runes;
pub mod state;
pub mod txindex;
pub mod utxo_hash;

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use async_trait::async_trait;
use eyre::{WrapErr, eyre};
use futures::future::BoxFuture;
use megarpc_config::{ChainConfig, HeadSourceKind};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{
    Address, AssetId, BackendError, BalanceAt, BlockRef, Bytes, CallOutcome, ChainBackend, ChainHealth, Content,
    ContractCaller,
};

pub use follow::{Brc20Observer, Brc20Setup, FollowError, Follower};
pub use kernel::{Kernel, KernelSettings};
pub use network::Network;
pub use p2p::{P2p, P2pSettings, P2pStatus};

/// How long the follower waits for the kernel's next tip before looking anyway.
const IDLE_WAIT: Duration = Duration::from_secs(1);

/// What the API reads about the chain: its health.
#[derive(Default)]
pub struct Status {
    problem: Mutex<Option<String>>,
    caught_up: AtomicBool,
    /// The store's UTXO set isn't Core's (a checked hash differed): nothing it serves is trusted.
    diverged: Mutex<Option<String>>,
}

impl Status {
    fn set(&self, problem: Option<String>, caught_up: bool) {
        *self.problem.lock().expect("status") = problem;
        self.caught_up.store(caught_up, Ordering::Relaxed);
    }
}

struct Backend {
    chain: megarpc_types::ChainId,
    status: Arc<Status>,
    /// Inscriptions' content, with Ordinals.
    content: Option<Arc<content::ContentSource>>,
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

    async fn content(&self, asset: &AssetId) -> Result<Option<Content>, BackendError> {
        let (AssetId::Inscription(id), Some(source)) = (asset, &self.content) else { return Ok(None) };
        let (id, source) = (*id, source.clone());
        // Reading a block (or waiting for a peer's) blocks.
        tokio::task::spawn_blocking(move || source.inscription(&id))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
            .map_err(BackendError::Unavailable)
    }

    fn health(&self) -> ChainHealth {
        if let Some(detail) = self.status.diverged.lock().expect("status").clone() {
            return ChainHealth { healthy: false, detail };
        }
        match self.status.problem.lock().expect("status").clone() {
            Some(detail) => ChainHealth { healthy: false, detail },
            None if !self.status.caught_up.load(Ordering::Relaxed) => {
                ChainHealth { healthy: false, detail: "catching up with the node".to_owned() }
            }
            None => ChainHealth { healthy: true, detail: String::new() },
        }
    }
}

/// The node's settings from the chain's `execution` and `bitcoin` sections.
#[derive(Clone, Debug)]
pub struct NodeSettings {
    pub kernel: KernelSettings,
    pub p2p: P2pSettings,
}

/// Resolves `host:port` peers (a bare host takes the network's port).
fn peers(list: &[String], port: u16) -> eyre::Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for peer in list {
        let with_port = if peer.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) && !peer.ends_with(']')
        {
            peer.clone()
        } else {
            format!("{peer}:{port}")
        };
        out.extend(with_port.to_socket_addrs().wrap_err_with(|| format!("bootnode {peer}"))?);
    }
    Ok(out)
}

pub fn settings(chain: &ChainConfig) -> eyre::Result<NodeSettings> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source != HeadSourceKind::Native {
        eyre::bail!("chain {}: a Bitcoin node follows its own consensus (head.source native)", chain.chain_id);
    }
    let network =
        Network::of(chain.chain_id).ok_or_else(|| eyre!("chain {} isn't a Bitcoin network", chain.chain_id))?;
    let section = chain.bitcoin.clone().unwrap_or_default();
    let threads = exec
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(1).max(1)));
    Ok(NodeSettings {
        kernel: KernelSettings {
            network,
            datadir: exec.datadir.clone(),
            prune_bytes: section.prune_mb() << 20,
            dbcache_bytes: section.dbcache_mb() << 20,
            worker_threads: threads.min(15) as i32,
        },
        p2p: P2pSettings {
            max_peers: section.max_peers(),
            // Every interface, IPv6 and IPv4.
            listen: section.listen().then(|| {
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, exec.p2p_port.unwrap_or(network.params().port)))
            }),
            max_inbound: section.max_inbound(),
            discovery: exec.discovery,
            bootnodes: peers(&chain.bootnodes, network.params().port)?,
            user_agent: section.user_agent(),
            datadir: Some(exec.datadir.clone()),
        },
    })
}

/// A running Bitcoin chain: its kernel, its P2P layer and the follower indexing it.
pub struct Launched {
    pub backend: Arc<dyn ChainBackend>,
    /// Resolves when the node or the follower stops on its own.
    pub exit: BoxFuture<'static, eyre::Result<()>>,
    pub kernel: Arc<Kernel>,
    stop: Arc<AtomicBool>,
    p2p: Arc<Mutex<Option<P2p>>>,
    follower: Option<JoinHandle<()>>,
}

impl Launched {
    pub fn p2p_status(&self) -> Option<P2pStatus> {
        self.p2p.lock().expect("p2p").as_ref().map(P2p::status)
    }

    /// Stops the follower, then the P2P layer; the kernel flushes when the last handle goes.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.kernel.interrupt();
        if let Some(f) = self.follower.take() {
            let _ = f.join();
        }
        if let Some(p2p) = self.p2p.lock().expect("p2p").take() {
            p2p.shutdown();
        }
    }
}

/// Starts the chain's kernel, its P2P layer and its follower.
pub fn launch(chain: &ChainConfig, store: Arc<HoldingsStore>) -> eyre::Result<Launched> {
    launch_with(chain, store, None)
}

/// [`launch`], with BRC-20's hashes told to `observer` block by block.
pub fn launch_with(
    chain: &ChainConfig,
    store: Arc<HoldingsStore>,
    observer: Option<Brc20Observer>,
) -> eyre::Result<Launched> {
    let settings = settings(chain)?;
    let kernel = Arc::new(Kernel::open(&settings.kernel).wrap_err("opening Bitcoin Core's kernel")?);
    let (tip, tip_hash) = kernel.tip();
    tracing::info!(chain = %chain.chain_id, tip, %tip_hash, datadir = %settings.kernel.datadir.display(),
        prune_mb = settings.kernel.prune_bytes >> 20, "Bitcoin Core's kernel loaded");
    let status = Arc::new(Status::default());
    status.set(Some("the node is starting".to_owned()), false);
    let pipeline = HoldingsPipeline::new(
        HoldingsConfig { finality_depth: chain.finality_depth(), ..HoldingsConfig::new(chain.chain_id) },
        store.clone(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let section = chain.bitcoin.clone().unwrap_or_default();
    let mut follower = Follower::new(pipeline, kernel.clone(), settings.kernel.datadir.join("megarpc-utxo-hash"));
    if section.ordinals() {
        follower = follower.with_ordinals();
    }
    if section.runes() {
        follower = follower.with_runes();
    }
    let blocks = blocks::Blocks::new(kernel.clone(), stop.clone());
    let txindex = section.brc20().then(|| txindex::TxIndex::new(store.clone(), blocks.clone()));
    if let Some(txindex) = &txindex {
        let dir = settings.kernel.datadir.join("megarpc-brc20-prog");
        let prog = brc20::prog::Prog::open(&dir, settings.kernel.network, txindex.clone())
            .map_err(|e| eyre!("opening BRC2.0's engine in {}: {e}", dir.display()))?;
        store.set_state_holdings(brc20::holdings::Brc20Holdings::new());
        follower = follower.with_brc20(Brc20Setup {
            heights: brc20::Brc20Heights::of(settings.kernel.network),
            prog: Mutex::new(prog),
            txindex: txindex.clone(),
            observer,
        });
    }
    follower.start().wrap_err("starting the Bitcoin follower")?;
    let p2p = P2p::start(kernel.clone(), settings.p2p.clone()).wrap_err("starting Bitcoin's P2P layer")?;
    blocks.set_fetcher(p2p.fetcher());
    let follower = {
        let (status, stop) = (status.clone(), stop.clone());
        std::thread::Builder::new()
            .name("bitcoin-follower".to_owned())
            .spawn(move || follow(&follower, &status, &stop))
            .wrap_err("starting the Bitcoin follower")?
    };
    let p2p = Arc::new(Mutex::new(Some(p2p)));
    let exit = {
        let (p2p, stop, kernel) = (p2p.clone(), stop.clone(), kernel.clone());
        Box::pin(async move {
            loop {
                tokio_sleep(Duration::from_secs(1)).await;
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                if let Some(fatal) = kernel.events.fatal() {
                    return Err(eyre!("Bitcoin Core's kernel stopped: {fatal}"));
                }
                if p2p.lock().expect("p2p").as_ref().is_none_or(P2p::is_finished) {
                    return Err(eyre!("Bitcoin's P2P layer stopped"));
                }
            }
        }) as BoxFuture<'static, eyre::Result<()>>
    };
    Ok(Launched {
        backend: Arc::new(Backend {
            chain: chain.chain_id,
            status,
            content: section.ordinals().then(|| content::ContentSource::new(store.clone(), blocks.clone())),
        }),
        exit,
        kernel,
        stop,
        p2p,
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

/// The follower's loop: apply what the kernel connects, waking on each new tip.
fn follow(follower: &Follower, status: &Status, stop: &AtomicBool) {
    let chain = follower.store().chain_id();
    let mut failures = 0u32;
    let mut seen = follower.kernel().events.tip.current();
    while !stop.load(Ordering::Relaxed) {
        match follower.step() {
            Ok(report) if report.applied + report.reverted > 0 => {
                failures = 0;
                status.set(None, false);
            }
            Ok(_) => {
                failures = 0;
                let synced = follower.kernel().events.synced();
                status.set(if synced { None } else { Some("the node is syncing".to_owned()) }, synced);
                seen = follower.kernel().events.tip.wait_past(seen, IDLE_WAIT);
            }
            Err(e @ FollowError::UtxoHash { .. }) => {
                tracing::error!(%chain, error = %e, "the store's UTXO set isn't Core's; stopping the follower");
                *status.diverged.lock().expect("status") = Some(e.to_string());
                return;
            }
            Err(FollowError::Kernel(kernel::Error::Pruned(block))) => {
                // The store needs blocks the kernel no longer has: only a fresh start of both
                // (a new datadir and store) can rebuild it.
                let detail = format!(
                    "the store needs block {block}, which the kernel has pruned; delete the node's datadir and \
                     the chain's store to sync again"
                );
                tracing::error!(%chain, "{detail}");
                status.set(Some(detail), false);
                return;
            }
            Err(e) => {
                failures += 1;
                tracing::error!(%chain, error = %e, "following the chain failed");
                status.set(Some(e.to_string()), false);
                std::thread::sleep(Duration::from_secs(1 << failures.min(6)));
            }
        }
    }
}
