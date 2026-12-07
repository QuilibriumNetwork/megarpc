//! subtensor's node in process: Substrate's client running subtensor's runtime, on its own
//! threads, the way subtensor's node runs (`service`), restarted in BABE mode once its chain
//! moves there.
//!
//! - Configured without sc-cli: ParityDB under the datadir, the chain spec subtensor ships,
//!   state kept for [`STATE_KEPT`] finalized blocks (more than the follower is ever let fall
//!   behind, see [`tap`]), block bodies for as many, no RPC servers, no telemetry, no keys.
//! - Sync: **full** (every block from genesis executed, so the whole chain's events and EVM
//!   receipts pass through the follower) or **warp** (to the finalized state by GRANDPA proofs;
//!   nothing before it).
//! - Each start runs in a fresh tokio runtime, shut down before the next (which releases the
//!   database), as upstream's runner does.

pub mod chain_spec;
pub mod client;
pub mod consensus;
mod evm_import;
mod service;
pub mod tap;
mod warp;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use megarpc_types::ChainId;
use node_subtensor_runtime::opaque::Block;
use sc_client_api::HeaderBackend;
use sc_network_sync::SyncingService;
use sc_service::Configuration;
use sc_service::config::{
    BasePath, BlocksPruning, DatabaseSource, ExecutorConfiguration, KeystoreConfig, MultiaddrWithPeerId,
    NetworkConfiguration, NodeKeyConfig, PruningMode, Role, RpcBatchRequestConfig, RpcConfiguration, SetConfig,
    SyncMode, TransportConfig, WasmExecutionMethod, WasmtimeInstantiationStrategy,
};
use sp_consensus::SyncOracle;

use client::FullClient;
use consensus::Mechanism;

/// Finalized blocks whose state (and body) the node keeps.
pub const STATE_KEPT: u32 = 4096;
/// What the node calls itself to peers: what subtensor's node does.
const IMPL_NAME: &str = "Subtensor Node";
const IMPL_VERSION: &str = "v496";
/// Upstream's heap pages override (node/src/command.rs `customise_config`).
const HEAP_PAGES: u64 = 60_000;

/// How the node catches up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sync {
    /// Every block from genesis, executed.
    Full,
    /// The finalized state, by GRANDPA proofs; history isn't kept.
    Warp,
}

#[derive(Clone, Debug)]
pub struct NodeSettings {
    pub chain_id: ChainId,
    pub datadir: PathBuf,
    pub sync: Sync,
    pub p2p_port: u16,
    /// Peers beyond the chain spec's bootnodes (multiaddresses with a peer id).
    pub bootnodes: Vec<String>,
    /// Find peers through the DHT; off, only the bootnodes.
    pub discovery: bool,
    pub in_peers: u32,
    pub out_peers: u32,
    /// Runtime worker threads.
    pub threads: usize,
    pub trie_cache_mb: usize,
}

/// What the rest of megarpc reads the running node through. Short-lived clones only: a restart
/// waits for the database to be released.
#[derive(Clone)]
pub struct Handles {
    pub client: Arc<FullClient>,
    pub sync: Arc<SyncingService<Block>>,
}

/// Where the running node's handles are, for whatever reads it outside the node.
#[derive(Clone, Default)]
pub struct HandlesCell(Arc<RwLock<Option<Handles>>>);

impl HandlesCell {
    /// The running node's handles; `None` while it starts or restarts.
    pub fn get(&self) -> Option<Handles> {
        self.0.read().expect("handles").clone()
    }

    fn set(&self, handles: Option<Handles>) {
        *self.0.write().expect("handles") = handles;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatus {
    pub peers: usize,
    pub best: u64,
    pub finalized: u64,
    pub major_syncing: bool,
    pub mechanism: Option<&'static str>,
}

pub struct Node {
    handles: HandlesCell,
    mechanism: Arc<Mutex<Option<Mechanism>>>,
    stop: tokio::sync::watch::Sender<bool>,
    exit: Arc<Mutex<Option<String>>>,
    thread: Option<JoinHandle<()>>,
}

impl Node {
    /// Starts the node on its own thread; `tap` takes each imported block's data.
    pub fn start(settings: NodeSettings, tap: Arc<tap::Tap>) -> std::io::Result<Self> {
        let handles = HandlesCell::default();
        let mechanism = Arc::new(Mutex::new(None));
        let exit = Arc::new(Mutex::new(None));
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let thread = {
            let (handles, mechanism, exit) = (handles.clone(), mechanism.clone(), exit.clone());
            std::thread::Builder::new().name("bittensor-node".to_owned()).spawn(move || {
                let reason = match run(&settings, &tap, &handles, &mechanism, stopped) {
                    Ok(()) => "stopped".to_owned(),
                    Err(e) => {
                        tracing::error!(chain = %settings.chain_id, error = %e, "the Bittensor node stopped");
                        e
                    }
                };
                *exit.lock().expect("exit") = Some(reason);
            })?
        };
        Ok(Self { handles, mechanism, stop, exit, thread: Some(thread) })
    }

    pub fn handles(&self) -> Option<Handles> {
        self.handles.get()
    }

    pub fn cell(&self) -> HandlesCell {
        self.handles.clone()
    }

    pub fn status(&self) -> NodeStatus {
        let mechanism = self.mechanism.lock().expect("mechanism").map(|m| match m {
            Mechanism::Aura => "aura",
            Mechanism::Babe => "babe",
        });
        match self.handles() {
            Some(h) => {
                let info = h.client.info();
                NodeStatus {
                    peers: h.sync.num_connected_peers(),
                    best: u64::from(info.best_number),
                    finalized: u64::from(info.finalized_number),
                    major_syncing: h.sync.is_major_syncing(),
                    mechanism,
                }
            }
            None => NodeStatus { mechanism, ..NodeStatus::default() },
        }
    }

    /// Why the node stopped, once it has.
    pub fn exit_reason(&self) -> Option<String> {
        self.exit.lock().expect("exit").clone()
    }

    pub fn shutdown(mut self) {
        self.stop_now();
    }

    fn stop_now(&mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop_now();
    }
}

fn run(
    settings: &NodeSettings,
    tap: &Arc<tap::Tap>,
    handles: &HandlesCell,
    mechanism_now: &Mutex<Option<Mechanism>>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let mut mechanism = Mechanism::Babe;
    let mut lock_retries = 0u32;
    loop {
        if *stopped.borrow() {
            return Ok(());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(settings.threads.max(2))
            .thread_name("bittensor")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let config = configuration(settings, runtime.handle().clone())?;
        let switch = Arc::new(AtomicBool::new(false));
        let skip_backfill = settings.sync == Sync::Warp;
        let started = runtime.block_on(service::start(config, mechanism, skip_backfill, switch.clone(), tap.clone()));
        let mut running = match started {
            Ok(r) => r,
            Err(e) if mechanism == Mechanism::Babe && consensus::not_on_babe(&e) => {
                tracing::info!(chain = %settings.chain_id, "the Bittensor runtime isn't on BABE yet: running in Aura mode");
                mechanism = Mechanism::Aura;
                runtime.shutdown_timeout(Duration::from_secs(60));
                continue;
            }
            Err(e) if is_locked(&e) && lock_retries < 30 => {
                // The last run's database is still being released.
                lock_retries += 1;
                runtime.shutdown_timeout(Duration::from_secs(60));
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        lock_retries = 0;
        *mechanism_now.lock().expect("mechanism") = Some(mechanism);
        handles.set(Some(Handles { client: running.client.clone(), sync: running.sync.clone() }));
        tracing::info!(chain = %settings.chain_id, ?mechanism, "the Bittensor node is running");
        let ended = runtime.block_on(async {
            tokio::select! {
                r = running.task_manager.future() => Some(r.map_err(|e| e.to_string())),
                _ = stopped.wait_for(|s| *s) => None,
            }
        });
        handles.set(None);
        // Dropping the task manager tells every task to end; the runtime's shutdown waits for them.
        drop(running);
        runtime.shutdown_timeout(Duration::from_secs(60));
        match ended {
            None => return Ok(()),
            Some(_) if switch.load(Ordering::SeqCst) => mechanism = Mechanism::Babe,
            Some(Ok(())) => return Err("the node's tasks ended".to_owned()),
            Some(Err(e)) => return Err(e),
        }
    }
}

fn is_locked(error: &sc_service::Error) -> bool {
    matches!(error, sc_service::Error::Client(sp_blockchain::Error::Backend(m)) if m.to_lowercase().contains("lock"))
}

/// The node's configuration, as sc-cli would build it for these settings.
fn configuration(settings: &NodeSettings, tokio_handle: tokio::runtime::Handle) -> Result<Configuration, String> {
    let chain_spec = chain_spec::load(settings.chain_id)?;
    let base_path = BasePath::new(settings.datadir.clone());
    let config_dir = base_path.config_dir(chain_spec.id());
    let net_dir = config_dir.join("network");
    let node_name = format!("node-{:08x}", random_u32());
    let mut network = NetworkConfiguration::new(
        node_name,
        format!("{IMPL_NAME}/{IMPL_VERSION}"),
        NodeKeyConfig::Ed25519(sc_network::config::Secret::File(net_dir.join("secret_ed25519"))),
        Some(net_dir),
    );
    let port = settings.p2p_port;
    network.listen_addresses = vec![
        format!("/ip6/::/tcp/{port}").parse().map_err(|e| format!("listen address: {e}"))?,
        format!("/ip4/0.0.0.0/tcp/{port}").parse().map_err(|e| format!("listen address: {e}"))?,
    ];
    let mut bootnodes: Vec<MultiaddrWithPeerId> = Vec::new();
    for b in &settings.bootnodes {
        bootnodes.push(b.parse().map_err(|e| format!("bootnode {b}: {e}"))?);
    }
    if settings.discovery {
        network.boot_nodes = chain_spec.boot_nodes().to_vec();
        network.boot_nodes.extend(bootnodes);
    } else {
        network.default_peers_set.reserved_nodes = bootnodes;
        network.default_peers_set.non_reserved_mode = sc_network::config::NonReservedPeerMode::Deny;
    }
    network.default_peers_set =
        SetConfig { in_peers: settings.in_peers, out_peers: settings.out_peers, ..network.default_peers_set };
    network.transport = TransportConfig::Normal { enable_mdns: false, allow_private_ip: !settings.discovery };
    network.sync_mode = match settings.sync {
        Sync::Full => SyncMode::Full,
        Sync::Warp => SyncMode::Warp,
    };
    Ok(Configuration {
        impl_name: IMPL_NAME.to_owned(),
        impl_version: IMPL_VERSION.to_owned(),
        role: Role::Full,
        tokio_handle,
        transaction_pool: Default::default(),
        network,
        keystore: KeystoreConfig::InMemory,
        database: DatabaseSource::ParityDb { path: config_dir.join("paritydb").join("full") },
        trie_cache_maximum_size: Some(settings.trie_cache_mb << 20),
        warm_up_trie_cache: None,
        state_pruning: Some(PruningMode::blocks_pruning(STATE_KEPT)),
        blocks_pruning: BlocksPruning::Some(STATE_KEPT),
        chain_spec: Box::new(chain_spec),
        executor: ExecutorConfiguration {
            wasm_method: WasmExecutionMethod::Compiled {
                instantiation_strategy: WasmtimeInstantiationStrategy::PoolingCopyOnWrite,
            },
            max_runtime_instances: 8,
            default_heap_pages: Some(HEAP_PAGES),
            runtime_cache_size: 2,
        },
        wasm_runtime_overrides: None,
        rpc: RpcConfiguration {
            addr: None,
            max_connections: 0,
            cors: None,
            methods: Default::default(),
            max_request_size: 0,
            max_response_size: 0,
            id_provider: None,
            max_subs_per_conn: 0,
            port: 0,
            message_buffer_capacity: 0,
            batch_config: RpcBatchRequestConfig::Disabled,
            rate_limit: None,
            rate_limit_whitelisted_ips: Vec::new(),
            rate_limit_trust_proxy_headers: false,
        },
        prometheus_config: None,
        telemetry_endpoints: None,
        offchain_worker: Default::default(),
        force_authoring: false,
        disable_grandpa: false,
        dev_key_seed: None,
        tracing_targets: None,
        tracing_receiver: Default::default(),
        announce_block: true,
        data_path: config_dir,
        base_path,
    })
}

fn random_u32() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64));
    h.finish() as u32
}
