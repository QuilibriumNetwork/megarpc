//! Starting a family's embedded node: its reth configuration, runtime and
//! database, and the handle the binary keeps while it runs.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use eyre::{WrapErr, eyre};
use megarpc_config::{ChainConfig, ExecutionConfig, ExecutionMode, HeadSourceKind};
use megarpc_index::{NativeMode, PipelineConfig};
use megarpc_types::{ChainBackend, ContractCaller};
use reth_chainspec::EthChainSpec;
use reth_db::DatabaseEnv;
use reth_node_core::args::{DatadirArgs, DiscoveryArgs, NetworkArgs, PruningArgs, RpcServerArgs};
use reth_node_core::dirs::{DataDirPath, MaybePlatformPath};
use reth_node_core::node_config::NodeConfig;
use reth_tasks::{RayonConfig, Runtime, RuntimeBuilder, RuntimeConfig, TokioConfig};

use crate::{ChainStatus, InProcessRpc};

/// A running node with its indexer.
pub struct Launched {
    /// State reads for the API.
    pub backend: Arc<dyn ChainBackend>,
    /// Contract calls for metadata resolution, which tolerate the latest
    /// state while the node's history is still being indexed.
    pub indexing_caller: Arc<dyn ContractCaller>,
    pub status: Arc<ChainStatus>,
    /// The node's standard JSON-RPC (`eth_`, `net_`, `web3_`), callable in
    /// process: what a co-deployed L2's derivation reads its L1 through.
    pub rpc: Option<InProcessRpc>,
    /// Resolves when the node stops on its own (a critical task failed).
    pub exit: Pin<Box<dyn Future<Output = eyre::Result<()>> + Send>>,
    runtime: Runtime,
    /// Keeps the node's handles alive.
    _node: Box<dyn Any + Send + Sync>,
}

impl Launched {
    pub fn new(
        backend: Arc<dyn ChainBackend>,
        indexing_caller: Arc<dyn ContractCaller>,
        status: Arc<ChainStatus>,
        exit: impl Future<Output = eyre::Result<()>> + Send + 'static,
        runtime: Runtime,
        node: impl Any + Send + Sync,
    ) -> Self {
        Self { backend, indexing_caller, status, rpc: None, exit: Box::pin(exit), runtime, _node: Box::new(node) }
    }

    pub fn with_rpc(mut self, rpc: Option<InProcessRpc>) -> Self {
        self.rpc = rpc;
        self
    }

    /// Stops the node gracefully: its engine writes the blocks it holds in
    /// memory to disk before exiting.
    pub async fn shutdown(self) {
        let runtime = self.runtime;
        let done =
            tokio::task::spawn_blocking(move || runtime.graceful_shutdown_with_timeout(Duration::from_secs(60))).await;
        if !matches!(done, Ok(true)) {
            tracing::warn!("node did not shut down within a minute");
        }
    }
}

/// Maps megarpc's execution settings to reth's node configuration. Head
/// sources are the family's to check and start; only `dev` and `target`
/// change the node's own configuration.
pub fn node_config<C: EthChainSpec>(
    chain: &ChainConfig,
    exec: &ExecutionConfig,
    spec: Arc<C>,
) -> eyre::Result<NodeConfig<C>> {
    let mut config = NodeConfig::new(spec).with_datadir_args(DatadirArgs {
        datadir: MaybePlatformPath::<DataDirPath>::from(exec.datadir.clone()),
        ..Default::default()
    });

    let mut network = NetworkArgs::default();
    // devp2p and discv4 share the configured port; discv5 takes the next.
    if let Some(port) = exec.p2p_port {
        network.port = port;
        network.discovery.port = port;
        network.discovery.discv5_port = Some(port + 1);
        network.discovery.discv5_port_ipv6 = Some(port + 1);
    }
    if !exec.discovery {
        network.discovery = DiscoveryArgs { disable_discovery: true, ..Default::default() };
    }
    if !chain.bootnodes.is_empty() {
        let peers = chain
            .bootnodes
            .iter()
            .map(|b| b.parse().map_err(|e| eyre!("bootnode {b}: {e}")))
            .collect::<eyre::Result<Vec<_>>>()?;
        network.bootnodes = Some(peers);
    }

    // The engine is driven in-process; reth's own RPC only if asked for.
    let mut rpc = RpcServerArgs { disable_auth_server: true, ipcdisable: true, ..Default::default() };
    if let Some(http) = exec.rpc.as_ref().and_then(|r| r.http.as_deref()) {
        let addr: std::net::SocketAddr = http.parse().wrap_err_with(|| format!("execution.rpc.http {http}"))?;
        rpc = rpc.with_http();
        rpc.http_addr = addr.ip();
        rpc.http_port = addr.port();
    }

    match exec.head.source {
        HeadSourceKind::Dev => {
            network.discovery = DiscoveryArgs { disable_discovery: true, ..Default::default() };
            config = config.dev();
        }
        HeadSourceKind::Target => config.debug.tip = exec.head.target,
        HeadSourceKind::Helios | HeadSourceKind::RpcFollow | HeadSourceKind::Native => {}
    }

    match exec.mode {
        ExecutionMode::Archive => {}
        ExecutionMode::Full => config = config.with_pruning(PruningArgs { full: true, ..Default::default() }),
        ExecutionMode::Minimal => config = config.with_pruning(PruningArgs { minimal: true, ..Default::default() }),
    }
    config.era.enabled = exec.era.enabled;
    config.era.source.path = exec.era.path.clone().map(Into::into);
    config.era.source.url = exec.era.url.as_deref().map(str::parse).transpose().wrap_err("execution.era.url")?;
    Ok(config.with_network(network).with_rpc(rpc))
}

/// Pipeline settings for a chain served from its node's state.
pub fn pipeline_config(chain: &ChainConfig) -> PipelineConfig {
    PipelineConfig {
        start_block: chain.start_block,
        finality_depth: chain.finality_depth(),
        native_mode: NativeMode::State,
        ..PipelineConfig::new(chain.chain_id)
    }
}

/// Opens (creating if needed) the node's database, after seeding its reth
/// configuration file with megarpc's defaults.
pub fn open_database<C: EthChainSpec>(config: &NodeConfig<C>) -> eyre::Result<DatabaseEnv> {
    open_database_with::<C, reth_db::Tables>(config)
}

/// [`open_database`] with a family's own tables alongside reth's.
pub fn open_database_with<C: EthChainSpec, TS: reth_db::TableSet>(config: &NodeConfig<C>) -> eyre::Result<DatabaseEnv> {
    crate::reth_config::seed(&config.datadir().config())?;
    let path = config.datadir().db();
    std::fs::create_dir_all(&path).wrap_err_with(|| format!("creating {}", path.display()))?;
    reth_db::mdbx::init_db_for::<_, TS>(&path, config.db.database_args())
        .wrap_err_with(|| format!("opening {}", path.display()))
}

/// The node's task runtime: its tasks on the process's tokio runtime, its
/// CPU-bound work on a pool of `execution.threads` threads.
pub fn runtime(exec: &ExecutionConfig) -> eyre::Result<Runtime> {
    Ok(RuntimeBuilder::new(
        RuntimeConfig::default()
            .with_tokio(TokioConfig::existing_handle(tokio::runtime::Handle::current()))
            .with_rayon(RayonConfig { cpu_threads: exec.threads, ..Default::default() }),
    )
    .build()?)
}
