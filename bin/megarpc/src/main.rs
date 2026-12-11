//! megarpc: loads the config, opens each enabled chain's stores, starts its
//! embedded execution client, and serves the APIs until interrupted.

mod census;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use eyre::{WrapErr, bail};
use futures::future::{BoxFuture, FutureExt};
use megarpc_api::{ChainData, ChainEntry, QueryService};

use megarpc_config::{ChainConfig, Config, Family};
use megarpc_index::HandleReport;
use megarpc_metadata::{ChainHandle, Fetcher, MetadataQueue, QueueConfig, Request};
use megarpc_node_core::Launched;
use megarpc_store::{ChainStore, HoldingsStore};
use megarpc_types::{
    Address, BackendError, BalanceAt, BlockRef, Bytes, CallOutcome, ChainBackend, ChainHealth, ChainId, ContractCaller,
};
use tokio::sync::{mpsc, watch};

/// A chain this build has no execution client for. Indexed data in its
/// stores is still served; state reads say why they can't be answered.
struct NotExecuted {
    reason: String,
}

#[async_trait]
impl ContractCaller for NotExecuted {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Err(BackendError::Unavailable(self.reason.clone()))
    }
}

#[async_trait]
impl ChainBackend for NotExecuted {
    async fn native_balance(&self, _owner: Address, _at: BlockRef) -> Result<BalanceAt, BackendError> {
        Err(BackendError::Unavailable(self.reason.clone()))
    }

    fn health(&self) -> ChainHealth {
        ChainHealth { healthy: false, detail: self.reason.clone() }
    }
}

/// What megarpc was asked to do.
enum Command {
    /// Index and serve (the default).
    Serve,
    /// Report how holdings are spread over owners, then exit.
    HoldingsCensus(census::CensusArgs),
}

/// Reads `-config <path>` (or `--config`, or either with `=`), the Go version's flag (defaulting
/// to `config.yaml`), then a command, if any.
fn parse_args() -> eyre::Result<(PathBuf, Command)> {
    let mut args = std::env::args().skip(1);
    let mut path = PathBuf::from("config.yaml");
    while let Some(arg) = args.next() {
        let flag = arg.trim_start_matches('-');
        if arg.starts_with('-') && flag == "config" {
            path = args.next().map(PathBuf::from).ok_or_else(|| eyre::eyre!("-config needs a path"))?;
        } else if let Some(value) = flag.strip_prefix("config=").filter(|_| arg.starts_with('-')) {
            path = PathBuf::from(value);
        } else if arg == "holdings-census" {
            return Ok((path, Command::HoldingsCensus(census::CensusArgs::parse(args)?)));
        } else {
            bail!("unknown argument {arg:?}; usage: megarpc [-config <path>] [holdings-census [options]]");
        }
    }
    Ok((path, Command::Serve))
}

fn init_logging(cfg: &megarpc_config::LogConfig) {
    let level = match cfg.level.as_str() {
        "debug" | "warn" | "error" => cfg.level.as_str(),
        _ => "info",
    };
    // BRC2.0's engine logs each call it gets at info: quiet unless asked for (RUST_LOG).
    let quiet = if level == "debug" { String::new() } else { ",brc20_prog=warn".to_owned() };
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| format!("{level}{quiet}").into());
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if cfg.format == "console" {
        builder.init();
    } else {
        builder.json().init();
    }
}

/// One enabled chain: what the API serves, and its node if it runs one.
struct Chain {
    entry: ChainEntry,
    node: Option<Running>,
    /// A non-EVM chain's node and follower.
    holdings: Option<HoldingsNode>,
    /// An EVM its node runs too (Bittensor's), served as an EVM chain of its own.
    evm: Option<EvmSide>,
}

/// A non-EVM chain's EVM: its entry, and what the binary wires to its index.
struct EvmSide {
    entry: ChainEntry,
    store: Arc<ChainStore>,
    caller: Arc<dyn ContractCaller>,
    reports: mpsc::UnboundedReceiver<HandleReport>,
    safe: watch::Receiver<u64>,
}

/// A non-EVM chain's running node, which stops its services on threads of its own.
enum HoldingsNode {
    Kaspa(megarpc_chain_kaspa::Launched),
    Bitcoin(megarpc_chain_bitcoin::Launched),
    Bittensor(megarpc_chain_bittensor::Launched),
    Solana(megarpc_chain_solana::Launched),
}

impl HoldingsNode {
    fn take_exit(&mut self) -> BoxFuture<'static, eyre::Result<()>> {
        let exit = match self {
            Self::Kaspa(l) => &mut l.exit,
            Self::Bitcoin(l) => &mut l.exit,
            Self::Bittensor(l) => &mut l.exit,
            Self::Solana(l) => &mut l.exit,
        };
        std::mem::replace(exit, Box::pin(futures::future::pending()))
    }

    fn shutdown(self) {
        match self {
            Self::Kaspa(l) => l.shutdown(),
            Self::Bitcoin(l) => l.shutdown(),
            Self::Bittensor(l) => l.shutdown(),
            Self::Solana(l) => l.shutdown(),
        }
    }
}

/// A chain's embedded node and what the binary wires to it.
struct Running {
    launched: Launched,
    store: Arc<ChainStore>,
    reports: mpsc::UnboundedReceiver<HandleReport>,
    trace: bool,
}

/// A chain whose node is running, as the chains launched after it (an L2
/// reading it as its L1) see it.
struct Opened {
    backend: Arc<dyn ChainBackend>,
    rpc: Option<megarpc_node_core::InProcessRpc>,
}

/// Chains that read another chain this deployment runs (an L2's L1) start
/// after it.
fn launch_order(cfg: &Config) -> Vec<&ChainConfig> {
    let mut chains: Vec<_> = cfg.enabled_chains().collect();
    chains.sort_by_key(|c| c.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id).is_some());
    chains
}

async fn open_chain(cfg: &Config, chain: &ChainConfig, running: &HashMap<ChainId, Opened>) -> eyre::Result<Chain> {
    if let Some(family) = chain.family.filter(|f| !f.is_evm()) {
        return open_holdings_chain(cfg, chain, family);
    }
    let store = Arc::new(
        ChainStore::open(
            chain.chain_id,
            cfg.storage.pebble.chain_dir(chain.chain_id),
            cfg.storage.sqlite.chain_path(chain.chain_id),
            cfg.storage.pebble.cache_size_mb,
        )
        .wrap_err_with(|| format!("opening stores for chain {}", chain.chain_id))?,
    );
    // a pruned node keeps a window of history
    store.set_history_window(chain.history_window());
    let family = chain.family.map_or("unknown", |f| f.as_str());
    let entry = |backend: Arc<dyn ChainBackend>, node_rpc: Option<Arc<dyn megarpc_types::NodeRpc>>| ChainEntry {
        chain_id: chain.chain_id,
        name: chain.name.clone(),
        family: family.to_owned(),
        data: ChainData::Evm(store.clone()),
        backend,
        node_rpc,
    };

    if chain.execution.is_none() {
        let reason = format!("chain {} has no execution section; serving indexed data only", chain.chain_id);
        tracing::warn!(chain = %chain.chain_id, family, "no execution client; serving indexed data only");
        return Ok(Chain {
            entry: entry(Arc::new(NotExecuted { reason }), None),
            node: None,
            holdings: None,
            evm: None,
        });
    }
    let (tx, reports) = mpsc::unbounded_channel();
    let launched = match chain.family {
        Some(Family::Ethereum) => megarpc_chain_eth::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::Gnosis) => megarpc_chain_gnosis::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::PolygonPos) => megarpc_chain_polygon::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::Bsc) => megarpc_chain_bsc::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::Base) => {
            let l1 = match chain.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id) {
                Some(l1) => {
                    let opened = running.get(&l1).ok_or_else(|| {
                        eyre::eyre!("chain {}'s L1 {l1} isn't an executed chain in this deployment", chain.chain_id)
                    })?;
                    Some(megarpc_chain_op::L1Node {
                        caller: opened.backend.clone() as Arc<dyn ContractCaller>,
                        rpc: opened.rpc.clone(),
                    })
                }
                None => None,
            };
            megarpc_chain_base::launch(chain, store.clone(), Some(tx), l1)
                .await
                .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?
        }
        Some(Family::Avalanche) => megarpc_chain_avalanche::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::Fraxtal) => {
            let l1 = match chain.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id) {
                Some(l1) => {
                    let opened = running.get(&l1).ok_or_else(|| {
                        eyre::eyre!("chain {}'s L1 {l1} isn't an executed chain in this deployment", chain.chain_id)
                    })?;
                    Some(megarpc_chain_op::L1Node {
                        caller: opened.backend.clone() as Arc<dyn ContractCaller>,
                        rpc: opened.rpc.clone(),
                    })
                }
                None => None,
            };
            megarpc_chain_fraxtal::launch(chain, store.clone(), Some(tx), l1)
                .await
                .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?
        }
        Some(Family::Celo) => {
            let l1 = match chain.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id) {
                Some(l1) => {
                    let opened = running.get(&l1).ok_or_else(|| {
                        eyre::eyre!("chain {}'s L1 {l1} isn't an executed chain in this deployment", chain.chain_id)
                    })?;
                    Some(megarpc_chain_op::L1Node {
                        caller: opened.backend.clone() as Arc<dyn ContractCaller>,
                        rpc: opened.rpc.clone(),
                    })
                }
                None => None,
            };
            megarpc_chain_celo::launch(chain, store.clone(), Some(tx), l1)
                .await
                .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?
        }
        Some(Family::Mantle) => {
            let l1 = match chain.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id) {
                Some(l1) => {
                    let opened = running.get(&l1).ok_or_else(|| {
                        eyre::eyre!("chain {}'s L1 {l1} isn't an executed chain in this deployment", chain.chain_id)
                    })?;
                    Some(megarpc_chain_op::L1Node {
                        caller: opened.backend.clone() as Arc<dyn ContractCaller>,
                        rpc: opened.rpc.clone(),
                    })
                }
                None => None,
            };
            megarpc_chain_mantle::launch(chain, store.clone(), Some(tx), l1)
                .await
                .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?
        }
        Some(Family::Monad) => megarpc_chain_monad::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::HyperEvm) => megarpc_chain_hyperevm::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::Arbitrum) => megarpc_chain_arbitrum::launch(chain, store.clone(), Some(tx))
            .await
            .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?,
        Some(Family::Taiko) => {
            let l1 = match chain.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id) {
                Some(l1) => {
                    let opened = running.get(&l1).ok_or_else(|| {
                        eyre::eyre!("chain {}'s L1 {l1} isn't an executed chain in this deployment", chain.chain_id)
                    })?;
                    Some(megarpc_chain_taiko::L1Node {
                        caller: opened.backend.clone() as Arc<dyn ContractCaller>,
                        rpc: opened.rpc.clone(),
                    })
                }
                None => None,
            };
            megarpc_chain_taiko::launch(chain, store.clone(), Some(tx), l1)
                .await
                .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?
        }
        Some(Family::OpStack) => {
            let l1 = match chain.execution.as_ref().and_then(|e| e.l1.as_ref()).and_then(|l1| l1.chain_id) {
                Some(l1) => {
                    let opened = running.get(&l1).ok_or_else(|| {
                        eyre::eyre!("chain {}'s L1 {l1} isn't an executed chain in this deployment", chain.chain_id)
                    })?;
                    Some(megarpc_chain_op::L1Node {
                        caller: opened.backend.clone() as Arc<dyn ContractCaller>,
                        rpc: opened.rpc.clone(),
                    })
                }
                None => None,
            };
            megarpc_chain_op::launch(chain, store.clone(), Some(tx), l1)
                .await
                .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?
        }
        _ => bail!("chain {} ({family}): this build has no execution client for the family", chain.chain_id),
    };
    let node_rpc = launched.rpc.clone().map(|r| Arc::new(r) as Arc<dyn megarpc_types::NodeRpc>);
    Ok(Chain {
        entry: entry(launched.backend.clone(), node_rpc),
        node: Some(Running { launched, store, reports, trace: chain.trace_native }),
        holdings: None,
        evm: None,
    })
}

/// A non-EVM chain: its holdings store, served as indexed.
fn open_holdings_chain(cfg: &Config, chain: &ChainConfig, family: Family) -> eyre::Result<Chain> {
    if chain.execution.is_some()
        && !matches!(family, Family::Kaspa | Family::Bitcoin | Family::Bittensor | Family::Solana)
    {
        bail!("chain {} ({}): this build has no execution client for the family yet", chain.chain_id, family.as_str());
    }
    let store = HoldingsStore::open(
        cfg.storage.pebble.chain_dir(chain.chain_id),
        chain.chain_id,
        cfg.storage.pebble.cache_size_mb,
        chain.activity_window(),
    )
    .wrap_err_with(|| format!("opening the holdings store for chain {}", chain.chain_id))?;
    let store = Arc::new(store);
    if chain.execution.is_some() {
        let mut evm = None;
        let (backend, node) = match family {
            Family::Bitcoin => {
                let launched = megarpc_chain_bitcoin::launch(chain, store.clone())
                    .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?;
                (launched.backend.clone(), HoldingsNode::Bitcoin(launched))
            }
            Family::Bittensor => {
                let evm_id = chain
                    .bittensor
                    .clone()
                    .unwrap_or_default()
                    .evm()
                    .then(|| megarpc_chain_bittensor::evm::evm_chain_id(chain.chain_id))
                    .flatten();
                let (setup, reports) = match evm_id {
                    Some(id) => {
                        if cfg.enabled_chains().any(|c| c.chain_id == id) {
                            bail!(
                                "chain {id} is chain {}'s EVM, which its node serves: it isn't configured apart",
                                chain.chain_id
                            );
                        }
                        let store = Arc::new(
                            ChainStore::open(
                                id,
                                cfg.storage.pebble.chain_dir(id),
                                cfg.storage.sqlite.chain_path(id),
                                cfg.storage.pebble.cache_size_mb,
                            )
                            .wrap_err_with(|| format!("opening stores for chain {id}"))?,
                        );
                        let (tx, rx) = mpsc::unbounded_channel();
                        (Some(megarpc_chain_bittensor::EvmSetup { store, reports: Some(tx) }), Some(rx))
                    }
                    None => (None, None),
                };
                let mut launched = megarpc_chain_bittensor::launch(chain, store.clone(), setup)
                    .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?;
                evm = launched.evm.take().zip(reports).map(|(e, reports)| EvmSide {
                    entry: ChainEntry {
                        chain_id: e.chain_id,
                        name: format!("{} EVM", chain.name),
                        family: family.as_str().to_owned(),
                        data: ChainData::Evm(e.store.clone()),
                        backend: e.backend,
                        node_rpc: None,
                    },
                    store: e.store,
                    caller: e.caller,
                    reports,
                    safe: e.safe,
                });
                (launched.backend.clone(), HoldingsNode::Bittensor(launched))
            }
            Family::Solana => {
                let launched = megarpc_chain_solana::launch(chain, store.clone())
                    .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?;
                (launched.backend.clone(), HoldingsNode::Solana(launched))
            }
            _ => {
                let launched = megarpc_chain_kaspa::launch(chain, store.clone())
                    .wrap_err_with(|| format!("starting chain {}", chain.chain_id))?;
                (launched.backend.clone(), HoldingsNode::Kaspa(launched))
            }
        };
        return Ok(Chain {
            entry: ChainEntry {
                chain_id: chain.chain_id,
                name: chain.name.clone(),
                family: family.as_str().to_owned(),
                data: ChainData::Holdings(store),
                backend,
                node_rpc: None,
            },
            node: None,
            holdings: Some(node),
            evm,
        });
    }
    let reason = format!("chain {} has no execution client in this build; serving indexed data only", chain.chain_id);
    tracing::warn!(chain = %chain.chain_id, family = family.as_str(), "no execution client; serving indexed data only");
    Ok(Chain {
        entry: ChainEntry {
            chain_id: chain.chain_id,
            name: chain.name.clone(),
            family: family.as_str().to_owned(),
            data: ChainData::Holdings(store),
            backend: Arc::new(NotExecuted { reason }),
            node_rpc: None,
        },
        node: None,
        holdings: None,
        evm: None,
    })
}

/// Queues metadata resolution for the tokens each indexed segment touched.
async fn forward_reports(
    chain_id: ChainId,
    mut reports: mpsc::UnboundedReceiver<HandleReport>,
    queue: Arc<MetadataQueue>,
) {
    while let Some(report) = reports.recv().await {
        for (token, token_type) in report.tokens {
            queue.enqueue(Request { chain_id, token, token_type, token_id: None });
        }
    }
}

/// Feeds `StreamTransfers` with each block's transfers once the block is
/// safe from reorgs (and, when internal transfers are traced, once they
/// are recorded). A long jump in the safe block is a sync, not news; it is
/// skipped rather than replayed to subscribers.
async fn stream_safe_transfers(
    svc: Arc<QueryService>,
    chain_id: ChainId,
    store: Arc<ChainStore>,
    mut safe: watch::Receiver<u64>,
    trace: bool,
) {
    const MAX_REPLAY: u64 = 1024;
    let mut streamed: Option<u64> = None;
    while safe.changed().await.is_ok() {
        let mut upto = *safe.borrow_and_update();
        if trace {
            upto = upto.min(store.trace_cursor().unwrap_or(0));
        }
        let from = match streamed {
            Some(done) if upto > done && upto - done <= MAX_REPLAY => done + 1,
            Some(done) if upto <= done => continue,
            _ => {
                streamed = Some(upto);
                continue;
            }
        };
        match store.cold().block_transfers(from, upto) {
            Ok(transfers) => {
                svc.publish_transfers(chain_id, &transfers);
                streamed = Some(upto);
            }
            Err(e) => tracing::warn!(chain = %chain_id, error = %e, "reading transfers to stream"),
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("installing SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

/// How long the runtime waits for blocking work once the nodes have shut
/// down. A node's staged sync runs a stage to its next commit in a blocking
/// task that doesn't watch for shutdown; we don't wait for it, and its
/// database rolls back to the last committed stage.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(10);

fn main() -> eyre::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = runtime.block_on(run());
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    result
}

async fn run() -> eyre::Result<()> {
    let (path, command) = parse_args()?;
    let cfg = Config::load(&path).wrap_err_with(|| format!("loading {}", path.display()))?;
    if let Command::HoldingsCensus(args) = command {
        return tokio::task::spawn_blocking(move || census::run(&cfg, &args)).await?;
    }
    init_logging(&cfg.log);
    for key in cfg.ignored_keys() {
        tracing::warn!(key, "config key from the Go version is ignored");
    }

    let mut chains = Vec::new();
    let mut running = HashMap::new();
    for chain in launch_order(&cfg) {
        let opened = open_chain(&cfg, chain, &running).await?;
        if let Some(node) = &opened.node {
            running.insert(
                chain.chain_id,
                Opened { backend: opened.entry.backend.clone(), rpc: node.launched.rpc.clone() },
            );
        }
        chains.push(opened);
    }
    tracing::info!(chains = chains.len(), "chains open");
    let entries =
        chains.iter().flat_map(|c| std::iter::once(c.entry.clone()).chain(c.evm.as_ref().map(|e| e.entry.clone())));
    let svc = Arc::new(QueryService::new(entries.collect(), cfg.api.jsonrpc.default_chain_id));

    let mut nodes = Vec::new();
    let mut exits: Vec<BoxFuture<'static, (ChainId, eyre::Result<()>)>> = Vec::new();
    let mut handles = HashMap::new();
    let mut forwards = Vec::new();
    let mut holdings_nodes = Vec::new();
    // what each executed chain's private tables read: its store, its indexing caller, its node
    let mut private_inputs = HashMap::new();
    for mut chain in chains {
        if let Some(evm) = chain.evm.take() {
            let evm_id = evm.entry.chain_id;
            handles.insert(evm_id, ChainHandle { caller: evm.caller, store: evm.store.clone() });
            forwards.push((evm_id, evm.reports));
            tokio::spawn(stream_safe_transfers(svc.clone(), evm_id, evm.store, evm.safe, false));
        }
        if let Some(mut node) = chain.holdings.take() {
            let chain_id = chain.entry.chain_id;
            let exit = node.take_exit();
            exits.push(exit.map(move |result| (chain_id, result)).boxed());
            holdings_nodes.push(node);
        }
        let Some(running) = chain.node else { continue };
        let Running { mut launched, store, reports, trace } = running;
        let chain_id = chain.entry.chain_id;
        private_inputs.insert(chain_id, (store.clone(), launched.indexing_caller.clone(), chain.entry.backend.clone()));
        handles.insert(chain_id, ChainHandle { caller: launched.indexing_caller.clone(), store: store.clone() });
        forwards.push((chain_id, reports));
        tokio::spawn(stream_safe_transfers(svc.clone(), chain_id, store, launched.status.subscribe_safe(), trace));
        let exit = std::mem::replace(&mut launched.exit, Box::pin(futures::future::pending()));
        exits.push(exit.map(move |result| (chain_id, result)).boxed());
        nodes.push(launched);
    }

    let metadata = (cfg.metadata.enabled && !handles.is_empty()).then(|| {
        let m = &cfg.metadata;
        Arc::new(MetadataQueue::start(
            QueueConfig {
                workers: m.workers,
                queue_size: m.queue_size,
                max_retries: m.max_retries,
                retry_interval: m.retry_interval,
            },
            handles,
            Fetcher::new(&m.ipfs_gateway, m.http_timeout),
        ))
    });
    for (chain_id, reports) in forwards {
        match &metadata {
            Some(queue) => {
                tokio::spawn(forward_reports(chain_id, reports, queue.clone()));
            }
            None => drop(reports),
        }
    }

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let private = start_private(&cfg, &svc, private_inputs, stopped.clone()).await?;
    let apis = megarpc_api::serve(&cfg.api, svc, stopped).await.wrap_err("starting APIs")?;

    let node_failed = async {
        if exits.is_empty() {
            futures::future::pending::<()>().await;
        }
        let ((chain_id, result), _, _) = futures::future::select_all(exits).await;
        match result {
            Ok(()) => tracing::error!(chain = %chain_id, "node stopped"),
            Err(e) => tracing::error!(chain = %chain_id, error = %format!("{e:#}"), "node failed"),
        }
    };
    let failed = tokio::select! {
        _ = shutdown_signal() => false,
        _ = node_failed => true,
    };

    tracing::info!("shutting down");
    tokio::spawn(async {
        shutdown_signal().await;
        tracing::warn!("second shutdown signal; exiting now");
        std::process::exit(130);
    });
    let _ = stop.send(true);
    apis.wait().await.map_err(|e| eyre::eyre!(e))?;
    if let Some(task) = private {
        let _ = task.await;
    }
    futures::future::join_all(nodes.into_iter().map(Launched::shutdown)).await;
    // A non-EVM chain's node stops its services on threads of its own.
    let _ = tokio::task::spawn_blocking(move || holdings_nodes.into_iter().for_each(HoldingsNode::shutdown)).await;
    if failed {
        bail!("a chain's node stopped");
    }
    Ok(())
}

/// The private endpoint's visible class: megarpc's own JSON-RPC.
struct ApiRpc {
    svc: Arc<QueryService>,
}

#[async_trait::async_trait]
impl megarpc_private::RpcHandler for ApiRpc {
    async fn handle(&self, chain_id: u64, body: String) -> String {
        let request = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
        megarpc_api::jsonrpc::answer(&self.svc, Some(ChainId::evm(chain_id)), request).await.to_string()
    }
}

/// Starts the private query endpoint and each private chain's tables, if configured.
async fn start_private(
    cfg: &Config,
    svc: &Arc<QueryService>,
    mut inputs: HashMap<ChainId, (Arc<ChainStore>, Arc<dyn ContractCaller>, Arc<dyn ChainBackend>)>,
    stopped: watch::Receiver<bool>,
) -> eyre::Result<Option<tokio::task::JoinHandle<std::io::Result<()>>>> {
    if !cfg.private.enabled {
        return Ok(None);
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let keys = megarpc_private::ServerKeys::load_or_create(
        &cfg.private.data_dir.join("keys"),
        cfg.private.kem_rotation.as_secs(),
        now,
    )
    .wrap_err("loading the private endpoint's keys")?;
    let mut tables = Vec::new();
    for chain in cfg.enabled_chains() {
        let Some(private) = &chain.private else { continue };
        let Some((store, caller, backend)) = inputs.remove(&chain.chain_id) else {
            bail!("chain {}: private tables need the chain's node running in this deployment", chain.chain_id);
        };
        let chain_id =
            chain.chain_id.eip155().ok_or_else(|| eyre::eyre!("chain {} isn't an EVM chain", chain.chain_id))?;
        let accounts = backend.accounts();
        if private.accounts && accounts.is_none() {
            bail!("chain {}: its node can't list its accounts for the private accounts table", chain.chain_id);
        }
        let t = Arc::new(megarpc_private::ChainTables::new(
            chain_id,
            megarpc_private::TableSettings {
                accounts: private.accounts,
                holdings: private.holdings,
                max_bins_log2: cfg.private.max_bucket_bins_log2,
                stash_bytes: cfg.private.stash_bytes as usize,
                dir: cfg.private.data_dir.join("tables").join(chain_id.to_string()),
                checkpoint_every: megarpc_private::chain::CHECKPOINT_EVERY,
            },
            store,
            accounts,
            caller,
            keys.signer.clone(),
        ));
        tokio::spawn(t.clone().run(stopped.clone()));
        tables.push(t);
    }
    let rpc: Arc<dyn megarpc_private::RpcHandler> = Arc::new(ApiRpc { svc: svc.clone() });
    let service = Arc::new(
        megarpc_private::PrivateService::open(&cfg.private, keys, tables, Some(rpc))
            .wrap_err("opening the private endpoint")?,
    );
    let key = service.verifying_key();
    let key_path = cfg.private.data_dir.join("verifying.key");
    std::fs::write(&key_path, &key).wrap_err_with(|| format!("writing {}", key_path.display()))?;
    tokio::spawn(service.clone().maintain(stopped.clone()));
    let (addr, task) = megarpc_private::serve(&cfg.private.socket_addr(), service, stopped)
        .await
        .wrap_err("starting the private endpoint")?;
    tracing::info!(
        %addr,
        verifying_key = %key_path.display(),
        "private query endpoint listening; clients pin the Falcon-512 key in verifying.key"
    );
    Ok(Some(task))
}
