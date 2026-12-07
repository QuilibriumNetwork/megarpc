//! rusty-kaspa's node, assembled in process: consensus, its p2p flows, the address manager and
//! the mempool its relay flows need. This is kaspad's `create_core_with_runtime` (ISC,
//! `kaspad/src/daemon.rs`) without what megarpc serves itself: no gRPC or wRPC servers, no UTXO
//! index (the holdings store is megarpc's), no mining RPC, no UPnP, no perf monitor.
//!
//! > ISC License. Copyright (c) 2022-2024 Kaspa developers. (Full notice in
//! > vendor/rusty-kaspa/LICENSE.)

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;

use async_channel::{Receiver, unbounded};
use eyre::{WrapErr, bail};
use kaspa_addressmanager::AddressManager;
use kaspa_consensus::consensus::factory::{Factory as ConsensusFactory, MultiConsensusManagementStore};
use kaspa_consensus::params::Params;
use kaspa_consensus::pipeline::ProcessingCounters;
use kaspa_consensus_core::config::{Config, ConfigBuilder};
use kaspa_consensus_core::mining_rules::MiningRules;
use kaspa_consensus_core::network::{NetworkId, NetworkType};
use kaspa_consensus_notify::notification::Notification;
use kaspa_consensus_notify::root::ConsensusNotificationRoot;
use kaspa_consensusmanager::ConsensusManager;
use kaspa_core::core::Core;
use kaspa_core::signals::Shutdown;
use kaspa_core::task::runtime::AsyncRuntime;
use kaspa_core::task::tick::TickService;
use kaspa_database::prelude::RocksDbPreset;
use kaspa_mining::MiningCounters;
use kaspa_mining::manager::{MiningManager, MiningManagerProxy};
use kaspa_notify::scope::{PruningPointUtxoSetOverrideScope, Scope, SinkBlueScoreChangedScope};
use kaspa_notify::subscriber::SubscriptionManager;
use kaspa_notify::subscription::context::SubscriptionContext;
use kaspa_p2p_flows::flow_context::FlowContext;
use kaspa_p2p_flows::service::P2pService;
use kaspa_p2p_lib::Hub;
use kaspa_p2p_mining::rule_engine::MiningRuleEngine;
use kaspa_txscript::caches::TxScriptCacheCounters;
use kaspa_utils::fd_budget;
use kaspa_utils::networking::ContextualNetAddress;
use kaspa_utils_tower::counters::TowerConnectionCounters;
use megarpc_types::ChainId;

const CONSENSUS_DB: &str = "consensus";
const META_DB: &str = "meta";
const META_DB_FILE_LIMIT: i32 = 5;
/// kaspad's peer targets.
const OUTBOUND_TARGET: usize = 8;
const INBOUND_LIMIT: usize = 128;
/// The soft file-descriptor limit kaspad asks for; megarpc's other nodes share the process.
const DESIRED_FD_LIMIT: u64 = 16 * 1024;

/// What a Kaspa node is started with.
#[derive(Clone, Debug)]
pub struct NodeSettings {
    pub network: NetworkId,
    /// The node's own directory: its consensus and meta databases go under
    /// `<datadir>/<network>/`, as kaspad lays them out.
    pub datadir: PathBuf,
    /// P2P listen port (the network's default when unset).
    pub p2p_port: Option<u16>,
    /// Peers to keep connected besides those found through the network's DNS seeders.
    pub add_peers: Vec<String>,
    /// Find peers through the DNS seeders; off, only `add_peers` are dialed.
    pub discovery: bool,
    /// Threads for the node's async services.
    pub async_threads: usize,
}

/// The Kaspa network a CAIP-2 id names.
pub fn network(chain: ChainId) -> Option<NetworkId> {
    if chain == ChainId::KASPA {
        Some(NetworkId::new(NetworkType::Mainnet))
    } else if chain == ChainId::KASPA_TESTNET_10 {
        Some(NetworkId::with_suffix(NetworkType::Testnet, 10))
    } else {
        None
    }
}

/// A running node.
pub struct KaspaNode {
    pub config: Arc<Config>,
    pub consensus_manager: Arc<ConsensusManager>,
    pub flow_context: Arc<FlowContext>,
    pub mining_rule_engine: Arc<MiningRuleEngine>,
    /// The notifications megarpc subscribes to: a sink change (new chain blocks to read) and a
    /// pruning point UTXO set override (the state to start over from).
    pub notifications: Receiver<Notification>,
    core: Arc<Core>,
    worker: Option<JoinHandle<()>>,
}

impl KaspaNode {
    pub fn start(settings: &NodeSettings) -> eyre::Result<Self> {
        let network = settings.network;
        let params: Params = network.into();
        let mut config = ConfigBuilder::new(params).adjust_perf_params_to_consensus_params().build();
        config.disable_upnp = true;
        config.enable_sanity_checks = true;
        if let Some(port) = settings.p2p_port {
            config.p2p_listen_address = ContextualNetAddress::unspecified().with_port(port);
        }
        let config = Arc::new(config);

        match fd_budget::try_set_fd_limit(DESIRED_FD_LIMIT) {
            Ok(limit) => tracing::debug!(limit, "file descriptor limit"),
            Err(e) => tracing::warn!(error = %e, "couldn't raise the file descriptor limit"),
        }
        // Consensus's databases get a quarter of what the process may open.
        let fd_budget = (fd_budget::limit() / 4).max(512);

        let db_dir = settings.datadir.join(network.to_prefixed());
        let consensus_db_dir = db_dir.join(CONSENSUS_DB);
        let meta_db_dir = db_dir.join(META_DB);
        for dir in [&consensus_db_dir, &meta_db_dir] {
            std::fs::create_dir_all(dir).wrap_err_with(|| format!("creating {}", dir.display()))?;
        }
        let meta_db = open_db(&meta_db_dir, META_DB_FILE_LIMIT)?;
        let management = MultiConsensusManagementStore::new(meta_db.clone());
        if management.should_upgrade().map_err(|e| eyre::eyre!("{e}"))? {
            bail!(
                "{} holds a Kaspa database from another node version; megarpc doesn't migrate it: empty it",
                db_dir.display()
            );
        }

        let core = Arc::new(Core::new());
        let tick_service = Arc::new(TickService::new());
        let (notification_send, notifications) = unbounded();
        let subscription_context = SubscriptionContext::new();
        let notification_root =
            Arc::new(ConsensusNotificationRoot::with_context(notification_send, subscription_context.clone()));
        let processing_counters = Arc::new(ProcessingCounters::default());
        let tx_script_cache_counters = Arc::new(TxScriptCacheCounters::default());
        let mining_rules = Arc::new(MiningRules::default());
        let consensus_factory = Arc::new(ConsensusFactory::new(
            meta_db.clone(),
            &config,
            consensus_db_dir,
            std::thread::available_parallelism().map_or(4, |n| n.get()),
            notification_root.clone(),
            processing_counters.clone(),
            tx_script_cache_counters,
            fd_budget,
            mining_rules.clone(),
            RocksDbPreset::Default,
            None,
            None,
        ));
        let consensus_manager = Arc::new(ConsensusManager::new(consensus_factory));

        let (address_manager, _upnp) = AddressManager::new(config.clone(), meta_db, tick_service.clone());
        let mining_manager = MiningManagerProxy::new(Arc::new(MiningManager::new_with_extended_config(
            config.target_time_per_block(),
            false,
            config.block_mass_limits,
            config.block_lane_limits,
            config.ram_scale,
            config.block_template_cache_lifetime,
            Arc::new(MiningCounters::default()),
        )));
        let hub = Hub::new();
        let mining_rule_engine = Arc::new(MiningRuleEngine::new(
            consensus_manager.clone(),
            config.clone(),
            processing_counters,
            tick_service.clone(),
            hub.clone(),
            mining_rules,
        ));
        let flow_context = Arc::new(FlowContext::new(
            consensus_manager.clone(),
            address_manager,
            config.clone(),
            mining_manager,
            tick_service.clone(),
            notification_root.clone(),
            hub,
            mining_rule_engine.clone(),
        ));
        let add_peers = settings
            .add_peers
            .iter()
            .map(|p| p.parse::<ContextualNetAddress>().map(|a| a.normalize(config.default_p2p_port())))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| eyre::eyre!("execution.bootnodes: {e}"))?;
        let dns_seeders = if settings.discovery { config.dns_seeders } else { &[] };
        let p2p_service = Arc::new(P2pService::new(
            flow_context.clone(),
            Vec::new(),
            add_peers,
            config.p2p_listen_address.normalize(config.default_p2p_port()),
            OUTBOUND_TARGET,
            INBOUND_LIMIT,
            dns_seeders,
            config.default_p2p_port(),
            Arc::new(TowerConnectionCounters::default()),
        ));

        let async_runtime = Arc::new(AsyncRuntime::new(settings.async_threads));
        async_runtime.register(tick_service);
        async_runtime.register(p2p_service);
        async_runtime.register(mining_rule_engine.clone());

        // Consensus starts first, to write its genesis.
        core.bind(consensus_manager.clone());
        core.bind(async_runtime);

        for scope in [
            Scope::SinkBlueScoreChanged(SinkBlueScoreChangedScope {}),
            Scope::PruningPointUtxoSetOverride(PruningPointUtxoSetOverrideScope {}),
        ] {
            futures::executor::block_on(notification_root.start_notify(0, scope))
                .map_err(|e| eyre::eyre!("subscribing to the node's notifications: {e}"))?;
        }

        let worker = {
            let core = core.clone();
            std::thread::Builder::new()
                .name(format!("kaspa-{}", network.to_prefixed()))
                .spawn(move || core.run())
                .wrap_err("starting the Kaspa node")?
        };
        tracing::info!(network = %network, datadir = %db_dir.display(), "Kaspa node started");
        Ok(Self {
            config,
            consensus_manager,
            flow_context,
            mining_rule_engine,
            notifications,
            core,
            worker: Some(worker),
        })
    }

    /// Whether the node's services stopped (a failure, or shutdown).
    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(|w| w.is_finished())
    }

    /// Stops the node and waits for its services.
    pub fn shutdown(mut self) {
        self.core.shutdown();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn open_db(path: &Path, files_limit: i32) -> eyre::Result<Arc<kaspa_database::prelude::DB>> {
    kaspa_database::prelude::ConnBuilder::default()
        .with_db_path(path.to_path_buf())
        .with_files_limit(files_limit)
        .build()
        .map_err(|e| eyre::eyre!("opening {}: {e}", path.display()))
}
