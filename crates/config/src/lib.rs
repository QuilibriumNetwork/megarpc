//! megarpc configuration.
//!
//! The YAML format is the Go version's, so existing config files load
//! unchanged: values decode on top of the defaults, a `chains:` list replaces
//! the default list, and each listed chain is filled in from the built-in
//! registry. Keys that only made sense for the Go version's block sources are
//! accepted and reported by [`Config::ignored_keys`]. Each chain may add an
//! `execution:` section configuring its embedded node.

mod execution;
pub mod registry;

use std::path::{Path, PathBuf};
use std::time::Duration;

use megarpc_types::ChainId;
use serde::Deserialize;

pub use execution::{
    BlockArchiveConfig, EraConfig, ExecutionConfig, ExecutionMode, FlashblocksConfig, HeadConfig, HeadSourceKind,
    L1Config, LegacyConfig, MantleDaConfig, NodeRpcConfig, PreconfConfig, SnapshotConfig,
};
pub use registry::{ChainDefault, Family};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading config file {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("parsing config file: {0}")]
    Parse(#[from] serde_yaml_ng::Error),
    #[error("chain {chain_id}: {message}")]
    Chain { chain_id: ChainId, message: String },
    #[error("private: {0}")]
    Private(String),
}

/// Top-level configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub chains: Vec<ChainConfig>,
    pub storage: StorageConfig,
    pub api: ApiConfig,
    pub metadata: MetadataConfig,
    pub log: LogConfig,
    /// The private query endpoint (PIR behind an anonymous transport).
    pub private: PrivateConfig,
}

impl Default for Config {
    /// Every registry chain enabled, with default storage, APIs and logging.
    fn default() -> Self {
        Self {
            chains: registry::REGISTRY
                .iter()
                .map(|c| ChainConfig { chain_id: c.chain_id, enabled: true, ..Default::default() })
                .collect(),
            storage: StorageConfig::default(),
            api: ApiConfig::default(),
            metadata: MetadataConfig::default(),
            log: LogConfig::default(),
            private: PrivateConfig::default(),
        }
    }
}

impl Config {
    /// Reads and validates a config file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text =
            std::fs::read_to_string(path).map_err(|source| ConfigError::Read { path: path.to_owned(), source })?;
        Self::parse(&text)
    }

    /// Parses and validates YAML config text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut cfg: Self = serde_yaml_ng::from_str(text)?;
        for chain in &mut cfg.chains {
            chain.apply_defaults();
            chain.validate()?;
        }
        cfg.validate_nodes()?;
        cfg.validate_private()?;
        Ok(cfg)
    }

    /// Chains with private tables need the endpoint, and the endpoint something to serve.
    fn validate_private(&self) -> Result<(), ConfigError> {
        for chain in self.enabled_chains().filter(|c| c.private.is_some()) {
            let err = |message: &str| ConfigError::Chain { chain_id: chain.chain_id, message: message.to_owned() };
            if !self.private.enabled {
                return Err(err("private tables need the top-level private section enabled"));
            }
            if !chain.family.is_some_and(|f| f.is_evm()) {
                return Err(err("private tables are for EVM chains"));
            }
            if chain.private.as_ref().is_some_and(|p| p.accounts) && chain.execution.is_none() {
                return Err(err("the private accounts table reads the chain's node: it needs an execution section"));
            }
        }
        if self.private.enabled && !(4..=20).contains(&self.private.max_bucket_bins_log2) {
            return Err(ConfigError::Private("max_bucket_bins_log2 must be 4..=20".to_owned()));
        }
        if self.private.enabled && !(64..=65_536).contains(&self.private.stash_bytes) {
            return Err(ConfigError::Private("stash_bytes must be 64..=65536".to_owned()));
        }
        Ok(())
    }

    /// Embedded nodes sharing the process need their own datadirs and ports.
    fn validate_nodes(&self) -> Result<(), ConfigError> {
        // Agave's validator keeps process-wide state (its Geyser plugins among it).
        let mut solana = self.enabled_chains().filter(|c| c.family == Some(Family::Solana) && c.execution.is_some());
        if let (Some(_), Some(second)) = (solana.next(), solana.next()) {
            return Err(ConfigError::Chain {
                chain_id: second.chain_id,
                message: "one Solana node runs per process".to_owned(),
            });
        }
        // alloy-trie's account leaves are process-wide: an Avalanche C-Chain node's carry coreth's
        // held-asset flag, which no other reth chain's do.
        let executed = || self.enabled_chains().filter(|c| c.execution.is_some());
        if executed().any(|c| c.family == Some(Family::Avalanche)) {
            let reth = |f: Option<Family>| {
                !matches!(
                    f,
                    Some(Family::Avalanche | Family::Kaspa | Family::Bitcoin | Family::Bittensor | Family::Solana)
                )
            };
            if let Some(other) = executed().find(|c| reth(c.family)) {
                return Err(ConfigError::Chain {
                    chain_id: other.chain_id,
                    message: "an Avalanche C-Chain node needs a process without other reth chains".to_owned(),
                });
            }
        }
        /// reth's devp2p port when none is configured.
        const DEFAULT_P2P_PORT: u16 = 30303;
        let mut datadirs = std::collections::HashMap::new();
        let mut ports = std::collections::HashMap::new();
        let mut rpcs = std::collections::HashMap::new();
        for chain in self.enabled_chains() {
            let Some(exec) = &chain.execution else { continue };
            let clash = |what: &str, other: ChainId| ConfigError::Chain {
                chain_id: chain.chain_id,
                message: format!("execution.{what} is also chain {other}'s; each embedded node needs its own"),
            };
            if let Some(other) = datadirs.insert(exec.datadir.clone(), chain.chain_id) {
                return Err(clash("datadir", other));
            }
            // A reth node also takes the next port, for discv5; a Kaspa node its network's one;
            // a Bitcoin node its network's one while it listens.
            let used_ports = match chain.family {
                Some(Family::Bitcoin) => {
                    let listens = chain.bitcoin.as_ref().is_none_or(BitcoinSection::listen);
                    let default = BitcoinSection::default_port(chain.chain_id);
                    listens.then(|| exec.p2p_port.unwrap_or(default)).into_iter().collect()
                }
                Some(Family::Kaspa) => {
                    let default = if chain.chain_id == ChainId::KASPA { 16111 } else { 16211 };
                    vec![exec.p2p_port.unwrap_or(default)]
                }
                Some(Family::Bittensor) => vec![exec.p2p_port.unwrap_or(BittensorSection::DEFAULT_P2P_PORT)],
                // Gossip, and the local RPC with its pubsub port.
                Some(Family::Solana) => {
                    let rpc = chain.solana.as_ref().map_or(SolanaSection::DEFAULT_RPC_PORT, SolanaSection::rpc_port);
                    vec![exec.p2p_port.unwrap_or(SolanaSection::DEFAULT_GOSSIP_PORT), rpc, rpc.saturating_add(1)]
                }
                _ => {
                    let port = exec.p2p_port.unwrap_or(DEFAULT_P2P_PORT);
                    vec![port, port.saturating_add(1)]
                }
            };
            for used in used_ports {
                if let Some(other) = ports.insert(used, chain.chain_id) {
                    return Err(clash("p2p_port", other));
                }
            }
            if let Some(http) = exec.rpc.as_ref().and_then(|r| r.http.clone())
                && let Some(other) = rpcs.insert(http, chain.chain_id)
            {
                return Err(clash("rpc.http", other));
            }
        }
        Ok(())
    }

    /// The chains this deployment runs.
    pub fn enabled_chains(&self) -> impl Iterator<Item = &ChainConfig> {
        self.chains.iter().filter(|c| c.enabled)
    }

    /// Set keys that megarpc no longer uses, as `chains[<id>].<key>` paths.
    pub fn ignored_keys(&self) -> Vec<String> {
        let mut out = Vec::new();
        for chain in &self.chains {
            for key in chain.ignored_keys() {
                out.push(format!("chains[{}].{key}", chain.chain_id));
            }
        }
        if self.storage.pebble.wal_dir.is_some() {
            out.push("storage.pebble.wal_dir".to_owned());
        }
        out
    }
}

/// One chain to index.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChainConfig {
    pub chain_id: ChainId,
    pub name: String,
    pub enabled: bool,
    /// Public RPC for bootstrap head-following and imported history.
    pub rpc_url: String,
    pub rpc_endpoints: Vec<String>,
    /// Extra p2p peers for the embedded node.
    pub bootnodes: Vec<String>,
    /// First block to index.
    pub start_block: u64,
    pub batch_size: u32,
    /// Depth after which a block is treated as final when the chain gives no
    /// finality signal of its own.
    pub finality_depth: Option<u64>,
    #[serde(with = "humantime_serde")]
    pub poll_interval: Option<Duration>,
    /// Record internal native transfers by re-executing blocks.
    pub trace_native: bool,
    /// How long recent activity is kept: non-EVM chains (no history), and EVM chains whose node is
    /// pruned (`execution.mode: full` or `minimal`). Default 30 days; Solana keeps none; an archive
    /// EVM chain keeps all of it.
    #[serde(with = "humantime_serde")]
    pub activity_window: Option<Duration>,
    /// The embedded execution client. Required for the chain to run.
    pub execution: Option<ExecutionConfig>,
    /// KRC-20, on a Kaspa chain (followed unless `enabled: false`).
    pub krc20: Option<Krc20Section>,
    /// KCC-20 on a Kaspa chain (on unless `kcc20.enabled: false`).
    pub kcc20: Option<Kcc20Section>,
    /// A Bitcoin chain's node: Core's kernel, pruned, and its connections.
    pub bitcoin: Option<BitcoinSection>,
    /// A Bittensor chain's node: subtensor's, and how it syncs.
    pub bittensor: Option<BittensorSection>,
    pub solana: Option<SolanaSection>,
    /// A Polygon PoS chain's Heimdall: where its node reads state syncs, spans and milestones.
    pub polygon: Option<PolygonSection>,
    /// Private query tables for this chain (needs the top-level `private` section).
    pub private: Option<ChainPrivateConfig>,
    /// The Avalanche C-Chain's follower: where it reads the validator set.
    pub avalanche: Option<AvalancheSection>,

    /// Filled from the registry by [`Config::parse`].
    #[serde(skip)]
    pub family: Option<Family>,

    // Keys from the Go version that megarpc no longer uses. They're accepted
    // so old config files still load, and reported by `ignored_keys`.
    adapter: Option<String>,
    ipc_path: Option<String>,
    ws_endpoint: Option<String>,
    concurrency: Option<u32>,
    devp2p_listen_addr: Option<String>,
    devp2p_max_peers: Option<u32>,
    snap_sync: Option<bool>,
    snap_bootnodes: Option<Vec<String>>,
    snap_listen_addr: Option<String>,
    snap_max_peers: Option<u32>,
    trace_endpoint: Option<String>,
    sequencer_feed: Option<String>,
    hl_node_data_dir: Option<String>,
}

impl ChainConfig {
    fn ignored_keys(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        let mut note = |set: bool, key| {
            if set {
                keys.push(key);
            }
        };
        note(self.adapter.is_some(), "adapter");
        note(self.ipc_path.is_some(), "ipc_path");
        note(self.ws_endpoint.is_some(), "ws_endpoint");
        note(self.concurrency.is_some(), "concurrency");
        note(self.devp2p_listen_addr.is_some(), "devp2p_listen_addr");
        note(self.devp2p_max_peers.is_some(), "devp2p_max_peers");
        note(self.snap_sync.is_some(), "snap_sync");
        note(self.snap_bootnodes.is_some(), "snap_bootnodes");
        note(self.snap_listen_addr.is_some(), "snap_listen_addr");
        note(self.snap_max_peers.is_some(), "snap_max_peers");
        note(self.trace_endpoint.is_some(), "trace_endpoint");
        note(self.sequencer_feed.is_some(), "sequencer_feed");
        note(self.hl_node_data_dir.is_some(), "hl_node_data_dir");
        keys
    }
}

/// The one chain whose node starts from a state rather than a genesis
/// (Bedrock's: see `execution.state_dump`).
const OP_MAINNET: ChainId = ChainId::evm(10);

/// Arbitrum One starts from its state at Nitro's genesis (see `execution.state_dump`).
const ARBITRUM_ONE: ChainId = ChainId::evm(42161);

/// Celo starts from its state at the Cel2 cutover, Celo L1's final state with the L2's accounts
/// (see `execution.state_dump`).
const CELO: ChainId = ChainId::evm(42220);

/// Mantle starts from the state of a block of its operator's choosing, from its v2 genesis on
/// (for `native`, from its blob era on unless `execution.l1.mantle_da` names sources for the
/// batches before it; see `execution.state_block`); so does Mantle Sepolia.
const MANTLE: ChainId = ChainId::evm(5000);
const MANTLE_SEPOLIA: ChainId = ChainId::evm(5003);

/// The chains whose node starts from a state rather than a genesis, and whose history before it
/// comes from the legacy import.
const STATE_STARTS: [ChainId; 5] = [OP_MAINNET, ARBITRUM_ONE, CELO, MANTLE, MANTLE_SEPOLIA];

impl ChainConfig {
    const DEFAULT_BATCH_SIZE: u32 = 100;
    const DEFAULT_ACTIVITY_WINDOW: Duration = Duration::from_secs(30 * 86_400);
    const DEFAULT_FINALITY_DEPTH: u64 = 64;
    const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

    fn apply_defaults(&mut self) {
        if let Some(def) = registry::lookup(self.chain_id) {
            if self.name.is_empty() {
                self.name = def.name.to_owned();
            }
            if self.rpc_url.is_empty() {
                self.rpc_url = def.rpc_url.to_owned();
            }
            if self.rpc_endpoints.is_empty() {
                self.rpc_endpoints = def.rpc_endpoints.iter().map(|s| (*s).to_owned()).collect();
            }
            self.finality_depth.get_or_insert(def.finality_depth);
            self.poll_interval.get_or_insert(def.poll_interval);
            self.family = Some(def.family);
        }
        if self.batch_size == 0 {
            self.batch_size = Self::DEFAULT_BATCH_SIZE;
        }
        self.finality_depth.get_or_insert(Self::DEFAULT_FINALITY_DEPTH);
        self.poll_interval.get_or_insert(Self::DEFAULT_POLL_INTERVAL);
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let err = |message: String| ConfigError::Chain { chain_id: self.chain_id, message };
        if self.chain_id == ChainId::default() {
            return Err(err("chain_id is required".to_owned()));
        }
        if self.enabled && self.family.is_none() {
            return Err(err("not a known chain".to_owned()));
        }
        let pruned = self.execution.as_ref().is_some_and(|e| e.mode.is_pruned());
        if let Some(window) = self.activity_window {
            match self.family {
                Some(f) if f.is_evm() && !pruned => {
                    return Err(err("activity_window: an archive EVM chain keeps its full history (a pruned node, \
                         execution.mode full or minimal, keeps a window of it)"
                        .to_owned()));
                }
                Some(Family::Solana) if !window.is_zero() => {
                    return Err(err("activity_window: Solana keeps no activity".to_owned()));
                }
                _ => {}
            }
        }
        if let Some(exec) = &self.execution {
            exec.validate().map_err(err)?;
            if exec.mode.is_pruned() && self.family.is_some_and(Family::is_evm) {
                if self.trace_native {
                    return Err(err(
                        "trace_native: internal transfers are traced by re-executing blocks on their parents' \
                         state, which a pruned node (execution.mode full or minimal) doesn't keep"
                            .to_owned(),
                    ));
                }
                if self.start_block > 0 {
                    return Err(err("start_block: a pruned node's balances come from every block (its own sync from \
                         genesis, or a snapshot's receipts), so it indexes from the start"
                        .to_owned()));
                }
            }
            if exec.snapshot.is_some() {
                if self.family != Some(Family::Ethereum) {
                    return Err(err(
                        "execution.snapshot: reth's snapshots are Ethereum nodes' (Ethereum-family chains)".to_owned(),
                    ));
                }
                if exec.era.enabled {
                    return Err(err(
                        "execution.snapshot: a snapshot starts the node at its block; ERA files import history from genesis"
                            .to_owned(),
                    ));
                }
            }
            // A non-EVM chain's node follows its own consensus and prunes as it runs.
            if self.family.is_some_and(|f| !f.is_evm())
                && (exec.head.source != HeadSourceKind::Native
                    || exec.l1.is_some()
                    || exec.rpc.is_some()
                    || exec.preconf.is_some()
                    || exec.era.enabled
                    || exec.state_dump.is_some())
            {
                return Err(err(
                    "execution: this chain's node follows its own consensus; only datadir, p2p_port, discovery and \
                     threads apply (and the chain's bootnodes)"
                        .to_owned(),
                ));
            }
            let hyperevm = self.family == Some(Family::HyperEvm);
            if exec.archive.is_some() != hyperevm {
                return Err(err(if hyperevm {
                    "execution.archive is required: HyperEVM's node reads its blocks from hl-node's block archive \
                     (archive.local, an hl-node's evm_block_and_receipts directory, and/or archive.s3)"
                        .to_owned()
                } else {
                    "execution.archive: only HyperEVM's node reads its blocks from an archive".to_owned()
                }));
            }
            if let Some(flashblocks) = &exec.flashblocks {
                if !matches!(self.family, Some(Family::OpStack | Family::Base)) {
                    return Err(err(
                        "execution.flashblocks: only OP Stack chains (and Base) publish flashblocks".to_owned()
                    ));
                }
                if !(flashblocks.url.starts_with("wss://") || flashblocks.url.starts_with("ws://")) {
                    return Err(err(format!("execution.flashblocks.url: {} isn't a websocket URL", flashblocks.url)));
                }
            }
            if let Some(archive) = &exec.archive
                && archive.local.is_none()
                && !archive.s3
            {
                return Err(err("execution.archive needs local (an hl-node's files) or s3: true".to_owned()));
            }
            if exec.state_dump.is_some() && !STATE_STARTS.contains(&self.chain_id) {
                return Err(err(
                    "execution.state_dump: only OP Mainnet (10), Arbitrum One (42161), Celo (42220) and Mantle (5000, 5003) \
                     start from a state"
                        .to_owned(),
                ));
            }
            let mantle = self.chain_id == MANTLE || self.chain_id == MANTLE_SEPOLIA;
            if !mantle && exec.l1.as_ref().is_some_and(|l1| l1.mantle_da.is_some()) {
                return Err(err(
                    "execution.l1.mantle_da: only Mantle (5000, 5003) has batches before a blob era".to_owned()
                ));
            }
            if exec.state_block.is_some() != mantle {
                return Err(err(if mantle {
                    "execution.state_block is required: Mantle's node starts from the state of a block from its v2 \
                     genesis on (mainnet 61,171,946, Sepolia 325,709), and to derive from L1 from its blob era on (after \
                     2026-01-21 on mainnet, 2025-12-08 on Sepolia) or with execution.l1.mantle_da's sources"
                        .to_owned()
                } else {
                    "execution.state_block: only Mantle (5000, 5003) starts from a block of its operator's choosing"
                        .to_owned()
                }));
            }
            if let Some(legacy) = &exec.legacy {
                if !STATE_STARTS.contains(&self.chain_id) {
                    return Err(err(
                        "execution.legacy: only OP Mainnet (10), Arbitrum One (42161), Celo (42220) and Mantle (5000, 5003) \
                         have history before their node's first state"
                            .to_owned(),
                    ));
                }
                if (legacy.rpcs.is_empty() && legacy.freezer.is_none()) || legacy.batch == 0 || legacy.concurrency == 0
                {
                    return Err(err(
                        "execution.legacy: needs rpcs or a freezer, and a batch and concurrency above zero".to_owned(),
                    ));
                }
            }
        }
        if self.krc20.is_some() && self.family.is_some_and(|f| f != Family::Kaspa) {
            return Err(err("krc20: only Kaspa chains have KRC-20".to_owned()));
        }
        if self.kcc20.is_some() && self.family.is_some_and(|f| f != Family::Kaspa) {
            return Err(err("kcc20: only Kaspa chains have KCC-20".to_owned()));
        }
        if self.solana.is_some() && self.family.is_some_and(|f| f != Family::Solana) {
            return Err(err("solana: only Solana chains have an Agave node".to_owned()));
        }
        if self.avalanche.is_some() && self.family.is_some_and(|f| f != Family::Avalanche) {
            return Err(err("avalanche: only an Avalanche C-Chain has a follower".to_owned()));
        }
        if self.polygon.is_some() && self.family.is_some_and(|f| f != Family::PolygonPos) {
            return Err(err("polygon: only Polygon PoS chains have a Heimdall".to_owned()));
        }
        if self.bittensor.is_some() && self.family.is_some_and(|f| f != Family::Bittensor) {
            return Err(err("bittensor: only Bittensor chains have a subtensor node".to_owned()));
        }
        if let Some(b) = &self.bittensor
            && b.evm == Some(true)
            && b.sync() == BittensorSync::Warp
        {
            return Err(err(
                "bittensor.evm needs sync: full (the EVM's token balances come from its whole history)".to_owned()
            ));
        }
        if self.bitcoin.is_some() && self.family.is_some_and(|f| f != Family::Bitcoin) {
            return Err(err("bitcoin: only Bitcoin chains have a Bitcoin node".to_owned()));
        }
        if let Some(b) = &self.bitcoin {
            b.validate().map_err(err)?;
        }
        if self.family == Some(Family::Bitcoin)
            && self.execution.as_ref().is_some_and(|e| e.p2p_port.is_some())
            && self.bitcoin.as_ref().is_some_and(|b| !b.listen())
        {
            return Err(err("execution.p2p_port: bitcoin.listen is off, so the node listens on no port".to_owned()));
        }
        Ok(())
    }

    /// Whether the chain follows KRC-20: a Kaspa chain does, unless its `krc20` section says
    /// `enabled: false`.
    pub fn krc20_enabled(&self) -> bool {
        self.family == Some(Family::Kaspa) && self.krc20.as_ref().and_then(|k| k.enabled) != Some(false)
    }

    /// Whether the chain follows KCC-20: a Kaspa chain does, unless its `kcc20` section says
    /// otherwise.
    pub fn kcc20_enabled(&self) -> bool {
        self.family == Some(Family::Kaspa) && self.kcc20.as_ref().and_then(|k| k.enabled) != Some(false)
    }

    pub fn finality_depth(&self) -> u64 {
        self.finality_depth.unwrap_or(Self::DEFAULT_FINALITY_DEPTH)
    }

    /// How long a non-EVM chain keeps its recent activity.
    pub fn activity_window(&self) -> Duration {
        match self.family {
            Some(Family::Solana) => Duration::ZERO,
            _ => self.activity_window.unwrap_or(Self::DEFAULT_ACTIVITY_WINDOW),
        }
    }

    /// How long an EVM chain keeps its transfer history: all of it on an archive node (`None`),
    /// `activity_window` (default 30 days) on a pruned one.
    pub fn history_window(&self) -> Option<Duration> {
        let pruned = self.execution.as_ref().is_some_and(|e| e.mode.is_pruned());
        (pruned && self.family.is_some_and(Family::is_evm)).then(|| self.activity_window())
    }

    /// The EIP-155 chain id, for an EVM family's node; an error for a chain outside `eip155`.
    pub fn evm_chain_id(&self) -> Result<u64, ConfigError> {
        self.chain_id
            .eip155()
            .ok_or_else(|| ConfigError::Chain { chain_id: self.chain_id, message: "not an EVM chain".to_owned() })
    }

    pub fn poll_interval(&self) -> Duration {
        self.poll_interval.unwrap_or(Self::DEFAULT_POLL_INTERVAL)
    }
}

/// How a Bittensor node catches up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BittensorSync {
    /// Every block from genesis, executed once (as Bitcoin's are), keeping only the state of the
    /// last blocks: the whole chain's events pass through the index (the EVM's token transfers
    /// among them).
    #[default]
    Full,
    /// The finalized state, by GRANDPA proofs: nothing before it is seen.
    Warp,
}

/// A Solana chain's node: Agave's validator, in process, following the cluster without voting
/// (a snapshot from the cluster's known validators, then each slot), with a local RPC on
/// 127.0.0.1 that Agave's Geyser notifications go through. Gossip is on `execution.p2p_port`
/// (default 8001); entrypoints are the chain's `bootnodes`, or the cluster's public ones.
/// A Polygon PoS chain's consensus layer.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolygonSection {
    /// Heimdall's REST API (default: the network's public one). Bor trusts its Heimdall for
    /// state syncs, spans and finality, and so does megarpc's node.
    pub heimdall: Option<String>,
}

/// An Avalanche C-Chain node's follower (`head.source: native`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AvalancheSection {
    /// The P-Chain API the validator set and stake come from (default: the network's public one).
    pub p_chain: Option<String>,
    /// The share of all stake whose validators must have accepted a block (default 0.5).
    pub threshold: Option<f64>,
    /// How many peers to keep (default: every validator's worth).
    pub max_peers: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SolanaSection {
    /// Validators whose snapshots the node trusts (default: the cluster's, as Anza lists them).
    pub known_validators: Option<Vec<String>>,
    /// The cluster's genesis hash, checked at startup (default: the cluster's).
    pub expected_genesis_hash: Option<String>,
    /// The local RPC's port, on 127.0.0.1 (default 8899; the next port is its pubsub's).
    pub rpc_port: Option<u16>,
    /// The ports for the node's other sockets, `<low>-<high>` (Agave's default otherwise).
    pub dynamic_port_range: Option<String>,
    /// Ledger shreds kept (default and least 50,000,000, Agave's floor).
    pub limit_ledger_size: Option<u64>,
    /// More agave-validator arguments, as its command line takes them.
    pub extra_args: Option<Vec<String>>,
}

impl SolanaSection {
    pub const DEFAULT_GOSSIP_PORT: u16 = 8001;
    pub const DEFAULT_RPC_PORT: u16 = 8899;

    pub fn rpc_port(&self) -> u16 {
        self.rpc_port.unwrap_or(Self::DEFAULT_RPC_PORT)
    }
}

/// A Bittensor chain's node: subtensor's, in process (Substrate's client, subtensor's runtime),
/// importing and finalizing blocks without authoring any.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BittensorSection {
    /// `full` (default) or `warp`. A store follows one setting for good.
    pub sync: Option<BittensorSync>,
    /// Inbound and outbound connections (Substrate's defaults: 32 and 8).
    pub in_peers: Option<u32>,
    pub out_peers: Option<u32>,
    /// The state trie's cache, in MiB (default 256).
    pub trie_cache_mb: Option<usize>,
    /// Index the chain's EVM (chain 964 on finney, 945 on the testnet) as an EVM chain of its
    /// own: its token balances from every Transfer since the EVM went live. On by default with
    /// `sync: full`, which it needs.
    pub evm: Option<bool>,
}

impl BittensorSection {
    /// subtensor's P2P port.
    pub const DEFAULT_P2P_PORT: u16 = 30333;

    pub fn sync(&self) -> BittensorSync {
        self.sync.unwrap_or_default()
    }

    pub fn in_peers(&self) -> u32 {
        self.in_peers.unwrap_or(32)
    }

    pub fn out_peers(&self) -> u32 {
        self.out_peers.unwrap_or(8)
    }

    pub fn trie_cache_mb(&self) -> usize {
        self.trie_cache_mb.unwrap_or(256)
    }

    pub fn evm(&self) -> bool {
        self.evm.unwrap_or(self.sync() == BittensorSync::Full)
    }
}

/// A Bitcoin chain's node: Bitcoin Core's validation (its kernel) over a pruned datadir, fed by
/// megarpc's own connections; listening (on `execution.p2p_port`, by default the network's port),
/// it serves peers what a pruned node serves.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BitcoinSection {
    /// The block and undo files kept, in MiB (Core's `-prune`): at least 550, Core's minimum,
    /// which is also the default.
    pub prune_mb: Option<u64>,
    /// The kernel's database cache, in MiB (Core's `-dbcache`; default 450). More speeds up
    /// the initial sync.
    pub dbcache_mb: Option<u64>,
    /// Outbound connections kept (default 10).
    pub max_peers: Option<usize>,
    /// Take connections from peers (default true, as Core): headers, the last 288 blocks, new
    /// blocks announced.
    pub listen: Option<bool>,
    /// Inbound connections taken at most (default 115: Core's 125 less its outbound ones).
    pub max_inbound: Option<usize>,
    /// What the node calls itself to peers (default `/rust-bitcoinkernel:0.3.2/`).
    pub user_agent: Option<String>,
    /// Index Ordinals inscriptions (default true). A store follows one setting for good: changing
    /// it means indexing the chain again.
    pub ordinals: Option<bool>,
    /// Index Runes (default true; the same holds as for `ordinals`).
    pub runes: Option<bool>,
    /// Index BRC-20 and BRC2.0, as OPI does (default true; the same holds as for `ordinals`,
    /// which it needs). It keeps a transaction index from genesis for BRC2.0's Bitcoin lookups,
    /// and runs BRC2.0's engine (one per process).
    pub brc20: Option<bool>,
}

impl BitcoinSection {
    /// Core's minimum prune target (`MIN_DISK_SPACE_FOR_BLOCK_FILES`).
    pub const MIN_PRUNE_MB: u64 = 550;
    pub const DEFAULT_DBCACHE_MB: u64 = 450;
    pub const DEFAULT_MAX_PEERS: usize = 10;
    pub const DEFAULT_MAX_INBOUND: usize = 115;
    pub const DEFAULT_USER_AGENT: &str = "/rust-bitcoinkernel:0.3.2/";

    fn validate(&self) -> Result<(), String> {
        if self.prune_mb.is_some_and(|p| p < Self::MIN_PRUNE_MB) {
            return Err(format!("bitcoin.prune_mb: at least {} (Core's minimum)", Self::MIN_PRUNE_MB));
        }
        if self.dbcache_mb.is_some_and(|d| d < 4) {
            return Err("bitcoin.dbcache_mb: at least 4".to_owned());
        }
        if self.max_peers == Some(0) {
            return Err("bitcoin.max_peers: at least 1".to_owned());
        }
        if self.max_inbound == Some(0) && self.listen() {
            return Err("bitcoin.max_inbound: at least 1 (or bitcoin.listen: false)".to_owned());
        }
        if self.brc20 == Some(true) && !self.ordinals() {
            return Err("bitcoin.brc20 reads inscriptions: it needs bitcoin.ordinals".to_owned());
        }
        Ok(())
    }

    pub fn prune_mb(&self) -> u64 {
        self.prune_mb.unwrap_or(Self::MIN_PRUNE_MB)
    }

    pub fn dbcache_mb(&self) -> u64 {
        self.dbcache_mb.unwrap_or(Self::DEFAULT_DBCACHE_MB)
    }

    pub fn max_peers(&self) -> usize {
        self.max_peers.unwrap_or(Self::DEFAULT_MAX_PEERS)
    }

    pub fn listen(&self) -> bool {
        self.listen != Some(false)
    }

    pub fn max_inbound(&self) -> usize {
        self.max_inbound.unwrap_or(Self::DEFAULT_MAX_INBOUND)
    }

    /// The port a Bitcoin network's nodes listen on (Core's chainparams).
    pub fn default_port(chain_id: ChainId) -> u16 {
        match chain_id {
            ChainId::BITCOIN_TESTNET3 => 18333,
            ChainId::BITCOIN_TESTNET4 => 48333,
            ChainId::BITCOIN_SIGNET => 38333,
            ChainId::BITCOIN_REGTEST => 18444,
            _ => 8333,
        }
    }

    pub fn ordinals(&self) -> bool {
        self.ordinals != Some(false)
    }

    pub fn runes(&self) -> bool {
        self.runes != Some(false)
    }

    /// BRC-20 is on unless turned off, or Ordinals is.
    pub fn brc20(&self) -> bool {
        self.brc20 != Some(false) && self.ordinals()
    }

    pub fn user_agent(&self) -> String {
        self.user_agent.clone().unwrap_or_else(|| Self::DEFAULT_USER_AGENT.to_owned())
    }
}

/// KRC-20 on a Kaspa chain: megarpc starts from Kasplex's snapshot of the KRC-20 state and
/// follows the chain's operations from there.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Krc20Section {
    /// Default true.
    pub enabled: Option<bool>,
    /// Where the snapshot comes from: an http(s) seed that names a Kasplex node, or the node's
    /// ws(s) address. Default: Kasplex's seed for the network.
    pub seed: Option<String>,
    /// Kasplex's public API, which must agree on the snapshot's checkpoint (empty: don't ask).
    /// Default: Kasplex's API for the network.
    pub api: Option<String>,
}

/// KCC-20 on a Kaspa chain: tokens on Toccata's covenants, followed from the chain; the states of
/// the covenant outputs before the node's pruning point come from their creating transactions,
/// as a Kaspa REST API serves them, each checked against megarpc's own UTXO set.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Kcc20Section {
    /// Default true.
    pub enabled: Option<bool>,
    /// A kaspa-rest-server API with the network's history (empty: start without the states
    /// before the pruning point). Default: the public API for the network.
    pub api: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// Hot store settings. The key is `pebble` for compatibility with Go
    /// config files; the store is RocksDB, one directory per chain.
    #[serde(alias = "rocksdb")]
    pub pebble: HotStoreConfig,
    pub sqlite: SqliteConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HotStoreConfig {
    pub data_dir: PathBuf,
    pub cache_size_mb: u64,
    /// Go-only; ignored.
    pub wal_dir: Option<String>,
}

impl Default for HotStoreConfig {
    fn default() -> Self {
        Self { data_dir: PathBuf::from("./data/pebble"), cache_size_mb: 256, wal_dir: None }
    }
}

impl HotStoreConfig {
    /// The hot store directory for one chain.
    pub fn chain_dir(&self, chain_id: ChainId) -> PathBuf {
        self.data_dir.join(chain_id.path_segment())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SqliteConfig {
    /// Base path. Each chain gets its own file next to it, named `<stem>-<chain id>.<ext>` (so
    /// `./data/megarpc.db` becomes `./data/megarpc-1.db` for Ethereum; a CAIP-2 id's `:` is a `-`).
    /// Non-EVM chains keep no history, and no file.
    pub path: PathBuf,
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self { path: PathBuf::from("./data/megarpc.db") }
    }
}

impl SqliteConfig {
    /// The cold store file for one chain.
    pub fn chain_path(&self, chain_id: ChainId) -> PathBuf {
        let stem = self.path.file_stem().and_then(|s| s.to_str()).unwrap_or("megarpc");
        let chain = chain_id.path_segment();
        let name = match self.path.extension().and_then(|s| s.to_str()) {
            Some(ext) => format!("{stem}-{chain}.{ext}"),
            None => format!("{stem}-{chain}"),
        };
        self.path.with_file_name(name)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    pub grpc: ListenerConfig,
    pub rest: ListenerConfig,
    pub jsonrpc: JsonRpcConfig,
    pub graphql: ListenerConfig,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            grpc: ListenerConfig::on(":9090"),
            rest: ListenerConfig::on(":8080"),
            jsonrpc: JsonRpcConfig::default(),
            graphql: ListenerConfig::on(":8547"),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenerConfig {
    pub enabled: bool,
    /// Go-style listen address; `:8080` means all interfaces.
    pub address: String,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self { enabled: true, address: String::new() }
    }
}

impl ListenerConfig {
    fn on(address: &str) -> Self {
        Self { enabled: true, address: address.to_owned() }
    }

    /// The address in a form `std::net` accepts.
    pub fn socket_addr(&self) -> String {
        match self.address.strip_prefix(':') {
            Some(port) => format!("0.0.0.0:{port}"),
            None => self.address.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsonRpcConfig {
    pub enabled: bool,
    pub address: String,
    /// The chain `eth_*` methods use when the request path doesn't name one.
    /// Defaults to the only enabled chain when exactly one is enabled.
    pub default_chain_id: Option<ChainId>,
}

impl Default for JsonRpcConfig {
    fn default() -> Self {
        Self { enabled: true, address: ":8545".to_owned(), default_chain_id: None }
    }
}

impl JsonRpcConfig {
    pub fn listener(&self) -> ListenerConfig {
        ListenerConfig { enabled: self.enabled, address: self.address.clone() }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetadataConfig {
    pub enabled: bool,
    pub workers: usize,
    pub queue_size: usize,
    #[serde(with = "humantime_serde")]
    pub retry_interval: Duration,
    pub max_retries: u32,
    /// Gateway for `ipfs://` token URIs.
    pub ipfs_gateway: String,
    #[serde(with = "humantime_serde")]
    pub http_timeout: Duration,
}

impl Default for MetadataConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            workers: 4,
            queue_size: 10_000,
            retry_interval: Duration::from_secs(30),
            max_retries: 3,
            ipfs_gateway: "https://ipfs.io/ipfs/".to_owned(),
            http_timeout: Duration::from_secs(10),
        }
    }
}

/// The private query endpoint: PIR over bucketed tables, reached through an anonymous transport.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrivateConfig {
    pub enabled: bool,
    /// Where the endpoint listens (HTTP; requests are sealed end to end).
    pub address: String,
    /// Keys, issued tokens, spent nullifiers and registrations.
    pub data_dir: PathBuf,
    /// How long a registration lasts.
    #[serde(with = "humantime_serde")]
    pub registration_ttl: Duration,
    /// Lookups a registration allows.
    pub lookups_per_registration: u64,
    /// log2 of a bucket's bins at most: the per-lookup server budget (2^13 bins of 3 KiB answer
    /// in about 37 ms on one core).
    pub max_bucket_bins_log2: u32,
    /// Bytes of overflow each bucket carries in the clear.
    pub stash_bytes: u32,
    /// How often the ML-KEM key requests are sealed to is replaced (the previous one is still
    /// accepted for one more period, then deleted).
    #[serde(with = "humantime_serde")]
    pub kem_rotation: Duration,
    pub issuance: IssuanceConfig,
}

impl Default for PrivateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: ":8549".to_owned(),
            data_dir: PathBuf::from("./data/private"),
            registration_ttl: Duration::from_secs(7 * 86_400),
            lookups_per_registration: 1_000_000,
            max_bucket_bins_log2: 13,
            stash_bytes: 4096,
            kem_rotation: Duration::from_secs(86_400),
            issuance: IssuanceConfig::default(),
        }
    }
}

impl PrivateConfig {
    /// The address in a form `std::net` accepts.
    pub fn socket_addr(&self) -> String {
        ListenerConfig { enabled: true, address: self.address.clone() }.socket_addr()
    }
}

/// Anonymous tokens: who may have them issued, and how long they last.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IssuanceConfig {
    /// Keys that may have tokens issued (sent inside sealed requests).
    pub api_keys: Vec<String>,
    /// Tokens an issuance request asks for (exactly).
    pub batch: u16,
    /// How long an issuance epoch's tree stays open before its root is published.
    #[serde(with = "humantime_serde")]
    pub epoch: Duration,
    /// How long a token stays spendable after its epoch closes.
    #[serde(with = "humantime_serde")]
    pub token_validity: Duration,
    /// Tokens one key may have issued per day.
    pub daily_limit: u64,
}

impl Default for IssuanceConfig {
    fn default() -> Self {
        Self {
            api_keys: Vec::new(),
            batch: 32,
            epoch: Duration::from_secs(600),
            token_validity: Duration::from_secs(7 * 86_400),
            daily_limit: 100_000,
        }
    }
}

/// Which private tables a chain has.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChainPrivateConfig {
    /// Balances, nonces and code hashes, from the chain's node.
    pub accounts: bool,
    /// Token holdings, from the index.
    pub holdings: bool,
}

impl Default for ChainPrivateConfig {
    fn default() -> Self {
        Self { accounts: true, holdings: true }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// debug, info, warn or error.
    pub level: String,
    /// json or console.
    pub format: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self { level: "info".to_owned(), format: "json".to_owned() }
    }
}

#[cfg(test)]
mod tests;
