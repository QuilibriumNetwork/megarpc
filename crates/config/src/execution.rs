//! Settings for a chain's embedded execution client.

use std::path::PathBuf;

use alloy_primitives::B256;
use megarpc_types::ChainId;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionConfig {
    /// Where the embedded node keeps its database.
    pub datadir: PathBuf,
    #[serde(default)]
    pub mode: ExecutionMode,
    #[serde(default)]
    pub era: EraConfig,
    /// devp2p listen and discovery port; reth's default (30303) when unset.
    pub p2p_port: Option<u16>,
    /// Find peers through the network's discovery protocols (on by
    /// default). Off, the node only talks to its bootnodes.
    #[serde(default = "enabled")]
    pub discovery: bool,
    /// Thread budget for this node when several share the process.
    pub threads: Option<usize>,
    #[serde(default)]
    pub head: HeadConfig,
    /// The L1 an L2's derivation reads from.
    pub l1: Option<L1Config>,
    /// Expose the embedded node's own JSON-RPC.
    pub rpc: Option<NodeRpcConfig>,
    /// An L2's block gossip: the blocks its sequencers publish before
    /// they are proposed (Taiko's preconfirmations) or batched (the OP
    /// Stack's unsafe blocks) on L1.
    pub preconf: Option<PreconfConfig>,
    /// A chain that starts from a state rather than a genesis (OP
    /// Mainnet, from Bedrock: block 105,235,063; Arbitrum One, from Nitro's
    /// genesis: block 22,207,817), imported into an empty datadir before
    /// the node first starts: a dump of that state as op-reth's
    /// `init-state` takes it (a JSON line with the state root, then one per
    /// account; zstd-compressed or not; OP publishes Bedrock's at
    /// <https://datadirs.optimism.io/op-mainnet-pre-bedrockstate.zst>), or
    /// for Arbitrum One a Nitro database, as Arbitrum publishes Nitro's
    /// genesis (<https://snapshot.arbitrum.foundation/arb1/nitro-genesis-pebble.tar>,
    /// extracted: the directory, or its `l2chaindata`). Mantle starts from
    /// any block's state from Skadi on (`state_block`).
    pub state_dump: Option<PathBuf>,
    /// The block the node starts from, for a chain whose node starts from a state of its operator's
    /// choosing (Mantle, required: any block from Skadi, 84,073,844, on). `state_dump` holds its
    /// state for the first start (Mantle publishes reth datadirs rather than dumps, so the dump is
    /// exported from one). Its header is read from the head RPCs once and kept in the datadir; the
    /// dump's root must be its state root.
    pub state_block: Option<u64>,
    /// For a chain that starts from a state: its history before that state (OP Mainnet's before
    /// Bedrock, Arbitrum One's Classic blocks), imported into megarpc's index before the indexer
    /// starts, from archive RPCs, each block checked against the chain's hashes.
    pub legacy: Option<LegacyConfig>,
    /// For a chain whose blocks come from an archive of them rather than peers (HyperEVM: hl-node's
    /// block archive), where the node reads them.
    pub archive: Option<BlockArchiveConfig>,
    /// An OP Stack chain's flashblocks: its sequencer's preconfirmed sub-blocks, streamed over a
    /// websocket every 200 ms or so, which the node builds into the pending block its RPC serves
    /// (`pending` reads, receipts and transactions before their block is sealed).
    pub flashblocks: Option<FlashblocksConfig>,
    /// Bootstrap an empty datadir from a snapshot (Ethereum-family chains).
    pub snapshot: Option<SnapshotConfig>,
}

/// A sequencer's flashblocks stream.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashblocksConfig {
    /// The websocket (`wss://`) the sequencer publishes them on (Base mainnet:
    /// `wss://mainnet.flashblocks.base.org/ws`).
    pub url: String,
    /// Also drive the chain from them: each complete sequence is handed to the engine as a
    /// block, so the head follows the sequencer ahead of derivation. This trusts the sequencer for
    /// the head; derivation still decides what is safe and finalized.
    #[serde(default)]
    pub consensus: bool,
}

/// Where a chain's node reads its blocks from an archive (HyperEVM).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlockArchiveConfig {
    /// An hl-node's `evm_block_and_receipts` directory (`~/hl/data/evm_block_and_receipts`), read
    /// first.
    pub local: Option<PathBuf>,
    /// Read Hyperliquid's S3 archive for blocks the local files don't have. Its bucket is
    /// requester-pays: the node signs with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (and
    /// `AWS_SESSION_TOKEN`) from its environment, and the account pays for what it reads.
    pub s3: bool,
    /// The bucket; the network's (`hl-mainnet-evm-blocks`) when unset.
    pub s3_bucket: Option<String>,
    /// The bucket's region; `ap-northeast-1` when unset.
    pub s3_region: Option<String>,
    /// Hyperliquid's info API, for the token links some system transactions' senders need; the
    /// network's when unset.
    pub info_api: Option<String>,
}

/// Importing a chain's history from before its node's first state.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyConfig {
    /// Archive RPCs serving the blocks and receipts before the node's first state.
    #[serde(default)]
    pub rpcs: Vec<String>,
    /// Or a geth freezer holding them, read instead of the RPCs: for Arbitrum One, the
    /// `l2chaindata/ancient` directory of Arbitrum's Nitro genesis database (the same database
    /// `state_dump` names).
    pub freezer: Option<PathBuf>,
    /// Blocks per batched request.
    #[serde(default = "LegacyConfig::default_batch")]
    pub batch: usize,
    /// Batches in flight at once.
    #[serde(default = "LegacyConfig::default_concurrency")]
    pub concurrency: usize,
}

impl LegacyConfig {
    fn default_batch() -> usize {
        25
    }

    fn default_concurrency() -> usize {
        4
    }
}

fn enabled() -> bool {
    true
}

impl ExecutionConfig {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.datadir.as_os_str().is_empty() {
            return Err("execution.datadir is required".to_owned());
        }
        let needs_endpoints = |source: HeadSourceKind| match source {
            HeadSourceKind::Helios => !self.head.beacon_rpcs.is_empty(),
            HeadSourceKind::RpcFollow => !self.head.rpcs.is_empty(),
            HeadSourceKind::Target => self.head.target.is_some(),
            HeadSourceKind::Dev | HeadSourceKind::Native => true,
        };
        if !needs_endpoints(self.head.source) {
            return Err(match self.head.source {
                HeadSourceKind::Target => "execution.head: source target needs head.target".to_owned(),
                source => format!("execution.head: source {} needs endpoints", source.as_str()),
            });
        }
        if let Some(fallback) = self.head.fallback
            && !needs_endpoints(fallback)
        {
            return Err(format!("execution.head: fallback {} needs endpoints", fallback.as_str()));
        }
        if let Some(l1) = &self.l1
            && l1.chain_id.is_none()
            && l1.rpc.is_none()
        {
            return Err("execution.l1 needs chain_id (a co-deployed L1) or rpc".to_owned());
        }
        Ok(())
    }
}

/// How much history the embedded node keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// All historical state; needed for historical balance queries, internal-transfer tracing and
    /// rebuilding the index from the node.
    #[default]
    Archive,
    /// reth's full node: state history and receipts for the last 10,064 blocks, transactions
    /// since the merge. megarpc keeps exact current balances and `activity_window` of history.
    Full,
    /// reth's minimal node: also only the last 10,064 blocks' transactions, and 64 blocks'
    /// receipts. The smallest node.
    Minimal,
}

impl ExecutionMode {
    /// Whether the node prunes its history.
    pub const fn is_pruned(self) -> bool {
        !matches!(self, Self::Archive)
    }
}

/// Starting an empty datadir from a reth snapshot (reth's modular `manifest.json` and archives)
/// instead of executing every block from genesis. An archive node downloads every part; a pruned
/// one downloads its own shape plus every receipt, from which megarpc computes token balances
/// (each block's receipts checked against its header) before the receipts are pruned.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotConfig {
    /// The snapshot's `manifest.json`: a URL or a local path. Unset: the newest snapshot reth's
    /// snapshot service (snapshots.reth.rs) lists for the chain.
    pub manifest: Option<String>,
    /// Recompute the snapshot's state root from its state, before the node first starts, and
    /// check it against the snapshot block's header (hours on mainnet). On unless set false.
    #[serde(default = "enabled")]
    pub verify_state: bool,
}

/// Pre-merge history from ERA1 archive files.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EraConfig {
    pub enabled: bool,
    pub url: Option<String>,
    pub path: Option<PathBuf>,
}

/// Where the node learns the canonical chain head.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HeadConfig {
    pub source: HeadSourceKind,
    /// Beacon API endpoints the light client reads updates and payloads from.
    pub beacon_rpcs: Vec<String>,
    /// A trusted beacon block root to bootstrap the light client from.
    pub checkpoint: Option<B256>,
    /// Execution RPCs the bootstrap follower reads heads from.
    pub rpcs: Vec<String>,
    /// The block hash a `target` head source syncs to and holds at.
    pub target: Option<B256>,
    /// Source to switch to when the primary stalls.
    pub fallback: Option<HeadSourceKind>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadSourceKind {
    /// The chain's own consensus or derivation runs in-process (OP, Base,
    /// BSC, Taiko, ...).
    #[default]
    Native,
    /// Beacon light client verifying heads via the sync committee.
    Helios,
    /// Follow execution RPCs; trusts them.
    RpcFollow,
    /// Local development chain.
    Dev,
    /// Sync to a fixed block (`head.target`) and hold there: for importing
    /// a range of history, e.g. from ERA1 files.
    Target,
}

impl HeadSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Helios => "helios",
            Self::RpcFollow => "rpc_follow",
            Self::Dev => "dev",
            Self::Target => "target",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L1Config {
    /// A chain this deployment also runs, used as the L1 directly.
    pub chain_id: Option<ChainId>,
    pub rpc: Option<String>,
    /// Beacon API for blob data. Since Fulu only a supernode or
    /// semi-supernode serves every blob.
    pub beacon: Option<String>,
    /// A blob server for blobs the beacon node doesn't have, such as those
    /// older than its ~18-day retention: `GET blobs/<versioned hash>`
    /// answered with the blob's data and commitment (taiko-client's
    /// `--blob.server`).
    pub blob_server: Option<String>,
    /// Mantle's sources for its batches before its blob era (Mantle DA's stores, EigenDA's
    /// calldata batches). None is served publicly any more: without one, a Mantle node derives from
    /// L1 only from its blob era on (mainnet's from 2026-01-21, Mantle Sepolia's from 2025-12-08).
    pub mantle_da: Option<MantleDaConfig>,
}

/// Where Mantle's batches before its blob era are read from; each source is optional.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MantleDaConfig {
    /// Mantle's DA indexer (gRPC, `https://host:port`): Mantle DA's stores and EigenDA's calldata
    /// batches (Mantle's v1 nodes used `da-indexer-api.mantle.xyz:443`, which no longer serves it).
    pub indexer: Option<String>,
    /// DataLayr's retriever (gRPC without TLS, `http://host:port`), with its subgraph (GraphQL):
    /// Mantle DA's stores, for a node with access to DataLayr.
    pub datalayr_retriever: Option<String>,
    pub datalayr_graph: Option<String>,
    /// An eigenda proxy (`GET /get/0x<commitment>`): mainnet's EigenDA blobs, which its batches
    /// name by commitment.
    pub eigenda_proxy: Option<String>,
    /// EigenDA V1's disperser (gRPC, `https://host:port`): Mantle Sepolia's EigenDA blobs, which its
    /// batches name by batch header hash and index.
    pub eigenda_disperser: Option<String>,
}

/// Joining an L2's block gossip network (libp2p, with discv5 discovery).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreconfConfig {
    /// On unless set false. The OP Stack's consensus client (kona) always
    /// runs its network, so an OP chain rejects `false`: its head source
    /// `rpc_follow` needs no gossip.
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// libp2p TCP listen address. Unset: port `p2p_port + 2` (Taiko: 4001,
    /// OP Stack: 9222 without a `p2p_port`), so chains in one process
    /// don't collide.
    pub listen: Option<String>,
    /// discv5 UDP listen address. Unset: Taiko's on the libp2p port, the
    /// OP Stack's on `p2p_port + 3` (9223). Taiko's discovery needs
    /// `advertise`: without it, the node only dials its bootnodes and
    /// static peers; the OP Stack's learns its address from its peers.
    pub discovery: Option<String>,
    /// Publicly reachable TCP address to advertise in the node's record.
    pub advertise: Option<String>,
    /// ENR, enode or multiaddr bootnodes; the network's own when empty.
    #[serde(default)]
    pub bootnodes: Vec<String>,
    /// Multiaddrs to dial at startup.
    #[serde(default)]
    pub static_peers: Vec<String>,
    /// Hex secp256k1 key for the node's peer id; generated and kept in the
    /// datadir when unset.
    pub key: Option<String>,
    /// Dial discovered peers while connected to fewer than this (Taiko;
    /// the OP Stack's gossip mesh sizes are kona's).
    pub peers_lo: Option<usize>,
    /// Prune unprotected peers above this (Taiko).
    pub peers_hi: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeRpcConfig {
    pub http: Option<String>,
}
