//! Bitcoin Core's validation in process: libbitcoinkernel's chainstate manager (Core v32.1,
//! vendored) over the node's datadir, pruned, with its notifications turned into signals the
//! P2P layer and the follower wait on.
//!
//! The kernel validates and stores what it is given; finding peers and downloading headers
//! and blocks is [`crate::p2p`]'s, and reading the chain it connects is [`crate::follow`]'s.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::time::Duration;

use alloy_primitives::B256;
use bitcoin::consensus::Decodable;
use bitcoinkernel::prelude::*;
use bitcoinkernel::{
    Block, BlockHash, BlockHeader, BlockTreeEntry, ChainstateManager, Context, ContextBuilder, KernelError, Log,
    Logger, ProcessBlockHeaderResult, ProcessBlockResult, SynchronizationState,
};

use crate::network::Network;

/// The name megarpc's follower holds its prune lock under.
pub const PRUNE_LOCK: &str = "megarpc";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Bitcoin Core's kernel: {0}")]
    Kernel(#[from] KernelError),
    #[error("block {0} isn't in the kernel's block tree")]
    UnknownBlock(B256),
    #[error("block {0}'s data has been pruned")]
    Pruned(B256),
    #[error("decoding block {hash}: {error}")]
    Decode { hash: B256, error: bitcoin::consensus::encode::Error },
    #[error("block {hash}: transaction {tx} has {inputs} inputs but its undo data {spent}")]
    Undo { hash: B256, tx: usize, inputs: usize, spent: usize },
    #[error("the kernel hit a fatal error: {0}")]
    Fatal(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// How the kernel is set up for a chain.
#[derive(Clone, Debug)]
pub struct KernelSettings {
    pub network: Network,
    pub datadir: PathBuf,
    /// The block and undo files kept, in bytes (Core's `-prune`); at least 550 MiB.
    pub prune_bytes: u64,
    /// The kernel's database cache (Core's `-dbcache`), in bytes.
    pub dbcache_bytes: u64,
    /// Script verification threads (Core's `-par`, at most 15).
    pub worker_threads: i32,
}

/// A counter that waiters on threads and in async tasks can watch.
#[derive(Default)]
pub struct Signal {
    seq: Mutex<u64>,
    cv: Condvar,
    notify: tokio::sync::Notify,
}

impl Signal {
    pub fn bump(&self) {
        *self.seq.lock().expect("signal") += 1;
        self.cv.notify_all();
        self.notify.notify_waiters();
    }

    pub fn current(&self) -> u64 {
        *self.seq.lock().expect("signal")
    }

    /// Waits until the counter passes `seen`, for at most `timeout`; returns the counter.
    pub fn wait_past(&self, seen: u64, timeout: Duration) -> u64 {
        let guard = self.seq.lock().expect("signal");
        let (guard, _) = self.cv.wait_timeout_while(guard, timeout, |seq| *seq <= seen).expect("signal");
        *guard
    }

    pub async fn changed(&self) {
        self.notify.notified().await;
    }
}

/// What the kernel reports as it runs.
pub struct Events {
    /// The active chain's tip moved.
    pub tip: Signal,
    /// The best header moved.
    pub header: Signal,
    /// The kernel is past its initial block download.
    synced: AtomicBool,
    /// Core's estimate of how far through the chain's transactions the tip is, as `f64` bits.
    progress: AtomicU64,
    /// The active tip's hash as last reported, readable without the kernel's lock (which it
    /// holds while it connects blocks or flushes its cache).
    tip_hash: Mutex<Option<B256>>,
    /// The best header's height as last reported (`u64::MAX`: none yet).
    header_height: AtomicU64,
    fatal: Mutex<Option<String>>,
}

impl Events {
    pub fn synced(&self) -> bool {
        self.synced.load(Ordering::Relaxed)
    }

    pub fn progress(&self) -> f64 {
        f64::from_bits(self.progress.load(Ordering::Relaxed))
    }

    pub fn fatal(&self) -> Option<String> {
        self.fatal.lock().expect("fatal").clone()
    }

    /// The active tip's hash as the kernel last reported it, if it has since starting.
    pub fn tip_hash(&self) -> Option<B256> {
        *self.tip_hash.lock().expect("tip")
    }

    /// The best header's height as the kernel last reported it, if it has since starting.
    pub fn header_height(&self) -> Option<u64> {
        Some(self.header_height.load(Ordering::Relaxed)).filter(|h| *h != u64::MAX)
    }
}

impl Default for Events {
    fn default() -> Self {
        Self {
            tip: Signal::default(),
            header: Signal::default(),
            synced: AtomicBool::new(false),
            progress: AtomicU64::new(0),
            tip_hash: Mutex::new(None),
            header_height: AtomicU64::new(u64::MAX),
            fatal: Mutex::new(None),
        }
    }
}

/// Routes the kernel's log (one per process) to tracing.
struct Tracing;

impl Log for Tracing {
    fn log(&self, message: &str) {
        tracing::debug!(target: "bitcoin_core", "{}", message.trim_end());
    }
}

/// Connects the kernel's log once per process; the connection lives as long as the process.
fn connect_log() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| match Logger::new(Tracing) {
        Ok(logger) => std::mem::forget(logger),
        Err(e) => tracing::warn!(error = %e, "Bitcoin Core's log isn't available"),
    });
}

/// A spent output, as the kernel's undo data records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentCoin {
    pub value: u64,
    pub script: Vec<u8>,
    pub height: u64,
    pub coinbase: bool,
}

/// A connected block as the follower reads it: the block, and for each of its transactions
/// but the coinbase the outputs its inputs spent, in input order.
pub struct ConnectedBlock {
    pub height: u64,
    pub block: bitcoin::Block,
    pub spent: Vec<Vec<SpentCoin>>,
}

/// What processing a block did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Processed {
    New,
    Duplicate,
    Rejected,
}

pub struct Kernel {
    // Dropped in order: the chainstate manager flushes before its context goes.
    chainman: ChainstateManager,
    context: Context,
    pub events: Arc<Events>,
    pub network: Network,
    /// Where megarpc's prune lock stands (`u64::MAX`: none).
    held: AtomicU64,
}

pub(crate) fn b256(hash: &impl BlockHashExt) -> B256 {
    B256::from(hash.to_bytes())
}

fn kernel_hash(hash: B256) -> Result<BlockHash> {
    Ok(BlockHash::new(hash.as_slice())?)
}

impl Kernel {
    /// Opens (or creates) the kernel's datadir and loads its chainstate.
    pub fn open(settings: &KernelSettings) -> Result<Self> {
        connect_log();
        std::fs::create_dir_all(&settings.datadir)
            .map_err(|e| KernelError::Internal(format!("creating {}: {e}", settings.datadir.display())))?;
        let events = Arc::new(Events::default());
        let context = {
            let (tip, header, fatal, flush) = (events.clone(), events.clone(), events.clone(), events.clone());
            ContextBuilder::new()
                .chain_type(settings.network.kernel())
                .with_block_tip_notification(move |state: SynchronizationState, hash: BlockHash, progress: f64| {
                    tip.synced.store(matches!(state, SynchronizationState::PostInit), Ordering::Relaxed);
                    tip.progress.store(progress.to_bits(), Ordering::Relaxed);
                    *tip.tip_hash.lock().expect("tip") = Some(b256(&hash));
                    tip.tip.bump();
                })
                .with_header_tip_notification(move |_state, height: i64, _timestamp, presync: bool| {
                    if !presync {
                        header.header_height.store(u64::try_from(height).unwrap_or(0), Ordering::Relaxed);
                        header.header.bump();
                    }
                })
                .with_fatal_error_notification(move |message: String| {
                    tracing::error!(target: "bitcoin_core", %message, "fatal error");
                    *fatal.fatal.lock().expect("fatal") = Some(message);
                    fatal.tip.bump();
                })
                .with_flush_error_notification(move |message: String| {
                    tracing::error!(target: "bitcoin_core", %message, "flushing to disk failed");
                    *flush.fatal.lock().expect("fatal") = Some(message);
                    flush.tip.bump();
                })
                .with_warning_set_notification(|_warning, message: String| {
                    tracing::warn!(target: "bitcoin_core", %message);
                })
                .build()?
        };
        let data = settings.datadir.to_string_lossy().into_owned();
        let blocks = settings.datadir.join("blocks").to_string_lossy().into_owned();
        let chainman = ChainstateManager::builder(&context, &data, &blocks)?
            .worker_threads(settings.worker_threads)
            .database_cache_bytes(settings.dbcache_bytes)?
            .prune_target(settings.prune_bytes)?
            .build()?;
        Ok(Self { chainman, context, events, network: settings.network, held: AtomicU64::new(u64::MAX) })
    }

    /// Asks the kernel to stop what it is doing (a long chain activation) for a shutdown.
    pub fn interrupt(&self) {
        if let Err(e) = self.context.interrupt() {
            tracing::warn!(error = %e, "interrupting Bitcoin Core's kernel");
        }
    }

    fn check_fatal(&self) -> Result<()> {
        match self.events.fatal() {
            Some(message) => Err(Error::Fatal(message)),
            None => Ok(()),
        }
    }

    /// The active chain's tip: its height and hash.
    pub fn tip(&self) -> (u64, B256) {
        let tip = self.chainman.active_chain().tip();
        (tip.height() as u64, b256(&tip.block_hash()))
    }

    /// The best header the kernel knows: its height and hash.
    pub fn best_header(&self) -> (u64, B256) {
        match self.chainman.best_entry() {
            Some(e) => (e.height() as u64, b256(&e.block_hash())),
            None => self.tip(),
        }
    }

    /// The hash of the active chain's block at `height`.
    pub fn active_hash(&self, height: u64) -> Option<B256> {
        let height = usize::try_from(height).ok()?;
        self.chainman.active_chain().at_height(height).map(|e| b256(&e.block_hash()))
    }

    fn entry(&self, hash: B256) -> Result<Option<BlockTreeEntry<'_>>> {
        Ok(self.chainman.get_block_tree_entry(&kernel_hash(hash)?))
    }

    /// The height of a block whose header the kernel has.
    pub fn header_height(&self, hash: B256) -> Result<Option<u64>> {
        Ok(self.entry(hash)?.map(|e| e.height() as u64))
    }

    /// The best header chain's blocks from `from` to `to` (heights, inclusive): each one's
    /// hash and difficulty bits.
    pub fn best_chain_headers(&self, from: u64, to: u64) -> Vec<(B256, u32)> {
        let Some(best) = self.chainman.best_entry() else { return Vec::new() };
        let to = to.min(best.height() as u64);
        let mut out = Vec::with_capacity(to.saturating_sub(from) as usize + 1);
        // Walk back from the highest one: one skip-list lookup, then parent links.
        let Some(mut entry) = i32::try_from(to).ok().and_then(|h| best.ancestor(h)) else { return out };
        loop {
            if (entry.height() as u64) < from {
                break;
            }
            out.push((b256(&entry.block_hash()), entry.header().bits()));
            match entry.prev() {
                Some(p) => entry = p,
                None => break,
            }
        }
        out.reverse();
        out
    }

    /// A block locator for the best header chain, as Core builds one: the last ten blocks,
    /// then back in doubling steps, then genesis.
    pub fn locator(&self) -> Vec<B256> {
        let Some(best) = self.chainman.best_entry() else { return Vec::new() };
        let mut heights = Vec::new();
        let (mut height, mut step) = (best.height() as i64, 1i64);
        while height > 0 {
            heights.push(height);
            if heights.len() >= 10 {
                step *= 2;
            }
            height -= step;
        }
        heights.push(0);
        heights.into_iter().filter_map(|h| best.ancestor(h as i32)).map(|e| b256(&e.block_hash())).collect()
    }

    /// Validates and stores a header, as Core does with one a peer sends.
    pub fn process_header(&self, header: &bitcoin::block::Header) -> Result<std::result::Result<(), String>> {
        let bytes = bitcoin::consensus::serialize(header);
        let header = BlockHeader::new(&bytes)?;
        Ok(match self.chainman.process_block_header(&header)? {
            ProcessBlockHeaderResult::Valid => Ok(()),
            ProcessBlockHeaderResult::Invalid(state) => Err(format!("{:?}", state.result())),
        })
    }

    /// Validates a block (serialized, with witnesses), stores it and connects what it can.
    pub fn process_block(&self, raw: &[u8]) -> Result<Processed> {
        let block = Block::new(raw)?;
        let processed = match self.chainman.process_block(&block) {
            ProcessBlockResult::NewBlock => Processed::New,
            ProcessBlockResult::Duplicate => Processed::Duplicate,
            ProcessBlockResult::Rejected => Processed::Rejected,
        };
        self.check_fatal()?;
        Ok(processed)
    }

    /// Keeps the blocks from `height` on from being pruned (see [`PRUNE_LOCK`]).
    pub fn hold_from(&self, height: u64) {
        self.chainman.set_prune_lock(PRUNE_LOCK, Some(i32::try_from(height).unwrap_or(i32::MAX)));
        self.held.store(height, Ordering::Relaxed);
    }

    /// The first block megarpc's prune lock keeps (the follower's next block), if it holds one.
    pub fn held_from(&self) -> Option<u64> {
        Some(self.held.load(Ordering::Relaxed)).filter(|h| *h != u64::MAX)
    }

    /// The active chain's block at `height`, with its hash; `None` above the tip, and
    /// [`Error::Pruned`] once its data is gone.
    pub fn read_block(&self, height: u64) -> Result<Option<(B256, bitcoin::Block)>> {
        let Some((hash, raw)) = self.read_raw_block(height)? else { return Ok(None) };
        let block =
            bitcoin::Block::consensus_decode(&mut raw.as_slice()).map_err(|error| Error::Decode { hash, error })?;
        Ok(Some((hash, block)))
    }

    /// [`Self::read_block`], serialized (with witnesses) as the kernel stored it.
    pub fn read_raw_block(&self, height: u64) -> Result<Option<(B256, Vec<u8>)>> {
        let Some(entry) = usize::try_from(height).ok().and_then(|h| self.chainman.active_chain().at_height(h)) else {
            return Ok(None);
        };
        let hash = b256(&entry.block_hash());
        match self.chainman.read_block_data(&entry) {
            Ok(b) => Ok(Some((hash, b.consensus_encode()?))),
            Err(_) => Err(Error::Pruned(hash)),
        }
    }

    /// A block a peer asked for, as Core decides whether to send it: its height, and whether
    /// Core's own rule allows sending it (`BlockRequestAllowed`, a megarpc patch to the kernel's
    /// C API: the active chain's blocks, and fully validated blocks off it less than a month
    /// older than the best header). `None` for a block the kernel doesn't know.
    pub fn block_request(&self, hash: B256) -> Result<Option<(u64, bool)>> {
        let Some(entry) = self.entry(hash)? else { return Ok(None) };
        Ok(Some((entry.height() as u64, self.chainman.block_request_allowed(&entry))))
    }

    /// Any block's data the kernel still has, on the active chain or not, serialized (with
    /// witnesses) as it stored it; `None` for an unknown block or one whose data it doesn't
    /// have (pruned, or never received).
    pub fn read_raw_block_by_hash(&self, hash: B256) -> Result<Option<Vec<u8>>> {
        let Some(entry) = self.entry(hash)? else { return Ok(None) };
        match self.chainman.read_block_data(&entry) {
            Ok(b) => Ok(Some(b.consensus_encode()?)),
            Err(_) => Ok(None),
        }
    }

    /// The active tip's header time.
    pub fn tip_time(&self) -> u32 {
        self.chainman.active_chain().tip().header().timestamp()
    }

    /// The height of a block of the active chain; `None` for one it doesn't have (unknown, or
    /// off the active chain).
    pub fn active_height(&self, hash: B256) -> Result<Option<u64>> {
        let Some(entry) = self.entry(hash)? else { return Ok(None) };
        Ok(self.chainman.active_chain().contains(&entry).then(|| entry.height() as u64))
    }

    /// Where a peer's block locator meets the active chain, as Core finds it
    /// (`FindForkInGlobalIndex`): the height of its first block on the active chain, or the
    /// tip's for one that descends from the tip; genesis if none does.
    pub fn fork_point(&self, locator: &[B256]) -> u64 {
        let chain = self.chainman.active_chain();
        let tip = chain.tip();
        for hash in locator {
            let Ok(Some(entry)) = self.entry(*hash) else { continue };
            if chain.contains(&entry) {
                return entry.height() as u64;
            }
            if entry.ancestor(tip.height()).is_some_and(|a| b256(&a.block_hash()) == b256(&tip.block_hash())) {
                return tip.height() as u64;
            }
        }
        0
    }

    /// The active chain's headers from `from` on, at most `count` of them.
    pub fn active_headers(&self, from: u64, count: usize) -> Vec<bitcoin::block::Header> {
        let chain = self.chainman.active_chain();
        let mut out = Vec::new();
        for height in (from..).take(count) {
            let Some(entry) = usize::try_from(height).ok().and_then(|h| chain.at_height(h)) else { break };
            let raw: [u8; 80] = entry.header().to_owned().into();
            match bitcoin::consensus::deserialize(&raw) {
                Ok(header) => out.push(header),
                Err(_) => break,
            }
        }
        out
    }

    /// The active chain's block at `height` with the outputs its transactions spent, if the
    /// active chain reaches it.
    pub fn connected_block(&self, height: u64) -> Result<Option<ConnectedBlock>> {
        let Some(entry) = usize::try_from(height).ok().and_then(|h| self.chainman.active_chain().at_height(h)) else {
            return Ok(None);
        };
        let hash = b256(&entry.block_hash());
        let raw = match self.chainman.read_block_data(&entry) {
            Ok(b) => b.consensus_encode()?,
            Err(_) => return Err(Error::Pruned(hash)),
        };
        let block =
            bitcoin::Block::consensus_decode(&mut raw.as_slice()).map_err(|error| Error::Decode { hash, error })?;
        let mut spent = Vec::with_capacity(block.txdata.len().saturating_sub(1));
        if height > 0 {
            let undo = self.chainman.read_spent_outputs(&entry).map_err(|_| Error::Pruned(hash))?;
            for (i, tx) in block.txdata.iter().enumerate().skip(1) {
                let outputs = undo.transaction_spent_outputs(i - 1)?;
                if outputs.count() != tx.input.len() {
                    return Err(Error::Undo { hash, tx: i, inputs: tx.input.len(), spent: outputs.count() });
                }
                let coins = outputs
                    .coins()
                    .map(|coin| {
                        let out = coin.output();
                        SpentCoin {
                            value: out.value() as u64,
                            script: out.script_pubkey().to_bytes(),
                            height: u64::from(coin.confirmation_height()),
                            coinbase: coin.is_coinbase(),
                        }
                    })
                    .collect();
                spent.push(coins);
            }
            if undo.count() != block.txdata.len() - 1 {
                return Err(Error::Undo { hash, tx: block.txdata.len(), inputs: 0, spent: undo.count() });
            }
        }
        Ok(Some(ConnectedBlock { height, block, spent }))
    }
}
