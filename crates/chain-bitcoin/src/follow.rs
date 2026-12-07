//! Following the kernel's active chain into the holdings store: from genesis, every block the
//! kernel connects, read back from its block and undo files before they are pruned; blocks that
//! leave the active chain are reverted.
//!
//! The kernel keeps the blocks the store hasn't read yet (megarpc's prune lock), so the store
//! can fall behind the kernel and catch up. At each height Core's source commits to a UTXO set
//! hash for (its assumeutxo snapshots), the store's set is hashed and checked against it.
//!
//! With BRC-20, BRC2.0's engine keeps its own state, block for block with the store: a step
//! commits the store, then the engine. From BRC2.0's first height a step is at most ten blocks
//! (the engine can go back ten), so if the node stops between the two commits the store is
//! taken back to the engine's block when it starts again.

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use megarpc_index::{HoldingsPipeline, HoldingsReport, IndexError};
use megarpc_store::{HoldingsStore, StoreError};
use megarpc_types::{HoldingsBlock, HoldingsEvent, SyncState};

use crate::brc20::{self, Brc20Error, Brc20Heights, Brc20Rows, Head, prog::Prog};
use crate::convert;
use crate::kernel::{self, Kernel};
use crate::network::AssumeUtxo;
use crate::ord::{self, Movement, OrdHeights, OrdRows};
use crate::runes::{self, RuneRows};
use crate::state::StateView;
use crate::txindex::TxIndex;
use crate::utxo_hash::{self, HashError};

#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    #[error(transparent)]
    Kernel(#[from] kernel::Error),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Index(IndexError),
    #[error(transparent)]
    Hash(#[from] HashError),
    #[error("the UTXO set at height {height} hashes to {got}, not {expected} as Bitcoin Core's assumeutxo data says")]
    UtxoHash { height: u64, expected: String, got: String },
    #[error("the indexed chain can't be followed from the kernel any more: {0}")]
    Unfollowable(String),
    #[error(transparent)]
    Brc20(#[from] Brc20Error),
    #[error("BRC2.0's engine: {0}")]
    Prog(String),
}

impl From<IndexError> for FollowError {
    fn from(e: IndexError) -> Self {
        match e {
            IndexError::Store(StoreError::NoRevertData(n)) => {
                Self::Unfollowable(format!("a reorganization reaches block {n}, which is final here"))
            }
            e => Self::Index(e),
        }
    }
}

pub type Result<T, E = FollowError> = std::result::Result<T, E>;

/// Transactions read per step (blocks vary from one transaction to thousands).
const STEP_TXS: usize = 20_000;
/// Blocks read per step at most.
const STEP_BLOCKS: u64 = 2_000;
/// Blocks per step at most once BRC2.0 runs: what its engine can go back.
const PROG_STEP_BLOCKS: u64 = 10;
/// The row the transaction index's first block writes: the store has it from genesis.
const TXINDEX_MARK: &[u8] = b"tH";

/// What BRC-20 needs: its heights, BRC2.0's engine and the transaction index its lookups read.
pub struct Brc20Setup {
    pub heights: Brc20Heights,
    pub prog: Mutex<Prog>,
    pub txindex: Arc<TxIndex>,
    /// Told each block's hashes.
    pub observer: Option<Brc20Observer>,
}

/// What [`Brc20Setup::observer`] is told: each block's BRC-20 hashes.
pub type Brc20Observer = Box<dyn Fn(&Head) + Send + Sync>;

impl Brc20Setup {
    /// The engine; a step that panicked holding it has dropped what it did (see `step`).
    fn prog(&self) -> std::sync::MutexGuard<'_, Prog> {
        self.prog.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A UTXO set hash checked against Core's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub height: u64,
    pub hash: String,
    pub outputs: u64,
}

pub struct Follower {
    pipeline: HoldingsPipeline,
    kernel: Arc<Kernel>,
    /// Ordinals inscriptions are indexed (from the network's first inscription height).
    ordinals: Option<OrdHeights>,
    /// Runes are indexed (from the network's first rune height).
    runes: bool,
    /// Where the UTXO set is sorted for its hash.
    scratch: PathBuf,
    /// Check the store's UTXO set at Core's assumeutxo heights.
    check_utxo_hash: bool,
    /// BRC-20 is indexed (from the first inscription height; needs Ordinals).
    brc20: Option<Brc20Setup>,
}

impl Follower {
    pub fn new(pipeline: HoldingsPipeline, kernel: Arc<Kernel>, scratch: PathBuf) -> Self {
        Self { pipeline, kernel, scratch, check_utxo_hash: true, ordinals: None, runes: false, brc20: None }
    }

    /// Indexes BRC-20 and BRC2.0 too (with Ordinals, which it reads).
    pub fn with_brc20(mut self, setup: Brc20Setup) -> Self {
        self.ordinals = Some(OrdHeights::of(self.kernel.network));
        self.brc20 = Some(setup);
        self
    }

    /// Indexes Runes too.
    pub fn with_runes(mut self) -> Self {
        self.runes = true;
        self
    }

    /// Indexes Ordinals inscriptions too.
    pub fn with_ordinals(mut self) -> Self {
        self.ordinals = Some(OrdHeights::of(self.kernel.network));
        self
    }

    pub fn without_utxo_checks(mut self) -> Self {
        self.check_utxo_hash = false;
        self
    }

    pub fn store(&self) -> &Arc<HoldingsStore> {
        self.pipeline.store()
    }

    pub fn kernel(&self) -> &Arc<Kernel> {
        &self.kernel
    }

    /// BRC2.0's engine, when BRC-20 is indexed (for tools and tests; the follower holds it
    /// while it steps).
    pub fn prog(&self) -> Option<std::sync::MutexGuard<'_, Prog>> {
        self.brc20.as_ref().map(Brc20Setup::prog)
    }

    /// Starts an empty store at genesis (whose coinbase Core never adds to the UTXO set), and
    /// holds the kernel's blocks from the store's next block on.
    pub fn start(&self) -> Result<()> {
        let store = self.store();
        if store.sync_state()?.is_none() {
            let params = self.kernel.network.params();
            let genesis = params.genesis_hash();
            if self.kernel.active_hash(0) != Some(genesis) {
                return Err(FollowError::Unfollowable("the kernel's chain doesn't start at genesis".to_owned()));
            }
            let state = SyncState {
                chain_id: store.chain_id(),
                last_block: 0,
                last_hash: genesis,
                last_update: unix_now(),
                start_block: 0,
                ..Default::default()
            };
            let time = bitcoin::blockdata::constants::genesis_block(self.kernel.network.bitcoin()).header.time;
            store.set_start(0, genesis, u64::from(time), &state)?;
        }
        let head = self.pipeline.head()?;
        // A store indexed past a protocol's first height with it on has its counters; one
        // indexed with it off can't start indexing it half way, nor the other way round.
        // (Genesis is the store's start, never applied: a store at it has indexed nothing.)
        let network = self.kernel.network;
        let brc20 = self.brc20.is_some();
        let protocols = [
            ("Ordinals", OrdHeights::of(network).first_inscription, b"oH".as_slice(), self.ordinals.is_some()),
            ("Runes", runes::first_rune_height(network.bitcoin()), b"rH".as_slice(), self.runes),
            ("BRC-20", Brc20Heights::of(network).first_inscription, brc20::state::HEAD, brc20),
            ("BRC-20's transaction index", 1, TXINDEX_MARK, brc20),
        ];
        for (name, first, counters, on) in protocols {
            if head.last_block >= first.max(1) {
                let indexed = store.state(counters)?.is_some();
                if indexed != on {
                    return Err(FollowError::Unfollowable(format!(
                        "the store was indexed with {name} {}; it has to start over to {} them",
                        if indexed { "on" } else { "off" },
                        if indexed { "drop" } else { "index" },
                    )));
                }
            }
        }
        if let Some(b) = &self.brc20 {
            b.prog().initialise(b.heights.prog_phase_one).map_err(FollowError::Prog)?;
            self.reconcile()?;
        }
        let head = self.pipeline.head()?;
        self.kernel.hold_from(head.last_block + 1);
        Ok(())
    }

    /// Puts BRC2.0's engine and the store at the same block: the engine back to the store's
    /// (it is ahead when the store's commit didn't happen), or the store back to the engine's
    /// (when the engine's didn't). Below BRC2.0's first height the engine waits at the block
    /// before it.
    fn reconcile(&self) -> Result<()> {
        let Some(b) = &self.brc20 else { return Ok(()) };
        let prog = b.prog();
        let floor = b.heights.prog_phase_one.saturating_sub(1);
        let head = self.pipeline.head()?;
        let engine = prog.height().map_err(FollowError::Prog)?;
        let expected = head.last_block.max(floor);
        if engine > expected {
            tracing::info!(chain = %self.store().chain_id(), engine, store = head.last_block,
                "taking BRC2.0's engine back to the store's block");
            prog.reorg(expected).map_err(|e| FollowError::Unfollowable(format!("BRC2.0's engine: {e}")))?;
        } else if engine < expected {
            if engine < floor {
                return Err(FollowError::Prog(format!("its block {engine} is below BRC2.0's first height")));
            }
            tracing::info!(chain = %self.store().chain_id(), engine, store = head.last_block,
                "taking the store back to BRC2.0's engine's block");
            let blocks = (engine + 1..=head.last_block)
                .filter_map(|n| self.store().block(n).transpose().map(|b| b.map(|(hash, ..)| (n, hash))))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            self.pipeline.handle(HoldingsEvent::Revert { blocks })?;
        }
        Ok(())
    }

    /// The highest height where the store and the kernel's active chain agree.
    fn fork_point(&self, head: &SyncState) -> Result<u64> {
        let mut height = head.last_block;
        loop {
            let ours = if height == head.last_block {
                Some(head.last_hash)
            } else {
                self.store().block(height)?.map(|(hash, ..)| hash)
            };
            let Some(ours) = ours else {
                return Err(FollowError::Unfollowable(format!(
                    "the kernel's chain leaves the store's below its kept blocks, at {height}"
                )));
            };
            if self.kernel.active_hash(height) == Some(ours) {
                return Ok(height);
            }
            if height == 0 {
                return Err(FollowError::Unfollowable("the kernel's chain has another genesis".to_owned()));
            }
            height -= 1;
        }
    }

    /// Reverts what left the active chain and applies the next blocks it has, stopping at the
    /// next height whose UTXO set hash is checked.
    pub fn step(&self) -> Result<HoldingsReport> {
        self.reconcile()?;
        let head = self.pipeline.head()?;
        let fork = self.fork_point(&head)?;
        let (tip, _) = self.kernel.tip();
        let mut report = HoldingsReport::default();
        if fork < head.last_block {
            let blocks = (fork + 1..=head.last_block)
                .filter_map(|n| self.store().block(n).transpose().map(|b| b.map(|(hash, ..)| (n, hash))))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            report.reverted += self.pipeline.handle(HoldingsEvent::Revert { blocks })?.reverted;
            tracing::info!(chain = %self.store().chain_id(), from = head.last_block, to = fork, "reverted blocks the kernel's chain left");
            self.reconcile()?;
        }
        let mut end = tip.min(fork + STEP_BLOCKS);
        if let Some(check) = self.next_check(fork) {
            end = end.min(check.height);
        }
        if let Some(b) = &self.brc20 {
            let before = b.heights.prog_phase_one.saturating_sub(1);
            end = end.min(fork.max(before) + PROG_STEP_BLOCKS);
        }
        let started = std::time::Instant::now();
        let read = std::panic::catch_unwind(AssertUnwindSafe(|| self.read_blocks(fork, end)));
        let (blocks, txs) = match read {
            Ok(Ok(read)) => read,
            failed => {
                if let Some(b) = &self.brc20 {
                    b.txindex.step_done();
                    b.prog().clear().map_err(FollowError::Prog)?;
                }
                return match failed {
                    Ok(Err(e)) => Err(e),
                    _ => Err(FollowError::Prog("it stopped on a panic".to_owned())),
                };
            }
        };
        let Some(last) = blocks.last().map(|b| b.number) else { return Ok(report) };
        let read = started.elapsed();
        let (created, spent) = blocks.iter().fold((0, 0), |(c, s), b| (c + b.created.len(), s + b.spent.len()));
        let committed = self.pipeline.handle(HoldingsEvent::Commit { blocks, finalized: None });
        if let Some(b) = &self.brc20 {
            b.txindex.step_done();
            let prog = b.prog();
            match &committed {
                Ok(_) => prog.commit().map_err(FollowError::Prog)?,
                Err(_) => prog.clear().map_err(FollowError::Prog)?,
            }
        }
        report.applied += committed?.applied;
        tracing::debug!(chain = %self.store().chain_id(), to = last, blocks = report.applied, txs, created, spent,
            read_ms = read.as_millis() as u64, write_ms = (started.elapsed() - read).as_millis() as u64, "applied");
        self.kernel.hold_from(last + 1);
        if let Some(check) = self.next_check(fork).filter(|c| c.height == last) {
            self.check(check)?;
        }
        Ok(report)
    }

    /// Reads and indexes the blocks after `fork`, up to `end`; with the transactions read.
    fn read_blocks(&self, fork: u64, end: u64) -> Result<(Vec<HoldingsBlock>, usize)> {
        let mut blocks: Vec<HoldingsBlock> = Vec::new();
        let mut txs = 0usize;
        let mut view = StateView::new(self.store());
        let mut prog = self.brc20.as_ref().map(Brc20Setup::prog);
        for height in fork + 1..=end {
            let Some(connected) = self.kernel.connected_block(height)? else { break };
            txs += connected.block.txdata.len();
            let mut block = convert::holdings_block(&connected);
            let mut movements: Vec<Movement> = Vec::new();
            if let Some(heights) = self.ordinals {
                let track = self.brc20.is_some().then_some(&mut movements);
                ord::index_block(&connected, heights, &mut OrdRows { view: &mut view }, &mut block, track)?;
            }
            if self.runes {
                runes::index_block(
                    &connected,
                    self.kernel.network.bitcoin(),
                    &mut RuneRows { view: &mut view },
                    &mut block,
                )?;
            }
            if let (Some(b), Some(prog)) = (&self.brc20, prog.as_deref_mut()) {
                let txids: Vec<[u8; 32]> = connected
                    .block
                    .txdata
                    .iter()
                    .map(|tx| bitcoin::hashes::Hash::to_byte_array(tx.compute_txid()))
                    .collect();
                b.txindex.index_block(&mut view, height, &txids);
                if height == 1 {
                    view.set(TXINDEX_MARK.to_vec(), Some(Vec::new()));
                }
                let engine = (height >= b.heights.prog_phase_one).then_some(prog as &mut dyn brc20::Engine);
                let head = brc20::index_block(
                    &connected,
                    &b.heights,
                    &movements,
                    &mut Brc20Rows { view: &mut view },
                    engine,
                    &mut block,
                )?;
                if let Some(head) = &head {
                    if head.height.is_multiple_of(1000) {
                        tracing::info!(chain = %self.store().chain_id(), height = head.height,
                            events = %head.cumulative_events, traces = %head.cumulative_traces,
                            "BRC-20's cumulative hashes (to compare with the OPI network's)");
                    }
                    if let Some(observe) = &b.observer {
                        observe(head);
                    }
                }
            }
            block.state = view.take_block();
            blocks.push(block);
            if txs >= STEP_TXS {
                break;
            }
        }
        Ok((blocks, txs))
    }

    /// The first assumeutxo height above `height`, if the UTXO set is checked.
    fn next_check(&self, height: u64) -> Option<&'static AssumeUtxo> {
        if !self.check_utxo_hash {
            return None;
        }
        self.kernel.network.params().assumeutxo.iter().find(|a| a.height > height)
    }

    /// Hashes the store's UTXO set, as it stands at `check.height`, against Core's.
    pub fn check(&self, check: &AssumeUtxo) -> Result<Checked> {
        let started = std::time::Instant::now();
        let (hash, outputs) = utxo_hash::hash_serialized(self.store(), &self.scratch)?;
        if hash != check.hash_serialized {
            return Err(FollowError::UtxoHash {
                height: check.height,
                expected: check.hash_serialized.to_owned(),
                got: hash,
            });
        }
        tracing::info!(chain = %self.store().chain_id(), height = check.height, %hash, outputs,
            secs = started.elapsed().as_secs(), "the UTXO set is Bitcoin Core's (its assumeutxo hash)");
        Ok(Checked { height: check.height, hash, outputs })
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
