//! One chain's hot and cold stores, kept consistent with each other.

use std::path::Path;

use alloy_primitives::B256;
use megarpc_types::{ChainId, IndexedBlock, SyncState, Transfer};
use parking_lot::Mutex;

use crate::hot::ApplyReport;
use crate::{ColdStore, HotStore, Result, StoreError};

/// How many blocks of history to replay per cold-store transaction.
const REPLAY_CHUNK: u64 = 1000;

/// A chain's hot store (current state, the source of truth) and cold store
/// (history). Every write goes to the hot store first in one atomic batch;
/// the cold store is then brought in line from the hot store's revert data.
/// The same check runs on open, so a crash between the two writes, or in
/// the middle of a reorg, repairs itself.
#[derive(Debug)]
pub struct ChainStore {
    hot: HotStore,
    cold: ColdStore,
    /// Serializes writers (the indexer and the trace worker), so a block
    /// can't be reverted between the trace worker's check and its write.
    writing: Mutex<()>,
    /// How long transfer history is kept, on a pruned node; `None`: all of it.
    history_window: Mutex<Option<std::time::Duration>>,
}

impl ChainStore {
    pub fn open(
        chain_id: ChainId,
        hot_dir: impl AsRef<Path>,
        cold_path: impl AsRef<Path>,
        cache_size_mb: u64,
    ) -> Result<Self> {
        let (hot_dir, cold_path) = (hot_dir.as_ref(), cold_path.as_ref());
        let store = Self {
            hot: HotStore::open(hot_dir, chain_id, cache_size_mb)?,
            cold: ColdStore::open(cold_path, chain_id)?,
            writing: Mutex::new(()),
            history_window: Mutex::new(None),
        };
        // The hot store commits first, so history without a hot store means
        // a wrong path or a lost hot store, not a crash; repairing would
        // delete all of it.
        if store.hot.sync_state()?.is_none()
            && let Some((number, _)) = store.cold.cursor()?
        {
            return Err(StoreError::Invalid(format!(
                "{} has history to block {number} but the hot store at {} is empty; check the storage \
                 paths, or delete {} to index from scratch",
                cold_path.display(),
                hot_dir.display(),
                cold_path.display()
            )));
        }
        store.sync_cold()?;
        Ok(store)
    }

    pub fn chain_id(&self) -> ChainId {
        self.hot.chain_id()
    }

    pub fn hot(&self) -> &HotStore {
        &self.hot
    }

    /// Keeps only the newest `capacity` change-log events from the next commit on (for tests).
    #[cfg(any(test, feature = "testing"))]
    pub fn set_log_capacity(&mut self, capacity: u64) {
        self.hot.set_log_capacity(capacity);
    }

    pub fn cold(&self) -> &ColdStore {
        &self.cold
    }

    /// Applies blocks and moves the sync state to `state`. Revert data is
    /// kept for blocks above `finalized` that the cold store also has, so
    /// reorgs and repairs can still use it.
    pub fn apply(&self, blocks: &[IndexedBlock], state: &SyncState, finalized: u64) -> Result<ApplyReport> {
        let _writing = self.writing.lock();
        let cold_cursor = self.cold.cursor()?.map_or(0, |(n, _)| n);
        let report = self.hot.apply_blocks(blocks, state, finalized.min(cold_cursor))?;
        self.sync_cold()?;
        Ok(report)
    }

    /// Keeps transfer history for `window` only (a pruned node's), or all of it.
    pub fn set_history_window(&self, window: Option<std::time::Duration>) {
        *self.history_window.lock() = window;
    }

    /// How long transfer history is kept, if it's windowed.
    pub fn history_window(&self) -> Option<std::time::Duration> {
        *self.history_window.lock()
    }

    /// The oldest timestamp whose history is kept, if history is windowed.
    fn history_floor(&self) -> Option<u64> {
        let window = (*self.history_window.lock())?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        Some(now.saturating_sub(window.as_secs()))
    }

    /// Removes the history older than the window, if history is windowed. Returns how many
    /// transfers went.
    pub fn prune_history(&self) -> Result<u64> {
        match self.history_floor() {
            Some(floor) => self.cold.prune_before(floor),
            None => Ok(0),
        }
    }

    /// The last block a running seed has applied.
    pub fn seed_cursor(&self) -> Result<Option<u64>> {
        self.hot.seed_cursor()
    }

    /// Applies balance changes from history the node can't replay, through block `through`:
    /// blocks' changes in block order (see [`HotStore::seed`]).
    pub fn seed(&self, deltas: &[megarpc_types::BalanceDelta], through: u64) -> Result<ApplyReport> {
        let _writing = self.writing.lock();
        self.hot.seed(deltas, through)
    }

    /// Ends a seed at `state`'s block: indexing resumes after it, and history starts there.
    pub fn finish_seed(&self, state: &SyncState, parent_hash: B256) -> Result<()> {
        let _writing = self.writing.lock();
        self.hot.finish_seed(state, parent_hash)?;
        self.sync_cold()
    }

    /// Reverts blocks (newest first) and moves the sync state to `state`.
    pub fn revert(&self, numbers: &[u64], state: &SyncState) -> Result<Vec<IndexedBlock>> {
        let _writing = self.writing.lock();
        let reverted = self.hot.revert_blocks(numbers, state)?;
        self.sync_cold()?;
        Ok(reverted)
    }

    /// The last block whose internal native transfers are recorded, or the
    /// block before indexing started.
    pub fn trace_cursor(&self) -> Result<u64> {
        let start = self.hot.sync_state()?.map_or(0, |s| s.start_block);
        Ok(self.hot.trace_cursor()?.unwrap_or(start).max(start))
    }

    /// Records a block's internal native transfers and moves the trace
    /// cursor to it, if the block is still indexed as `hash` in both stores.
    /// Returns false, recording nothing, if it isn't (it was reverted or
    /// replaced since it was traced).
    pub fn record_internal(&self, number: u64, hash: B256, transfers: &[Transfer]) -> Result<bool> {
        let _writing = self.writing.lock();
        if self.hot_hash(number)? != Some(hash) || !self.cold.add_transfers(number, hash, transfers)? {
            return Ok(false);
        }
        self.hot.set_trace_cursor(number)?;
        Ok(true)
    }

    /// Brings the cold store's history in line with the hot store.
    fn sync_cold(&self) -> Result<()> {
        // No hot state: nothing indexed yet (open refuses history without it).
        let Some(state) = self.hot.sync_state()? else { return Ok(()) };
        let head = (state.last_block, state.last_hash);
        let Some(mut cursor) = self.cold.cursor()? else {
            return self.replay(state.start_block, head);
        };
        if cursor == head {
            return Ok(());
        }

        // Walk back past anything the cold store has that the hot store
        // doesn't: blocks reverted, or replaced by a reorg, before the cold
        // store caught up.
        if cursor.0 > head.0 {
            cursor = (head.0, self.cold_hash(head.0)?.unwrap_or_default());
        }
        while cursor.0 > state.start_block && self.hot_hash(cursor.0)? != Some(cursor.1) {
            cursor.0 -= 1;
            cursor.1 = self.cold_hash(cursor.0)?.unwrap_or_default();
        }
        let base = if cursor.0 > state.start_block { cursor } else { (state.start_block, B256::ZERO) };
        self.cold.delete_above(base.0, base)?;
        self.replay(base.0, head)
    }

    fn hot_hash(&self, number: u64) -> Result<Option<B256>> {
        Ok(self.hot.block_hash(number)?.map(|(hash, _)| hash))
    }

    fn cold_hash(&self, number: u64) -> Result<Option<B256>> {
        self.cold.indexed_block_hash(number)
    }

    /// Writes the history of blocks `(after, head]` from revert data.
    fn replay(&self, after: u64, head: (u64, B256)) -> Result<()> {
        let mut next = after + 1;
        while next <= head.0 {
            let end = (next + REPLAY_CHUNK - 1).min(head.0);
            let mut blocks = Vec::with_capacity((end - next + 1) as usize);
            for n in next..=end {
                // A block with no hash was never applied (indexing started
                // above it); one with a hash but no revert data is lost.
                if self.hot_hash(n)?.is_none() {
                    continue;
                }
                let mut block = self.hot.revert_data(n)?.ok_or(StoreError::NoRevertData(n))?;
                // a block already older than the window keeps its row, but no history
                if self.history_floor().is_some_and(|floor| block.timestamp < floor) {
                    block.transfers.clear();
                }
                blocks.push(block);
            }
            let cursor = blocks.last().map_or((end, B256::ZERO), |b| (b.number, b.hash));
            let cursor = if end == head.0 { head } else { cursor };
            self.cold.write_blocks(&blocks, cursor)?;
            next = end + 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
