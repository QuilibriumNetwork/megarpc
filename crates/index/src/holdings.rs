//! Applying a non-EVM chain's node events to its holdings store: blocks in order, each linked to
//! the last by its parent hash; a block delivered again is skipped, a different block at an indexed
//! height unwinds the chain to below it, and reverts undo what they name. Block numbers increase
//! but needn't be consecutive (Kaspa's chain-block sequence, Solana's slots).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::B256;
use megarpc_store::HoldingsStore;
use megarpc_types::{ChainId, HoldingsBlock, HoldingsEvent, SyncState};

use crate::{IndexError, Result};

#[derive(Clone, Debug)]
pub struct HoldingsConfig {
    pub chain_id: ChainId,
    /// The block before the first one indexed.
    pub start_block: u64,
    /// How many blocks back a reorg can reach, when the chain doesn't say what is final.
    pub finality_depth: u64,
    /// Most blocks committed in one store batch.
    pub max_batch_blocks: usize,
}

impl HoldingsConfig {
    pub fn new(chain_id: ChainId) -> Self {
        Self { chain_id, start_block: 0, finality_depth: 100, max_batch_blocks: 1000 }
    }
}

/// What handling an event did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoldingsReport {
    pub applied: u64,
    pub reverted: u64,
}

pub struct HoldingsPipeline {
    cfg: HoldingsConfig,
    store: Arc<HoldingsStore>,
    /// Unix seconds now, for the activity window.
    clock: fn() -> u64,
}

impl HoldingsPipeline {
    pub fn new(cfg: HoldingsConfig, store: Arc<HoldingsStore>) -> Self {
        Self::with_clock(cfg, store, unix_now)
    }

    /// With a clock other than the system's.
    pub fn with_clock(cfg: HoldingsConfig, store: Arc<HoldingsStore>, clock: fn() -> u64) -> Self {
        Self { cfg, store, clock }
    }

    pub fn store(&self) -> &Arc<HoldingsStore> {
        &self.store
    }

    /// The last indexed block, which the node resumes after.
    pub fn head(&self) -> Result<SyncState> {
        Ok(self.store.sync_state()?.unwrap_or_else(|| SyncState {
            chain_id: self.cfg.chain_id,
            last_block: self.cfg.start_block,
            start_block: self.cfg.start_block,
            ..Default::default()
        }))
    }

    fn indexed_hash(&self, number: u64) -> Result<Option<B256>> {
        Ok(self.store.block(number)?.map(|(hash, ..)| hash))
    }

    pub fn handle(&self, event: HoldingsEvent) -> Result<HoldingsReport> {
        let mut report = HoldingsReport::default();
        let mut state = self.head()?;
        match event {
            HoldingsEvent::Commit { blocks, finalized } => {
                let mut pending: Vec<HoldingsBlock> = Vec::new();
                for block in blocks {
                    if block.number <= self.cfg.start_block {
                        continue;
                    }
                    let last = pending.last().map_or((state.last_block, state.last_hash), |b| (b.number, b.hash));
                    if block.number <= last.0 {
                        self.flush(&mut pending, &mut state, finalized, &mut report)?;
                        if self.indexed_hash(block.number)? == Some(block.hash) {
                            continue;
                        }
                        // A different block at an indexed height: unwind to below it.
                        report.reverted += self.rewind(block.number - 1, &mut state)?;
                    }
                    let last = pending.last().map_or((state.last_block, state.last_hash), |b| (b.number, b.hash));
                    if block.number <= last.0 {
                        return Err(IndexError::Gap { number: block.number, last: last.0 });
                    }
                    if last.1 != B256::ZERO && block.parent_hash != last.1 {
                        return Err(IndexError::ParentMismatch {
                            number: block.number,
                            parent: block.parent_hash,
                            indexed: last.1,
                        });
                    }
                    pending.push(block);
                    if pending.len() >= self.cfg.max_batch_blocks {
                        self.flush(&mut pending, &mut state, finalized, &mut report)?;
                    }
                }
                self.flush(&mut pending, &mut state, finalized, &mut report)?;
            }
            HoldingsEvent::Revert { blocks } => {
                let mut lowest: Option<u64> = None;
                for (number, hash) in blocks {
                    match self.indexed_hash(number)? {
                        Some(indexed) if indexed == hash => lowest = Some(lowest.map_or(number, |l| l.min(number))),
                        // A block indexed and since final: the node reorganized past what this
                        // chain's finality allows, and the store can't follow.
                        None if number > self.cfg.start_block
                            && number <= state.last_block
                            && number < self.store.kept_from() =>
                        {
                            return Err(megarpc_store::StoreError::NoRevertData(number).into());
                        }
                        _ => {}
                    }
                }
                if let Some(lowest) = lowest {
                    report.reverted += self.rewind(lowest - 1, &mut state)?;
                }
            }
        }
        Ok(report)
    }

    fn flush(
        &self,
        pending: &mut Vec<HoldingsBlock>,
        state: &mut SyncState,
        finalized: Option<u64>,
        report: &mut HoldingsReport,
    ) -> Result<()> {
        let Some(last) = pending.last() else { return Ok(()) };
        let now = (self.clock)();
        let next = SyncState {
            last_block: last.number,
            last_hash: last.hash,
            last_update: now,
            target_block: state.target_block.max(last.number),
            is_syncing: state.target_block > last.number,
            ..state.clone()
        };
        let finalized = finalized.unwrap_or_else(|| last.number.saturating_sub(self.cfg.finality_depth));
        self.store.apply_blocks(pending, &next, finalized.min(last.number), now)?;
        report.applied += pending.len() as u64;
        pending.clear();
        *state = next;
        Ok(())
    }

    /// Reverts every indexed block above `target`. Returns how many.
    fn rewind(&self, target: u64, state: &mut SyncState) -> Result<u64> {
        let target = target.max(self.cfg.start_block);
        let numbers = self.store.blocks_above(target)?;
        if numbers.is_empty() {
            return Ok(0);
        }
        let (last_block, last_hash) = match self.store.last_block_at_or_below(target)? {
            Some(kept) => kept,
            None => (self.cfg.start_block, B256::ZERO),
        };
        let next = SyncState { last_block, last_hash, last_update: (self.clock)(), ..state.clone() };
        self.store.revert_blocks(&numbers, &next)?;
        *state = next;
        Ok(numbers.len() as u64)
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alloy_primitives::U256;
    use megarpc_types::{AccountId, AssetId, OutPoint, Utxo};

    use super::*;

    const CHAIN: ChainId = ChainId::KASPA;

    fn pipeline(finality_depth: u64) -> (tempfile::TempDir, HoldingsPipeline) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(HoldingsStore::open(dir.path(), CHAIN, 8, Duration::ZERO).unwrap());
        let cfg = HoldingsConfig { finality_depth, ..HoldingsConfig::new(CHAIN) };
        (dir, HoldingsPipeline::with_clock(cfg, store, || 1_800_000_000))
    }

    fn account() -> AccountId {
        AccountId::new(vec![0, 0, 0x51])
    }

    /// Block `number` on fork `fork`, after `parent`, paying 10 to the account.
    fn block(number: u64, fork: u8, parent: B256) -> HoldingsBlock {
        let hash = B256::from_slice(&[[fork; 24].as_slice(), &number.to_be_bytes()].concat());
        HoldingsBlock {
            number,
            hash,
            parent_hash: parent,
            timestamp: 1_800_000_000,
            created: vec![Utxo {
                outpoint: OutPoint { txid: hash, index: 0 },
                account: account(),
                value: 10,
                height: number,
                coinbase: true,
                covenant: None,
            }],
            ..Default::default()
        }
    }

    fn chain(numbers: &[u64], fork: u8, mut parent: B256) -> Vec<HoldingsBlock> {
        numbers
            .iter()
            .map(|&n| {
                let b = block(n, fork, parent);
                parent = b.hash;
                b
            })
            .collect()
    }

    fn balance(p: &HoldingsPipeline) -> U256 {
        p.store().balance(&account(), &AssetId::Native).unwrap()
    }

    #[test]
    fn blocks_apply_in_order_and_again_harmlessly() {
        let (_dir, p) = pipeline(100);
        // Numbers increase with gaps, as Kaspa's sequence and Solana's slots do.
        let blocks = chain(&[1, 2, 5, 9], 1, B256::ZERO);
        let report = p.handle(HoldingsEvent::Commit { blocks: blocks.clone(), finalized: None }).unwrap();
        assert_eq!(report, HoldingsReport { applied: 4, reverted: 0 });
        assert_eq!(balance(&p), U256::from(40));
        // Delivered again (a restart): nothing changes.
        let report = p.handle(HoldingsEvent::Commit { blocks, finalized: None }).unwrap();
        assert_eq!(report, HoldingsReport::default());
        assert_eq!((p.head().unwrap().last_block, balance(&p)), (9, U256::from(40)));
    }

    #[test]
    fn a_block_must_follow_the_last() {
        let (_dir, p) = pipeline(100);
        p.handle(HoldingsEvent::Commit { blocks: chain(&[1, 2], 1, B256::ZERO), finalized: None }).unwrap();
        let orphan = block(3, 1, B256::repeat_byte(0xee));
        let err = p.handle(HoldingsEvent::Commit { blocks: vec![orphan], finalized: None }).unwrap_err();
        assert!(matches!(err, IndexError::ParentMismatch { number: 3, .. }), "{err}");
    }

    /// A different block at an indexed height unwinds to its parent and continues from there.
    /// (Where numbers skip, a new branch's first block can land between indexed ones: Kaspa's
    /// and Solana's nodes say what left the chain, as reverts.)
    #[test]
    fn a_reorg_unwinds_to_the_fork() {
        let (_dir, p) = pipeline(100);
        let main = chain(&[1, 2, 3, 4], 1, B256::ZERO);
        p.handle(HoldingsEvent::Commit { blocks: main.clone(), finalized: None }).unwrap();
        let fork = chain(&[3, 4, 5], 2, main[1].hash);
        let report = p.handle(HoldingsEvent::Commit { blocks: fork.clone(), finalized: None }).unwrap();
        assert_eq!(report, HoldingsReport { applied: 3, reverted: 2 });
        let head = p.head().unwrap();
        assert_eq!((head.last_block, head.last_hash, balance(&p)), (5, fork[2].hash, U256::from(50)));
        assert_eq!(p.store().block(3).unwrap().map(|b| b.0), Some(fork[0].hash));
    }

    #[test]
    fn reverts_undo_what_they_name() {
        let (_dir, p) = pipeline(100);
        let main = chain(&[1, 2, 5, 9], 1, B256::ZERO);
        p.handle(HoldingsEvent::Commit { blocks: main.clone(), finalized: None }).unwrap();
        // A revert of blocks this store never indexed is ignored.
        let stranger = block(9, 7, B256::ZERO);
        assert_eq!(p.handle(HoldingsEvent::Revert { blocks: vec![(9, stranger.hash)] }).unwrap().reverted, 0);
        let report = p.handle(HoldingsEvent::Revert { blocks: vec![(9, main[3].hash), (5, main[2].hash)] }).unwrap();
        assert_eq!(report.reverted, 2);
        let head = p.head().unwrap();
        assert_eq!((head.last_block, head.last_hash, balance(&p)), (2, main[1].hash, U256::from(20)));
        // The chain continues from block 2.
        p.handle(HoldingsEvent::Commit { blocks: chain(&[3], 4, main[1].hash), finalized: None }).unwrap();
        assert_eq!(balance(&p), U256::from(30));
    }

    #[test]
    fn final_blocks_cannot_be_reverted() {
        let (_dir, p) = pipeline(1);
        let main = chain(&[1, 2, 3, 4], 1, B256::ZERO);
        p.handle(HoldingsEvent::Commit { blocks: main.clone(), finalized: None }).unwrap();
        let err = p.handle(HoldingsEvent::Revert { blocks: vec![(2, main[1].hash)] }).unwrap_err();
        assert!(matches!(err, IndexError::Store(megarpc_store::StoreError::NoRevertData(_))), "{err}");
    }
}
