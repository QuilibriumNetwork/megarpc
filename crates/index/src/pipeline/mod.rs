//! Applying a chain's execution events to its store.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256, I256, U256};
use megarpc_store::ChainStore;
use megarpc_types::{BalanceDelta, BlockRef, ChainEvent, ChainId, ContractCaller, ExecutedBlock, IndexedBlock, Provenance, SyncState, TokenType,
};

use crate::attribution::FamilyAttribution;
use crate::{IndexError, Result, classify, compute_deltas, parse, reconcile};

/// Where a chain's native balances come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NativeMode {
    /// Read from the embedded node's state. Native transfers are kept as
    /// history only.
    #[default]
    State,
    /// Summed from native transfers and the chain's attribution, for
    /// chains served from imported data with no state to read.
    Deltas,
}

#[derive(Clone, Debug)]
pub struct PipelineConfig {
    pub chain_id: ChainId,
    /// The block before the first one indexed.
    pub start_block: u64,
    /// Depth past which a block counts as final when the chain doesn't say.
    pub finality_depth: u64,
    pub native_mode: NativeMode,
    /// Most blocks committed in one store batch.
    pub max_batch_blocks: usize,
    /// What the transfers indexed are marked as: executed, or imported history.
    pub provenance: Provenance,
    /// Contracts whose Transfer events move the native currency (OP Mainnet's OVM_ETH before
    /// Bedrock).
    pub native_token_logs: Vec<Address>,
}

impl PipelineConfig {
    /// Revert data is kept at least this many blocks back when the chain
    /// signals no finality.
    const MIN_REVERT_RETENTION: u64 = 1024;

    pub fn new(chain_id: ChainId) -> Self {
        Self {
            chain_id,
            start_block: 0,
            finality_depth: 64,
            native_mode: NativeMode::State,
            max_batch_blocks: 1000,
            provenance: Provenance::Executed,
            native_token_logs: Vec::new(),
        }
    }
}

/// What handling an event did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandleReport {
    pub applied: u64,
    pub reverted: u64,
    /// Token contracts that appeared in applied blocks, for metadata
    /// resolution.
    pub tokens: BTreeSet<(Address, TokenType)>,
    /// ERC-20s switched to answering balances from state.
    pub switched_to_state_query: BTreeSet<Address>,
}

/// Turns one chain's execution events into store updates.
pub struct IndexPipeline {
    cfg: PipelineConfig,
    store: Arc<ChainStore>,
    caller: Option<Arc<dyn ContractCaller>>,
    attribution: Option<Arc<dyn FamilyAttribution>>,
}

impl IndexPipeline {
    /// `caller` runs contract calls against the chain's state (to classify
    /// unindexed Transfer events). `attribution` is required for
    /// [`NativeMode::Deltas`].
    pub fn new(
        cfg: PipelineConfig,
        store: Arc<ChainStore>,
        caller: Option<Arc<dyn ContractCaller>>,
        attribution: Option<Arc<dyn FamilyAttribution>>,
    ) -> Self {
        Self { cfg, store, caller, attribution }
    }

    pub fn store(&self) -> &Arc<ChainStore> {
        &self.store
    }

    /// The last indexed block, which an execution extension resumes after.
    pub fn head(&self) -> Result<SyncState> {
        Ok(self.store.hot().sync_state()?.unwrap_or_else(|| self.initial_state()))
    }

    fn initial_state(&self) -> SyncState {
        SyncState {
            chain_id: self.cfg.chain_id,
            last_block: self.cfg.start_block,
            start_block: self.cfg.start_block,
            ..Default::default()
        }
    }

    pub async fn handle(&self, event: ChainEvent) -> Result<HandleReport> {
        let mut report = HandleReport::default();
        match event {
            ChainEvent::Commit { blocks, finalized } => self.commit(blocks, finalized, &mut report).await?,
            ChainEvent::Revert { blocks } => {
                let mut state = self.head()?;
                // Only blocks we indexed with these hashes; anything else was
                // never applied here.
                let mut lowest = None;
                for (number, hash) in blocks {
                    if self.indexed_hash(number)? == Some(hash) {
                        lowest = Some(lowest.map_or(number, |l: u64| l.min(number)));
                    }
                }
                if let Some(lowest) = lowest {
                    report.reverted += self.rewind(lowest - 1, &mut state)?;
                }
            }
        }
        Ok(report)
    }

    fn indexed_hash(&self, number: u64) -> Result<Option<B256>> {
        Ok(self.store.hot().block_hash(number)?.map(|(hash, _)| hash))
    }

    async fn commit(
        &self,
        blocks: Vec<ExecutedBlock>,
        finalized: Option<u64>,
        report: &mut HandleReport,
    ) -> Result<()> {
        let mut state = self.head()?;
        let mut pending: Vec<IndexedBlock> = Vec::new();
        for block in blocks {
            let (number, hash) = (block.header.number, block.header.hash);
            if number <= self.cfg.start_block {
                continue;
            }
            let last = pending.last().map_or((state.last_block, state.last_hash), |b| (b.number, b.hash));
            if number <= last.0 {
                self.flush(&mut pending, &mut state, finalized, report)?;
                if self.indexed_hash(number)? == Some(hash) {
                    // Delivered again, e.g. after a restart.
                    continue;
                }
                // A different block at a height we've indexed: the chain
                // reorganized without telling us. Unwind to its parent.
                report.reverted += self.rewind(number - 1, &mut state)?;
            }

            let last = pending.last().map_or((state.last_block, state.last_hash), |b| (b.number, b.hash));
            if number != last.0 + 1 {
                return Err(IndexError::Gap { number, last: last.0 });
            }
            if last.1 != B256::ZERO && block.header.parent_hash != last.1 {
                return Err(IndexError::ParentMismatch { number, parent: block.header.parent_hash, indexed: last.1 });
            }

            pending.push(self.index_block(&block).await?);
            if pending.len() >= self.cfg.max_batch_blocks {
                self.flush(&mut pending, &mut state, finalized, report)?;
            }
        }
        self.flush(&mut pending, &mut state, finalized, report)
    }

    async fn index_block(&self, block: &ExecutedBlock) -> Result<IndexedBlock> {
        self.index_block_at(block, BlockRef::Number(block.header.number)).await
    }

    /// [`Self::index_block`] with unclassified contracts asked at `classify_at`.
    async fn index_block_at(&self, block: &ExecutedBlock, classify_at: BlockRef) -> Result<IndexedBlock> {
        let mut kinds =
            classify::classify_block_at(block, self.store.hot(), self.caller.as_deref(), classify_at).await?;
        for &address in &self.cfg.native_token_logs {
            kinds.insert(address, TokenType::Native);
        }
        let mut transfers = parse::transfers(block, &kinds, &[]);
        for t in &mut transfers {
            t.provenance = self.cfg.provenance;
        }
        // Native transfers are summed by compute_deltas; the seed adds the
        // changes made outside them.
        let native = match self.cfg.native_mode {
            NativeMode::State => None,
            NativeMode::Deltas => {
                let mut seed = crate::native::fee_changes(block);
                if let Some(attribution) = &self.attribution {
                    for (addr, change) in attribution.system_changes(block) {
                        crate::native::add(&mut seed, addr, change);
                    }
                }
                Some(seed)
            }
        };
        let deltas = compute_deltas(block.chain_id, block.header.number, &transfers, native.as_ref());
        Ok(IndexedBlock {
            chain_id: block.chain_id,
            number: block.header.number,
            hash: block.header.hash,
            parent_hash: block.header.parent_hash,
            timestamp: block.header.timestamp,
            transfers,
            deltas,
        })
    }

    fn flush(
        &self,
        pending: &mut Vec<IndexedBlock>,
        state: &mut SyncState,
        finalized: Option<u64>,
        report: &mut HandleReport,
    ) -> Result<()> {
        let Some(last) = pending.last() else { return Ok(()) };
        let next = SyncState {
            last_block: last.number,
            last_hash: last.hash,
            last_update: unix_now(),
            target_block: state.target_block.max(last.number),
            is_syncing: state.target_block > last.number,
            ..state.clone()
        };
        let retention = self.cfg.finality_depth.max(PipelineConfig::MIN_REVERT_RETENTION);
        let finalized = finalized.unwrap_or_else(|| last.number.saturating_sub(retention));
        let applied = self.store.apply(pending, &next, finalized)?;

        for block in pending.iter() {
            for t in block.transfers.iter().filter(|t| t.token_type != TokenType::Native) {
                report.tokens.insert((t.token_address, t.token_type));
            }
        }
        report.applied += pending.len() as u64;
        report.switched_to_state_query.extend(applied.switched_to_state_query);
        pending.clear();
        *state = next;
        Ok(())
    }

    /// Applies blocks' token balance changes as a seed: history the node can't replay (a
    /// snapshot's receipts), through block `through`. Tokens are classified and transfers parsed
    /// as when indexing, but only balances are written: the changes are summed per holding over
    /// the blocks given (so an NFT that changes hands twice among them lands with its last
    /// owner), with no history, revert data or sync state. Contracts not yet classified are asked
    /// at `classify_at`: the state the node has (the snapshot's), not the blocks' own.
    pub async fn seed(&self, blocks: &[ExecutedBlock], through: u64, classify_at: BlockRef) -> Result<HandleReport> {
        type Key = (Address, Address, Option<U256>, TokenType);
        let mut report = HandleReport::default();
        let mut sums: BTreeMap<Key, I256> = BTreeMap::new();
        for block in blocks {
            let indexed = self.index_block_at(block, classify_at).await?;
            for t in indexed.transfers.iter().filter(|t| t.token_type != TokenType::Native) {
                report.tokens.insert((t.token_address, t.token_type));
            }
            for d in indexed.deltas {
                *sums.entry((d.owner, d.token_address, d.token_id, d.token_type)).or_default() += d.delta;
            }
        }
        let deltas: Vec<BalanceDelta> = sums
            .into_iter()
            .filter(|(_, delta)| !delta.is_zero())
            .map(|((owner, token_address, token_id, token_type), delta)| BalanceDelta {
                chain_id: self.cfg.chain_id,
                owner,
                token_address,
                token_id,
                token_type,
                delta,
                block_number: through,
            })
            .collect();
        let applied = self.store.seed(&deltas, through)?;
        report.applied += blocks.len() as u64;
        report.switched_to_state_query.extend(applied.switched_to_state_query);
        Ok(report)
    }

    /// Ends a seed at block `number` (hash `hash`, parent `parent`): indexing resumes after it,
    /// and history starts there.
    pub fn finish_seed(&self, number: u64, hash: B256, parent: B256) -> Result<()> {
        let state = SyncState {
            chain_id: self.cfg.chain_id,
            start_block: number,
            last_block: number,
            last_hash: hash,
            last_update: unix_now(),
            ..Default::default()
        };
        self.store.finish_seed(&state, parent)?;
        Ok(())
    }

    /// Reverts every indexed block above `target`. Returns how many.
    fn rewind(&self, target: u64, state: &mut SyncState) -> Result<u64> {
        let target = target.max(self.cfg.start_block);
        if state.last_block <= target {
            return Ok(0);
        }
        let numbers: Vec<u64> = (target + 1..=state.last_block).rev().collect();
        let last_hash =
            if target > self.cfg.start_block { self.indexed_hash(target)?.unwrap_or_default() } else { B256::ZERO };
        let next = SyncState { last_block: target, last_hash, last_update: unix_now(), ..state.clone() };
        self.store.revert(&numbers, &next)?;
        *state = next;
        Ok(numbers.len() as u64)
    }

    /// Checks a block's native balance changes against its transfers, fees
    /// and the chain's attribution, recording any account that doesn't add
    /// up. `internal` must be the block's internal transfers. Returns the
    /// number of mismatched accounts.
    pub fn reconcile(&self, block: &ExecutedBlock, internal: &[megarpc_types::InternalTransfer]) -> Result<usize> {
        let Some(attribution) = &self.attribution else { return Ok(0) };
        let transfers = parse::transfers(block, &Default::default(), internal);
        let explained: BTreeMap<_, _> = reconcile::explained_changes(block, &transfers, attribution.as_ref());
        let mismatches = reconcile::reconcile(block, &explained);
        for m in &mismatches {
            let detail = format!("unexplained {}", m.actual - m.explained);
            self.store.cold().record_mismatch(
                block.header.number,
                m.address,
                &m.explained.to_string(),
                &m.actual.to_string(),
                &detail,
            )?;
        }
        if !mismatches.is_empty() {
            tracing::warn!(chain = %self.cfg.chain_id, block = block.header.number, accounts = mismatches.len(),
                "native balance changes don't reconcile");
        }
        Ok(mismatches.len())
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests;
