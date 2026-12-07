use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use crate::{BalanceDelta, ChainId, Transfer};

/// The indexed result of one block: what was transferred and how balances
/// changed. It is also kept as revert data so a reorg can undo the block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedBlock {
    pub chain_id: ChainId,
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    /// Unix seconds.
    pub timestamp: u64,
    pub transfers: Vec<Transfer>,
    pub deltas: Vec<BalanceDelta>,
}

/// Indexing progress for one chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    pub chain_id: ChainId,
    pub last_block: u64,
    pub last_hash: B256,
    /// Unix seconds of the last update.
    pub last_update: u64,
    pub start_block: u64,
    pub target_block: u64,
    pub is_syncing: bool,
}
