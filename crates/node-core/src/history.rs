//! When the node's database can be read at past blocks.
//!
//! During a staged sync run the execution stage writes plain state and
//! changesets for a whole batch of blocks before the history-index stages
//! catch up, and until then reading an older block's state can return a
//! later value. Once the run finishes (its Finish checkpoint reaches the
//! executed block), or when the engine persists blocks (which moves every
//! checkpoint at once), history reads are exact again.

use reth_stages_types::StageId;
use reth_storage_api::StageCheckpointReader;
use reth_storage_api::errors::provider::ProviderResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Frontiers {
    /// The last block whose state the database holds.
    pub(crate) executed: u64,
    /// The last block every stage has processed.
    pub(crate) finished: u64,
}

/// How a block's state can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateAt {
    /// Through the node's historical state provider.
    History,
    /// As the latest state: the block is the last one executed.
    Latest,
    /// Not exactly, until the staged sync run finishes.
    Pending,
}

impl Frontiers {
    pub(crate) fn read<P: StageCheckpointReader>(provider: &P) -> ProviderResult<Self> {
        let checkpoint = |id| provider.get_stage_checkpoint(id).map(|c| c.map_or(0, |c| c.block_number));
        Ok(Self { executed: checkpoint(StageId::Execution)?, finished: checkpoint(StageId::Finish)? })
    }

    pub(crate) fn state_at(&self, block: u64) -> StateAt {
        if self.executed <= self.finished || block > self.executed {
            // Consistent, or newer than anything staged (the engine's
            // in-memory blocks).
            StateAt::History
        } else if block == self.executed {
            StateAt::Latest
        } else {
            StateAt::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mid_run_only_the_executed_tip_reads_exactly() {
        let mid = Frontiers { executed: 500, finished: 100 };
        assert_eq!(mid.state_at(50), StateAt::Pending);
        assert_eq!(mid.state_at(499), StateAt::Pending);
        assert_eq!(mid.state_at(500), StateAt::Latest);
        assert_eq!(mid.state_at(501), StateAt::History);
        let done = Frontiers { executed: 500, finished: 500 };
        assert_eq!(done.state_at(50), StateAt::History);
        assert_eq!(done.state_at(500), StateAt::History);
    }
}
