//! HyperEVM commits to no state: every header's state root is zero. Each block's state-root
//! job answers zero without touching the trie, so the node computes no trie at all (its trie
//! tables keep the genesis'), and the engine's hashed state is the one it streamed.

use std::sync::Arc;

use alloy_primitives::B256;
use reth_engine_tree::tree::state_root_strategy::{
    LazyHashedPostState, PreparedStateRootJob, StateRootJob, StateRootJobContext, StateRootJobOutcome,
    StateRootStrategy,
};
use reth_evm::ConfigureEvm;
use reth_primitives_traits::{NodePrimitives, RecoveredBlock};
use reth_provider::BlockExecutionOutput;
use reth_storage_errors::provider::ProviderResult;
use reth_trie::updates::TrieUpdates;

/// Roots every block at zero.
#[derive(Clone, Copy, Debug, Default)]
pub struct ZeroStateRoot;

impl<N, P, Evm> StateRootStrategy<N, P, Evm> for ZeroStateRoot
where
    N: NodePrimitives,
    Evm: ConfigureEvm<Primitives = N>,
{
    fn prepare(&self, _ctx: StateRootJobContext<'_, N, P, Evm>) -> ProviderResult<PreparedStateRootJob<N>> {
        Ok(PreparedStateRootJob::new(Box::new(ZeroRootJob), None))
    }
}

/// One block's zero root.
#[derive(Debug)]
pub struct ZeroRootJob;

impl<N: NodePrimitives> StateRootJob<N> for ZeroRootJob {
    fn name(&self) -> &'static str {
        "hyperevm-zero"
    }

    fn finish(
        &mut self,
        _block: &RecoveredBlock<N::Block>,
        _output: Arc<BlockExecutionOutput<N::Receipt>>,
        _hashed_state: &LazyHashedPostState,
    ) -> ProviderResult<StateRootJobOutcome> {
        Ok(StateRootJobOutcome::new(B256::ZERO, Arc::new(TrieUpdates::default())))
    }
}
