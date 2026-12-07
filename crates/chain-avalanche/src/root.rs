//! State roots for the C-Chain's engine validation, around reth's own jobs:
//!
//! - before Etna (EIP-6780) a SELFDESTRUCT deletes a contract's existing storage, which reth
//!   v2.11's sparse-trie job leaves in the hashed state it keeps (alethia-reth's
//!   `TaikoStateRootStrategy` notes why): a block that destroys an account is rooted through the
//!   parent state provider instead, which zeroes the slots;
//! - from Helicon a header commits to the state root of the block it settles, not its own. A
//!   block's own root is committed by the later header that settles it; the driver gives a block
//!   that root when it already has that header (the header's [`own_state_root`]), and reth checks
//!   it as usual. A block without one (the newest, or one settled with others under a single
//!   header) has its computed root accepted, kept, and checked against the header that commits
//!   it; every header's committed root is checked against the root computed for the block it
//!   settles, when that's at hand.
//!
//! [`own_state_root`]: crate::header::AvalancheHeader::own_state_root

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use alloy_consensus::BlockHeader;
use alloy_primitives::B256;
use reth_engine_tree::tree::state_root_strategy::{
    DefaultStateRootStrategy, LazyHashedPostState, PayloadStateRootHandle, PayloadStateRootJobContext,
    PreparedStateRootJob, StateRootJob, StateRootJobContext, StateRootJobOutcome, StateRootStrategy,
};
use reth_evm::ConfigureEvm;
use reth_primitives_traits::{NodePrimitives, RecoveredBlock};
use reth_provider::{
    BlockExecutionOutput, BlockNumReader, ChangeSetReader, DatabaseProviderFactory, DatabaseProviderROFactory,
    HashedPostStateProvider, ProviderResult, PruneCheckpointReader, StageCheckpointReader, StateRootProvider,
    StorageChangeSetReader, StorageSettingsCache,
};
use reth_storage_overlay::{OverlayManager, OverlayStateProviderFactory};

use crate::chainspec::{AvalancheChain, Fork};
use crate::header::AvalancheHeader;

/// How many computed roots are kept (headers settle blocks a few seconds old).
const RECENT: u64 = 256;

/// Roots computed for the last blocks, by height.
#[derive(Debug, Default)]
pub struct ComputedRoots(Mutex<BTreeMap<u64, B256>>);

impl ComputedRoots {
    fn insert(&self, number: u64, root: B256) {
        let mut roots = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        roots.insert(number, root);
        let floor = number.saturating_sub(RECENT);
        *roots = roots.split_off(&floor);
    }

    fn get(&self, number: u64) -> Option<B256> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&number).copied()
    }
}

/// The C-Chain's engine state-root strategy.
pub struct AvalancheStateRootStrategy<P, N: NodePrimitives> {
    default: DefaultStateRootStrategy,
    chain: Arc<AvalancheChain>,
    provider: P,
    overlay_manager: OverlayManager<N>,
    roots: Arc<ComputedRoots>,
}

impl<P, N: NodePrimitives> std::fmt::Debug for AvalancheStateRootStrategy<P, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvalancheStateRootStrategy").field("chain", &self.chain.name).finish_non_exhaustive()
    }
}

impl<P, N: NodePrimitives> AvalancheStateRootStrategy<P, N> {
    pub fn new(chain: Arc<AvalancheChain>, provider: P, overlay_manager: OverlayManager<N>) -> Self {
        Self { default: DefaultStateRootStrategy::default(), chain, provider, overlay_manager, roots: Arc::default() }
    }
}

impl<N, P, Evm> StateRootStrategy<N, P, Evm> for AvalancheStateRootStrategy<P, N>
where
    N: NodePrimitives<BlockHeader = AvalancheHeader>,
    P: DatabaseProviderFactory + Clone + Send + Sync + 'static,
    P::Provider: BlockNumReader
        + PruneCheckpointReader
        + StageCheckpointReader
        + ChangeSetReader
        + StorageChangeSetReader
        + StorageSettingsCache
        + 'static,
    OverlayStateProviderFactory<P, N>:
        DatabaseProviderROFactory<Provider: HashedPostStateProvider + StateRootProvider> + Send + 'static,
    Evm: ConfigureEvm<Primitives = N>,
    DefaultStateRootStrategy: StateRootStrategy<N, P, Evm>,
{
    fn prepare(&self, ctx: StateRootJobContext<'_, N, P, Evm>) -> ProviderResult<PreparedStateRootJob<N>> {
        let parent_hash = ctx.env().parent_hash;
        let factory =
            OverlayStateProviderFactory::new(self.provider.clone(), self.overlay_manager.overlay_builder(parent_hash));
        let chain = self.chain.clone();
        let roots = self.roots.clone();
        let prepared = self.default.prepare(ctx)?;
        Ok(prepared.map_job(move |inner| Box::new(AvalancheRootJob { inner, chain, factory, roots })))
    }

    fn prepare_payload_builder(
        &self,
        ctx: PayloadStateRootJobContext<'_, N, P>,
    ) -> ProviderResult<Option<PayloadStateRootHandle>> {
        self.default.prepare_payload_builder(ctx)
    }
}

/// reth's job for a block, with the C-Chain's checks around it.
struct AvalancheRootJob<N: NodePrimitives, P> {
    inner: Box<dyn StateRootJob<N>>,
    chain: Arc<AvalancheChain>,
    factory: OverlayStateProviderFactory<P, N>,
    roots: Arc<ComputedRoots>,
}

impl<N: NodePrimitives, P> std::fmt::Debug for AvalancheRootJob<N, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvalancheRootJob").field("inner", &self.inner.name()).finish_non_exhaustive()
    }
}

/// Whether the block destroyed an account (and with it, before EIP-6780, any storage it held).
fn destroys_accounts(output: &BlockExecutionOutput<impl Sized>) -> bool {
    output.state.state.values().any(|account| account.was_destroyed())
}

impl<N, P> StateRootJob<N> for AvalancheRootJob<N, P>
where
    N: NodePrimitives<BlockHeader = AvalancheHeader>,
    P: Send + Sync,
    OverlayStateProviderFactory<P, N>:
        DatabaseProviderROFactory<Provider: HashedPostStateProvider + StateRootProvider> + Send,
{
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn finish(
        &mut self,
        block: &RecoveredBlock<N::Block>,
        output: Arc<BlockExecutionOutput<N::Receipt>>,
        hashed_state: &LazyHashedPostState,
    ) -> ProviderResult<StateRootJobOutcome> {
        let header: &AvalancheHeader = block.header();
        let (number, time) = (header.inner.number, header.inner.timestamp);
        let mut outcome = if !self.chain.is_active(Fork::Etna, time) && destroys_accounts(&output) {
            let provider = self.factory.database_provider_ro()?;
            let hashed = Arc::new(provider.hashed_post_state(&output.state)?);
            let (root, updates) = provider.state_root_with_updates(hashed.as_ref().clone())?;
            StateRootJobOutcome::new(root, Arc::new(updates)).with_hashed_state(Some(hashed))
        } else {
            self.inner.finish(block, output, hashed_state)?
        };
        if !self.chain.is_active(Fork::Helicon, time) {
            return Ok(outcome);
        }
        let computed = outcome.state_root;
        self.roots.insert(number, computed);
        // The root this header commits to, against the one computed for the block it settles.
        let settled = header.settled();
        let settled_height = if settled.is_self() { number } else { settled.height };
        if let Some(ours) = self.roots.get(settled_height)
            && ours != header.inner.state_root
        {
            tracing::error!(
                block = number,
                settled = settled_height,
                committed = %header.inner.state_root,
                computed = %ours,
                "a header commits to a settled block's state root the node didn't compute"
            );
            // Fail the block: the engine compares this with the header's root.
            outcome.state_root = ours;
            if ours == header.state_root() {
                outcome.state_root = B256::ZERO;
            }
            return Ok(outcome);
        }
        // Without its own committed root yet, the block's computed one stands (and is checked
        // when a header commits it).
        if header.own_state_root.is_none() {
            outcome.state_root = header.state_root();
        }
        Ok(outcome)
    }
}
