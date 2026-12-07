//! State-root strategy for Taiko engine-tree validation.
//!
//! Since reth v2.5, [`HashedPostState::from_bundle_state`] no longer marks a destroyed account's
//! storage as wiped, and since reth v2.7.0 [`HashedStorage`] has no `wiped` flag at all. The state
//! providers' [`HashedPostStateProvider::hashed_post_state`] writes explicit zeroes for the
//! destroyed account's parent slots instead. Two reth state-root jobs (unchanged in v2.11.0) hash a
//! block without a provider, though:
//!
//! - The synchronous job roots the raw bundle conversion. It runs under
//!   `--engine.state-root-fallback` or on hosts with fewer than five threads.
//! - The sparse-trie task builds its hashed state from the per-transaction state updates the block
//!   executor streams, which drop a destroyed account's storage without zeroing it (the updates
//!   flag the wipe, but reth's conversion ignores it). When the task's root matches the header, that
//!   hashed state is what the in-memory overlay and persistence keep.
//!
//! Every pre-Unzen fork runs SHANGHAI (pre-EIP-6780) SELFDESTRUCT semantics, so a block can
//! destroy a contract that already holds storage. Without a provider, reth then gets two things
//! wrong:
//!
//! - If the same block re-creates the contract, the synchronous root keeps the destroyed slots, and
//!   a valid block is rejected. The sparse-trie task's hashed state misses the deletions too: a
//!   wrong task root falls back to a serial recomputation through the provider, but a task root
//!   that matches the header leaves the old slots in the hashed state the engine keeps.
//! - If it does not, the root is right but the hashed state the engine keeps (the in-memory
//!   overlay, then the database) still holds the old slots, on both paths. A later block that
//!   re-creates an account at that address can then fail its root check.
//!
//! alethia-reth v1.4.1 (reth 2.4) persisted these deletions on every path, because both the
//! bundle conversion and the sparse-trie task set `wiped`. [`TaikoStateRootStrategy`] restores
//! that by routing every block that can destroy pre-existing storage, and every block reth would
//! give its synchronous job, to a job that hashes through the parent state provider. Unzen blocks
//! (EIP-6780) in task mode keep reth's default machinery.
//!
//! [`HashedPostState::from_bundle_state`]: reth_trie_common::HashedPostState::from_bundle_state
//! [`HashedStorage`]: reth_trie_common::HashedStorage
//! [`HashedPostStateProvider::hashed_post_state`]: reth_provider::HashedPostStateProvider::hashed_post_state

use std::{fmt, sync::Arc};

use evm2::SpecId;
use reth_engine_tree::tree::{
    TreeConfig,
    state_root_strategy::{
        DefaultStateRootStrategy, LazyHashedPostState, PayloadStateRootHandle, PayloadStateRootJobContext,
        PreparedStateRootJob, StateRootJob, StateRootJobContext, StateRootJobOutcome, StateRootStrategy,
    },
};
use reth_evm::{ConfigureEvm, EvmEnv, SpecFor};
use reth_primitives_traits::{NodePrimitives, RecoveredBlock};
use reth_provider::{
    BlockExecutionOutput, BlockNumReader, ChangeSetReader, DatabaseProviderFactory, DatabaseProviderROFactory,
    HashedPostStateProvider, ProviderResult, PruneCheckpointReader, StageCheckpointReader, StateRootProvider,
    StorageChangeSetReader, StorageSettingsCache,
};
use reth_storage_overlay::{OverlayManager, OverlayStateProviderFactory};
use reth_trie_common::bundle_state::BundleState;

/// Engine-tree state-root strategy that keeps destroyed-account storage deletions in the state
/// root, the in-memory overlay and the persisted hashed state.
///
/// It holds reth's [`DefaultStateRootStrategy`] and forwards every block to it, unless the block
/// runs pre-EIP-6780 SELFDESTRUCT semantics or the tree config selects reth's synchronous job.
/// Those blocks get `ParentStorageStateRootJob` instead.
pub struct TaikoStateRootStrategy<P, N: NodePrimitives> {
    /// reth's strategy, used for every block the override does not cover.
    default: DefaultStateRootStrategy,
    /// Whether the tree config skips state-root computation.
    skip_state_root: bool,
    /// Whether the tree config routes blocks to the synchronous state-root job.
    synchronous: bool,
    /// The engine validator's provider factory, from which parent-state providers are built.
    provider: P,
    /// The engine tree's overlay manager, which holds the in-memory parent chain.
    overlay_manager: OverlayManager<N>,
}

impl<P, N: NodePrimitives> fmt::Debug for TaikoStateRootStrategy<P, N> {
    /// Formats the strategy without the provider factory.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaikoStateRootStrategy")
            .field("default", &self.default)
            .field("skip_state_root", &self.skip_state_root)
            .field("synchronous", &self.synchronous)
            .field("overlay_manager", &self.overlay_manager)
            .finish_non_exhaustive()
    }
}

impl<P, N: NodePrimitives> TaikoStateRootStrategy<P, N> {
    /// Creates the strategy for an engine tree validating with `config`.
    ///
    /// `config` must be the tree config the validator runs with. It decides once which job
    /// [`DefaultStateRootStrategy`] would pick, because the strategy context does not expose it.
    /// `provider` and `overlay_manager` must be the ones the validator is built with, so the
    /// parent-state view matches the one reth's own jobs get.
    pub fn new(config: &TreeConfig, provider: P, overlay_manager: OverlayManager<N>) -> Self {
        Self {
            default: DefaultStateRootStrategy::default(),
            skip_state_root: config.skip_state_root(),
            synchronous: !config.skip_state_root() && !config.use_state_root_task(),
            provider,
            overlay_manager,
        }
    }

    /// Returns whether a block executed under `spec` gets `ParentStorageStateRootJob`.
    ///
    /// This mirrors the mode selection in `DefaultStateRootStrategy::prepare` at reth v2.11.0:
    /// skipped, then synchronous when the state-root task is off, then the sparse-trie task. On
    /// top of that, blocks without EIP-6780 (every pre-Unzen Taiko fork maps to SHANGHAI) leave
    /// the sparse-trie task. Re-check it on every reth bump.
    fn uses_parent_storage_job(&self, spec: SpecId) -> bool {
        !self.skip_state_root && (self.synchronous || !spec.enables(SpecId::CANCUN))
    }
}

impl<N, P, Evm> StateRootStrategy<N, P, Evm> for TaikoStateRootStrategy<P, N>
where
    N: NodePrimitives,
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
    SpecFor<Evm>: Into<SpecId>,
    DefaultStateRootStrategy: StateRootStrategy<N, P, Evm>,
{
    /// Prepares `ParentStorageStateRootJob` for blocks selected by
    /// [`TaikoStateRootStrategy::uses_parent_storage_job`], and defers to
    /// [`DefaultStateRootStrategy`] otherwise.
    fn prepare(&self, ctx: StateRootJobContext<'_, N, P, Evm>) -> ProviderResult<PreparedStateRootJob<N>> {
        let env = ctx.env();
        if !self.uses_parent_storage_job(env.evm_env.spec_id().into()) {
            return self.default.prepare(ctx);
        }
        // The same parent-state view the engine validator hands reth's jobs: the provider factory
        // plus the in-memory chain ending at the parent. The context keeps its own copy private.
        let state_provider_factory = OverlayStateProviderFactory::new(
            self.provider.clone(),
            self.overlay_manager.overlay_builder(env.parent_hash),
        );
        let job = ParentStorageStateRootJob { state_provider_factory };
        Ok(PreparedStateRootJob::new(Box::new(job), None))
    }

    /// Defers to [`DefaultStateRootStrategy`]. Payload building runs at the tip, where Unzen's
    /// EIP-6780 semantics leave no pre-existing storage to delete, and without a shared task the
    /// payload builder roots the block through its state provider.
    fn prepare_payload_builder(
        &self,
        ctx: PayloadStateRootJobContext<'_, N, P>,
    ) -> ProviderResult<Option<PayloadStateRootHandle>> {
        self.default.prepare_payload_builder(ctx)
    }
}

/// Synchronous state-root job that hashes the post state through the parent state provider.
///
/// It replaces reth's synchronous job, which roots the raw bundle conversion, and the sparse-trie
/// task for pre-EIP-6780 blocks. See [`state_root_with_parent_storage`].
#[derive(Debug)]
struct ParentStorageStateRootJob<N: NodePrimitives, P> {
    /// Builds the state provider at the block's parent, including in-memory ancestors.
    state_provider_factory: OverlayStateProviderFactory<P, N>,
}

impl<N, P> StateRootJob<N> for ParentStorageStateRootJob<N, P>
where
    N: NodePrimitives,
    OverlayStateProviderFactory<P, N>:
        DatabaseProviderROFactory<Provider: HashedPostStateProvider + StateRootProvider> + Send,
{
    /// Uses the name of the reth job it replaces, so the engine's state-root logs are unchanged.
    fn name(&self) -> &'static str {
        "synchronous"
    }

    /// Computes the root at the block's parent state, ignoring the background raw conversion.
    fn finish(
        &mut self,
        _block: &RecoveredBlock<N::Block>,
        output: Arc<BlockExecutionOutput<N::Receipt>>,
        _hashed_state: &LazyHashedPostState,
    ) -> ProviderResult<StateRootJobOutcome> {
        let provider = self.state_provider_factory.database_provider_ro()?;
        state_root_with_parent_storage(&provider, &output.state)
    }
}

/// Computes the state root of `bundle_state` on top of `provider`, the block's parent state.
///
/// Hashes the bundle with [`HashedPostStateProvider::hashed_post_state`], which zeroes every
/// parent slot of a destroyed pre-existing account. That is what reth's own serial fallback does.
/// The hashed state is returned in the outcome, so engine validation drops its raw conversion and
/// the in-memory overlay and persisted hashed state both carry the deletions.
fn state_root_with_parent_storage<P>(provider: &P, bundle_state: &BundleState) -> ProviderResult<StateRootJobOutcome>
where
    P: StateRootProvider + HashedPostStateProvider + ?Sized,
{
    let hashed_state = Arc::new(provider.hashed_post_state(bundle_state)?);
    let (state_root, trie_updates) = provider.state_root_with_updates(hashed_state.as_ref().clone())?;
    Ok(StateRootJobOutcome::new(state_root, Arc::new(trie_updates)).with_hashed_state(Some(hashed_state)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alethia_reth_block::{executor::TaikoBlockExecutor, testutil::recovered_tx, testutil::unzen_execution_ctx};
    use alethia_reth_chainspec::spec::TaikoChainSpec;
    use alethia_reth_evm::{
        evm::TaikoEvmTypes,
        factory::{TaikoEvmEnv, TaikoEvmFactory},
        spec::TaikoSpecId,
    };
    use alloy_primitives::{Address, B256, U256, bytes, keccak256};
    use evm2::{
        block::bundle_state::{AccountStatus, BundleAccount, StorageSlot, StorageWithOriginalValues},
        bytecode::Bytecode,
        env::BlockEnv,
        evm::{AccountInfo, InMemoryDB},
    };
    use reth_chainspec::ChainSpec;
    use reth_db_common::init::init_genesis;
    use reth_ethereum::{Block, EthPrimitives};
    use reth_evm::{BlockExecutor, StateUpdate};
    use reth_evm_ethereum::RethReceiptBuilder;
    use reth_primitives_traits::Account;
    use reth_provider::{
        ProviderFactory, StateWriter, TrieWriter,
        providers::BlockchainProvider,
        test_utils::{MockNodeTypesWithDB, create_test_provider_factory, create_test_provider_factory_with_chain_spec},
    };
    use reth_tasks::LazyHandle;
    use reth_trie_common::{HashedPostState, HashedStorage, KeccakKeyHasher, updates::TrieUpdates};
    use std::sync::mpsc;

    /// Externally owned account that keeps the state trie non-trivial.
    const CALLER: Address = Address::with_last_byte(0x30);

    /// Contract that exists before the block and is destroyed by it.
    const CONTRACT: Address = Address::with_last_byte(0x40);

    /// Storage the contract holds before the block, as `(slot, value)`.
    const PARENT_SLOTS: [(u64, u64); 2] = [(1, 42), (2, 7)];

    fn caller_account() -> Account {
        Account { nonce: 3, balance: U256::from(1_000_u64), bytecode_hash: None, ..Default::default() }
    }

    fn parent_contract() -> AccountInfo {
        AccountInfo::new(U256::ZERO, 1, B256::repeat_byte(0xc0), None)
    }

    fn recreated_contract() -> AccountInfo {
        AccountInfo::new(U256::ZERO, 1, B256::repeat_byte(0xc1), None)
    }

    fn hashed_slot(slot: u64) -> B256 {
        keccak256(B256::from(U256::from(slot)))
    }

    /// Hashed state holding [`CALLER`] and [`CONTRACT`] with [`PARENT_SLOTS`].
    fn parent_hashed_state() -> HashedPostState {
        let mut state = HashedPostState::default();
        state.accounts.insert(keccak256(CALLER), Some(caller_account()));
        state.accounts.insert(keccak256(CONTRACT), Some(parent_contract().into()));
        state.storages.insert(
            keccak256(CONTRACT),
            HashedStorage::from_iter(PARENT_SLOTS.iter().map(|&(slot, value)| (hashed_slot(slot), U256::from(value)))),
        );
        state
    }

    /// Test database holding [`parent_hashed_state`].
    fn parent_state() -> ProviderFactory<MockNodeTypesWithDB> {
        let factory = create_test_provider_factory();
        persist(&factory, parent_hashed_state(), TrieUpdates::default());
        factory
    }

    /// Writes one block's hashed state and trie updates, as engine persistence does.
    fn persist(
        factory: &ProviderFactory<MockNodeTypesWithDB>,
        hashed_state: HashedPostState,
        trie_updates: TrieUpdates,
    ) {
        let provider_rw = factory.provider_rw().expect("read-write provider opens");
        provider_rw.write_hashed_state(&hashed_state.into_sorted()).expect("hashed state writes");
        provider_rw.write_trie_updates(trie_updates).expect("trie updates write");
        provider_rw.commit().expect("block commits");
    }

    /// Bundle whose only account is [`CONTRACT`].
    fn contract_bundle(account: BundleAccount) -> BundleState {
        let mut bundle = BundleState::default();
        bundle.state.insert(CONTRACT, account);
        bundle
    }

    /// Bundle in which the block destroys [`CONTRACT`] and re-creates it with `recreated_slots`.
    fn destroy_and_recreate_bundle(recreated_slots: &[(u64, u64)]) -> BundleState {
        contract_bundle(BundleAccount::new(
            Some(parent_contract()),
            Some(recreated_contract()),
            storage_writes(recreated_slots),
            AccountStatus::DestroyedChanged,
        ))
    }

    /// Storage changes written by the block, as `(slot, value)`.
    fn storage_writes(writes: &[(u64, u64)]) -> StorageWithOriginalValues {
        writes
            .iter()
            .map(|&(slot, value)| (U256::from(slot), StorageSlot::new_changed(U256::ZERO, U256::from(value))))
            .collect()
    }

    /// State root computed with `triehash` straight from the expected accounts and storage.
    fn expected_root(contract: Option<(AccountInfo, &[(u64, u64)])>) -> B256 {
        let mut accounts = vec![(CALLER, (caller_account(), Vec::new()))];
        if let Some((info, slots)) = contract {
            let storage =
                slots.iter().map(|&(slot, value)| (B256::from(U256::from(slot)), U256::from(value))).collect();
            accounts.push((CONTRACT, (info.into(), storage)));
        }
        reth_trie::test_utils::state_root(accounts)
    }

    /// Root and inputs from the fixed job, plus the hashed state engine validation keeps.
    fn fixed_serial_root(
        factory: &ProviderFactory<MockNodeTypesWithDB>,
        bundle: &BundleState,
    ) -> (B256, HashedPostState, TrieUpdates) {
        let provider = factory.latest().expect("latest state provider opens");
        let outcome = state_root_with_parent_storage(provider.as_ref(), bundle).expect("state root computes");
        let hashed_state = outcome.hashed_state.expect("the outcome must replace the raw hashed state");
        (outcome.state_root, (*hashed_state).clone(), (*outcome.trie_updates).clone())
    }

    /// What reth's synchronous job computes: the root of the raw bundle conversion.
    fn raw_serial_root(
        factory: &ProviderFactory<MockNodeTypesWithDB>,
        bundle: &BundleState,
    ) -> (B256, HashedPostState, TrieUpdates) {
        let provider = factory.latest().expect("latest state provider opens");
        let hashed_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(bundle.state());
        let (root, updates) = provider.state_root_with_updates(hashed_state.clone()).expect("state root computes");
        (root, hashed_state, updates)
    }

    #[test]
    fn parent_state_matches_the_expected_root() {
        let factory = parent_state();
        let root = factory
            .latest()
            .expect("latest state provider opens")
            .state_root(HashedPostState::default())
            .expect("state root computes");

        assert_eq!(root, expected_root(Some((parent_contract(), &PARENT_SLOTS))));
    }

    #[test]
    fn serial_root_drops_the_old_storage_of_a_contract_recreated_in_the_same_block() {
        let factory = parent_state();
        // The re-created contract overwrites slot 1, leaves slot 2 alone, and adds slot 3.
        let recreated_slots = [(1, 5), (3, 9)];
        let bundle = destroy_and_recreate_bundle(&recreated_slots);
        let expected = expected_root(Some((recreated_contract(), &recreated_slots)));

        let (root, hashed_state, _) = fixed_serial_root(&factory, &bundle);
        assert_eq!(root, expected);
        assert_eq!(
            hashed_state.storages.get(&keccak256(CONTRACT)).map(|storage| &storage.storage),
            Some(
                &[(hashed_slot(1), U256::from(5)), (hashed_slot(2), U256::ZERO), (hashed_slot(3), U256::from(9))]
                    .into_iter()
                    .collect()
            ),
            "slot 2 must be zeroed, and the re-created contract's writes must win"
        );

        // Documents the reth behavior the override exists for. If this starts to match, reth
        // fixed its synchronous job and the override can be reconsidered.
        let (raw_root, _, _) = raw_serial_root(&factory, &bundle);
        assert_ne!(raw_root, expected, "reth's raw conversion keeps the destroyed slot 2");
    }

    #[test]
    fn serial_root_deletes_the_storage_of_a_destroyed_contract() {
        let destroyed = contract_bundle(BundleAccount::new(
            Some(parent_contract()),
            None,
            Default::default(),
            AccountStatus::Destroyed,
        ));
        let recreated_slots = [(3, 9)];
        let recreated = contract_bundle(BundleAccount::new(
            None,
            Some(recreated_contract()),
            storage_writes(&recreated_slots),
            AccountStatus::InMemoryChange,
        ));
        let expected = expected_root(Some((recreated_contract(), &recreated_slots)));

        // Block 1 destroys the contract and block 2 puts one back at its address. The persisted
        // zeroes from block 1 are what keep the old slots out of block 2's root.
        let factory = parent_state();
        let (root, hashed_state, updates) = fixed_serial_root(&factory, &destroyed);
        assert_eq!(root, expected_root(None));
        persist(&factory, hashed_state, updates);
        let (root, _, _) = fixed_serial_root(&factory, &recreated);
        assert_eq!(root, expected);

        // Documents the reth behavior the override exists for. The raw conversion gets block 1's
        // root right but persists nothing for the destroyed storage, so block 2 inherits it.
        let factory = parent_state();
        let (root, hashed_state, updates) = raw_serial_root(&factory, &destroyed);
        assert_eq!(root, expected_root(None));
        persist(&factory, hashed_state, updates);
        let (root, _, _) = raw_serial_root(&factory, &recreated);
        assert_ne!(root, expected, "the raw conversion leaves the destroyed slots in the database");
    }

    #[test]
    fn parent_storage_job_roots_through_the_engine_overlay_provider() {
        // The job as the engine runs it: an overlay state provider factory over the validator's
        // provider and an empty in-memory chain at the persisted parent.
        let factory = create_test_provider_factory_with_chain_spec(Arc::new(ChainSpec::default()));
        let genesis_hash = init_genesis(&factory).expect("genesis initializes");
        persist(&factory, parent_hashed_state(), TrieUpdates::default());
        let provider = BlockchainProvider::new(factory).expect("blockchain provider opens");
        let overlay_manager = OverlayManager::<EthPrimitives>::default();
        let mut job = ParentStorageStateRootJob {
            state_provider_factory: OverlayStateProviderFactory::new(
                provider,
                overlay_manager.overlay_builder(genesis_hash),
            ),
        };

        let recreated_slots = [(1, 5), (3, 9)];
        let output = Arc::new(BlockExecutionOutput {
            state: destroy_and_recreate_bundle(&recreated_slots),
            result: Default::default(),
        });
        let raw = Arc::new(HashedPostState::from_bundle_state::<KeccakKeyHasher>(output.state.state()));
        let outcome = job
            .finish(&RecoveredBlock::new_unhashed(Block::default(), Vec::new()), output, &LazyHandle::ready(raw))
            .expect("state root computes");

        assert_eq!(outcome.state_root, expected_root(Some((recreated_contract(), &recreated_slots))));
        let hashed_state = outcome.hashed_state.expect("the outcome must replace the hashed state");
        assert_eq!(
            hashed_state.storages.get(&keccak256(CONTRACT)).and_then(|s| s.storage.get(&hashed_slot(2))),
            Some(&U256::ZERO),
            "the destroyed slot 2 must be zeroed through the overlay provider"
        );
    }

    #[test]
    fn sparse_trie_task_hashed_state_carries_no_storage_deletions() {
        // Documents the reth behavior that keeps pre-EIP-6780 blocks off the sparse-trie task:
        // the state update a pre-Unzen block streams for a destroyed pre-existing contract
        // deletes the account and flags the wipe, but reth's conversion for the task emits no
        // zeroes for the slots the contract held. If this starts to emit them, the task path can
        // be reconsidered.
        let mut db = InMemoryDB::default();
        // `PUSH1 0, SELFDESTRUCT`: the contract destroys itself, as pre-Cancun semantics allow.
        db.insert_account_info(
            &CONTRACT,
            AccountInfo::default().with_nonce(1).with_code(Bytecode::new_raw(bytes!("6000ff"))),
        );
        for (slot, value) in PARENT_SLOTS {
            db.insert_account_storage(&CONTRACT, &U256::from(slot), &U256::from(value));
        }
        db.insert_account_info(&CALLER, AccountInfo::default().with_nonce(3));
        let block = BlockEnv::<TaikoEvmTypes> { gas_limit: U256::from(30_000_000), ..Default::default() };
        let evm = TaikoEvmFactory.create_evm(db, TaikoEvmEnv::new(TaikoSpecId::SHASTA, block, 167));
        let mut executor = TaikoBlockExecutor::new(
            evm,
            unzen_execution_ctx(),
            Arc::new(TaikoChainSpec::default()),
            RethReceiptBuilder::default(),
        );
        let (sender, updates) = mpsc::channel::<StateUpdate>();
        assert!(executor.set_state_hook(move |update| sender.send(update).expect("receiver lives")));

        executor.execute_transaction(recovered_tx(CALLER, CONTRACT, 3, 0)).expect("the selfdestruct executes");
        drop(executor);

        let updates: Vec<_> = updates.try_iter().collect();
        let destroyed =
            updates.iter().find_map(|update| update.account(&CONTRACT)).expect("the destroyed contract is streamed");
        assert!(destroyed.current.is_none() && destroyed.wiped, "the update deletes the contract and flags the wipe");

        let mut hashed_state = HashedPostState::default();
        for update in &updates {
            hashed_state.extend(reth_execution_types::state_update_to_hashed_post_state(update));
        }
        assert_eq!(hashed_state.accounts.get(&keccak256(CONTRACT)), Some(&None));
        assert!(
            !hashed_state.storages.contains_key(&keccak256(CONTRACT)),
            "the task drops the destroyed contract's storage without zeroing its parent slots"
        );
    }

    #[test]
    fn routes_pre_eip6780_and_synchronous_blocks_to_the_parent_storage_job() {
        fn strategy(config: &TreeConfig) -> TaikoStateRootStrategy<(), EthPrimitives> {
            TaikoStateRootStrategy::new(config, (), OverlayManager::default())
        }
        // Every pre-Unzen Taiko fork executes as SHANGHAI, Unzen as OSAKA.
        let (pre_unzen, unzen) = (SpecId::SHANGHAI, SpecId::OSAKA);

        let task = TreeConfig::default().with_has_enough_parallelism(true);
        assert!(task.use_state_root_task());
        assert!(strategy(&task).uses_parent_storage_job(pre_unzen));
        assert!(!strategy(&task).uses_parent_storage_job(unzen));

        for synchronous in
            [task.clone().with_state_root_fallback(true), task.clone().with_has_enough_parallelism(false)]
        {
            assert!(strategy(&synchronous).uses_parent_storage_job(pre_unzen));
            assert!(strategy(&synchronous).uses_parent_storage_job(unzen));
        }

        for skipped in [
            task.clone().with_skip_state_root(true),
            task.with_has_enough_parallelism(false).with_skip_state_root(true),
        ] {
            assert!(!strategy(&skipped).uses_parent_storage_job(pre_unzen));
            assert!(!strategy(&skipped).uses_parent_storage_job(unzen));
        }
    }
}
