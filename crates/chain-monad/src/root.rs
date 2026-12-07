//! MIP-8's state root (from TEN; `page_commit_builder.cpp`, `db/util.cpp`): a storage trie is
//! keyed by `keccak(page key)` and each leaf holds the page's commitment as a 32-byte RLP string
//! (not trimmed like a slot value), so 128 slots share one leaf.
//!
//! From TEN the node's hashed storage holds pages, not slots (`HashedStorages`: hashed page key →
//! commitment) and its storage tries are paged, so reth's trie tables are monad's trie; the EVM
//! reads slots from plain state (reth's v1 layout, which a Monad node must use). Each TEN block's
//! root is computed by [`PagedRootJob`]: every page with a changed slot is read whole (from the
//! database's plain state, under the pages of blocks not yet persisted), its slots set, and
//! committed (an emptied page deletes its leaf); the block's paged hashed state is then rooted with
//! reth-trie's walker over the stored trie (a port of reth's root loop, with monad's leaf encoding)
//! and becomes the block's hashed state, so persistence writes pages. Blocks before TEN keep reth's
//! own job. The state is moved into pages once, at TEN-1 ([`crate::migrate`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use alloy_consensus::BlockHeader;
use alloy_primitives::map::B256Map;
use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_rlp::Encodable;
use alloy_trie::EMPTY_ROOT_HASH;
use reth_db_api::cursor::DbDupCursorRO;
use reth_db_api::tables;
use reth_db_api::transaction::DbTx;
use reth_engine_tree::tree::state_root_strategy::{
    DefaultStateRootStrategy, LazyHashedPostState, PayloadStateRootHandle, PayloadStateRootJobContext,
    PreparedStateRootJob, StateRootJob, StateRootJobContext, StateRootJobOutcome, StateRootStrategy,
};
use reth_evm::ConfigureEvm;
use reth_primitives_traits::StorageEntry;
use reth_primitives_traits::{NodePrimitives, RecoveredBlock};
use reth_provider::{
    BlockExecutionOutput, BlockNumReader, ChangeSetReader, DBProvider, DatabaseProviderFactory,
    DatabaseProviderROFactory, HashedPostStateProvider, ProviderError, ProviderResult, PruneCheckpointReader,
    StageCheckpointReader, StateRootProvider, StorageChangeSetReader, StorageSettingsCache,
};
use reth_storage_errors::db::DatabaseError;
use reth_storage_overlay::{OverlayManager, OverlayStateProviderFactory};
use reth_trie::bundle_state::BundleState;
use reth_trie::hashed_cursor::{
    HashedCursorFactory, HashedPostStateCursorFactory, HashedStorageCursor, zero_destroyed_account_storage,
};
use reth_trie::node_iter::{TrieElement, TrieNodeIter};
use reth_trie::prefix_set::{PrefixSet, TriePrefixSets};
use reth_trie::trie_cursor::{TrieCursorFactory, TrieCursorIter};
use reth_trie::updates::{StorageTrieUpdates, TrieUpdates};
use reth_trie::walker::TrieWalker;
use reth_trie::{HashBuilder, HashedPostState, HashedStorage, Nibbles};

use crate::page::{self, Page, SLOTS, page_and_offset};

/// A page leaf's value: the commitment as an RLP string of 32 bytes (`rlp::encode_string2`).
pub fn leaf(commitment: U256) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = alloy_rlp::EMPTY_STRING_CODE + 32;
    out[1..].copy_from_slice(&commitment.to_be_bytes::<32>());
    out
}

/// A page's leaf value in the hashed storage: its commitment, or zero (no leaf) when empty.
pub fn commitment(page: &Page) -> U256 {
    if page.iter().all(U256::is_zero) { U256::ZERO } else { U256::from_be_bytes(page::commit(page)) }
}

/// A paged storage trie's root and updates: reth's storage root loop, page leaves as 32-byte
/// strings.
pub fn storage_root<T: TrieCursorFactory, H: HashedCursorFactory>(
    trie: &T,
    hashed: &H,
    hashed_address: B256,
    prefix_set: PrefixSet,
) -> Result<(B256, StorageTrieUpdates), DatabaseError> {
    let mut leaves = hashed.hashed_storage_cursor(hashed_address)?;
    if prefix_set.is_empty() && leaves.is_storage_empty()? {
        return Ok((EMPTY_ROOT_HASH, StorageTrieUpdates::default()));
    }
    let walker = TrieWalker::<_>::storage_trie(trie.storage_trie_cursor(hashed_address)?, prefix_set)?
        .with_deletions_retained(true);
    let mut nodes = TrieNodeIter::storage_trie(walker, leaves);
    let mut builder = HashBuilder::default().with_updates(true);
    while let Some(node) = nodes.try_next()? {
        match node {
            TrieElement::Branch(node) => builder.add_branch(node.key, node.value, node.children_are_in_trie),
            TrieElement::Leaf(key, value) => builder.add_leaf(Nibbles::unpack(key), &leaf(value)),
        }
    }
    let root = builder.root();
    let mut updates = StorageTrieUpdates::default();
    updates.finalize(builder, nodes.walker.take_removed_keys());
    Ok((root, updates))
}

/// The paged state root and its trie updates: reth's state root loop (accounts as Ethereum's),
/// each account's storage root from [`storage_root`].
pub fn state_root<T: TrieCursorFactory, H: HashedCursorFactory>(
    trie: &T,
    hashed: &H,
    prefix_sets: TriePrefixSets,
) -> Result<(B256, TrieUpdates), DatabaseError> {
    let TriePrefixSets { account_prefix_set, mut storage_prefix_sets, destroyed_accounts } = prefix_sets;
    let walker =
        TrieWalker::<_>::state_trie(trie.account_trie_cursor()?, account_prefix_set)?.with_deletions_retained(true);
    let mut nodes = TrieNodeIter::state_trie(walker, hashed.hashed_account_cursor()?);
    let mut builder = HashBuilder::default().with_updates(true);
    let mut updates = TrieUpdates::default();
    let mut rlp = Vec::with_capacity(128);
    while let Some(node) = nodes.try_next()? {
        match node {
            TrieElement::Branch(node) => builder.add_branch(node.key, node.value, node.children_are_in_trie),
            TrieElement::Leaf(hashed_address, account) => {
                let prefix_set = storage_prefix_sets.remove(&hashed_address).unwrap_or_default();
                let (storage_root, storage_updates) = storage_root(trie, hashed, hashed_address, prefix_set)?;
                updates.insert_storage_updates(hashed_address, storage_updates);
                rlp.clear();
                account.into_trie_account(storage_root).encode(&mut rlp);
                builder.add_leaf(Nibbles::unpack(hashed_address), &rlp);
            }
        }
    }
    let root = builder.root();
    // A destroyed account's storage trie goes with it.
    let mut destroyed = B256Map::default();
    for hashed_address in &destroyed_accounts {
        let mut cursor = trie.storage_trie_cursor(*hashed_address)?;
        let paths =
            TrieCursorIter::new(&mut cursor).map(|node| node.map(|(path, _)| path)).collect::<Result<Vec<_>, _>>()?;
        if !paths.is_empty() {
            destroyed.insert(*hashed_address, paths);
        }
    }
    updates.finalize(builder, nodes.walker.take_removed_keys(), destroyed);
    Ok((root, updates))
}

/// The pages a block left: each page it changed, whole, and the accounts it destroyed (whose
/// other pages it emptied).
#[derive(Debug, Default)]
pub struct BlockPages {
    number: u64,
    parent: B256,
    pages: HashMap<(Address, U256), Box<Page>>,
    destroyed: HashSet<Address>,
}

/// The pages of executed blocks the database doesn't hold yet, by block hash.
#[derive(Debug, Default)]
pub struct PageRecords(Mutex<HashMap<B256, Arc<BlockPages>>>);

impl PageRecords {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<B256, Arc<BlockPages>>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The blocks above `persisted` up to `parent`, newest first.
    fn chain(&self, parent: B256, parent_number: u64, persisted: u64) -> ProviderResult<Vec<Arc<BlockPages>>> {
        if persisted > parent_number {
            return Err(ProviderError::other(PagedRootError(format!(
                "the database holds block {persisted}, above block {}'s parent",
                parent_number + 1
            ))));
        }
        let records = self.lock();
        let mut chain = Vec::with_capacity((parent_number - persisted) as usize);
        let (mut hash, mut number) = (parent, parent_number);
        while number > persisted {
            let Some(block) = records.get(&hash) else {
                return Err(ProviderError::other(PagedRootError(format!(
                    "no pages recorded for block {number} ({hash}), which the database doesn't hold yet"
                ))));
            };
            chain.push(block.clone());
            (hash, number) = (block.parent, number - 1);
        }
        Ok(chain)
    }

    fn insert(&self, hash: B256, block: BlockPages, persisted: u64) {
        let mut records = self.lock();
        records.retain(|_, b| b.number > persisted);
        records.insert(hash, Arc::new(block));
    }
}

#[derive(Debug, thiserror::Error)]
#[error("MIP-8 state root: {0}")]
struct PagedRootError(String);

/// A page as of a block's parent: from the newest unpersisted block that left it, else the
/// database's plain state (empty when an unpersisted block destroyed the account).
fn parent_page<C: DbDupCursorRO<tables::PlainStorageState>>(
    chain: &[Arc<BlockPages>],
    plain: &mut C,
    address: Address,
    page_key: U256,
) -> Result<Page, DatabaseError> {
    for block in chain {
        if let Some(page) = block.pages.get(&(address, page_key)) {
            return Ok(**page);
        }
        if block.destroyed.contains(&address) {
            return Ok([U256::ZERO; SLOTS]);
        }
    }
    stored_page(plain, address, page_key)
}

/// A page's slots in the plain state (one seek, then the page's non-empty slots in order).
pub fn stored_page<C: DbDupCursorRO<tables::PlainStorageState>>(
    plain: &mut C,
    address: Address,
    page_key: U256,
) -> Result<Page, DatabaseError> {
    let mut page = [U256::ZERO; SLOTS];
    let mut entry = plain.seek_by_key_subkey(address, B256::from(page_key << 7))?;
    while let Some(StorageEntry { key, value }) = entry {
        let (at, offset) = page_and_offset(U256::from_be_bytes(key.0));
        if at != page_key {
            break;
        }
        page[offset] = value;
        entry = plain.next_dup_val()?;
    }
    Ok(page)
}

/// A block's hashed state in pages, and the pages it left.
fn paged_state<C: DbDupCursorRO<tables::PlainStorageState>>(
    bundle: &BundleState,
    chain: &[Arc<BlockPages>],
    plain: &mut C,
) -> Result<(HashedPostState, BlockPages), DatabaseError> {
    let mut hashed = HashedPostState::default();
    let mut left = BlockPages::default();
    for (address, account) in bundle.state() {
        let hashed_address = keccak256(address);
        hashed.accounts.insert(hashed_address, account.info.as_ref().map(Into::into));
        // A destroyed account starts over with empty storage (monad's reincarnation).
        let destroyed = account.was_destroyed();
        if destroyed {
            left.destroyed.insert(*address);
        }
        let mut touched: BTreeMap<U256, Vec<(usize, U256)>> = BTreeMap::new();
        for (slot, value) in &account.storage {
            if destroyed || value.present_value != value.previous_or_original_value {
                let (page_key, offset) = page_and_offset(*slot);
                touched.entry(page_key).or_default().push((offset, value.present_value));
            }
        }
        if touched.is_empty() {
            continue;
        }
        let mut storage = HashedStorage::default();
        for (page_key, slots) in touched {
            let mut page = if destroyed { [U256::ZERO; SLOTS] } else { parent_page(chain, plain, *address, page_key)? };
            for (offset, value) in slots {
                page[offset] = value;
            }
            storage.storage.insert(keccak256(B256::from(page_key)), commitment(&page));
            left.pages.insert((*address, page_key), Box::new(page));
        }
        hashed.storages.insert(hashed_address, storage);
    }
    Ok((hashed, left))
}

/// Whether the database's storage is in pages ([`crate::migrate`] has run).
pub fn migrated<TX: DbTx>(tx: &TX) -> Result<bool, DatabaseError> {
    Ok(crate::migrate::progress(tx)? == crate::migrate::Progress::Done)
}

/// Roots TEN's blocks in pages; earlier blocks go to reth's own job.
pub struct MonadStateRootStrategy<P, N: NodePrimitives> {
    default: DefaultStateRootStrategy,
    /// TEN's first block.
    ten: Option<u64>,
    provider: P,
    overlay_manager: OverlayManager<N>,
    pages: Arc<PageRecords>,
}

impl<P, N: NodePrimitives> std::fmt::Debug for MonadStateRootStrategy<P, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonadStateRootStrategy").field("ten", &self.ten).finish_non_exhaustive()
    }
}

impl<P, N: NodePrimitives> MonadStateRootStrategy<P, N> {
    pub fn new(ten: Option<u64>, provider: P, overlay_manager: OverlayManager<N>) -> Self {
        Self { default: DefaultStateRootStrategy::default(), ten, provider, overlay_manager, pages: Arc::default() }
    }
}

impl<N, P, Evm> StateRootStrategy<N, P, Evm> for MonadStateRootStrategy<P, N>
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
    OverlayStateProviderFactory<P, N>: DatabaseProviderROFactory<
            Provider: HashedPostStateProvider + StateRootProvider + TrieCursorFactory + HashedCursorFactory,
        > + Send
        + 'static,
    Evm: ConfigureEvm<Primitives = N>,
    DefaultStateRootStrategy: StateRootStrategy<N, P, Evm>,
{
    fn prepare(&self, ctx: StateRootJobContext<'_, N, P, Evm>) -> ProviderResult<PreparedStateRootJob<N>> {
        let number = ctx.parent_header().number() + 1;
        if !self.ten.is_some_and(|ten| number >= ten) {
            return self.default.prepare(ctx);
        }
        let parent_hash = ctx.env().parent_hash;
        let factory =
            OverlayStateProviderFactory::new(self.provider.clone(), self.overlay_manager.overlay_builder(parent_hash));
        let job = PagedRootJob { factory, provider: self.provider.clone(), pages: self.pages.clone() };
        Ok(PreparedStateRootJob::new(Box::new(job), None))
    }

    fn prepare_payload_builder(
        &self,
        ctx: PayloadStateRootJobContext<'_, N, P>,
    ) -> ProviderResult<Option<PayloadStateRootHandle>> {
        self.default.prepare_payload_builder(ctx)
    }
}

/// One TEN block's paged root.
pub struct PagedRootJob<P, N: NodePrimitives> {
    factory: OverlayStateProviderFactory<P, N>,
    provider: P,
    pages: Arc<PageRecords>,
}

impl<P, N: NodePrimitives> std::fmt::Debug for PagedRootJob<P, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagedRootJob").finish_non_exhaustive()
    }
}

impl<N, P> StateRootJob<N> for PagedRootJob<P, N>
where
    N: NodePrimitives,
    P: DatabaseProviderFactory + Send + Sync,
    P::Provider: BlockNumReader,
    OverlayStateProviderFactory<P, N>:
        DatabaseProviderROFactory<Provider: TrieCursorFactory + HashedCursorFactory> + Send,
{
    fn name(&self) -> &'static str {
        "monad-pages"
    }

    fn finish(
        &mut self,
        block: &RecoveredBlock<N::Block>,
        output: Arc<BlockExecutionOutput<N::Receipt>>,
        _hashed_state: &LazyHashedPostState,
    ) -> ProviderResult<StateRootJobOutcome> {
        let header = block.header();
        let (number, parent) = (header.number(), header.parent_hash());
        let db = self.provider.database_provider_ro()?;
        if !migrated(db.tx_ref())? {
            return Err(ProviderError::other(PagedRootError(format!(
                "block {number} is TEN's but the state isn't in pages yet"
            ))));
        }
        let persisted = db.best_block_number()?;
        let chain = self.pages.chain(parent, number - 1, persisted)?;
        let (mut hashed, mut left) = {
            let mut plain = db.tx_ref().cursor_dup_read::<tables::PlainStorageState>()?;
            paged_state(&output.state, &chain, &mut plain)?
        };
        drop(db);
        (left.number, left.parent) = (number, parent);

        let overlay = self.factory.database_provider_ro()?;
        zero_destroyed_account_storage(&overlay, output.state.state(), &mut hashed)?;
        let prefix_sets = hashed.construct_prefix_sets().freeze();
        let sorted = Arc::new(hashed.clone().into_sorted());
        let (root, updates) = state_root(&overlay, &HashedPostStateCursorFactory::new(&overlay, &sorted), prefix_sets)?;
        drop(overlay);
        self.pages.insert(block.hash(), left, persisted);
        Ok(StateRootJobOutcome::new(root, Arc::new(updates)).with_hashed_state(Some(Arc::new(hashed))))
    }
}

#[cfg(test)]
mod tests {
    use reth_db_api::transaction::DbTxMut;
    use reth_provider::test_utils::create_test_provider_factory;
    use reth_provider::{StorageSettings, StorageSettingsCache};
    use reth_trie::bundle_state::{AccountStatus, BundleAccount, StorageSlot};

    use super::*;

    fn slots(entries: &[(u64, u64)]) -> Page {
        let mut page = [U256::ZERO; SLOTS];
        for (offset, value) in entries {
            page[*offset as usize] = U256::from(*value);
        }
        page
    }

    fn changed(entries: &[(u64, u64, u64)]) -> alloy_primitives::map::U256Map<StorageSlot> {
        entries
            .iter()
            .map(|(slot, before, after)| {
                (U256::from(*slot), StorageSlot::new_changed(U256::from(*before), U256::from(*after)))
            })
            .collect()
    }

    #[test]
    fn a_blocks_pages_build_on_the_database_and_unpersisted_blocks() {
        let factory = create_test_provider_factory();
        factory.set_storage_settings_cache(StorageSettings::v1());
        let (a, b, c, d) = (
            Address::repeat_byte(0xa),
            Address::repeat_byte(0xb),
            Address::repeat_byte(0xc),
            Address::repeat_byte(0xd),
        );
        let provider = factory.provider_rw().unwrap();
        for (address, slot, value) in [(a, 1u64, 10u64), (a, 2, 20), (a, 3 * 128 + 5, 7), (b, 4, 8)] {
            let entry = StorageEntry { key: B256::from(U256::from(slot)), value: U256::from(value) };
            provider.tx_ref().put::<tables::PlainStorageState>(address, entry).unwrap();
        }
        provider.commit().unwrap();

        // An unpersisted block left a's page 3 and destroyed b.
        let unpersisted = Arc::new(BlockPages {
            number: 11,
            parent: B256::repeat_byte(1),
            pages: HashMap::from_iter([((a, U256::from(3)), Box::new(slots(&[(5, 99), (6, 1)])))]),
            destroyed: HashSet::from_iter([b]),
        });
        let mut bundle = BundleState::default();
        let info = Some(Default::default());
        // a: page 0 from the database, page 3 from the unpersisted block.
        bundle.state.insert(
            a,
            BundleAccount::new(
                info.clone(),
                info.clone(),
                changed(&[(2, 20, 21), (3 * 128 + 6, 1, 0)]),
                AccountStatus::Changed,
            ),
        );
        // b: destroyed above the database, so its old slot 4 is gone.
        bundle
            .state
            .insert(b, BundleAccount::new(info.clone(), info.clone(), changed(&[(0, 0, 5)]), AccountStatus::Changed));
        // c: destroyed and recreated in this block.
        bundle.state.insert(
            c,
            BundleAccount::new(info.clone(), info.clone(), changed(&[(9, 0, 3)]), AccountStatus::DestroyedChanged),
        );
        // d: written back unchanged, so no page.
        bundle.state.insert(d, BundleAccount::new(info.clone(), info, changed(&[(1, 6, 6)]), AccountStatus::Changed));

        let provider = factory.provider().unwrap();
        let mut plain = provider.tx_ref().cursor_dup_read::<tables::PlainStorageState>().unwrap();
        let (hashed, left) = paged_state(&bundle, &[unpersisted], &mut plain).unwrap();

        let expected = [
            (a, 0u64, slots(&[(1, 10), (2, 21)])),
            (a, 3, slots(&[(5, 99)])),
            (b, 0, slots(&[(0, 5)])),
            (c, 0, slots(&[(9, 3)])),
        ];
        for (address, page_key, page) in &expected {
            let page_key = U256::from(*page_key);
            assert_eq!(**left.pages.get(&(*address, page_key)).unwrap(), *page, "{address} page {page_key}");
            let leaf = hashed.storages[&keccak256(address)].storage[&keccak256(B256::from(page_key))];
            assert_eq!(leaf, commitment(page));
        }
        assert_eq!(left.pages.len(), expected.len());
        assert!(!hashed.storages.contains_key(&keccak256(d)));
        assert_eq!(left.destroyed, HashSet::from_iter([c]));
        assert_eq!(hashed.accounts.len(), 4);
    }

    #[test]
    fn records_chain_back_to_the_database() {
        let records = PageRecords::default();
        let (h10, h11, h12) = (B256::repeat_byte(10), B256::repeat_byte(11), B256::repeat_byte(12));
        records.insert(h11, BlockPages { number: 11, parent: h10, ..Default::default() }, 10);
        records.insert(h12, BlockPages { number: 12, parent: h11, ..Default::default() }, 10);
        let chain = records.chain(h12, 12, 10).unwrap();
        assert_eq!(chain.iter().map(|b| b.number).collect::<Vec<_>>(), [12, 11]);
        assert!(records.chain(h12, 12, 12).unwrap().is_empty());
        assert!(records.chain(h12, 12, 9).is_err(), "block 10 isn't recorded");
        assert!(records.chain(h12, 12, 13).is_err(), "the database is past the parent");
        // Persisted blocks are dropped as new ones come.
        records.insert(B256::repeat_byte(13), BlockPages { number: 13, parent: h12, ..Default::default() }, 12);
        assert!(records.chain(h12, 12, 10).is_err());
    }

    #[test]
    fn leaves_keep_leading_zeros() {
        let value = U256::from(1);
        let encoded = leaf(value);
        assert_eq!(encoded[0], 0xa0);
        assert_eq!(&encoded[1..32], &[0u8; 31]);
        assert_eq!(encoded[32], 1);
    }

    #[test]
    fn empty_pages_have_no_leaf() {
        assert_eq!(commitment(&[U256::ZERO; SLOTS]), U256::ZERO);
        let mut page = [U256::ZERO; SLOTS];
        page[3] = U256::from(7);
        assert_eq!(commitment(&page), U256::from_be_bytes(page::commit(&page)));
    }
}
