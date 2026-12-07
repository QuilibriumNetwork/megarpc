//! MIP-8's move into pages, once, at TEN. monad keeps a page-encoded database beside its slot one
//! and promotes it (`commit_block_migration.cpp`); this node, with TEN's parent persisted and no
//! block in memory, rewrites its state in place: each account's hashed storage becomes its pages
//! (hashed page key → commitment, from the plain state, where a page's slots are adjacent) and its
//! storage trie is rebuilt over them, then the account trie is rebuilt with the paged storage
//! roots. Accounts commit in chunks with the progress in reth's metadata table, so an interrupted
//! move resumes; [`crate::root`] roots TEN's blocks once it is done.

use alloy_primitives::{Address, B256, U256, keccak256};
use eyre::eyre;
use reth_db_api::cursor::{DbCursorRO, DbCursorRW, DbDupCursorRO, DbDupCursorRW};
use reth_db_api::tables;
use reth_db_api::transaction::{DbTx, DbTxMut};
use reth_primitives_traits::StorageEntry;
use reth_provider::{DBProvider, ProviderResult, StorageTrieWriter, TrieWriter};
use reth_storage_errors::db::DatabaseError;
use reth_trie::prefix_set::{PrefixSetMut, TriePrefixSets};
use reth_trie::updates::StorageTrieUpdates;
use reth_trie::{HashBuilder, Nibbles};
use reth_trie_db::{DatabaseHashedCursorFactory, DatabaseTrieCursorFactory, LegacyKeyAdapter};

use crate::page::{Page, SLOTS, page_and_offset};
use crate::root;

/// The metadata key holding the move's progress.
pub const KEY: &str = "megarpc.monad.mip8";

/// Slots moved per commit.
const CHUNK: usize = 4_000_000;

/// How far the move into pages has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    NotStarted,
    /// Storage is in pages up to and including this account (in plain address order).
    Storage(Address),
    /// All storage is in pages; the account trie is next.
    Accounts,
    Done,
}

impl Progress {
    fn encode(self) -> Vec<u8> {
        match self {
            Self::NotStarted => Vec::new(),
            Self::Storage(address) => [b"storage:".as_slice(), address.as_slice()].concat(),
            Self::Accounts => b"accounts".to_vec(),
            Self::Done => b"done".to_vec(),
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, DatabaseError> {
        Ok(match bytes {
            b"" => Self::NotStarted,
            b"accounts" => Self::Accounts,
            b"done" => Self::Done,
            _ => match bytes.strip_prefix(b"storage:") {
                Some(address) if address.len() == 20 => Self::Storage(Address::from_slice(address)),
                _ => return Err(DatabaseError::Other(format!("unknown MIP-8 progress {bytes:02x?}"))),
            },
        })
    }
}

/// The move's progress in the database.
pub fn progress<TX: DbTx>(tx: &TX) -> Result<Progress, DatabaseError> {
    tx.get::<tables::Metadata>(KEY.to_string())?.map_or(Ok(Progress::NotStarted), |bytes| Progress::decode(&bytes))
}

fn set_progress<TX: DbTxMut>(tx: &TX, progress: Progress) -> Result<(), DatabaseError> {
    tx.put::<tables::Metadata>(KEY.to_string(), progress.encode())
}

/// Moves the database's state into pages (resuming a move under way), each chunk in a write
/// transaction from `open`; the paged state root.
pub fn migrate<P>(open: impl Fn() -> ProviderResult<P>) -> eyre::Result<B256>
where
    P: DBProvider + TrieWriter + StorageTrieWriter,
    P::Tx: DbTxMut,
{
    migrate_in_chunks(open, CHUNK)
}

fn migrate_in_chunks<P>(open: impl Fn() -> ProviderResult<P>, chunk: usize) -> eyre::Result<B256>
where
    P: DBProvider + TrieWriter + StorageTrieWriter,
    P::Tx: DbTxMut,
{
    let mut moved = 0usize;
    loop {
        let provider = open()?;
        let after = match progress(provider.tx_ref())? {
            Progress::Done => return Err(eyre!("the state is in pages already")),
            Progress::Accounts => {
                let root = accounts(&provider)?;
                set_progress(provider.tx_ref(), Progress::Done)?;
                provider.commit()?;
                tracing::info!(%root, "MIP-8: the state is in pages");
                return Ok(root);
            }
            Progress::NotStarted => None,
            Progress::Storage(last) => Some(last),
        };
        let (last, slots) = storage_chunk(&provider, after, chunk)?;
        moved += slots;
        let next = last.map_or(Progress::Accounts, Progress::Storage);
        set_progress(provider.tx_ref(), next)?;
        provider.commit()?;
        tracing::info!(slots = moved, through = ?last, "MIP-8: moving storage into pages");
    }
}

/// Moves accounts' storage into pages, from the account after `after`, until about `chunk` slots:
/// the last account moved (`None` when every account is), and the slots moved.
fn storage_chunk<P>(provider: &P, after: Option<Address>, chunk: usize) -> eyre::Result<(Option<Address>, usize)>
where
    P: DBProvider + StorageTrieWriter,
    P::Tx: DbTxMut,
{
    let tx = provider.tx_ref();
    let mut plain = tx.cursor_dup_read::<tables::PlainStorageState>()?;
    let mut entry = match after {
        None => plain.first()?,
        Some(last) => match plain.seek(last)? {
            Some((address, _)) if address == last => plain.next_no_dup()?,
            other => other,
        },
    };
    let mut slots = 0;
    while let Some((address, first)) = entry {
        let mut leaves = Vec::new();
        let mut current: Option<(U256, Page)> = None;
        let mut item = Some(first);
        while let Some(StorageEntry { key, value }) = item {
            let (page_key, offset) = page_and_offset(U256::from_be_bytes(key.0));
            match &mut current {
                Some((at, page)) if *at == page_key => page[offset] = value,
                _ => {
                    if let Some((at, page)) = current.take() {
                        leaves.push((keccak256(B256::from(at)), root::commitment(&page)));
                    }
                    let mut page = [U256::ZERO; SLOTS];
                    page[offset] = value;
                    current = Some((page_key, page));
                }
            }
            slots += 1;
            item = plain.next_dup_val()?;
        }
        if let Some((at, page)) = current {
            leaves.push((keccak256(B256::from(at)), root::commitment(&page)));
        }
        write_pages(provider, address, leaves)?;
        if slots >= chunk {
            return Ok((Some(address), slots));
        }
        entry = plain.next_no_dup()?;
    }
    Ok((None, slots))
}

/// Replaces an account's hashed storage with its pages and rebuilds its storage trie over them.
fn write_pages<P>(provider: &P, address: Address, mut leaves: Vec<(B256, U256)>) -> eyre::Result<()>
where
    P: DBProvider + StorageTrieWriter,
    P::Tx: DbTxMut,
{
    leaves.retain(|(_, value)| !value.is_zero());
    leaves.sort_unstable_by_key(|(key, _)| *key);
    let hashed_address = keccak256(address);
    let tx = provider.tx_ref();
    let mut hashed = tx.cursor_dup_write::<tables::HashedStorages>()?;
    if hashed.seek_exact(hashed_address)?.is_some() {
        hashed.delete_current_duplicates()?;
    }
    for (key, value) in &leaves {
        hashed.upsert(hashed_address, &StorageEntry { key: *key, value: *value })?;
    }
    drop(hashed);
    let mut tries = tx.cursor_dup_write::<tables::StoragesTrie>()?;
    if tries.seek_exact(hashed_address)?.is_some() {
        tries.delete_current_duplicates()?;
    }
    drop(tries);

    let mut builder = HashBuilder::default().with_updates(true);
    for (key, value) in &leaves {
        builder.add_leaf(Nibbles::unpack(key), &root::leaf(*value));
    }
    builder.root();
    let mut updates = StorageTrieUpdates::default();
    updates.finalize(builder, Default::default());
    if !updates.is_empty() {
        let sorted = updates.into_sorted();
        provider.write_storage_trie_updates_sorted(std::iter::once((&hashed_address, &sorted)))?;
    }
    Ok(())
}

/// Rebuilds the account trie over the paged storage roots; the state root.
fn accounts<P>(provider: &P) -> eyre::Result<B256>
where
    P: DBProvider + TrieWriter,
    P::Tx: DbTxMut,
{
    let tx = provider.tx_ref();
    tx.clear::<tables::AccountsTrie>()?;
    let trie = DatabaseTrieCursorFactory::<_, LegacyKeyAdapter>::new(tx);
    let hashed = DatabaseHashedCursorFactory::new(tx);
    let prefix_sets = TriePrefixSets {
        account_prefix_set: PrefixSetMut::all().freeze(),
        storage_prefix_sets: Default::default(),
        destroyed_accounts: Default::default(),
    };
    let (state_root, updates) = root::state_root(&trie, &hashed, prefix_sets)?;
    provider.write_trie_updates_sorted(&updates.into_sorted())?;
    Ok(state_root)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use alloy_primitives::KECCAK256_EMPTY;
    use alloy_rlp::Encodable;
    use alloy_trie::EMPTY_ROOT_HASH;
    use reth_primitives_traits::Account;
    use reth_provider::test_utils::create_test_provider_factory;
    use reth_provider::{StateWriter, StorageSettings, StorageSettingsCache};
    use reth_trie::hashed_cursor::HashedPostStateCursorFactory;
    use reth_trie::{HashedPostState, HashedStorage};

    use super::*;
    use crate::root::{commitment, leaf, state_root, stored_page};

    type State = BTreeMap<Address, (Account, BTreeMap<U256, U256>)>;

    /// The paged state root built directly: pages from slots, each storage trie and the account
    /// trie from sorted leaves.
    #[allow(clippy::needless_update)] // the extension fields exist when `account-ext` is on
    fn expected_root(state: &State) -> B256 {
        let mut accounts = Vec::new();
        for (address, (account, slots)) in state {
            let mut pages: BTreeMap<U256, Page> = BTreeMap::new();
            for (slot, value) in slots {
                let (page_key, offset) = page_and_offset(*slot);
                pages.entry(page_key).or_insert([U256::ZERO; SLOTS])[offset] = *value;
            }
            let mut leaves: Vec<(B256, U256)> = pages
                .iter()
                .map(|(page_key, page)| (keccak256(B256::from(*page_key)), commitment(page)))
                .filter(|(_, value)| !value.is_zero())
                .collect();
            leaves.sort();
            let storage_root = if leaves.is_empty() {
                EMPTY_ROOT_HASH
            } else {
                let mut builder = HashBuilder::default();
                for (key, value) in &leaves {
                    builder.add_leaf(Nibbles::unpack(key), &leaf(*value));
                }
                builder.root()
            };
            let trie_account = alloy_trie::TrieAccount {
                nonce: account.nonce,
                balance: account.balance,
                storage_root,
                code_hash: account.bytecode_hash.unwrap_or(KECCAK256_EMPTY),
                ..Default::default()
            };
            let mut rlp = Vec::new();
            trie_account.encode(&mut rlp);
            accounts.push((keccak256(address), rlp));
        }
        accounts.sort();
        let mut builder = HashBuilder::default();
        for (key, rlp) in &accounts {
            builder.add_leaf(Nibbles::unpack(key), rlp);
        }
        builder.root()
    }

    #[allow(clippy::needless_update)]
    fn account(n: u64) -> Account {
        Account { nonce: n, balance: U256::from(n * 1000 + 1), bytecode_hash: None, ..Default::default() }
    }

    /// Slot-level state as the node holds it before TEN: many accounts, one with hundreds of
    /// pages (so its storage trie has branches), pages with several slots, and slots far apart.
    fn before() -> State {
        let mut state = State::new();
        for n in 0..60u64 {
            let address = Address::with_last_byte(n as u8);
            let mut slots = BTreeMap::new();
            if n % 3 == 0 {
                slots.insert(U256::from(n), U256::from(n + 7));
                slots.insert(U256::from(n + 1), U256::from(n + 8));
            }
            if n % 7 == 0 {
                slots.insert(U256::from_be_bytes(keccak256(address).0), U256::from(1));
            }
            state.insert(address, (account(n), slots));
        }
        let big = Address::repeat_byte(0xbb);
        let mut slots = BTreeMap::new();
        for page in 0..400u64 {
            slots.insert(U256::from(page * 128 + (page % 128)), U256::from(page + 1));
            if page % 5 == 0 {
                slots.insert(U256::from(page * 128 + 127), U256::MAX - U256::from(page));
            }
        }
        state.insert(big, (account(99), slots));
        state
    }

    #[allow(clippy::clone_on_copy)] // `Account` isn't `Copy` when `account-ext` is on
    fn seed(provider: &impl DBProvider<Tx: DbTxMut>, state: &State) {
        let tx = provider.tx_ref();
        for (address, (account, slots)) in state {
            tx.put::<tables::HashedAccounts>(keccak256(address), account.clone()).unwrap();
            tx.put::<tables::PlainAccountState>(*address, account.clone()).unwrap();
            for (slot, value) in slots {
                let key = B256::from(*slot);
                tx.put::<tables::PlainStorageState>(*address, StorageEntry { key, value: *value }).unwrap();
                tx.put::<tables::HashedStorages>(
                    keccak256(address),
                    StorageEntry { key: keccak256(key), value: *value },
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn a_move_in_many_commits_roots_the_same() {
        let factory = create_test_provider_factory();
        factory.set_storage_settings_cache(StorageSettings::v1());
        let state = before();
        let provider = factory.provider_rw().unwrap();
        seed(&*provider, &state);
        provider.commit().unwrap();
        let root = migrate_in_chunks(|| factory.provider_rw().map(|provider| provider.0), 3).unwrap();
        assert_eq!(root, expected_root(&state));
        assert!(migrate(|| factory.provider_rw().map(|provider| provider.0)).is_err(), "a second move");
    }

    #[test]
    fn the_move_into_pages_roots_as_built_directly_and_takes_blocks_after() {
        let factory = create_test_provider_factory();
        factory.set_storage_settings_cache(StorageSettings::v1());
        let mut state = before();
        let provider = factory.provider_rw().unwrap();
        seed(&*provider, &state);
        provider.commit().unwrap();

        let root = migrate(|| factory.provider_rw().map(|provider| provider.0)).unwrap();
        assert_eq!(root, expected_root(&state));
        let provider = factory.provider().unwrap();
        assert!(crate::root::migrated(provider.tx_ref()).unwrap());
        // The stored trie gives the root back, with nothing changed.
        let tx = provider.tx_ref();
        let trie = DatabaseTrieCursorFactory::<_, LegacyKeyAdapter>::new(tx);
        let hashed = DatabaseHashedCursorFactory::new(tx);
        assert_eq!(state_root(&trie, &hashed, TriePrefixSets::default()).unwrap().0, root);

        // A block: a page's slot changes, a one-slot page empties, a new page and a new account.
        let big = Address::repeat_byte(0xbb);
        let fresh = Address::repeat_byte(0xcc);
        let changes: Vec<(Address, U256, U256)> = vec![
            (big, U256::from(5 * 128 + 3), U256::from(42)),
            (big, U256::from(7 * 128 + 7), U256::ZERO),
            (big, U256::from(1000 * 128 + 1), U256::from(9)),
            (fresh, U256::from(3), U256::from(4)),
        ];
        let mut plain = tx.cursor_dup_read::<tables::PlainStorageState>().unwrap();
        let mut pages: BTreeMap<(Address, U256), Page> = BTreeMap::new();
        for (address, slot, value) in &changes {
            let (page_key, offset) = page_and_offset(*slot);
            pages.entry((*address, page_key)).or_insert_with(|| stored_page(&mut plain, *address, page_key).unwrap())
                [offset] = *value;
        }
        drop(plain);
        let mut delta = HashedPostState::default();
        delta.accounts.insert(keccak256(big), Some(account(99)));
        delta.accounts.insert(keccak256(fresh), Some(account(100)));
        for ((address, page_key), page) in &pages {
            delta
                .storages
                .entry(keccak256(address))
                .or_insert_with(HashedStorage::default)
                .storage
                .insert(keccak256(B256::from(*page_key)), commitment(page));
        }
        state.entry(fresh).or_insert_with(|| (account(100), BTreeMap::new()));
        for (address, slot, value) in &changes {
            let slots = &mut state.get_mut(address).unwrap().1;
            if value.is_zero() {
                slots.remove(slot);
            } else {
                slots.insert(*slot, *value);
            }
        }
        let expected = expected_root(&state);

        let sorted = Arc::new(delta.clone().into_sorted());
        let overlay = HashedPostStateCursorFactory::new(hashed, &sorted);
        let (incremental, updates) = state_root(&trie, &overlay, delta.construct_prefix_sets().freeze()).unwrap();
        assert_eq!(incremental, expected);
        drop(provider);

        // Persisted, the block's pages and trie root the same from the database.
        let provider = factory.provider_rw().unwrap();
        provider.write_hashed_state(&sorted).unwrap();
        provider.write_trie_updates_sorted(&updates.into_sorted()).unwrap();
        provider.commit().unwrap();
        let provider = factory.provider().unwrap();
        let tx = provider.tx_ref();
        let (root, _) = state_root(
            &DatabaseTrieCursorFactory::<_, LegacyKeyAdapter>::new(tx),
            &DatabaseHashedCursorFactory::new(tx),
            TriePrefixSets::default(),
        )
        .unwrap();
        assert_eq!(root, expected);
    }

    #[test]
    fn progress_round_trips() {
        let address = Address::repeat_byte(0x42);
        for progress in [Progress::NotStarted, Progress::Storage(address), Progress::Accounts, Progress::Done] {
            assert_eq!(Progress::decode(&progress.encode()).unwrap(), progress);
        }
        assert!(Progress::decode(b"storage:short").is_err());
    }
}
