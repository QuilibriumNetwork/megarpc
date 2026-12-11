//! The hot store: current token state on RocksDB.

pub(crate) mod codec;
mod keys;

pub(crate) use keys::prefix_upper_bound;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256, I256, U256};
use megarpc_types::{
    BalanceDelta, ChainId, Erc721Ownership, Erc1155Balance, IndexedBlock, SyncState, TokenBalance, TokenType,
};
use rocksdb::{
    BlockBasedOptions, Cache, DB, DBRawIterator, Direction, IteratorMode, Options, ReadOptions, WriteBatch,
    WriteOptions,
};

use crate::{Result, StoreError};

/// Where a token's balances are answered from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BalanceSource {
    /// Summed from Transfer events.
    #[default]
    Logs,
    /// Read from chain state (an ERC-20's `balanceOf(owner)`, an ERC-1155's
    /// `balanceOf(owner, id)`), because the token changes balances without
    /// events (rebasing, minting without events). Holder lists still come
    /// from events.
    StateQuery,
}

/// What applying blocks noticed beyond the writes themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// ERC-20s and ERC-1155s these blocks switched to [`BalanceSource::StateQuery`]: a
    /// log-derived balance of theirs went negative.
    pub switched_to_state_query: BTreeSet<Address>,
}

pub struct HotStore {
    db: DB,
    chain_id: ChainId,
    /// Revert data below this block has been pruned.
    revert_floor: AtomicU64,
    /// The change log's bounds; its events are in the database, written with the changes.
    log: parking_lot::Mutex<ChangeLog>,
    /// The change log's id, so a follower can tell this store's log from another's.
    log_id: [u8; 16],
    /// Events the log keeps.
    log_capacity: u64,
}

/// A change to the store's holdings, for followers (megarpc's private query tables).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StoreEvent {
    /// A block was applied; the owners whose token holdings it changed.
    Applied { number: u64, hash: B256, owners: Vec<Address> },
    /// A block was reverted; the owners whose token holdings it had changed.
    Reverted { number: u64, hash: B256, owners: Vec<Address> },
    /// Holdings were corrected outside any block.
    Corrected { owners: Vec<Address> },
    /// Holdings changed in ways a follower can't track owner by owner (a seed): read them all
    /// again.
    Reset,
    /// Tokens whose balances are answered from elsewhere from now on (from state, as a token that
    /// moves them without events is): every holder of them may read differently.
    Switched { tokens: Vec<Address> },
}

/// Events kept for followers that fall behind or restart: more blocks than a minimal node keeps
/// change sets for (10,064), with room for events that aren't blocks.
const LOG_CAPACITY: u64 = 16_384;

/// The change log's bounds: its events are `first..next`.
#[derive(Default)]
struct ChangeLog {
    first: u64,
    next: u64,
}

impl std::fmt::Debug for HotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotStore").field("chain_id", &self.chain_id).finish_non_exhaustive()
    }
}

/// A change event key's sequence number.
fn seq_of(key: &[u8]) -> Result<u64> {
    key.get(9..17)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| StoreError::Corrupt { what: "change log", detail: format!("a {}-byte key", key.len()) })
}

/// One owner's holdings as the store has them, for sizing tables: positive balances and the NFTs
/// held, with the bytes each number takes without leading zeros.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerHoldings {
    pub owner: Address,
    /// Each ERC-20 held: the token and its balance's bytes.
    pub erc20: Vec<(Address, u8)>,
    /// Each ERC-721 held: the token and its id's bytes.
    pub erc721: Vec<(Address, u8)>,
    /// Each ERC-1155 position held: the token, its id's bytes and its balance's bytes.
    pub erc1155: Vec<(Address, u8, u8)>,
}

impl OwnerHoldings {
    pub fn len(&self) -> usize {
        self.erc20.len() + self.erc721.len() + self.erc1155.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The bytes `v` takes without leading zeros.
fn significant_bytes(v: U256) -> u8 {
    v.bit_len().div_ceil(8) as u8
}

/// The owner at a cursor over one kind of holdings (whose keys start with `at` bytes of prefix).
fn owner_at(it: &DBRawIterator<'_>, at: usize) -> Option<[u8; 20]> {
    it.key().and_then(|k| k.get(at..at + 20)).map(|o| o.try_into().expect("20 bytes"))
}

/// The owners a block's deltas touch, once each.
fn owners_of(deltas: &[BalanceDelta]) -> Vec<Address> {
    let owners: BTreeSet<Address> =
        deltas.iter().filter(|d| d.token_type != TokenType::Native).map(|d| d.owner).collect();
    owners.into_iter().collect()
}

impl HotStore {
    /// Opens an EVM chain's store (its keys carry the EIP-155 chain id, as the Go version's did).
    pub fn open(path: impl AsRef<Path>, chain_id: ChainId, cache_size_mb: u64) -> Result<Self> {
        if !chain_id.is_evm() {
            return Err(StoreError::Invalid(format!(
                "chain {chain_id} isn't an EVM chain: its holdings store is HoldingsStore"
            )));
        }
        let mut table = BlockBasedOptions::default();
        table.set_block_cache(&Cache::new_lru_cache(cache_size_mb as usize * 1024 * 1024));
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.set_block_based_table_factory(&table);
        opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        let db = DB::open(&opts, path)?;

        let log_id = match db.get(keys::change_log_id(chain_id))? {
            Some(id) => id
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt { what: "change log id", detail: format!("{} bytes", id.len()) })?,
            None => {
                let mut id = [0u8; 16];
                getrandom::fill(&mut id).map_err(|e| StoreError::Invalid(format!("no randomness: {e}")))?;
                db.put_opt(keys::change_log_id(chain_id), id, &sync_write())?;
                id
            }
        };
        let store = Self {
            db,
            chain_id,
            revert_floor: AtomicU64::new(0),
            log: parking_lot::Mutex::new(ChangeLog::default()),
            log_id,
            log_capacity: LOG_CAPACITY,
        };
        let floor = store.first_revert_block()?.unwrap_or(0);
        store.revert_floor.store(floor, Ordering::Relaxed);
        *store.log.lock() = store.log_bounds()?;
        Ok(store)
    }

    /// Opens a store another process may be writing, to read it as it was when opened. Every file
    /// is opened at once, so files the writer replaces meanwhile stay readable.
    pub fn open_read_only(path: impl AsRef<Path>, chain_id: ChainId) -> Result<Self> {
        if !chain_id.is_evm() {
            return Err(StoreError::Invalid(format!("chain {chain_id} isn't an EVM chain")));
        }
        let mut opts = Options::default();
        opts.set_max_open_files(-1);
        let db = DB::open_for_read_only(&opts, path, false)?;
        let log_id = db.get(keys::change_log_id(chain_id))?.and_then(|id| id.as_slice().try_into().ok());
        Ok(Self {
            db,
            chain_id,
            revert_floor: AtomicU64::new(0),
            log: parking_lot::Mutex::new(ChangeLog::default()),
            log_id: log_id.unwrap_or_default(),
            log_capacity: LOG_CAPACITY,
        })
    }

    /// Calls `f` with each owner's holdings, in address order, in one pass over the store.
    pub fn for_each_owner(&self, mut f: impl FnMut(OwnerHoldings) -> Result<()>) -> Result<()> {
        let cursor = |prefix: u8| {
            let kind = keys::kind_prefix(prefix, self.chain_id);
            let mut opts = ReadOptions::default();
            if let Some(upper) = keys::prefix_upper_bound(&kind) {
                opts.set_iterate_upper_bound(upper);
            }
            let mut it = self.db.raw_iterator_opt(opts);
            it.seek(&kind);
            (it, kind.len())
        };
        let (mut erc20, mut erc721, mut erc1155) = (
            cursor(keys::PREFIX_ERC20_BALANCE),
            cursor(keys::PREFIX_ERC721_TOKEN),
            cursor(keys::PREFIX_ERC1155_BALANCE),
        );
        loop {
            let heads = [owner_at(&erc20.0, erc20.1), owner_at(&erc721.0, erc721.1), owner_at(&erc1155.0, erc1155.1)];
            let Some(owner) = heads.into_iter().flatten().min() else { break };
            let mut h = OwnerHoldings { owner: Address::from(owner), ..Default::default() };
            let (it, at) = (&mut erc20.0, erc20.1);
            while owner_at(it, at) == Some(owner) {
                let key = it.key().expect("at an entry");
                let balance = codec::decode_balance(it.value().expect("at an entry"))?;
                if balance.is_positive() {
                    h.erc20
                        .push((Address::from_slice(&key[at + 20..at + 40]), significant_bytes(balance.unsigned_abs())));
                }
                it.next();
            }
            let (it, at) = (&mut erc721.0, erc721.1);
            while owner_at(it, at) == Some(owner) {
                let key = it.key().expect("at an entry");
                let id = U256::from_be_slice(&key[at + 40..at + 72]);
                h.erc721.push((Address::from_slice(&key[at + 20..at + 40]), significant_bytes(id)));
                it.next();
            }
            let (it, at) = (&mut erc1155.0, erc1155.1);
            while owner_at(it, at) == Some(owner) {
                let key = it.key().expect("at an entry");
                let balance = codec::decode_balance(it.value().expect("at an entry"))?;
                if balance.is_positive() {
                    let id = U256::from_be_slice(&key[at + 40..at + 72]);
                    h.erc1155.push((
                        Address::from_slice(&key[at + 20..at + 40]),
                        significant_bytes(id),
                        significant_bytes(balance.unsigned_abs()),
                    ));
                }
                it.next();
            }
            if !h.is_empty() {
                f(h)?;
            }
        }
        for (it, _) in [&erc20, &erc721, &erc1155] {
            it.status()?;
        }
        Ok(())
    }

    /// The change log's bounds as the database has them.
    fn log_bounds(&self) -> Result<ChangeLog> {
        let start = keys::change_event(self.chain_id, 0);
        let end = keys::change_event(self.chain_id, u64::MAX);
        let mut opts = ReadOptions::default();
        opts.set_iterate_upper_bound(keys::prefix_upper_bound(&start[..9]).expect("a prefix with a non-0xff byte"));
        let Some(item) = self.db.iterator_opt(IteratorMode::From(&start, Direction::Forward), opts).next() else {
            return Ok(ChangeLog::default());
        };
        let first = seq_of(&item?.0)?;
        let mut opts = ReadOptions::default();
        opts.set_iterate_lower_bound(start[..9].to_vec());
        let last = match self.db.iterator_opt(IteratorMode::From(&end, Direction::Reverse), opts).next() {
            Some(item) => seq_of(&item?.0)?,
            None => first,
        };
        Ok(ChangeLog { first, next: last + 1 })
    }

    /// Commits `w` with `events` appended to the change log, in one synced batch.
    fn commit(&self, mut w: Writer<'_>, events: &[StoreEvent]) -> Result<()> {
        if events.is_empty() {
            return w.commit();
        }
        // held through the commit, so events land in sequence order
        let mut log = self.log.lock();
        let mut seq = log.next;
        for event in events {
            w.put(keys::change_event(self.chain_id, seq), codec::encode_event(event)?);
            seq += 1;
        }
        let first = seq.saturating_sub(self.log_capacity).max(log.first);
        if first > log.first {
            w.batch
                .delete_range(keys::change_event(self.chain_id, log.first), keys::change_event(self.chain_id, first));
        }
        w.commit()?;
        *log = ChangeLog { first, next: seq };
        Ok(())
    }

    /// Keeps only the newest `capacity` events from the next commit on (for tests).
    #[cfg(any(test, feature = "testing"))]
    pub fn set_log_capacity(&mut self, capacity: u64) {
        self.log_capacity = capacity;
    }

    /// The change log's id: a follower that recorded another id is following another store.
    pub fn change_log_id(&self) -> [u8; 16] {
        self.log_id
    }

    /// The sequence number the next event will have.
    pub fn change_seq(&self) -> u64 {
        self.log.lock().next
    }

    /// Up to `max` events from sequence number `seq` on, and the number after them; `None` if
    /// some have already been dropped, or `seq` hasn't been reached (the follower must read
    /// everything again). The log is kept across restarts.
    pub fn changes_since(&self, seq: u64, max: usize) -> Result<Option<(Vec<StoreEvent>, u64)>> {
        let log = self.log.lock();
        if seq < log.first || seq > log.next {
            return Ok(None);
        }
        let end = log.next.min(seq.saturating_add(max as u64));
        let mut events = Vec::with_capacity((end - seq) as usize);
        let mut opts = ReadOptions::default();
        opts.set_iterate_upper_bound(keys::change_event(self.chain_id, end));
        let start = keys::change_event(self.chain_id, seq);
        for (expected, item) in
            (seq..end).zip(self.db.iterator_opt(IteratorMode::From(&start, Direction::Forward), opts))
        {
            let (key, value) = item?;
            if seq_of(&key)? != expected {
                return Err(StoreError::Corrupt { what: "change log", detail: format!("event {expected} missing") });
            }
            events.push(codec::decode_event(&value)?);
        }
        if events.len() as u64 != end - seq {
            return Err(StoreError::Corrupt { what: "change log", detail: format!("events {seq}..{end} missing") });
        }
        Ok(Some((events, end)))
    }

    pub fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get(key)?)
    }

    fn get_balance(&self, key: &[u8]) -> Result<I256> {
        self.get(key)?.map_or(Ok(I256::ZERO), |v| codec::decode_balance(&v))
    }

    /// Native balance, for chains served from imported data.
    pub fn native_balance(&self, owner: Address) -> Result<U256> {
        self.get_balance(&keys::native_balance(self.chain_id, owner)).map(non_negative)
    }

    pub fn erc20_balance(&self, owner: Address, token: Address) -> Result<U256> {
        self.get_balance(&keys::erc20_balance(self.chain_id, owner, token)).map(non_negative)
    }

    pub fn erc721_owner(&self, token: Address, id: U256) -> Result<Option<Address>> {
        Ok(self.get(&keys::erc721_owner(self.chain_id, token, id))?.map(|v| Address::from_slice(&v)))
    }

    pub fn erc1155_balance(&self, owner: Address, token: Address, id: U256) -> Result<U256> {
        self.get_balance(&keys::erc1155_balance(self.chain_id, owner, token, id)).map(non_negative)
    }

    /// Iterates keys and values under a prefix.
    fn scan(&self, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let mut opts = ReadOptions::default();
        if let Some(upper) = keys::prefix_upper_bound(prefix) {
            opts.set_iterate_upper_bound(upper);
        }
        for item in self.db.iterator_opt(IteratorMode::From(prefix, Direction::Forward), opts) {
            let (key, value) = item?;
            f(&key, &value)?;
        }
        Ok(())
    }

    /// Every ERC-20 the owner holds a positive balance of.
    pub fn tokens_for_owner(&self, owner: Address) -> Result<Vec<TokenBalance>> {
        let mut out = Vec::new();
        self.scan(&keys::token_list_prefix(self.chain_id, owner), |key, _| {
            let token = Address::from_slice(&key[29..49]);
            let balance = self.erc20_balance(owner, token)?;
            if !balance.is_zero() {
                out.push(TokenBalance {
                    chain_id: self.chain_id,
                    owner,
                    token_address: token,
                    token_type: TokenType::Erc20,
                    balance,
                    token_id: None,
                });
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Every ERC-1155 position the owner holds, with its balance as the logs summed it. A token
    /// answered from state lists every position its logs leave nonzero, a negative one with a
    /// balance of zero: its balance is the state's `balanceOf(owner, id)`.
    pub fn erc1155_for_owner(&self, owner: Address) -> Result<Vec<Erc1155Balance>> {
        let mut out = Vec::new();
        let mut from_state: HashMap<Address, bool> = HashMap::new();
        self.scan(&keys::erc1155_list_prefix(self.chain_id, owner), |key, _| {
            let token = Address::from_slice(&key[29..49]);
            let id = keys::id_from_bytes(&key[49..81]);
            let balance = self.erc1155_balance(owner, token, id)?;
            let listed = !balance.is_zero() || {
                if let Some(&state) = from_state.get(&token) {
                    state
                } else {
                    let state = self.balance_source(token)? == BalanceSource::StateQuery;
                    from_state.insert(token, state);
                    state
                }
            };
            if listed {
                out.push(Erc1155Balance {
                    chain_id: self.chain_id,
                    owner,
                    token_address: token,
                    token_id: id,
                    balance,
                });
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Every ERC-721 the owner holds.
    pub fn nfts_for_owner(&self, owner: Address) -> Result<Vec<Erc721Ownership>> {
        let mut out = Vec::new();
        self.scan(&keys::erc721_token_prefix(self.chain_id, owner), |key, value| {
            out.push(Erc721Ownership {
                chain_id: self.chain_id,
                owner,
                token_address: Address::from_slice(&key[29..49]),
                token_id: keys::id_from_bytes(&key[49..81]),
                block_number: codec::decode_u64("erc721 info", value)?,
            });
            Ok(())
        })?;
        Ok(out)
    }

    /// Up to `limit` keys of one kind after `after` (from the first when `None`), with values.
    #[allow(clippy::type_complexity)]
    fn page(&self, prefix: u8, after: Option<Vec<u8>>, limit: usize) -> Result<Vec<(Box<[u8]>, Box<[u8]>)>> {
        let kind = keys::kind_prefix(prefix, self.chain_id);
        let start = match after {
            // The smallest key after it.
            Some(mut key) => {
                key.push(0);
                key
            }
            None => kind.clone(),
        };
        let mut opts = ReadOptions::default();
        if let Some(upper) = keys::prefix_upper_bound(&kind) {
            opts.set_iterate_upper_bound(upper);
        }
        let mut out = Vec::new();
        for item in self.db.iterator_opt(IteratorMode::From(&start, Direction::Forward), opts).take(limit) {
            out.push(item?);
        }
        Ok(out)
    }

    /// Up to `limit` owners after `after` that hold anything (an ERC-20, ERC-721 or ERC-1155
    /// entry), in address order, each once: for walking every holder without keeping them all.
    pub fn owners_after(&self, after: Option<Address>, limit: usize) -> Result<Vec<Address>> {
        let mut owners = BTreeSet::new();
        for prefix in [keys::PREFIX_ERC20_BALANCE, keys::PREFIX_ERC721_TOKEN, keys::PREFIX_ERC1155_BALANCE] {
            let kind = keys::kind_prefix(prefix, self.chain_id);
            // past every key of an owner: its key prefix, then more 0xff than any key has
            let past = |owner: &[u8]| {
                let mut k = kind.clone();
                k.extend_from_slice(owner);
                k.extend_from_slice(&[0xff; 64]);
                k
            };
            let mut opts = ReadOptions::default();
            if let Some(upper) = keys::prefix_upper_bound(&kind) {
                opts.set_iterate_upper_bound(upper);
            }
            let mut it = self.db.raw_iterator_opt(opts);
            match after {
                Some(a) => it.seek(past(a.as_slice())),
                None => it.seek(&kind),
            }
            let mut found = 0;
            while found < limit {
                let Some(key) = it.key() else { break };
                let owner = &key[kind.len()..kind.len() + 20];
                owners.insert(Address::from_slice(owner));
                found += 1;
                let next = past(owner);
                it.seek(next);
            }
            it.status()?;
        }
        Ok(owners.into_iter().take(limit).collect())
    }

    /// Up to `limit` ERC-20 positions after (`owner`, `token`), in key order: (owner, token,
    /// balance as the logs summed it, negative included).
    pub fn erc20_page(&self, after: Option<(Address, Address)>, limit: usize) -> Result<Vec<(Address, Address, I256)>> {
        let after = after.map(|(owner, token)| keys::erc20_balance(self.chain_id, owner, token));
        self.page(keys::PREFIX_ERC20_BALANCE, after, limit)?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    Address::from_slice(&key[9..29]),
                    Address::from_slice(&key[29..49]),
                    codec::decode_balance(&value)?,
                ))
            })
            .collect()
    }

    /// Up to `limit` ERC-721 tokens after (`token`, `id`) that have an owner: (token, id, owner).
    pub fn erc721_page(&self, after: Option<(Address, U256)>, limit: usize) -> Result<Vec<(Address, U256, Address)>> {
        let after = after.map(|(token, id)| keys::erc721_owner(self.chain_id, token, id));
        Ok(self
            .page(keys::PREFIX_ERC721_OWNER, after, limit)?
            .into_iter()
            .map(|(key, value)| {
                (Address::from_slice(&key[9..29]), keys::id_from_bytes(&key[29..61]), Address::from_slice(&value))
            })
            .collect())
    }

    /// Up to `limit` ERC-1155 positions after (`owner`, `token`, `id`): (owner, token, id,
    /// balance).
    #[allow(clippy::type_complexity)]
    pub fn erc1155_page(
        &self,
        after: Option<(Address, Address, U256)>,
        limit: usize,
    ) -> Result<Vec<(Address, Address, U256, I256)>> {
        let after = after.map(|(owner, token, id)| keys::erc1155_balance(self.chain_id, owner, token, id));
        self.page(keys::PREFIX_ERC1155_BALANCE, after, limit)?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    Address::from_slice(&key[9..29]),
                    Address::from_slice(&key[29..49]),
                    keys::id_from_bytes(&key[49..81]),
                    codec::decode_balance(&value)?,
                ))
            })
            .collect()
    }

    /// Sets an ERC-20 balance to what the chain's state says, outside any block: a history
    /// import's correction at its end, which no revert reaches.
    pub fn correct_erc20(&self, owner: Address, token: Address, balance: U256) -> Result<()> {
        let mut w = Writer::new(&self.db);
        let (key, list) =
            (keys::erc20_balance(self.chain_id, owner, token), keys::token_list(self.chain_id, owner, token));
        if balance.is_zero() {
            w.delete(key);
            w.delete(list);
        } else {
            w.put(key, codec::encode_balance(I256::try_from(balance).unwrap_or(I256::MAX)));
            w.put(list, vec![1]);
        }
        self.commit(w, &[StoreEvent::Corrected { owners: vec![owner] }])
    }

    /// Sets an ERC-721 token's owner (none: burned, or no such token) to the state's, as
    /// [`Self::correct_erc20`] does. A new owner's entry carries the block it was set at.
    pub fn correct_erc721(&self, token: Address, id: U256, owner: Option<Address>, block: u64) -> Result<()> {
        let mut w = Writer::new(&self.db);
        let owner_key = keys::erc721_owner(self.chain_id, token, id);
        let mut owners = Vec::new();
        if let Some(old) = w.get(&owner_key)? {
            let old = Address::from_slice(&old);
            w.delete(keys::erc721_token(self.chain_id, old, token, id));
            owners.push(old);
        }
        match owner {
            Some(owner) => {
                w.put(keys::erc721_token(self.chain_id, owner, token, id), codec::encode_u64(block));
                w.put(owner_key, owner.to_vec());
                owners.push(owner);
            }
            None => w.delete(owner_key),
        }
        self.commit(w, &[StoreEvent::Corrected { owners }])
    }

    /// Sets an ERC-1155 balance to the state's, as [`Self::correct_erc20`] does.
    pub fn correct_erc1155(&self, owner: Address, token: Address, id: U256, balance: U256) -> Result<()> {
        let mut w = Writer::new(&self.db);
        let key = keys::erc1155_balance(self.chain_id, owner, token, id);
        let list = keys::erc1155_list(self.chain_id, owner, token, id);
        if balance.is_zero() {
            w.delete(key);
            w.delete(list);
        } else {
            w.put(key, codec::encode_balance(I256::try_from(balance).unwrap_or(I256::MAX)));
            w.put(list, vec![1]);
        }
        self.commit(w, &[StoreEvent::Corrected { owners: vec![owner] }])
    }

    pub fn sync_state(&self) -> Result<Option<SyncState>> {
        self.get(&keys::sync_state(self.chain_id))?.map(|v| codec::decode_sync_state(&v, self.chain_id)).transpose()
    }

    /// Records progress that applied no blocks (e.g. the sync target moved).
    pub fn set_sync_state(&self, state: &SyncState) -> Result<()> {
        self.db.put_opt(keys::sync_state(self.chain_id), codec::encode_sync_state(state), &sync_write())?;
        Ok(())
    }

    /// The hash and parent hash of an applied block.
    pub fn block_hash(&self, number: u64) -> Result<Option<(B256, B256)>> {
        self.get(&keys::block_hash(self.chain_id, number))?.map(|v| codec::decode_block_hashes(&v)).transpose()
    }

    pub fn revert_data(&self, number: u64) -> Result<Option<IndexedBlock>> {
        self.get(&keys::revert_data(self.chain_id, number))?.map(|v| codec::decode_revert_data(&v)).transpose()
    }

    fn first_revert_block(&self) -> Result<Option<u64>> {
        let prefix = keys::revert_data(self.chain_id, 0);
        let prefix = &prefix[..9];
        let mut first = None;
        let mut opts = ReadOptions::default();
        if let Some(upper) = keys::prefix_upper_bound(prefix) {
            opts.set_iterate_upper_bound(upper);
        }
        if let Some(item) = self.db.iterator_opt(IteratorMode::From(prefix, Direction::Forward), opts).next() {
            let (key, _) = item?;
            first = Some(u64::from_be_bytes(key[9..17].try_into().expect("8 bytes")));
        }
        Ok(first)
    }

    /// How a contract's unindexed Transfer events are classified, if known.
    pub fn contract_kind(&self, contract: Address) -> Result<Option<TokenType>> {
        match self.get(&keys::contract_kind(self.chain_id, contract))? {
            None => Ok(None),
            Some(v) => match v.as_slice() {
                [b] => TokenType::from_u8(*b)
                    .map(Some)
                    .ok_or_else(|| StoreError::Corrupt { what: "contract kind", detail: format!("{b}") }),
                _ => Err(StoreError::Corrupt { what: "contract kind", detail: format!("{} bytes", v.len()) }),
            },
        }
    }

    pub fn set_contract_kind(&self, contract: Address, kind: TokenType) -> Result<()> {
        self.db.put_opt(keys::contract_kind(self.chain_id, contract), [kind as u8], &sync_write())?;
        Ok(())
    }

    pub fn balance_source(&self, token: Address) -> Result<BalanceSource> {
        Ok(match self.get(&keys::balance_source(self.chain_id, token))?.as_deref() {
            Some([1]) => BalanceSource::StateQuery,
            _ => BalanceSource::Logs,
        })
    }

    pub fn set_balance_source(&self, token: Address, source: BalanceSource) -> Result<()> {
        if self.balance_source(token)? == source {
            return Ok(());
        }
        let key = keys::balance_source(self.chain_id, token);
        let mut w = Writer::new(&self.db);
        match source {
            BalanceSource::Logs => w.delete(key),
            BalanceSource::StateQuery => w.put(key, vec![1]),
        }
        self.commit(w, &[StoreEvent::Switched { tokens: vec![token] }])
    }

    /// The owners listing any of `tokens` (an ERC-20 balance, or an ERC-1155 position): a scan of
    /// every listed holding, for when those tokens' holders must all be read again.
    pub fn holders_of(&self, tokens: &BTreeSet<Address>) -> Result<BTreeSet<Address>> {
        let mut holders = BTreeSet::new();
        if tokens.is_empty() {
            return Ok(holders);
        }
        for prefix in [keys::PREFIX_TOKEN_LIST, keys::PREFIX_ERC1155_LIST] {
            let kind = keys::kind_prefix(prefix, self.chain_id);
            let mut opts = ReadOptions::default();
            // a pass over every holding: keep it out of the block cache
            opts.fill_cache(false);
            if let Some(upper) = keys::prefix_upper_bound(&kind) {
                opts.set_iterate_upper_bound(upper);
            }
            let mut it = self.db.raw_iterator_opt(opts);
            it.seek(&kind);
            while let Some(key) = it.key() {
                // the owner, then the token
                if let Some(rest) = key.get(kind.len()..)
                    && let (Some(owner), Some(token)) = (rest.get(..20), rest.get(20..40))
                    && tokens.contains(&Address::from_slice(token))
                {
                    holders.insert(Address::from_slice(owner));
                }
                it.next();
            }
            it.status()?;
        }
        Ok(holders)
    }

    /// A chain family's own value under `key` (data its node records alongside the index).
    pub fn family_data(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get(&keys::family_data(self.chain_id, key))
    }

    /// Records a family's own value under `key`, durably.
    pub fn set_family_data(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.db.put_opt(keys::family_data(self.chain_id, key), value, &sync_write())?;
        Ok(())
    }

    /// Removes a family's value under `key`.
    pub fn delete_family_data(&self, key: &[u8]) -> Result<()> {
        self.db.delete_opt(keys::family_data(self.chain_id, key), &sync_write())?;
        Ok(())
    }

    /// The last block the internal-transfer trace worker finished.
    pub fn trace_cursor(&self) -> Result<Option<u64>> {
        self.get(&keys::trace_cursor(self.chain_id))?.map(|v| codec::decode_u64("trace cursor", &v)).transpose()
    }

    pub fn set_trace_cursor(&self, block: u64) -> Result<()> {
        self.db.put_opt(keys::trace_cursor(self.chain_id), codec::encode_u64(block), &sync_write())?;
        Ok(())
    }

    /// The last block a running seed has applied (see [`Self::seed`]).
    pub fn seed_cursor(&self) -> Result<Option<u64>> {
        self.get(&keys::seed_cursor(self.chain_id))?.map(|v| codec::decode_u64("seed cursor", &v)).transpose()
    }

    /// Applies balance changes computed from history the node can't replay (a snapshot's
    /// receipts) through block `through`, in one synced batch with the seed's progress: balances
    /// only, with no block hashes, revert data, history or sync state, since nothing before the
    /// seed's end is ever reverted. Refuses once the store is indexing.
    ///
    /// `deltas` are the blocks' changes in block order, a holding's once per block. They're summed
    /// per holding (so an NFT that changes hands twice among them lands with its last owner), and a
    /// token a holding of which goes negative after any of the blocks is answered from state, as
    /// applying them block by block does.
    pub fn seed(&self, deltas: &[BalanceDelta], through: u64) -> Result<ApplyReport> {
        if self.sync_state()?.is_some() {
            return Err(StoreError::Invalid("a seed applies to a store that isn't indexing yet".into()));
        }
        let mut w = Writer::new(&self.db);
        let mut report = ApplyReport::default();
        let summed = self.sum_seed(&mut w, deltas, through, &mut report)?;
        self.apply_deltas(&mut w, &summed, &mut report)?;
        w.put(keys::seed_cursor(self.chain_id), codec::encode_u64(through));
        self.commit(w, &[StoreEvent::Reset])?;
        Ok(report)
    }

    /// Ends a seed at its last block (`state`'s start and last block), which becomes the block
    /// indexing resumes after.
    pub fn finish_seed(&self, state: &SyncState, parent_hash: alloy_primitives::B256) -> Result<()> {
        let mut w = Writer::new(&self.db);
        w.put(
            keys::block_hash(self.chain_id, state.last_block),
            codec::encode_block_hashes(state.last_hash, parent_hash),
        );
        w.put(keys::sync_state(self.chain_id), codec::encode_sync_state(state));
        w.delete(keys::seed_cursor(self.chain_id));
        self.commit(w, &[StoreEvent::Reset])
    }

    /// Applies blocks in order in one synced batch, together with their
    /// hashes, their revert data and the new sync state. A stored block hash
    /// therefore means the block's deltas were applied. Revert data below
    /// `prune_revert_below` is dropped in the same batch.
    pub fn apply_blocks(
        &self,
        blocks: &[IndexedBlock],
        state: &SyncState,
        prune_revert_below: u64,
    ) -> Result<ApplyReport> {
        let mut w = Writer::new(&self.db);
        let mut report = ApplyReport::default();
        for block in blocks {
            self.check_chain(block.chain_id)?;
            self.apply_deltas(&mut w, &block.deltas, &mut report)?;
            w.put(
                keys::block_hash(self.chain_id, block.number),
                codec::encode_block_hashes(block.hash, block.parent_hash),
            );
            w.put(keys::revert_data(self.chain_id, block.number), codec::encode_revert_data(block)?);
        }
        let floor = self.revert_floor.load(Ordering::Relaxed);
        if prune_revert_below > floor {
            w.batch.delete_range(
                keys::revert_data(self.chain_id, floor),
                keys::revert_data(self.chain_id, prune_revert_below),
            );
        }
        w.put(keys::sync_state(self.chain_id), codec::encode_sync_state(state));
        let mut events: Vec<StoreEvent> = blocks
            .iter()
            .map(|block| StoreEvent::Applied {
                number: block.number,
                hash: block.hash,
                owners: owners_of(&block.deltas),
            })
            .collect();
        if !report.switched_to_state_query.is_empty() {
            // every holder of those tokens now answers from state
            events.push(StoreEvent::Switched { tokens: report.switched_to_state_query.iter().copied().collect() });
        }
        self.commit(w, &events)?;
        if prune_revert_below > floor {
            self.revert_floor.store(prune_revert_below, Ordering::Relaxed);
        }
        Ok(report)
    }

    /// Undoes blocks, newest first, in one synced batch: applies their deltas
    /// negated and removes their hashes and revert data. Returns the reverted
    /// blocks. Fails if any block's revert data has been pruned.
    pub fn revert_blocks(&self, numbers: &[u64], state: &SyncState) -> Result<Vec<IndexedBlock>> {
        let mut w = Writer::new(&self.db);
        let mut reverted = Vec::with_capacity(numbers.len());
        let mut report = ApplyReport::default();
        for &number in numbers {
            let block = self.revert_data(number)?.ok_or(StoreError::NoRevertData(number))?;
            let negated: Vec<BalanceDelta> =
                block.deltas.iter().map(|d| BalanceDelta { delta: d.delta.wrapping_neg(), ..d.clone() }).collect();
            self.apply_deltas(&mut w, &negated, &mut report)?;
            w.delete(keys::block_hash(self.chain_id, number));
            w.delete(keys::revert_data(self.chain_id, number));
            reverted.push(block);
        }
        // Internal transfers of reverted blocks are gone with their history;
        // the trace worker redoes whatever replaces them.
        if self.trace_cursor()?.is_some_and(|cursor| cursor > state.last_block) {
            w.put(keys::trace_cursor(self.chain_id), codec::encode_u64(state.last_block));
        }
        w.put(keys::sync_state(self.chain_id), codec::encode_sync_state(state));
        let events: Vec<StoreEvent> = reverted
            .iter()
            .map(|block| StoreEvent::Reverted {
                number: block.number,
                hash: block.hash,
                owners: owners_of(&block.deltas),
            })
            .collect();
        self.commit(w, &events)?;
        Ok(reverted)
    }

    fn check_chain(&self, chain_id: ChainId) -> Result<()> {
        if chain_id != self.chain_id {
            return Err(StoreError::Invalid(format!(
                "block for chain {chain_id} given to chain {}'s store",
                self.chain_id
            )));
        }
        Ok(())
    }

    /// A seed's changes summed per holding, through block `through` (see [`Self::seed`]).
    fn sum_seed(
        &self,
        w: &mut Writer<'_>,
        deltas: &[BalanceDelta],
        through: u64,
        report: &mut ApplyReport,
    ) -> Result<Vec<BalanceDelta>> {
        type Holding = (Address, Address, Option<U256>, TokenType);
        let mut steps: BTreeMap<Holding, Vec<I256>> = BTreeMap::new();
        for d in deltas {
            self.check_chain(d.chain_id)?;
            steps.entry((d.owner, d.token_address, d.token_id, d.token_type)).or_default().push(d.delta);
        }
        let mut summed = Vec::with_capacity(steps.len());
        for ((owner, token, id, token_type), steps) in steps {
            let key = match (token_type, id) {
                (TokenType::Erc20, _) => Some(keys::erc20_balance(self.chain_id, owner, token)),
                (TokenType::Erc1155, Some(id)) => Some(keys::erc1155_balance(self.chain_id, owner, token, id)),
                _ => None,
            };
            // the balance after each block, from the one before the seed's blocks
            if let Some(key) = key {
                let mut balance = w.balance(&key)?;
                for step in &steps {
                    balance = balance.wrapping_add(*step);
                    if balance.is_negative() {
                        self.answer_from_state(w, token, report)?;
                        break;
                    }
                }
            }
            let delta = steps.iter().fold(I256::ZERO, |sum, step| sum.wrapping_add(*step));
            if !delta.is_zero() {
                summed.push(BalanceDelta {
                    chain_id: self.chain_id,
                    owner,
                    token_address: token,
                    token_id: id,
                    token_type,
                    delta,
                    block_number: through,
                });
            }
        }
        Ok(summed)
    }

    /// Answers `token`'s balances from state from now on: some went negative, so it moves them
    /// without events. Reported only when it switches: a token answered from state already keeps
    /// negative running totals as it goes on moving.
    fn answer_from_state(&self, w: &mut Writer<'_>, token: Address, report: &mut ApplyReport) -> Result<()> {
        let key = keys::balance_source(self.chain_id, token);
        if w.get(&key)?.as_deref() != Some(&[1]) {
            w.put(key, vec![1]);
            report.switched_to_state_query.insert(token);
        }
        Ok(())
    }

    fn apply_deltas(&self, w: &mut Writer<'_>, deltas: &[BalanceDelta], report: &mut ApplyReport) -> Result<()> {
        // Debits first, so when an NFT changes hands within a block the old
        // owner's removal of the owner lookup lands before the new owner's.
        let mut ordered: Vec<&BalanceDelta> = deltas.iter().collect();
        ordered.sort_by_key(|d| !d.delta.is_negative());
        for d in ordered {
            self.check_chain(d.chain_id)?;
            match d.token_type {
                TokenType::Native => {
                    let key = keys::native_balance(self.chain_id, d.owner);
                    let current = w.balance(&key)?;
                    w.put(key, codec::encode_balance(current.wrapping_add(d.delta)));
                }
                TokenType::Erc20 => {
                    let key = keys::erc20_balance(self.chain_id, d.owner, d.token_address);
                    let list = keys::token_list(self.chain_id, d.owner, d.token_address);
                    let balance = w.balance(&key)?.wrapping_add(d.delta);
                    if balance.is_zero() {
                        w.delete(key);
                        w.delete(list);
                    } else if balance.is_negative() {
                        // More left than arrived: the token moves balances
                        // without events. Keep the running total so a revert
                        // restores it, and answer from state from now on.
                        w.put(key, codec::encode_balance(balance));
                        w.delete(list);
                        self.answer_from_state(w, d.token_address, report)?;
                    } else {
                        w.put(key, codec::encode_balance(balance));
                        w.put(list, vec![1]);
                    }
                }
                TokenType::Erc721 => {
                    let Some(id) = d.token_id else { continue };
                    if d.delta.is_zero() {
                        // Passed through this owner within the block.
                        continue;
                    }
                    let token_key = keys::erc721_token(self.chain_id, d.owner, d.token_address, id);
                    let owner_key = keys::erc721_owner(self.chain_id, d.token_address, id);
                    if d.delta.is_positive() {
                        w.put(token_key, codec::encode_u64(d.block_number));
                        w.put(owner_key, d.owner.to_vec());
                    } else {
                        w.delete(token_key);
                        // Only clear the lookup if it still names this owner.
                        if w.get(&owner_key)?.is_none_or(|o| o == d.owner.as_slice()) {
                            w.delete(owner_key);
                        }
                    }
                }
                TokenType::Erc1155 => {
                    let Some(id) = d.token_id else { continue };
                    let key = keys::erc1155_balance(self.chain_id, d.owner, d.token_address, id);
                    let list = keys::erc1155_list(self.chain_id, d.owner, d.token_address, id);
                    let balance = w.balance(&key)?.wrapping_add(d.delta);
                    if balance.is_zero() {
                        w.delete(key);
                        w.delete(list);
                    } else {
                        // a negative total stays listed: its token moves balances without events,
                        // so it's answered from state, which says what the position holds
                        w.put(key, codec::encode_balance(balance));
                        w.put(list, vec![1]);
                        if balance.is_negative() {
                            self.answer_from_state(w, d.token_address, report)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn non_negative(v: I256) -> U256 {
    if v.is_negative() { U256::ZERO } else { v.into_raw() }
}

fn sync_write() -> WriteOptions {
    let mut opts = WriteOptions::default();
    opts.set_sync(true);
    opts
}

/// A write batch that also answers reads of keys it has written, so blocks
/// later in a batch see earlier blocks' changes.
struct Writer<'a> {
    db: &'a DB,
    batch: WriteBatch,
    overlay: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a> Writer<'a> {
    fn new(db: &'a DB) -> Self {
        Self { db, batch: WriteBatch::default(), overlay: HashMap::new() }
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.overlay.get(key) {
            Some(v) => Ok(v.clone()),
            None => Ok(self.db.get(key)?),
        }
    }

    fn balance(&self, key: &[u8]) -> Result<I256> {
        self.get(key)?.map_or(Ok(I256::ZERO), |v| codec::decode_balance(&v))
    }

    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.batch.put(&key, &value);
        self.overlay.insert(key, Some(value));
    }

    fn delete(&mut self, key: Vec<u8>) {
        self.batch.delete(&key);
        self.overlay.insert(key, None);
    }

    fn commit(self) -> Result<()> {
        self.db.write_opt(self.batch, &sync_write())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
