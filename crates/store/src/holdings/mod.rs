//! The holdings store: a non-EVM chain's current holdings, unspent outputs and a window of recent
//! activity, on RocksDB. These chains keep no history: each block's changes are applied to current
//! state in one synced batch with what undoes them, which is kept only until the block is final;
//! activity older than the window is dropped.

mod keys;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use alloy_primitives::{B256, I256, U256};
use megarpc_types::{
    AccountId, Activity, AssetId, AssetInfo, ChainId, Holding, HoldingChange, HoldingsBlock, Namespace, OutPoint,
    SyncState, Utxo,
};
use rocksdb::{BlockBasedOptions, Cache, DB, Direction, IteratorMode, Options, ReadOptions, WriteBatch, WriteOptions};
use serde::{Deserialize, Serialize};

use self::keys::AccountKey;
use crate::hot::codec;
use crate::{Result, StoreError};

/// One activity entry, with the block it is in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    pub block: u64,
    /// Unix seconds.
    pub timestamp: u64,
    pub activity: Activity,
}

/// How to put a block's outputs back as they were, replayed in reverse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum UtxoUndo {
    /// The block created it: delete it.
    Created(AccountKey, OutPoint),
    /// The block spent it, or replaced it (a duplicate coinbase): put it back.
    Restore(Utxo),
}

/// What a block replaced, kept until it is final.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Undo {
    /// Each balance the block changed, as it was before (zero: none).
    balances: Vec<(AccountKey, Vec<u8>, U256)>,
    /// Each unique item whose owner the block changed, and its owner before.
    owners: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    utxos: Vec<UtxoUndo>,
    /// Each asset whose info the block set, and its info before.
    assets: Vec<(Vec<u8>, Option<AssetInfo>)>,
    /// Each chain state row the block wrote, and its value before.
    state: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

/// Holdings kept in a chain's own state rows rather than as balances (KRC-20's, in its balance
/// records), which the store's queries include.
pub trait StateHoldings: Send + Sync {
    /// What an account holds in the chain's state.
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> Result<Vec<Holding>>;
    /// An account's balance of an asset the chain's state holds; `None` for any other asset.
    fn balance(&self, store: &HoldingsStore, account: &AccountId, asset: &AssetId) -> Result<Option<U256>>;
    /// An asset's info as the chain's state has it (a Bittensor subnet's name and symbol), for
    /// an asset without stored info.
    fn asset_info(&self, _store: &HoldingsStore, _asset: &AssetId) -> Result<Option<AssetInfo>> {
        Ok(None)
    }
}

#[derive(Serialize, Deserialize)]
struct ActivityValue {
    txid: B256,
    timestamp: u64,
    received: U256,
    sent: U256,
}

const UNDO_VERSION: u8 = 2;

pub struct HoldingsStore {
    db: DB,
    chain_id: ChainId,
    namespace: Namespace,
    /// Activity is kept for this many seconds; zero keeps none.
    window: u64,
    /// Undo data below this block has been pruned.
    undo_floor: AtomicU64,
    /// Block records below this block have been pruned.
    block_floor: AtomicU64,
    state_holdings: OnceLock<Arc<dyn StateHoldings>>,
}

impl std::fmt::Debug for HoldingsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoldingsStore").field("chain_id", &self.chain_id).finish_non_exhaustive()
    }
}

impl HoldingsStore {
    /// Opens a non-EVM chain's store. `activity_window` is how long activity is kept (zero: none).
    pub fn open(
        path: impl AsRef<Path>,
        chain_id: ChainId,
        cache_size_mb: u64,
        activity_window: Duration,
    ) -> Result<Self> {
        if chain_id.is_evm() {
            return Err(StoreError::Invalid(format!("chain {chain_id} is an EVM chain: it keeps the EVM stores")));
        }
        let mut table = BlockBasedOptions::default();
        table.set_block_cache(&Cache::new_lru_cache(cache_size_mb as usize * 1024 * 1024));
        // Most point reads miss (a new output's key, a new account's balance): a bloom filter
        // answers those without reading the table.
        table.set_bloom_filter(10.0, false);
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.set_block_based_table_factory(&table);
        opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        // A chain's first sync writes every output it ever had: bigger memtables and more
        // background work keep compaction from holding writes up.
        opts.set_write_buffer_size(128 << 20);
        opts.set_max_write_buffer_number(4);
        opts.set_max_background_jobs(4);
        opts.set_level_compaction_dynamic_level_bytes(true);
        let db = DB::open(&opts, path)?;
        let store = Self {
            db,
            chain_id,
            namespace: chain_id.namespace(),
            window: activity_window.as_secs(),
            undo_floor: AtomicU64::new(0),
            block_floor: AtomicU64::new(0),
            state_holdings: OnceLock::new(),
        };
        store.undo_floor.store(store.first_number(keys::UNDO)?.unwrap_or(0), Ordering::Relaxed);
        store.block_floor.store(store.first_number(keys::BLOCK)?.unwrap_or(0), Ordering::Relaxed);
        Ok(store)
    }

    pub fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    pub fn activity_window(&self) -> Duration {
        Duration::from_secs(self.window)
    }

    fn account_key(&self, account: &AccountId) -> Result<AccountKey> {
        keys::account_key(self.namespace, account)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get(key)?)
    }

    /// The smallest block number under a prefix of `<prefix> ‖ number`.
    fn first_number(&self, prefix: u8) -> Result<Option<u64>> {
        let mut first = None;
        self.scan(&[prefix], |key, _| {
            first = Some(u64::from_be_bytes(key[1..9].try_into().expect("8 bytes")));
            Ok(false)
        })?;
        Ok(first)
    }

    /// Iterates keys and values under a prefix, from `start` (or the prefix), while `f` returns
    /// true.
    fn scan_from(&self, prefix: &[u8], start: &[u8], mut f: impl FnMut(&[u8], &[u8]) -> Result<bool>) -> Result<()> {
        let mut opts = ReadOptions::default();
        if let Some(upper) = crate::hot::prefix_upper_bound(prefix) {
            opts.set_iterate_upper_bound(upper);
        }
        for item in self.db.iterator_opt(IteratorMode::From(start, Direction::Forward), opts) {
            let (key, value) = item?;
            if !f(&key, &value)? {
                break;
            }
        }
        Ok(())
    }

    fn scan(&self, prefix: &[u8], f: impl FnMut(&[u8], &[u8]) -> Result<bool>) -> Result<()> {
        self.scan_from(prefix, prefix, f)
    }

    pub fn sync_state(&self) -> Result<Option<SyncState>> {
        self.get(&keys::sync_state())?.map(|v| codec::decode_sync_state(&v, self.chain_id)).transpose()
    }

    /// Records progress that applied no blocks.
    pub fn set_sync_state(&self, state: &SyncState) -> Result<()> {
        self.db.put_opt(keys::sync_state(), codec::encode_sync_state(state), &sync_write())?;
        Ok(())
    }

    /// The hash, parent hash and timestamp of an applied block, while it is kept (until it is
    /// final and out of the activity window).
    pub fn block(&self, number: u64) -> Result<Option<(B256, B256, u64)>> {
        self.get(&keys::block(number))?.map(|v| decode_block(&v)).transpose()
    }

    /// Blocks below this one are final, and their records gone.
    pub fn kept_from(&self) -> u64 {
        self.block_floor.load(Ordering::Relaxed)
    }

    /// The applied blocks above `number`, newest first.
    pub fn blocks_above(&self, number: u64) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        let Some(start) = number.checked_add(1) else { return Ok(out) };
        self.scan_from(&[keys::BLOCK], &keys::block(start), |key, _| {
            out.push(u64::from_be_bytes(key[1..9].try_into().expect("8 bytes")));
            Ok(true)
        })?;
        out.reverse();
        Ok(out)
    }

    /// The last applied block at or below `number` whose record is kept, and its hash.
    pub fn last_block_at_or_below(&self, number: u64) -> Result<Option<(u64, B256)>> {
        let mut opts = ReadOptions::default();
        opts.set_iterate_lower_bound(vec![keys::BLOCK]);
        let start = keys::block(number);
        match self.db.iterator_opt(IteratorMode::From(&start, Direction::Reverse), opts).next() {
            Some(item) => {
                let (key, value) = item?;
                if key.first() != Some(&keys::BLOCK) {
                    return Ok(None);
                }
                let number = u64::from_be_bytes(key[1..9].try_into().expect("8 bytes"));
                Ok(Some((number, decode_block(&value)?.0)))
            }
            None => Ok(None),
        }
    }

    /// Has the store's queries include holdings kept in the chain's state rows. Set once.
    pub fn set_state_holdings(&self, holdings: Arc<dyn StateHoldings>) {
        let _ = self.state_holdings.set(holdings);
    }

    pub fn balance(&self, account: &AccountId, asset: &AssetId) -> Result<U256> {
        if let Some(state) = self.state_holdings.get()
            && let Some(amount) = state.balance(self, account, asset)?
        {
            return Ok(amount);
        }
        let key = keys::balance(&self.account_key(account)?, &keys::asset_key(asset));
        Ok(self.get(&key)?.map_or(U256::ZERO, |v| U256::from_be_slice(&v)))
    }

    /// Everything an account holds, native currency first.
    pub fn holdings(&self, account: &AccountId) -> Result<Vec<Holding>> {
        let prefix = keys::balances_of(&self.account_key(account)?);
        let mut out = Vec::new();
        self.scan(&prefix, |key, value| {
            let (asset, _) = keys::decode_asset(&key[prefix.len()..])?;
            out.push(Holding { asset, amount: U256::from_be_slice(value) });
            Ok(true)
        })?;
        if let Some(state) = self.state_holdings.get() {
            out.extend(state.holdings(self, account)?);
        }
        Ok(out)
    }

    /// A row of the chain's own state.
    pub fn state(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get(&keys::state(key))
    }

    /// The chain state rows under `prefix`, in key order, while `f` returns true (keys as the
    /// protocol gave them).
    pub fn scan_state(&self, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8]) -> Result<bool>) -> Result<()> {
        let full = keys::state(prefix);
        self.scan(&full, |key, value| f(&key[1..], value))
    }

    /// Writes chain state rows outside any block, as part of a chain's starting state (a KRC-20
    /// snapshot). [`set_start`] makes them durable with the rest.
    ///
    /// [`set_start`]: Self::set_start
    pub fn import_state(&self, rows: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        let mut batch = WriteBatch::default();
        for (key, value) in rows {
            batch.put(keys::state(key), value);
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// Deletes the chain state rows under `prefix` (a non-empty prefix not ending in `0xff`),
    /// outside any block: a token protocol's rows, before its starting state is imported again.
    pub fn delete_state_prefix(&self, prefix: &[u8]) -> Result<()> {
        let Some((&last, head)) = prefix.split_last().filter(|(l, _)| **l != 0xff) else {
            return Err(StoreError::Invalid(format!("a state prefix to delete: {prefix:02x?}")));
        };
        let end = [head, &[last + 1]].concat();
        let mut batch = WriteBatch::default();
        batch.delete_range(keys::state(prefix), keys::state(&end));
        self.db.write_opt(batch, &sync_write())?;
        Ok(())
    }

    /// Who holds a unique item.
    pub fn owner(&self, asset: &AssetId) -> Result<Option<AccountId>> {
        Ok(self.get(&keys::owner(&keys::asset_key(asset)))?.map(AccountId::new))
    }

    /// An account's unspent outputs in outpoint order, after `after`, at most `limit`.
    pub fn utxos(&self, account: &AccountId, after: Option<OutPoint>, limit: usize) -> Result<Vec<Utxo>> {
        let ak = self.account_key(account)?;
        let prefix = keys::utxos_of(&ak);
        let start = after.map_or_else(|| prefix.clone(), |o| keys::utxo(&ak, &o.txid.0, o.index));
        let mut out = Vec::new();
        self.scan_from(&prefix, &start, |key, value| {
            let outpoint = OutPoint {
                txid: B256::from_slice(&key[33..65]),
                index: u32::from_be_bytes(key[65..69].try_into().expect("4 bytes")),
            };
            if Some(outpoint) == after {
                return Ok(true);
            }
            if out.len() >= limit {
                return Ok(false);
            }
            out.push(decode_utxo(outpoint, value)?);
            Ok(true)
        })?;
        Ok(out)
    }

    /// An account's activity, newest first: before `before` (a block and transaction index), at
    /// most `limit`.
    pub fn activity(
        &self,
        account: &AccountId,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> Result<Vec<ActivityEntry>> {
        let ak = self.account_key(account)?;
        let prefix = keys::activity_of(&ak);
        // Keys order by inverted block and transaction index, so the first entry older than
        // `before` is the first key of the transaction just before it.
        let start = match before {
            None => prefix.clone(),
            Some((block, tx)) => match (tx.checked_sub(1), block.checked_sub(1)) {
                (Some(tx), _) => keys::activity(&ak, block, tx, &[]),
                (None, Some(block)) => keys::activity(&ak, block, u32::MAX, &[]),
                (None, None) => return Ok(Vec::new()),
            },
        };
        let mut out: Vec<ActivityEntry> = Vec::new();
        self.scan_from(&prefix, &start, |key, value| {
            let block = !u64::from_be_bytes(key[33..41].try_into().expect("8 bytes"));
            let tx_index = !u32::from_be_bytes(key[41..45].try_into().expect("4 bytes"));
            // A page ends between transactions, so a cursor never splits one.
            if out.len() >= limit && out.last().is_none_or(|l| (l.block, l.activity.tx_index) != (block, tx_index)) {
                return Ok(false);
            }
            let (asset, _) = keys::decode_asset(&key[45..])?;
            let v: ActivityValue = postcard::from_bytes(value)
                .map_err(|e| StoreError::Corrupt { what: "activity", detail: e.to_string() })?;
            out.push(ActivityEntry {
                block,
                timestamp: v.timestamp,
                activity: Activity {
                    txid: v.txid,
                    tx_index,
                    account: account.clone(),
                    asset,
                    received: v.received,
                    sent: v.sent,
                },
            });
            Ok(true)
        })?;
        Ok(out)
    }

    /// Every unspent output, in key order (by account key, then outpoint).
    pub fn for_each_utxo(&self, mut f: impl FnMut(Utxo) -> Result<()>) -> Result<()> {
        self.scan(&[keys::UTXO], |key, value| {
            let outpoint = OutPoint {
                txid: B256::from_slice(&key[33..65]),
                index: u32::from_be_bytes(key[65..69].try_into().expect("4 bytes")),
            };
            f(decode_utxo(outpoint, value)?)?;
            Ok(true)
        })
    }

    /// Deletes everything, as for a chain whose node starts over from a new state.
    pub fn clear(&self) -> Result<()> {
        let mut batch = WriteBatch::default();
        batch.delete_range(vec![0u8], vec![0xffu8; 2]);
        self.db.write_opt(batch, &sync_write())?;
        self.undo_floor.store(0, Ordering::Relaxed);
        self.block_floor.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Deletes everything but the chain's own state rows and asset info: a token protocol's
    /// starting state, imported apart from the chain's (Kasplex's KRC-20 snapshot), which a
    /// fresh start of the rest keeps.
    pub fn clear_keeping_state(&self) -> Result<()> {
        let mut batch = WriteBatch::default();
        batch.delete_range(vec![0u8], vec![keys::ASSET_INFO]);
        batch.delete_range(vec![keys::ASSET_INFO + 1], vec![keys::STATE]);
        batch.delete_range(vec![keys::STATE + 1], vec![0xffu8; 2]);
        self.db.write_opt(batch, &sync_write())?;
        self.undo_floor.store(0, Ordering::Relaxed);
        self.block_floor.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Writes unspent outputs as a chain's starting state (Kaspa's pruning point UTXO set), with
    /// the native balances they make, outside any block. Imported in chunks; [`set_start`]
    /// records the block they are the state of once the whole set is in.
    ///
    /// [`set_start`]: Self::set_start
    pub fn import_utxos(&self, utxos: &[Utxo]) -> Result<()> {
        let mut w = Writer::new(&self.db);
        let mut balances: HashMap<AccountKey, U256> = HashMap::new();
        for utxo in utxos {
            let ak = self.account_key(&utxo.account)?;
            w.put(keys::utxo(&ak, &utxo.outpoint.txid.0, utxo.outpoint.index), encode_utxo(utxo));
            *balances.entry(ak).or_default() += U256::from(utxo.value);
        }
        let native = keys::asset_key(&AssetId::Native);
        for (ak, added) in balances {
            let key = keys::balance(&ak, &native);
            let before = w.get(&key)?.map_or(U256::ZERO, |v| U256::from_be_slice(&v));
            w.put(key, (before + added).to_be_bytes_trimmed_vec());
        }
        w.commit()
    }

    /// Records the block an imported state is of, as the chain's start (it has no undo data).
    pub fn set_start(&self, number: u64, hash: B256, timestamp: u64, state: &SyncState) -> Result<()> {
        let mut w = Writer::new(&self.db);
        w.put(keys::block(number), encode_block(hash, B256::ZERO, timestamp));
        w.put(keys::sync_state(), codec::encode_sync_state(state));
        w.commit()?;
        self.block_floor.store(number, Ordering::Relaxed);
        self.undo_floor.store(number, Ordering::Relaxed);
        Ok(())
    }

    /// Writes assets' info outside any block, as part of a chain's starting state.
    pub fn import_assets(&self, assets: &[(AssetId, AssetInfo)]) -> Result<()> {
        let mut batch = WriteBatch::default();
        for (asset, info) in assets {
            batch.put(
                keys::asset_info(&keys::asset_key(asset)),
                postcard::to_stdvec(info).map_err(|e| StoreError::Invalid(e.to_string()))?,
            );
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// An asset's info: as stored, else as the chain's state has it.
    pub fn asset_info(&self, asset: &AssetId) -> Result<Option<AssetInfo>> {
        let stored = self
            .get(&keys::asset_info(&keys::asset_key(asset)))?
            .map(|v| {
                postcard::from_bytes(&v).map_err(|e| StoreError::Corrupt { what: "asset info", detail: e.to_string() })
            })
            .transpose()?;
        match (stored, self.state_holdings.get()) {
            (Some(info), _) => Ok(Some(info)),
            (None, Some(state)) => state.asset_info(self, asset),
            (None, None) => Ok(None),
        }
    }

    /// The first block whose activity is kept.
    pub fn activity_floor(&self) -> Result<u64> {
        self.get(&keys::activity_floor())?.map_or(Ok(0), |v| codec::decode_u64("activity floor", &v))
    }

    /// Applies blocks in order in one synced batch, with what undoes each and the new sync
    /// state. Undo data below `prune_undo_below` is dropped, and activity older than the window
    /// before `now` (unix seconds).
    pub fn apply_blocks(
        &self,
        blocks: &[HoldingsBlock],
        state: &SyncState,
        prune_undo_below: u64,
        now: u64,
    ) -> Result<()> {
        let mut w = Writer::new(&self.db);
        let cutoff = now.saturating_sub(self.window);
        for block in blocks {
            let undo = self.apply_block(&mut w, block, cutoff)?;
            w.put(keys::block(block.number), encode_block(block.hash, block.parent_hash, block.timestamp));
            let mut encoded = vec![UNDO_VERSION];
            encoded.extend(
                postcard::to_stdvec(&undo).map_err(|e| StoreError::Invalid(format!("encoding undo data: {e}")))?,
            );
            w.put(keys::undo(block.number), encoded);
        }
        let activity_floor = self.prune_activity(&mut w, cutoff)?;
        let undo_floor = self.undo_floor.load(Ordering::Relaxed);
        if prune_undo_below > undo_floor {
            w.batch.delete_range(keys::undo(undo_floor), keys::undo(prune_undo_below));
        }
        // A block's record goes once it is final and its activity is gone.
        let block_floor = self.block_floor.load(Ordering::Relaxed);
        let keep_blocks_from = prune_undo_below.min(activity_floor);
        if keep_blocks_from > block_floor {
            w.batch.delete_range(keys::block(block_floor), keys::block(keep_blocks_from));
        }
        w.put(keys::sync_state(), codec::encode_sync_state(state));
        w.commit()?;
        self.undo_floor.fetch_max(prune_undo_below, Ordering::Relaxed);
        self.block_floor.fetch_max(keep_blocks_from, Ordering::Relaxed);
        Ok(())
    }

    fn apply_block(&self, w: &mut Writer<'_>, block: &HoldingsBlock, cutoff: u64) -> Result<Undo> {
        let mut undo = Undo::default();
        let mut touched = Touched::default();
        let number = block.number;

        for utxo in &block.created {
            let ak = self.account_key(&utxo.account)?;
            let key = keys::utxo(&ak, &utxo.outpoint.txid.0, utxo.outpoint.index);
            if let Some(existing) = w.get(&key)? {
                // A duplicate transaction id (Bitcoin's pre-BIP-30 coinbases) replaces the output.
                let replaced = decode_utxo(utxo.outpoint, &existing)?;
                self.adjust(
                    w,
                    &mut undo,
                    &mut touched,
                    number,
                    &utxo.account,
                    &AssetId::Native,
                    Change::Delta(-signed(replaced.value)),
                )?;
                undo.utxos.push(UtxoUndo::Restore(replaced));
            } else {
                undo.utxos.push(UtxoUndo::Created(ak, utxo.outpoint));
            }
            w.put(key, encode_utxo(utxo));
            self.adjust(
                w,
                &mut undo,
                &mut touched,
                number,
                &utxo.account,
                &AssetId::Native,
                Change::Delta(signed(utxo.value)),
            )?;
        }
        for utxo in &block.spent {
            let ak = self.account_key(&utxo.account)?;
            let key = keys::utxo(&ak, &utxo.outpoint.txid.0, utxo.outpoint.index);
            match w.get(&key)?.map(|v| decode_utxo(utxo.outpoint, &v)).transpose()?.map(|u| u.value) {
                Some(value) if value == utxo.value => {}
                Some(value) => {
                    return Err(StoreError::Invalid(format!(
                        "block {number} spends {}:{} as {} but it holds {value}",
                        utxo.outpoint.txid, utxo.outpoint.index, utxo.value
                    )));
                }
                None => {
                    return Err(StoreError::Invalid(format!(
                        "block {number} spends {}:{}, which isn't an unspent output here",
                        utxo.outpoint.txid, utxo.outpoint.index
                    )));
                }
            }
            w.delete(key);
            undo.utxos.push(UtxoUndo::Restore(utxo.clone()));
            self.adjust(
                w,
                &mut undo,
                &mut touched,
                number,
                &utxo.account,
                &AssetId::Native,
                Change::Delta(-signed(utxo.value)),
            )?;
        }
        for change in &block.changes {
            match change {
                HoldingChange::Delta { account, asset, delta } => {
                    self.adjust(w, &mut undo, &mut touched, number, account, asset, Change::Delta(*delta))?
                }
                HoldingChange::Set { account, asset, amount } => {
                    self.adjust(w, &mut undo, &mut touched, number, account, asset, Change::Set(*amount))?
                }
            }
        }
        for (asset, info) in &block.assets {
            let asset = keys::asset_key(asset);
            let key = keys::asset_info(&asset);
            if touched.assets.insert(asset.clone()) {
                let before = w
                    .get(&key)?
                    .map(|v| postcard::from_bytes(&v))
                    .transpose()
                    .map_err(|e| StoreError::Corrupt { what: "asset info", detail: e.to_string() })?;
                undo.assets.push((asset, before));
            }
            w.put(key, postcard::to_stdvec(info).map_err(|e| StoreError::Invalid(e.to_string()))?);
        }
        for write in &block.state {
            let key = keys::state(&write.key);
            if touched.state.insert(key.clone()) {
                undo.state.push((write.key.to_vec(), w.get(&key)?));
            }
            match &write.value {
                Some(value) => w.put(key, value.to_vec()),
                None => w.delete(key),
            }
        }
        if self.window > 0 && block.timestamp >= cutoff {
            for a in &block.activity {
                let ak = self.account_key(&a.account)?;
                let asset = keys::asset_key(&a.asset);
                let value =
                    ActivityValue { txid: a.txid, timestamp: block.timestamp, received: a.received, sent: a.sent };
                w.put(
                    keys::activity(&ak, number, a.tx_index, &asset),
                    postcard::to_stdvec(&value).map_err(|e| StoreError::Invalid(e.to_string()))?,
                );
                w.put(keys::activity_by_block(number, &ak, a.tx_index, &asset), Vec::new());
            }
        }
        Ok(undo)
    }

    /// Changes one balance, recording what it was the first time the block touches it, and
    /// keeps a unique item's owner in step.
    #[allow(clippy::too_many_arguments)]
    fn adjust(
        &self,
        w: &mut Writer<'_>,
        undo: &mut Undo,
        touched: &mut Touched,
        number: u64,
        account: &AccountId,
        asset: &AssetId,
        change: Change,
    ) -> Result<()> {
        let ak = self.account_key(account)?;
        let asset_key = keys::asset_key(asset);
        let key = keys::balance(&ak, &asset_key);
        let before = w.get(&key)?.map_or(U256::ZERO, |v| U256::from_be_slice(&v));
        if touched.balances.insert((ak, asset_key.clone())) {
            undo.balances.push((ak, asset_key.clone(), before));
        }
        let after = match change {
            Change::Set(amount) => Some(amount),
            Change::Delta(delta) if delta.is_negative() => before.checked_sub(delta.unsigned_abs()),
            Change::Delta(delta) => before.checked_add(delta.into_raw()),
        };
        let Some(after) = after else {
            let Change::Delta(delta) = change else { unreachable!("a set amount is in range") };
            return Err(StoreError::Invalid(format!(
                "block {number}: changing {account:?}'s {before} of {asset:?} by {delta} leaves 0..2^256"
            )));
        };
        if after.is_zero() {
            w.delete(key);
        } else {
            w.put(key, after.to_be_bytes_trimmed_vec());
        }
        if asset.is_unique() {
            let owner_key = keys::owner(&asset_key);
            let owner = w.get(&owner_key)?;
            if touched.owners.insert(asset_key.clone()) {
                undo.owners.push((asset_key, owner.clone()));
            }
            if !after.is_zero() {
                w.put(owner_key, account.as_bytes().to_vec());
            } else if owner.as_deref() == Some(account.as_bytes()) {
                w.delete(owner_key);
            }
        }
        Ok(())
    }

    /// Drops the activity of blocks older than `cutoff`, returning the first block whose
    /// activity is kept.
    fn prune_activity(&self, w: &mut Writer<'_>, cutoff: u64) -> Result<u64> {
        let mut floor = self.activity_floor()?;
        if self.window == 0 {
            return Ok(u64::MAX);
        }
        let start = floor;
        let mut expired = Vec::new();
        self.scan_from(&[keys::BLOCK], &keys::block(floor), |key, value| {
            let number = u64::from_be_bytes(key[1..9].try_into().expect("8 bytes"));
            let (_, _, timestamp) = decode_block(value)?;
            if timestamp >= cutoff {
                return Ok(false);
            }
            expired.push(number);
            floor = number + 1;
            Ok(true)
        })?;
        for number in expired {
            self.delete_activity(w, number)?;
        }
        if floor != start {
            w.put(keys::activity_floor(), codec::encode_u64(floor));
        }
        Ok(floor)
    }

    /// Deletes a block's activity entries.
    fn delete_activity(&self, w: &mut Writer<'_>, number: u64) -> Result<()> {
        let prefix = keys::activity_in_block(number);
        let mut entries = Vec::new();
        self.scan(&prefix, |key, _| {
            entries.push(key.to_vec());
            Ok(true)
        })?;
        for key in entries {
            // block ‖ account ‖ !tx index ‖ asset
            let ak: AccountKey = key[9..41].try_into().expect("32 bytes");
            let tx_index = !u32::from_be_bytes(key[41..45].try_into().expect("4 bytes"));
            w.delete(keys::activity(&ak, number, tx_index, &key[45..]));
            w.delete(key);
        }
        Ok(())
    }

    fn undo(&self, number: u64) -> Result<Undo> {
        let data = self.get(&keys::undo(number))?.ok_or(StoreError::NoRevertData(number))?;
        match data.split_first() {
            Some((&UNDO_VERSION, body)) => {
                postcard::from_bytes(body).map_err(|e| StoreError::Corrupt { what: "undo data", detail: e.to_string() })
            }
            _ => Err(StoreError::Corrupt { what: "undo data", detail: "unknown version".to_owned() }),
        }
    }

    /// Undoes blocks, newest first, in one synced batch, and moves the sync state to `state`.
    /// Fails if a block's undo data has been pruned (it was final).
    pub fn revert_blocks(&self, numbers: &[u64], state: &SyncState) -> Result<()> {
        let mut w = Writer::new(&self.db);
        for &number in numbers {
            let undo = self.undo(number)?;
            for (ak, asset, before) in &undo.balances {
                let key = keys::balance(ak, asset);
                if before.is_zero() {
                    w.delete(key);
                } else {
                    w.put(key, before.to_be_bytes_trimmed_vec());
                }
            }
            for (asset, owner) in &undo.owners {
                let key = keys::owner(asset);
                match owner {
                    Some(owner) => w.put(key, owner.clone()),
                    None => w.delete(key),
                }
            }
            for op in undo.utxos.iter().rev() {
                match op {
                    UtxoUndo::Created(ak, outpoint) => w.delete(keys::utxo(ak, &outpoint.txid.0, outpoint.index)),
                    UtxoUndo::Restore(utxo) => {
                        let ak = self.account_key(&utxo.account)?;
                        w.put(keys::utxo(&ak, &utxo.outpoint.txid.0, utxo.outpoint.index), encode_utxo(utxo));
                    }
                }
            }
            for (asset, info) in &undo.assets {
                let key = keys::asset_info(asset);
                match info {
                    Some(info) => {
                        w.put(key, postcard::to_stdvec(info).map_err(|e| StoreError::Invalid(e.to_string()))?)
                    }
                    None => w.delete(key),
                }
            }
            for (key, before) in &undo.state {
                let key = keys::state(key);
                match before {
                    Some(value) => w.put(key, value.clone()),
                    None => w.delete(key),
                }
            }
            self.delete_activity(&mut w, number)?;
            w.delete(keys::block(number));
            w.delete(keys::undo(number));
        }
        w.put(keys::sync_state(), codec::encode_sync_state(state));
        w.commit()
    }
}

#[derive(Default)]
struct Touched {
    balances: HashSet<(AccountKey, Vec<u8>)>,
    owners: HashSet<Vec<u8>>,
    assets: HashSet<Vec<u8>>,
    state: HashSet<Vec<u8>>,
}

#[derive(Clone, Copy)]
enum Change {
    Delta(I256),
    Set(U256),
}

fn signed(v: u64) -> I256 {
    I256::try_from(v).expect("u64 fits")
}

const UTXO_COINBASE: u8 = 1;
const UTXO_COVENANT: u8 = 2;

/// value(8) ‖ height(8) ‖ flags(1) ‖ covenant(32, if flagged) ‖ the account's bytes: with the
/// script kept, the UTXO set can be checked against a chain's commitment to it.
fn encode_utxo(u: &Utxo) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + 32 + u.account.as_bytes().len());
    out.extend_from_slice(&u.value.to_be_bytes());
    out.extend_from_slice(&u.height.to_be_bytes());
    let flags = if u.coinbase { UTXO_COINBASE } else { 0 } | if u.covenant.is_some() { UTXO_COVENANT } else { 0 };
    out.push(flags);
    if let Some(covenant) = &u.covenant {
        out.extend_from_slice(covenant.as_slice());
    }
    out.extend_from_slice(u.account.as_bytes());
    out
}

fn decode_utxo(outpoint: OutPoint, data: &[u8]) -> Result<Utxo> {
    let corrupt = || StoreError::Corrupt { what: "utxo", detail: format!("{} bytes", data.len()) };
    if data.len() < 17 {
        return Err(corrupt());
    }
    let value = u64::from_be_bytes(data[..8].try_into().expect("8 bytes"));
    let height = u64::from_be_bytes(data[8..16].try_into().expect("8 bytes"));
    let flags = data[16];
    let (covenant, account) = if flags & UTXO_COVENANT != 0 {
        let covenant = data.get(17..49).ok_or_else(corrupt)?;
        (Some(B256::from_slice(covenant)), &data[49..])
    } else {
        (None, &data[17..])
    };
    Ok(Utxo {
        outpoint,
        account: AccountId::new(account.to_vec()),
        value,
        height,
        coinbase: flags & UTXO_COINBASE != 0,
        covenant,
    })
}

fn encode_block(hash: B256, parent: B256, timestamp: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    out.extend_from_slice(hash.as_slice());
    out.extend_from_slice(parent.as_slice());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out
}

fn decode_block(data: &[u8]) -> Result<(B256, B256, u64)> {
    if data.len() != 72 {
        return Err(StoreError::Corrupt { what: "block record", detail: format!("{} bytes", data.len()) });
    }
    Ok((
        B256::from_slice(&data[..32]),
        B256::from_slice(&data[32..64]),
        u64::from_be_bytes(data[64..].try_into().expect("8 bytes")),
    ))
}

fn sync_write() -> WriteOptions {
    let mut opts = WriteOptions::default();
    opts.set_sync(true);
    opts
}

/// A write batch that answers reads of keys it has written, so later blocks in a batch see
/// earlier blocks' changes.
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
