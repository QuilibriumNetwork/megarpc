//! megarpc's Geyser plugin, in process (`vendor/agave`'s plugin manager loads it when the
//! validator creates its Geyser service): Agave's account writes into the holdings store.
//!
//! - **Startup:** the snapshot's accounts (each once, from many threads) become rows directly
//!   ([`index::startup_rows`]); the store starts at the snapshot's slot once they all have. The
//!   store is rebuilt so at each start: the snapshot has every account as of its slot, and
//!   nothing short of it says which rows have gone since.
//! - **After:** a bank's writes wait until the bank is rooted (Agave says so for every slot it
//!   roots, oldest first, by bank id), then apply as one holdings block, numbered by slot and
//!   hashed by its blockhash; banks of slots a root passes without rooting them were forks, and
//!   are dropped.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agave_geyser_plugin_interface::geyser_plugin_interface::{
    GeyserPlugin, GeyserPluginError, ReplicaAccountInfoVersions, ReplicaBlockInfoVersions,
    ReplicaTransactionInfoVersions, Result as PluginResult, SlotStatus,
};
use alloy_primitives::B256;
use megarpc_index::HoldingsPipeline;
use megarpc_store::HoldingsStore;
use megarpc_types::{HoldingsBlock, HoldingsEvent, SyncState};

use crate::index::{self, Write};

/// Rows written per batch while the snapshot's accounts come in.
const STARTUP_BATCH: usize = 50_000;

type BankId = u64;

#[derive(Default)]
struct Bank {
    slot: u64,
    /// The latest write of each account in the bank, by write version.
    writes: HashMap<[u8; 32], (u64, Write)>,
    /// The bank's successful transactions that involved Bubblegum (compressed NFTs).
    transactions: Vec<crate::cnft::Transaction>,
}

/// A bank's block, as its metadata notification gives it.
#[derive(Clone, Copy)]
struct BlockInfo {
    slot: u64,
    hash: B256,
    parent: B256,
    time: u64,
}

#[derive(Default)]
struct Live {
    banks: HashMap<BankId, Bank>,
    blocks: HashMap<BankId, BlockInfo>,
}

/// What the plugin did, for the chain's health.
#[derive(Default)]
pub struct Progress {
    /// The snapshot's slot, once its accounts are all in.
    pub started_at: AtomicU64,
    pub started: AtomicBool,
    /// The last slot applied.
    pub rooted: AtomicU64,
    /// Why the index stopped, if it did.
    pub failed: Mutex<Option<String>>,
}

pub struct Indexer {
    store: Arc<HoldingsStore>,
    pipeline: HoldingsPipeline,
    progress: Arc<Progress>,
    startup: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    snapshot_slot: AtomicU64,
    live: Mutex<Live>,
}

impl std::fmt::Debug for Indexer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Indexer").field("chain", &self.store.chain_id()).finish_non_exhaustive()
    }
}

fn error(e: impl std::fmt::Display) -> GeyserPluginError {
    GeyserPluginError::Custom(Box::new(std::io::Error::other(e.to_string())))
}

fn key32(b: &[u8]) -> Option<[u8; 32]> {
    b.try_into().ok()
}

fn blockhash(s: &str) -> B256 {
    bs58::decode(s).into_vec().ok().and_then(|v| <[u8; 32]>::try_from(v).ok()).map_or(B256::ZERO, B256::from)
}

impl Indexer {
    /// An indexer that starts the store over (see the module's notes).
    pub fn new(
        store: Arc<HoldingsStore>,
        pipeline: HoldingsPipeline,
        progress: Arc<Progress>,
    ) -> megarpc_store::Result<Self> {
        store.clear()?;
        Ok(Self {
            store,
            pipeline,
            progress,
            startup: Mutex::new(Vec::new()),
            snapshot_slot: AtomicU64::new(0),
            live: Mutex::new(Live::default()),
        })
    }

    fn fail(&self, why: String) -> GeyserPluginError {
        tracing::error!(chain = %self.store.chain_id(), %why, "the Solana index stopped");
        *self.progress.failed.lock().expect("progress") = Some(why.clone());
        error(why)
    }

    fn stopped(&self) -> bool {
        self.progress.failed.lock().expect("progress").is_some()
    }

    fn write_of(account: &ReplicaAccountInfoVersions<'_>) -> Option<(u64, Write)> {
        let (pubkey, owner, lamports, data, version) = match account {
            ReplicaAccountInfoVersions::V0_0_1(a) => (a.pubkey, a.owner, a.lamports, a.data, a.write_version),
            ReplicaAccountInfoVersions::V0_0_2(a) => (a.pubkey, a.owner, a.lamports, a.data, a.write_version),
            ReplicaAccountInfoVersions::V0_0_3(a) => (a.pubkey, a.owner, a.lamports, a.data, a.write_version),
        };
        let program = key32(owner)?;
        if !Write::relevant(&program, lamports) {
            return None;
        }
        Some((version, Write { pubkey: key32(pubkey)?, program, lamports, data: data.to_vec() }))
    }

    fn flush_startup(&self, rows: Vec<(Vec<u8>, Vec<u8>)>) -> PluginResult<()> {
        self.store.import_state(&rows).map_err(|e| self.fail(format!("writing the snapshot's accounts: {e}")))
    }

    /// Starts the store at `slot`, the state its rows now hold.
    fn start(&self, slot: u64) -> PluginResult<()> {
        let state =
            SyncState { chain_id: self.store.chain_id(), last_block: slot, start_block: slot, ..Default::default() };
        self.store.set_start(slot, B256::ZERO, 0, &state).map_err(|e| self.fail(format!("starting the store: {e}")))?;
        self.progress.started_at.store(slot, Ordering::Relaxed);
        self.progress.rooted.store(slot, Ordering::Relaxed);
        self.progress.started.store(true, Ordering::Relaxed);
        tracing::info!(chain = %self.store.chain_id(), slot, "the Solana store starts");
        Ok(())
    }

    /// Applies a rooted bank's writes as one block.
    fn root(&self, slot: u64, bank_id: BankId) -> PluginResult<()> {
        let (bank, block) = {
            let mut live = self.live.lock().expect("live");
            let bank = live.banks.remove(&bank_id).unwrap_or_default();
            let block = live.blocks.remove(&bank_id);
            // Banks a root passes were forks.
            live.banks.retain(|_, b| b.slot > slot);
            live.blocks.retain(|_, b| b.slot > slot);
            (bank, block)
        };
        let Some(block) = block else {
            return Err(self.fail(format!("slot {slot} was rooted without its block's metadata")));
        };
        let mut out = HoldingsBlock {
            number: slot,
            hash: block.hash,
            parent_hash: block.parent,
            timestamp: block.time,
            ..HoldingsBlock::default()
        };
        let mut writes: Vec<(u64, Write)> = bank.writes.into_values().collect();
        writes.sort_by_key(|(version, _)| *version);
        let mut step = index::Step::new(&self.store);
        for (_, w) in &writes {
            step.write(w, &mut out.state).map_err(|e| self.fail(format!("slot {slot}: {e}")))?;
        }
        // compressed NFTs: the slot's Bubblegum transactions, in block order
        let mut transactions = bank.transactions;
        transactions.sort_by_key(|t| t.index);
        for tx in &transactions {
            crate::cnft::apply(&mut step, tx, &mut out.state).map_err(|e| self.fail(format!("slot {slot}: {e}")))?;
        }
        drop(step);
        self.pipeline
            .handle(HoldingsEvent::Commit { blocks: vec![out], finalized: Some(slot) })
            .map_err(|e| self.fail(format!("slot {slot}: {e}")))?;
        self.progress.rooted.store(slot, Ordering::Relaxed);
        Ok(())
    }
}

impl GeyserPlugin for Indexer {
    fn name(&self) -> &'static str {
        "megarpc"
    }

    fn account_data_notifications_enabled(&self) -> bool {
        true
    }

    fn account_data_snapshot_notifications_enabled(&self) -> bool {
        true
    }

    /// For compressed NFTs, whose leaves only transactions show (see [`crate::cnft`]).
    fn transaction_notifications_enabled(&self) -> bool {
        true
    }

    fn notify_transaction_for_bank(
        &self,
        transaction: ReplicaTransactionInfoVersions,
        slot: u64,
        bank_id: BankId,
    ) -> PluginResult<()> {
        let ReplicaTransactionInfoVersions::V0_0_4(info) = transaction;
        let Some(tx) = crate::cnft::Transaction::from_replica(info) else { return Ok(()) };
        let mut live = self.live.lock().expect("live");
        live.banks.entry(bank_id).or_insert_with(|| Bank { slot, ..Bank::default() }).transactions.push(tx);
        Ok(())
    }

    fn update_account_from_snapshot(&self, account: ReplicaAccountInfoVersions, slot: u64) -> PluginResult<()> {
        self.snapshot_slot.fetch_max(slot, Ordering::Relaxed);
        let Some((_, w)) = Self::write_of(&account) else { return Ok(()) };
        let rows = index::startup_rows(&w);
        if rows.is_empty() {
            return Ok(());
        }
        let full = {
            let mut startup = self.startup.lock().expect("startup");
            startup.extend(rows);
            (startup.len() >= STARTUP_BATCH).then(|| std::mem::take(&mut *startup))
        };
        match full {
            Some(rows) => self.flush_startup(rows),
            None => Ok(()),
        }
    }

    fn notify_end_of_startup(&self) -> PluginResult<()> {
        let rows = std::mem::take(&mut *self.startup.lock().expect("startup"));
        self.flush_startup(rows)?;
        self.start(self.snapshot_slot.load(Ordering::Relaxed))
    }

    fn update_account_for_bank(
        &self,
        account: ReplicaAccountInfoVersions,
        slot: u64,
        bank_id: BankId,
    ) -> PluginResult<()> {
        let Some((version, w)) = Self::write_of(&account) else { return Ok(()) };
        let mut live = self.live.lock().expect("live");
        let bank = live.banks.entry(bank_id).or_insert_with(|| Bank { slot, ..Bank::default() });
        match bank.writes.get(&w.pubkey) {
            Some((v, _)) if *v > version => {}
            _ => {
                bank.writes.insert(w.pubkey, (version, w));
            }
        }
        Ok(())
    }

    fn notify_block_metadata_for_bank(&self, blockinfo: ReplicaBlockInfoVersions, bank_id: BankId) -> PluginResult<()> {
        let ReplicaBlockInfoVersions::V0_0_5(b) = blockinfo;
        let info = BlockInfo {
            slot: b.slot,
            hash: blockhash(b.blockhash),
            parent: blockhash(b.parent_blockhash),
            time: b.block_time.and_then(|t| u64::try_from(t).ok()).unwrap_or(0),
        };
        self.live.lock().expect("live").blocks.insert(bank_id, info);
        Ok(())
    }

    fn update_bank_status(
        &self,
        slot: u64,
        _parent: Option<u64>,
        status: &SlotStatus,
        bank_id: BankId,
    ) -> PluginResult<()> {
        if !matches!(status, SlotStatus::Rooted) || self.stopped() {
            return Ok(());
        }
        // A validator started from genesis (a local cluster's) restores no snapshot: the store
        // starts at genesis, which holds no token accounts.
        if !self.progress.started.load(Ordering::Relaxed) {
            self.start(0)?;
        }
        if slot <= self.progress.rooted.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.root(slot, bank_id)
    }
}
