//! One chain's private tables and the tasks that keep them at the index's block.
//!
//! - The **accounts** table is read from the chain's node: a full scan of its hashed account state
//!   when the table is built, then, block by block, the accounts each block's change set names,
//!   re-read at the index's block.
//! - The **holdings** table is read from the index (the hot store), owner by owner, as the API's
//!   `megarpc_getHoldings` reads it; the store's change log names the owners each block touched,
//!   and the tokens whose holders all read differently from then on (answered from state).
//!
//! Each table follows the store's change log on its own ([`ChainTables::run`]), so it's at the
//! block the index has applied (within a poll of it), and one table being built doesn't hold the
//! other back.
//!
//! **Restarts.** Tables, builds and each table's place in the change log are kept on disk, and the
//! store keeps its change log across restarts: after a restart each table opens as it was and
//! catches up from the log, and a build that was interrupted resumes from its last checkpoint. A
//! failed update is retried from the table on disk, which is consistent at every step; a read at a
//! block the node has just reorganized away waits for the index to move off it.
//!
//! **Builds** read the change log as they go ([`Drain`]), keeping the owners or accounts it names
//! in their own directory, and read those again once the table is laid out; so a build needs the
//! log to reach back only to where it last read, however long it takes. A table is built again
//! only when it can't catch up: the change log or the node's change sets no longer reach back to
//! it, a block was reverted whose changes it doesn't know, a bucket outgrew its layout, or
//! holdings changed in ways only reading them all again finds (a seed).

use std::collections::{BTreeSet, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use megarpc_private_proto::signed::{Context, Signed, Signer};
use megarpc_private_proto::tables::{
    AccountRecord, Holding, HoldingKind, HoldingsPage, TableKind, TokenMeta, account_key, clean_uri, holdings_key,
    owner_of, tail_key,
};
use megarpc_store::{BalanceSource, ChainStore, StoreEvent};
use megarpc_types::{AccountSource, AccountView, BackendError, BlockRef, CallOutcome, ContractCaller, TokenType};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::table::{LayoutSpec, Resumed, Table, TableBuilder, UpdateReport, write_atomic};
use crate::{Error, Result};

sol! {
    function balanceOf(address owner) returns (uint256);
    function tokenURI(uint256 id) returns (string);
    function uri(uint256 id) returns (string);
}

mod erc1155 {
    alloy_sol_types::sol! {
        function balanceOf(address owner, uint256 id) returns (uint256);
    }
}

/// How often a follower reads the store's change log.
const POLL: Duration = Duration::from_millis(200);
/// Blocks whose changed accounts are remembered, for reverts.
const REMEMBERED_BLOCKS: u64 = 256;
/// Blocks between re-reads of balances of tokens that move without events.
const STATE_QUERY_REFRESH: u64 = 300;
/// Extra room a fresh layout leaves beyond its half-filled bins (none: half-full bins already
/// absorb tens of percent of growth before a bucket needs relaying, and doubling would double
/// the disk a large table takes).
const GROWTH: usize = 1;
/// Owners read per page of the store's holdings while building.
const SCAN_PAGE: usize = 10_000;
/// Change-log events applied in one update.
const EVENTS_PER_UPDATE: usize = 256;
/// Owners (or accounts) read again in one update, at most.
const ENTRIES_PER_UPDATE: usize = 100_000;
/// How often a build reads the change log while it runs (nothing to do when it's quiet).
const DRAIN_EVERY: Duration = Duration::from_secs(1);
/// How long a read at the index's head waits for the node to have it (the index is about to
/// revert a block the node has reorganized away).
const HEAD_WAIT: Duration = Duration::from_secs(30);
/// Token contracts' metadata (and ERC-1155 items' URIs) kept in memory at most (then forgotten,
/// and read again).
const TOKEN_METAS: usize = 1_000_000;

/// NFT URIs by token and (trimmed) id.
type KnownUris = std::collections::HashMap<([u8; 20], Vec<u8>), Option<String>>;
/// The wait before retrying a failed update or build, doubling up to the second.
const RETRY: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));
/// Entries (accounts, or owners) a build reads between checkpoints, unless set otherwise.
pub const CHECKPOINT_EVERY: usize = 1_000_000;

/// Which tables a chain has, and their layout limits.
#[derive(Clone, Debug)]
pub struct TableSettings {
    pub accounts: bool,
    pub holdings: bool,
    pub max_bins_log2: u32,
    pub stash_bytes: usize,
    /// Where the chain's tables, builds and follower state are kept.
    pub dir: PathBuf,
    /// Entries a build reads between checkpoints ([`CHECKPOINT_EVERY`]).
    pub checkpoint_every: usize,
}

/// Where a table is in the store's change log: kept in its manifest.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Follow {
    log_id: [u8; 16],
    /// The first event not yet applied.
    seq: u64,
}

impl Follow {
    fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("a follower position encodes")
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

/// A build's progress, saved with its checkpoints.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Progress {
    /// The index's head when the build began: its [`Drain`] lists what changed after it.
    head_start: u64,
    /// Accounts: no part of the scan read state older than this block.
    first_block: Option<u64>,
    /// The last key read (accounts: a hashed address; holdings: an owner, right-aligned).
    cursor: Option<[u8; 32]>,
    /// Holdings: owners holding a token whose balances come from state.
    state_owners: Vec<[u8; 20]>,
}

impl Progress {
    fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("a build's progress encodes")
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

/// What one turn of a follower did.
enum Step {
    /// The table is published and follows from this sequence number.
    Started(u64),
    /// Shutdown came during a build (its progress is saved).
    Stopped,
    /// Nothing new in the change log.
    Idle,
    /// Events applied up to this sequence number.
    Applied(u64),
    /// The table can't catch up and is built again.
    Rebuild(&'static str),
}

/// How a build ended.
enum Built {
    /// The table, at the index's head, and the change log's sequence number it follows from.
    Done(Arc<Table>, u64),
    /// Shutdown came first (its progress is saved).
    Stopped,
    /// It can't catch up with the index any more.
    Stale(&'static str),
}

/// Why a table is built again.
const BEHIND: &str = "it fell behind the store's change log";
const RESET: &str = "holdings changed in ways only reading them all again finds";
const PRUNED: &str = "a block's account changes are pruned from the node";
const UNKNOWN_REVERT: &str = "a block was reverted whose account changes it doesn't know";

/// When a build's stages stop: shutdown, or its [`Drain`] found it can't catch up.
#[derive(Clone)]
struct Stop {
    shutdown: watch::Receiver<bool>,
    give_up: Arc<AtomicBool>,
}

impl Stop {
    fn now(&self) -> bool {
        *self.shutdown.borrow() || self.give_up.load(Ordering::Relaxed)
    }
}

/// A build's place in the change log, kept in its directory.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct DrainState {
    log_id: [u8; 16],
    /// The first event not yet read.
    seq: u64,
    /// Entries of the changed list already read again into the laid-out table.
    reread: u64,
    /// Entries of the switched list whose holders are in the changed list.
    resolved: u64,
}

/// What a build keeps of the change log while it runs, in its directory: where it has read to,
/// the owners (holdings) or accounts the events since the build began changed, and (holdings)
/// the tokens whose holders all read differently from then on. Once the table is laid out they're
/// read again into it. A list's entries are appended (and synced) before the place moves past
/// their events, so a crash leaves at most entries listed twice, which reading twice makes good.
struct Drain {
    kind: TableKind,
    /// The build's directory.
    dir: PathBuf,
    /// The chain's tables' directory (where blocks' changed accounts are remembered).
    tables_dir: PathBuf,
    store: Arc<ChainStore>,
    source: Option<Arc<dyn AccountSource>>,
    state: DrainState,
}

const DRAIN_STATE: &str = "drain";
const CHANGED_LIST: &str = "changed";
const SWITCHED_LIST: &str = "switched";

fn storage(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}

impl Drain {
    /// A drain from the change log's next event, in a new build's directory.
    fn create(
        kind: TableKind,
        dir: PathBuf,
        tables_dir: PathBuf,
        store: Arc<ChainStore>,
        source: Option<Arc<dyn AccountSource>>,
    ) -> Result<Self> {
        let hot = store.hot();
        let state = DrainState { log_id: hot.change_log_id(), seq: hot.change_seq(), reread: 0, resolved: 0 };
        for list in [CHANGED_LIST, SWITCHED_LIST] {
            std::fs::File::create(dir.join(list)).map_err(storage)?;
        }
        let drain = Self { kind, dir, tables_dir, store, source, state };
        drain.save()?;
        Ok(drain)
    }

    /// The drain in a build's directory, if it has one following this store's change log.
    fn open(
        kind: TableKind,
        dir: PathBuf,
        tables_dir: PathBuf,
        store: Arc<ChainStore>,
        source: Option<Arc<dyn AccountSource>>,
    ) -> Result<Option<Self>> {
        let bytes = match std::fs::read(dir.join(DRAIN_STATE)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(storage(e)),
        };
        let Ok(state) = postcard::from_bytes::<DrainState>(&bytes) else { return Ok(None) };
        if state.log_id != store.hot().change_log_id() {
            return Ok(None);
        }
        for list in [CHANGED_LIST, SWITCHED_LIST] {
            let file = match OpenOptions::new().write(true).open(dir.join(list)) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(storage(e)),
            };
            // an entry a crash cut short goes: its events are read again
            let len = file.metadata().map_err(storage)?.len();
            file.set_len(len - len % 20).map_err(storage)?;
        }
        Ok(Some(Self { kind, dir, tables_dir, store, source, state }))
    }

    fn save(&self) -> Result<()> {
        let bytes = postcard::to_stdvec(&self.state).map_err(storage)?;
        write_atomic(&self.dir.join(DRAIN_STATE), &bytes)
    }

    /// Where a table laid out by this build follows the change log from.
    fn follow(&self) -> Follow {
        Follow { log_id: self.state.log_id, seq: self.state.seq }
    }

    /// Reads the change log to its end, listing what its events changed; why the build can't
    /// catch up any more, if it can't.
    fn catch_up(&mut self) -> Result<Option<&'static str>> {
        let store = self.store.clone();
        let hot = store.hot();
        loop {
            let Some((events, next)) = hot.changes_since(self.state.seq, EVENTS_PER_UPDATE)? else {
                return Ok(Some(BEHIND));
            };
            if events.is_empty() {
                return Ok(None);
            }
            let mut changed = BTreeSet::new();
            let mut switched = BTreeSet::new();
            for event in events {
                match (self.kind, event) {
                    (
                        TableKind::Holdings,
                        StoreEvent::Applied { owners, .. }
                        | StoreEvent::Reverted { owners, .. }
                        | StoreEvent::Corrected { owners },
                    ) => changed.extend(owners),
                    (TableKind::Holdings, StoreEvent::Switched { tokens }) => switched.extend(tokens),
                    (TableKind::Holdings, StoreEvent::Reset) => return Ok(Some(RESET)),
                    (TableKind::Accounts, StoreEvent::Applied { number, hash, .. }) => {
                        let source = self
                            .source
                            .as_ref()
                            .ok_or(Error::BadRequest("this chain's node can't list its accounts"))?;
                        let Some(addresses) = source.changed(number)? else { return Ok(Some(PRUNED)) };
                        remember(&self.tables_dir, number, hash, &addresses)?;
                        changed.extend(addresses);
                    }
                    (TableKind::Accounts, StoreEvent::Reverted { number, hash, .. }) => {
                        match recall(&self.tables_dir, number, hash) {
                            Some(addresses) => changed.extend(addresses),
                            None => return Ok(Some(UNKNOWN_REVERT)),
                        }
                    }
                    (TableKind::Accounts, _) => {}
                }
            }
            self.append(CHANGED_LIST, changed)?;
            self.append(SWITCHED_LIST, switched)?;
            self.state.seq = next;
            self.save()?;
        }
    }

    /// Lists `addresses` as changed.
    fn append_changed(&self, addresses: impl IntoIterator<Item = Address>) -> Result<()> {
        self.append(CHANGED_LIST, addresses)
    }

    fn append(&self, list: &str, addresses: impl IntoIterator<Item = Address>) -> Result<()> {
        let bytes: Vec<u8> = addresses.into_iter().flat_map(|a| a.0.0).collect();
        if bytes.is_empty() {
            return Ok(());
        }
        let mut file = OpenOptions::new().append(true).open(self.dir.join(list)).map_err(storage)?;
        file.write_all(&bytes).map_err(storage)?;
        file.sync_data().map_err(storage)
    }

    /// The number of entries in a list.
    fn len(&self, list: &str) -> Result<u64> {
        Ok(std::fs::metadata(self.dir.join(list)).map_err(storage)?.len() / 20)
    }

    /// Up to `max` of a list's entries from entry `from` on.
    fn read(&self, list: &str, from: u64, max: usize) -> Result<Vec<Address>> {
        let mut file = std::fs::File::open(self.dir.join(list)).map_err(storage)?;
        file.seek(SeekFrom::Start(from * 20)).map_err(storage)?;
        let mut bytes = Vec::with_capacity(max * 20);
        file.take(max as u64 * 20).read_to_end(&mut bytes).map_err(storage)?;
        addresses(&bytes[..bytes.len() - bytes.len() % 20]).ok_or(Error::Internal("a drain's list"))
    }

    /// Lists the holders of the tokens switched since the last call as changed.
    fn resolve_switched(&mut self) -> Result<()> {
        let end = self.len(SWITCHED_LIST)?;
        if self.state.resolved == end {
            return Ok(());
        }
        let tokens: BTreeSet<Address> =
            self.read(SWITCHED_LIST, self.state.resolved, (end - self.state.resolved) as usize)?.into_iter().collect();
        let holders = self.store.hot().holders_of(&tokens)?;
        self.append_changed(holders)?;
        self.state.resolved = end;
        self.save()
    }

    fn set_reread(&mut self, reread: u64) -> Result<()> {
        self.state.reread = reread;
        self.save()
    }
}

/// One chain's tables.
pub struct ChainTables {
    pub chain_id: u64,
    settings: TableSettings,
    store: Arc<ChainStore>,
    source: Option<Arc<dyn AccountSource>>,
    caller: Arc<dyn ContractCaller>,
    signer: Arc<Signer>,
    tables: RwLock<std::collections::HashMap<TableKind, Arc<Table>>>,
    signed: RwLock<std::collections::HashMap<TableKind, Signed>>,
    /// Owners holding a token whose balances come from state (kept on disk too).
    state_query_owners: Mutex<HashSet<Address>>,
    blocks_since_refresh: Mutex<u64>,
    /// Token contracts' metadata as holdings pages carry it, as found.
    token_metas: Mutex<std::collections::HashMap<Address, TokenMeta>>,
    /// ERC-1155 items' URIs as found (an item is often held by many).
    item_uris: Mutex<std::collections::HashMap<(Address, U256), Option<String>>>,
}

impl std::fmt::Debug for ChainTables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainTables").field("chain_id", &self.chain_id).finish_non_exhaustive()
    }
}

/// The start an owner's holdings keys share.
fn owner_key(owner: Address) -> [u8; megarpc_private_proto::tables::OWNER_BYTES] {
    owner_of(&holdings_key(&owner.0.0, 0))
}

fn now_millis() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn trimmed(v: U256) -> Vec<u8> {
    let be = v.to_be_bytes::<32>();
    let start = be.iter().position(|&b| b != 0).unwrap_or(32);
    be[start..].to_vec()
}

/// An account's table value; `None` for an empty account (the same as absent).
pub fn account_value(view: &AccountView) -> Result<Option<Vec<u8>>> {
    if view.nonce == 0 && view.balance.is_zero() && view.code_hash.is_none() {
        return Ok(None);
    }
    Ok(Some(
        AccountRecord { nonce: view.nonce, balance: trimmed(view.balance), code_hash: view.code_hash.map(|h| h.0) }
            .encode()?,
    ))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| Error::Failed(e.to_string()))?
}

fn touched_path(tables_dir: &Path, number: u64) -> PathBuf {
    tables_dir.join("touched").join(number.to_string())
}

/// Keeps a block's changed accounts on disk, for when it's reverted.
fn remember(tables_dir: &Path, number: u64, hash: B256, changed: &[Address]) -> Result<()> {
    let path = touched_path(tables_dir, number);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(storage)?;
    }
    let mut bytes = hash.to_vec();
    for a in changed {
        bytes.extend_from_slice(a.as_slice());
    }
    write_atomic(&path, &bytes)?;
    if let Some(old) = number.checked_sub(REMEMBERED_BLOCKS) {
        let _ = std::fs::remove_file(touched_path(tables_dir, old));
    }
    Ok(())
}

/// The accounts block `number` (with `hash`) changed, if remembered.
fn recall(tables_dir: &Path, number: u64, hash: B256) -> Option<Vec<Address>> {
    let bytes = std::fs::read(touched_path(tables_dir, number)).ok()?;
    let (h, rest) = bytes.split_at_checked(32)?;
    (h == hash.as_slice()).then(|| addresses(rest)).flatten()
}

/// Addresses as a file holds them: 20 bytes each.
fn addresses(bytes: &[u8]) -> Option<Vec<Address>> {
    bytes.len().is_multiple_of(20).then(|| bytes.chunks(20).map(Address::from_slice).collect())
}

impl ChainTables {
    pub fn new(
        chain_id: u64,
        settings: TableSettings,
        store: Arc<ChainStore>,
        source: Option<Arc<dyn AccountSource>>,
        caller: Arc<dyn ContractCaller>,
        signer: Arc<Signer>,
    ) -> Self {
        if let Err(e) = std::fs::create_dir_all(&settings.dir) {
            tracing::warn!(chain = chain_id, dir = %settings.dir.display(), error = %e, "can't make the private tables' directory");
        }
        let owners = std::fs::read(settings.dir.join("state-owners")).ok().and_then(|b| addresses(&b));
        Self {
            chain_id,
            settings,
            store,
            source,
            caller,
            signer,
            tables: RwLock::new(std::collections::HashMap::new()),
            signed: RwLock::new(std::collections::HashMap::new()),
            state_query_owners: Mutex::new(owners.unwrap_or_default().into_iter().collect()),
            blocks_since_refresh: Mutex::new(0),
            token_metas: Mutex::new(std::collections::HashMap::new()),
            item_uris: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The table, once built.
    pub fn table(&self, kind: TableKind) -> Option<Arc<Table>> {
        self.tables.read().get(&kind).cloned()
    }

    /// The table's signed layout, once built.
    pub fn signed_params(&self, kind: TableKind) -> Option<Signed> {
        self.signed.read().get(&kind).cloned()
    }

    fn kinds(&self) -> impl Iterator<Item = TableKind> + '_ {
        TableKind::ALL.into_iter().filter(|k| match k {
            TableKind::Accounts => self.settings.accounts,
            TableKind::Holdings => self.settings.holdings,
        })
    }

    /// Publishes `table` (signing its root if it was just opened), retiring the one it
    /// replaces, which it returns.
    fn publish(&self, table: Arc<Table>) -> Result<Option<Arc<Table>>> {
        if !table.is_sealed() {
            let signer = self.signer.clone();
            table.seal(|root| Ok(signer.sign(Context::TableRoot, root)?))?;
        }
        let signed = self.signer.sign(Context::TableParams, &table.params())?;
        let kind = table.kind;
        let old = self.tables.write().insert(kind, table.clone());
        self.signed.write().insert(kind, signed);
        if let Some(old) = &old
            && old.dir() != table.dir()
        {
            old.retire();
        }
        Ok(old)
    }

    fn resign(&self, kind: TableKind) -> Result<()> {
        if let Some(table) = self.table(kind) {
            let signed = self.signer.sign(Context::TableParams, &table.params())?;
            self.signed.write().insert(kind, signed);
        }
        Ok(())
    }

    /// Whether the index has applied a block yet.
    fn indexing(&self) -> bool {
        self.store.hot().sync_state().ok().flatten().is_some_and(|s| s.last_hash != B256::ZERO)
    }

    /// The index's head, as (number, hash).
    fn head(&self) -> Result<(u64, B256)> {
        let state = self.store.hot().sync_state()?.ok_or(Error::NotReady)?;
        Ok((state.last_block, state.last_hash))
    }

    /// Builds (or opens, or resumes) the tables, then keeps them at the index's block until
    /// `shutdown`.
    pub async fn run(self: Arc<Self>, shutdown: watch::Receiver<bool>) {
        let accounts = self.settings.accounts.then(|| self.clone().follow(TableKind::Accounts, shutdown.clone()));
        let holdings = self.settings.holdings.then(|| self.clone().follow(TableKind::Holdings, shutdown.clone()));
        tokio::join!(
            async {
                if let Some(f) = accounts {
                    f.await;
                }
            },
            async {
                if let Some(f) = holdings {
                    f.await;
                }
            },
        );
    }

    /// Keeps one table at the index's block until `shutdown`.
    async fn follow(self: Arc<Self>, kind: TableKind, mut shutdown: watch::Receiver<bool>) {
        let mut at: Option<u64> = None;
        let mut rebuild = false;
        let mut retry = RETRY.0;
        loop {
            if *shutdown.borrow() {
                return;
            }
            if !self.indexing() {
                if wait(&mut shutdown, Duration::from_secs(1)).await {
                    return;
                }
                continue;
            }
            let step = match at {
                None => self.start(kind, rebuild, &shutdown).await,
                Some(seq) => self.step(kind, seq).await,
            };
            match step {
                Ok(Step::Started(seq) | Step::Applied(seq)) => {
                    at = Some(seq);
                    rebuild = false;
                    retry = RETRY.0;
                }
                Ok(Step::Stopped) => return,
                Ok(Step::Idle) => {
                    if wait(&mut shutdown, POLL).await {
                        return;
                    }
                }
                Ok(Step::Rebuild(why)) => {
                    tracing::info!(chain = self.chain_id, table = kind.as_str(), why, "building a private table again");
                    at = None;
                    rebuild = true;
                }
                Err(e) => {
                    tracing::warn!(
                        chain = self.chain_id,
                        table = kind.as_str(),
                        error = %e,
                        retry_in = ?retry,
                        "a private table's update failed; retrying from the table on disk"
                    );
                    at = None;
                    if wait(&mut shutdown, retry).await {
                        return;
                    }
                    retry = (retry * 2).min(RETRY.1);
                }
            }
        }
    }

    /// Publishes the table on disk if it can catch up; otherwise finishes or starts a build
    /// (serving the table on disk, if any, meanwhile).
    async fn start(&self, kind: TableKind, rebuild: bool, shutdown: &watch::Receiver<bool>) -> Result<Step> {
        let building = TableBuilder::exists(&self.build_dir(kind));
        if !building && !rebuild {
            if let Some((table, follow)) = self.open_latest(kind).await? {
                let current = table.records == kind.records() && table.shape().placement == kind.placement();
                if !current {
                    tracing::info!(
                        chain = self.chain_id,
                        table = kind.as_str(),
                        records = table.records,
                        placement = ?table.shape().placement,
                        "a private table is laid out as before; building it again"
                    );
                }
                match follow {
                    Some(follow) if current && self.can_follow(&follow)? => {
                        let old = self.publish(table.clone())?;
                        self.remove_others(kind, &table, old.as_deref());
                        tracing::info!(
                            chain = self.chain_id,
                            table = kind.as_str(),
                            block = table.block().0,
                            "private table opened"
                        );
                        return Ok(Step::Started(follow.seq));
                    }
                    // it can't catch up: serve it while another is built, if it's placed as clients
                    // now read (holdings placed in bins showed which owner had several pages)
                    _ if table.shape().placement == kind.placement() => {
                        self.publish(table)?;
                    }
                    _ => {}
                }
            }
        } else if self.table(kind).is_none()
            && let Some((table, _)) = self.open_latest(kind).await?
            && table.shape().placement == kind.placement()
        {
            self.publish(table)?;
        }
        match self.build(kind, shutdown).await? {
            Built::Done(table, seq) => {
                let old = self.publish(table.clone())?;
                self.remove_others(kind, &table, old.as_deref());
                Ok(Step::Started(seq))
            }
            Built::Stopped => Ok(Step::Stopped),
            Built::Stale(why) => {
                TableBuilder::discard(&self.build_dir(kind));
                Ok(Step::Rebuild(why))
            }
        }
    }

    /// The newest of the kind's tables on disk that opens, with where it follows from.
    async fn open_latest(&self, kind: TableKind) -> Result<Option<(Arc<Table>, Option<Follow>)>> {
        let dir = self.settings.dir.clone();
        let chain_id = self.chain_id;
        blocking(move || {
            let mut found: Vec<(u64, PathBuf)> = Vec::new();
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(Error::Storage(format!("{}: {e}", dir.display()))),
            };
            for entry in entries {
                let path = entry.map_err(|e| Error::Storage(e.to_string()))?.path();
                let epoch = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix(kind.as_str())?.strip_prefix('-')?.parse::<u64>().ok());
                if let Some(epoch) = epoch
                    && path.join("manifest").exists()
                {
                    found.push((epoch, path));
                }
            }
            found.sort_by_key(|(epoch, _)| std::cmp::Reverse(*epoch));
            for (_, path) in found {
                match Table::open(&path) {
                    Ok((table, follower)) => return Ok(Some((Arc::new(table), Follow::decode(&follower)))),
                    Err(e) => tracing::warn!(
                        chain = chain_id,
                        path = %path.display(),
                        error = %e,
                        "a private table on disk doesn't open"
                    ),
                }
            }
            Ok(None)
        })
        .await
    }

    /// Whether a table at `follow` can catch up from this store's change log.
    fn can_follow(&self, follow: &Follow) -> Result<bool> {
        let hot = self.store.hot();
        Ok(follow.log_id == hot.change_log_id() && hot.changes_since(follow.seq, 0)?.is_some())
    }

    /// Removes the kind's table directories other than `keep`'s (no build of the kind is
    /// running). The table `keep` replaced removes its own once nothing reads it.
    fn remove_others(&self, kind: TableKind, keep: &Table, replaced: Option<&Table>) {
        let Ok(entries) = std::fs::read_dir(&self.settings.dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let ours = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.strip_prefix(kind.as_str())
                    .and_then(|r| r.strip_prefix('-'))
                    .is_some_and(|e| e.parse::<u64>().is_ok())
            });
            let in_use = path == keep.dir() || replaced.is_some_and(|t| t.dir() == path);
            if ours && !in_use {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }

    /// Applies the change log's next events to a published table.
    async fn step(&self, kind: TableKind, seq: u64) -> Result<Step> {
        let hot = self.store.hot();
        let Some((events, next)) = hot.changes_since(seq, EVENTS_PER_UPDATE)? else {
            return Ok(Step::Rebuild(BEHIND));
        };
        if events.is_empty() {
            return Ok(Step::Idle);
        }
        let table = self.table(kind).ok_or(Error::NotReady)?;
        if table.is_broken() {
            return Err(Error::Failed("its last update didn't reach the disk".into()));
        }
        let (from, to) =
            (Follow { log_id: hot.change_log_id(), seq }, Follow { log_id: hot.change_log_id(), seq: next });
        let rebuild = match kind {
            TableKind::Accounts => self.apply_accounts(&table, events, to).await?,
            TableKind::Holdings => self.apply_holdings(&table, events, from, to).await?,
        };
        Ok(match rebuild {
            Some(why) => Step::Rebuild(why),
            None => Step::Applied(next),
        })
    }

    fn build_dir(&self, kind: TableKind) -> PathBuf {
        self.settings.dir.join(format!("build-{}", kind.as_str()))
    }

    /// Builds the kind's table at the index's head, resuming an earlier build if it can still
    /// catch up. The change log is read alongside ([`Drain`]); once the table is laid out, what it
    /// named is read again, and the table follows the log from where that left off.
    async fn build(&self, kind: TableKind, shutdown: &watch::Receiver<bool>) -> Result<Built> {
        let dir = self.build_dir(kind);
        let (stage, mut progress, drain) = match self.resume(kind).await? {
            Some(resumed) => {
                tracing::info!(chain = self.chain_id, table = kind.as_str(), "resuming a private table's build");
                resumed
            }
            None => {
                let (d, out, chain_id) = (dir.clone(), self.settings.dir.clone(), self.chain_id);
                let (tables, store, source) = (self.settings.dir.clone(), self.store.clone(), self.source.clone());
                let (builder, drain) = blocking(move || {
                    let builder = TableBuilder::create(&d, &out, kind, chain_id)?;
                    // in the directory the builder has just emptied
                    let drain = Drain::create(kind, d, tables, store, source)?;
                    Ok((builder, drain))
                })
                .await?;
                // read after the drain's place, so every block after it is among the drain's
                let progress = Progress { head_start: self.head()?.0, ..Default::default() };
                (Resumed::Adding(builder), progress, drain)
            }
        };
        let started = Instant::now();
        let drain = Arc::new(Mutex::new(drain));
        let stop = Stop { shutdown: shutdown.clone(), give_up: Arc::new(AtomicBool::new(false)) };
        let (done, finished) = watch::channel(false);
        let stages = async {
            let laid = self.lay_down(kind, stage, &mut progress, &drain, &stop).await;
            let _ = done.send(true);
            laid
        };
        let (laid, stale) = tokio::join!(stages, self.keep_draining(kind, &drain, &stop.give_up, finished));
        if let Some(why) = stale {
            return Ok(Built::Stale(why));
        }
        let Some(table) = laid? else { return Ok(Built::Stopped) };
        let table = Arc::new(table);
        let seq = match self.finish_build(kind, &table, &progress, &drain).await? {
            Ok(seq) => seq,
            Err(why) => return Ok(Built::Stale(why)),
        };
        TableBuilder::discard(&dir);
        tracing::info!(
            chain = self.chain_id,
            table = kind.as_str(),
            entries = table.len(),
            buckets = table.shape().buckets,
            bins = table.shape().pir.records(),
            disk_bytes = table.disk_bytes(),
            block = table.block().0,
            elapsed = ?started.elapsed(),
            "private table built"
        );
        Ok(Built::Done(table, seq))
    }

    /// An earlier build of the kind to resume, if there's one and its drain catches up.
    async fn resume(&self, kind: TableKind) -> Result<Option<(Resumed, Progress, Drain)>> {
        let dir = self.build_dir(kind);
        let (d, out) = (dir.clone(), self.settings.dir.clone());
        let (stage, extra) = match blocking(move || TableBuilder::resume(&d, &out)).await {
            Ok(Some(resumed)) => resumed,
            Ok(None) => return Ok(None),
            Err(e) => {
                tracing::warn!(chain = self.chain_id, table = kind.as_str(), error = %e, "an earlier build doesn't resume; starting over");
                return Ok(None);
            }
        };
        let (tables, store, source) = (self.settings.dir.clone(), self.store.clone(), self.source.clone());
        let caught_up = match Progress::decode(&extra) {
            None => Err("its progress is in another format"),
            Some(progress) => {
                blocking(move || {
                    let Some(mut drain) = Drain::open(kind, dir, tables, store, source)? else {
                        return Ok(Err("it has no place in this store's change log"));
                    };
                    Ok(match drain.catch_up()? {
                        None => Ok((progress, drain)),
                        Some(why) => Err(why),
                    })
                })
                .await?
            }
        };
        match caught_up {
            Ok((progress, drain)) => Ok(Some((stage, progress, drain))),
            Err(why) => {
                tracing::info!(
                    chain = self.chain_id,
                    table = kind.as_str(),
                    why,
                    "an earlier build can't catch up any more; starting over"
                );
                Ok(None)
            }
        }
    }

    /// Takes a build from `stage` to its table laid out; `None` if it stopped first.
    async fn lay_down(
        &self,
        kind: TableKind,
        stage: Resumed,
        progress: &mut Progress,
        drain: &Arc<Mutex<Drain>>,
        stop: &Stop,
    ) -> Result<Option<Table>> {
        Ok(match stage {
            Resumed::Laid(table) => Some(table),
            Resumed::Laying(builder) => self.lay_out(builder, progress, stop).await?,
            Resumed::Adding(builder) => {
                let (builder, finished) = match kind {
                    TableKind::Accounts => self.add_accounts(builder, progress, drain, stop).await?,
                    TableKind::Holdings => self.add_holdings(builder, progress, stop).await?,
                };
                if !finished {
                    return Ok(None);
                }
                self.lay_out(builder, progress, stop).await?
            }
        })
    }

    /// Reads the change log into a running build's drain every [`DRAIN_EVERY`] until `finished`;
    /// once the build can't catch up, stops its stages (`give_up`) and says why.
    async fn keep_draining(
        &self,
        kind: TableKind,
        drain: &Arc<Mutex<Drain>>,
        give_up: &AtomicBool,
        mut finished: watch::Receiver<bool>,
    ) -> Option<&'static str> {
        loop {
            tokio::select! {
                () = tokio::time::sleep(DRAIN_EVERY) => {}
                _ = finished.changed() => return None,
            }
            let d = drain.clone();
            match blocking(move || d.lock().catch_up()).await {
                Ok(None) => {}
                Ok(Some(why)) => {
                    give_up.store(true, Ordering::Relaxed);
                    return Some(why);
                }
                Err(e) => tracing::warn!(
                    chain = self.chain_id,
                    table = kind.as_str(),
                    error = %e,
                    "a private table's build can't read the change log; trying again"
                ),
            }
        }
    }

    /// Brings a build's laid-out table to the index's head: reads again what the change log named
    /// since the build began, pass after pass until one finds nothing new. Where the table then
    /// follows the log from, or why it can't catch up.
    async fn finish_build(
        &self,
        kind: TableKind,
        table: &Arc<Table>,
        progress: &Progress,
        drain: &Arc<Mutex<Drain>>,
    ) -> Result<std::result::Result<u64, &'static str>> {
        match kind {
            TableKind::Holdings => {
                *self.state_query_owners.lock() = progress.state_owners.iter().map(|a| Address::from(*a)).collect();
                self.save_state_owners()?;
            }
            TableKind::Accounts => {
                // the scan read state past the index's head (a node ahead of it): what changed
                // between is read again at the head
                let head = self.head()?.0;
                if let Some(first) = progress.first_block
                    && first > head
                {
                    let source =
                        self.source.clone().ok_or(Error::BadRequest("this chain's node can't list its accounts"))?;
                    let d = drain.clone();
                    blocking(move || {
                        for n in head + 1..=first {
                            match source.changed(n)? {
                                Some(changed) => d.lock().append_changed(changed)?,
                                None => return Err(Error::Failed(format!("block {n}'s account changes are pruned"))),
                            }
                        }
                        Ok(())
                    })
                    .await?;
                }
            }
        }
        loop {
            let d = drain.clone();
            let pass = blocking(move || {
                let mut d = d.lock();
                if let Some(why) = d.catch_up()? {
                    return Ok(Err(why));
                }
                if d.kind == TableKind::Holdings {
                    d.resolve_switched()?;
                }
                Ok(Ok((d.state.reread, d.len(CHANGED_LIST)?, d.follow())))
            })
            .await?;
            let (mut at, end, follow) = match pass {
                Ok(pass) => pass,
                Err(why) => return Ok(Err(why)),
            };
            if at == end {
                // nothing new: the table takes the index's head and follows the log from here
                self.reread(kind, table, Vec::new(), follow).await?;
                return Ok(Ok(follow.seq));
            }
            while at < end {
                let max = ENTRIES_PER_UPDATE.min((end - at) as usize);
                let d = drain.clone();
                let entries = blocking(move || d.lock().read(CHANGED_LIST, at, max)).await?;
                if self.reread(kind, table, entries, follow).await?.needs_larger {
                    return Ok(Err(match kind {
                        TableKind::Accounts => "a bucket outgrew the accounts table's layout",
                        TableKind::Holdings => "a bucket outgrew the holdings table's layout",
                    }));
                }
                at += max as u64;
                let d = drain.clone();
                blocking(move || d.lock().set_reread(at)).await?;
            }
        }
    }

    /// Reads `entries` (accounts, or owners) again into the table at the index's head, in one
    /// update committed with `follow`.
    async fn reread(
        &self,
        kind: TableKind,
        table: &Arc<Table>,
        entries: Vec<Address>,
        follow: Follow,
    ) -> Result<UpdateReport> {
        match kind {
            TableKind::Accounts => self.reread_accounts_at_head(table, entries.into_iter().collect(), follow).await,
            TableKind::Holdings => self.write_holders(table, entries, follow).await,
        }
    }

    /// Adds every account of the node's state after the build's cursor, saving progress every
    /// `checkpoint_every` accounts; whether it got to the end (else it stopped).
    async fn add_accounts(
        &self,
        builder: TableBuilder,
        progress: &mut Progress,
        drain: &Arc<Mutex<Drain>>,
        stop: &Stop,
    ) -> Result<(TableBuilder, bool)> {
        let source = self.source.clone().ok_or(Error::BadRequest("this chain's node can't list its accounts"))?;
        let every = self.settings.checkpoint_every.max(1);
        let (stop, drain) = (stop.clone(), drain.clone());
        let p = std::mem::take(progress);
        let (builder, p, finished) = blocking(move || {
            let (mut builder, mut p) = (builder, p);
            // before reading, so a scan cut short still knows the oldest state it read
            let block = source.state_block()?;
            if p.first_block.is_none() && block < p.head_start {
                // the index is past the state the scan starts from: what changed between is read
                // again once the table is laid out
                let mut changed = BTreeSet::new();
                for n in block + 1..=p.head_start {
                    match source.changed(n)? {
                        Some(addresses) => changed.extend(addresses),
                        None => return Err(Error::Failed(format!("block {n}'s account changes are pruned"))),
                    }
                }
                drain.lock().append_changed(changed)?;
            }
            p.first_block = Some(p.first_block.map_or(block, |b| b.min(block)));
            builder.checkpoint(&p.encode())?;
            let mut failed = None;
            let mut since = 0;
            let end = source.scan(p.cursor.map(B256::from), &mut |key, view| {
                let added = (|| -> Result<()> {
                    if let Some(value) = account_value(&view)? {
                        builder.push(key.0, &value)?;
                    }
                    p.cursor = Some(key.0);
                    since += 1;
                    if since >= every {
                        since = 0;
                        builder.checkpoint(&p.encode())?;
                    }
                    Ok(())
                })();
                match added {
                    Ok(()) => !stop.now(),
                    Err(e) => {
                        failed = Some(e);
                        false
                    }
                }
            })?;
            if let Some(e) = failed {
                return Err(e);
            }
            p.first_block = Some(p.first_block.map_or(end.first_block, |b| b.min(end.first_block)));
            builder.checkpoint(&p.encode())?;
            Ok((builder, p, end.finished))
        })
        .await?;
        *progress = p;
        Ok((builder, finished))
    }

    /// Adds every holder after the build's cursor, saving progress every `checkpoint_every`
    /// owners; whether it got to the end (else it stopped).
    async fn add_holdings(
        &self,
        mut builder: TableBuilder,
        progress: &mut Progress,
        stop: &Stop,
    ) -> Result<(TableBuilder, bool)> {
        let hot = self.store.hot();
        let every = self.settings.checkpoint_every.max(1);
        let mut since = 0;
        loop {
            if stop.now() {
                builder.checkpoint(&progress.encode())?;
                return Ok((builder, false));
            }
            // every holder, in order, a page at a time
            let after = progress.cursor.map(|c| Address::from_slice(&c[12..]));
            let page = hot.owners_after(after, SCAN_PAGE)?;
            let Some(last) = page.last().copied() else { break };
            for owner in page {
                let (holdings, from_state) = self.holdings_of(owner).await?;
                if holdings.is_empty() {
                    continue;
                }
                if from_state {
                    progress.state_owners.push(owner.0.0);
                }
                for (p, page) in HoldingsPage::paginate(holdings)?.iter().enumerate() {
                    builder.push(holdings_key(&owner.0.0, p as u16), &page.encode()?)?;
                }
            }
            let mut cursor = [0u8; 32];
            cursor[12..].copy_from_slice(last.as_slice());
            progress.cursor = Some(cursor);
            since += SCAN_PAGE;
            if since >= every {
                since = 0;
                builder.checkpoint(&progress.encode())?;
            }
        }
        builder.checkpoint(&progress.encode())?;
        Ok((builder, true))
    }

    /// Lays a build's table out at the index's head (a resumed layout keeps its block); `None` if
    /// it stopped first.
    async fn lay_out(&self, builder: TableBuilder, progress: &Progress, stop: &Stop) -> Result<Option<Table>> {
        let head = self.head()?;
        let kind = builder.kind();
        let nest_with = match kind {
            TableKind::Accounts => 0,
            TableKind::Holdings => self.accounts_buckets().await,
        };
        let spec = LayoutSpec {
            epoch: now_millis(),
            max_bins_log2: self.settings.max_bins_log2,
            growth: GROWTH,
            stash_bytes: self.settings.stash_bytes,
            block: (head.0, head.1.0),
            placement: kind.placement(),
            nest_with,
        };
        let extra = progress.encode();
        let stop = stop.clone();
        blocking(move || builder.finish(&spec, &extra, &|| stop.now())).await
    }

    /// The accounts table's bucket count (the one served, else the newest on disk; 0 if there's
    /// none), which the holdings table's owners' buckets nest with: an owner's account and holdings
    /// lookups then reveal no more than its holdings lookup alone.
    async fn accounts_buckets(&self) -> u32 {
        if !self.settings.accounts {
            return 0;
        }
        if let Some(table) = self.table(TableKind::Accounts) {
            return table.shape().buckets;
        }
        // the newest on disk, from its manifest alone (its follower may have it open)
        let newest = std::fs::read_dir(&self.settings.dir).ok().and_then(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().into_string().ok()?;
                    let epoch = name.strip_prefix("accounts-")?.parse::<u64>().ok()?;
                    Some((epoch, e.path()))
                })
                .max_by_key(|(epoch, _)| *epoch)
        });
        match newest.map(|(_, dir)| crate::table::manifest_buckets(&dir)) {
            Some(Ok(buckets)) => buckets,
            _ => {
                tracing::warn!(
                    chain = self.chain_id,
                    "no accounts table to nest the holdings table's buckets with: an owner's two lookups narrow it further"
                );
                0
            }
        }
    }

    /// Reads `dirty` accounts at the head, then writes them and the head into the table in one
    /// update (which commits it with `follow` and signs the table's root at the head).
    async fn reread_accounts(
        &self,
        table: &Arc<Table>,
        dirty: BTreeSet<Address>,
        head: (u64, B256),
        follow: Follow,
    ) -> Result<UpdateReport> {
        let source = self.source.clone();
        let table = table.clone();
        let signer = self.signer.clone();
        blocking(move || {
            let mut values = Vec::with_capacity(dirty.len());
            if let Some(source) = source {
                for address in dirty {
                    let value = match source.account(address, head.1)? {
                        Some(view) => account_value(&view)?,
                        None => None,
                    };
                    values.push((account_key(&address.0.0), value));
                }
            }
            table.update(
                |t| {
                    let mut report = UpdateReport::default();
                    for (key, value) in values {
                        let r = t.upsert(key, value)?;
                        report.relaid |= r.relaid;
                        report.needs_larger |= r.needs_larger;
                    }
                    t.set_block((head.0, head.1.0));
                    Ok(report)
                },
                |root| Ok(signer.sign(Context::TableRoot, root)?),
                &follow.encode(),
            )
        })
        .await
    }

    /// [`Self::reread_accounts`] at the index's head, [waiting](Self::at_head) for the node to
    /// have it.
    async fn reread_accounts_at_head(
        &self,
        table: &Arc<Table>,
        dirty: BTreeSet<Address>,
        follow: Follow,
    ) -> Result<UpdateReport> {
        self.at_head(|head| self.reread_accounts(table, dirty.clone(), head, follow)).await
    }

    /// An owner's holdings as `megarpc_getHoldings` lists them (without the native balance), and
    /// whether any comes from state.
    async fn holdings_of(&self, owner: Address) -> Result<(Vec<Holding>, bool)> {
        let hot = self.store.hot();
        let known = self.known_uris(owner)?;
        let mut out = Vec::new();
        let mut from_state = false;
        for t in hot.tokens_for_owner(owner)? {
            let mut balance = t.balance;
            if hot.balance_source(t.token_address)? == BalanceSource::StateQuery {
                from_state = true;
                balance = self.balance_of(owner, t.token_address).await?;
                if balance.is_zero() {
                    continue;
                }
            }
            out.push(Holding {
                kind: HoldingKind::Erc20,
                token: t.token_address.0.0,
                id: Vec::new(),
                amount: trimmed(balance),
                acquired: 0,
                meta: Some(self.token_meta(t.token_address, TokenType::Erc20).await?),
                uri: None,
            });
        }
        for p in hot.erc1155_for_owner(owner)? {
            let mut balance = p.balance;
            if hot.balance_source(p.token_address)? == BalanceSource::StateQuery {
                from_state = true;
                balance = self.balance_of_id(owner, p.token_address, p.token_id).await?;
                if balance.is_zero() {
                    continue;
                }
            }
            let id = trimmed(p.token_id);
            out.push(Holding {
                kind: HoldingKind::Erc1155,
                token: p.token_address.0.0,
                uri: self.item_uri(&known, p.token_address, p.token_id, &id, HoldingKind::Erc1155).await?,
                id,
                amount: trimmed(balance),
                acquired: 0,
                meta: Some(self.token_meta(p.token_address, TokenType::Erc1155).await?),
            });
        }
        for n in hot.nfts_for_owner(owner)? {
            let id = trimmed(n.token_id);
            out.push(Holding {
                kind: HoldingKind::Erc721,
                token: n.token_address.0.0,
                uri: self.item_uri(&known, n.token_address, n.token_id, &id, HoldingKind::Erc721).await?,
                id,
                amount: Vec::new(),
                acquired: n.block_number,
                meta: Some(self.token_meta(n.token_address, TokenType::Erc721).await?),
            });
        }
        Ok((out, from_state))
    }

    /// The URIs the published holdings table has for `owner`'s NFTs, by token and id (none from a
    /// table laid out before pages carried them): an item's URI is read from its contract once,
    /// when it comes to the owner, not every time the owner's pages change.
    fn known_uris(&self, owner: Address) -> Result<KnownUris> {
        let mut known = KnownUris::new();
        let Some(table) = self.table(TableKind::Holdings).filter(|t| {
            t.records == TableKind::Holdings.records() && t.shape().placement == TableKind::Holdings.placement()
        }) else {
            return Ok(known);
        };
        let owner = owner_key(owner);
        for (key, value) in table.owner_entries(&owner)? {
            if key == tail_key(&owner) {
                continue;
            }
            let page = HoldingsPage::decode(&value, table.records)?;
            for h in page.holdings.into_iter().filter(|h| h.kind != HoldingKind::Erc20) {
                known.insert((h.token, h.id), h.uri);
            }
        }
        Ok(known)
    }

    /// An NFT's URI: as the owner's pages have it, or from its contract (`tokenURI`, or `uri` for
    /// an ERC-1155) at the index's head, if it gives one a page can carry.
    async fn item_uri(
        &self,
        known: &KnownUris,
        token: Address,
        id: U256,
        trimmed_id: &[u8],
        kind: HoldingKind,
    ) -> Result<Option<String>> {
        if let Some(uri) = known.get(&(token.0.0, trimmed_id.to_vec())) {
            return Ok(uri.clone());
        }
        let shared = kind == HoldingKind::Erc1155;
        if shared && let Some(uri) = self.item_uris.lock().get(&(token, id)) {
            return Ok(uri.clone());
        }
        let data = match kind {
            HoldingKind::Erc1155 => uriCall { id }.abi_encode(),
            _ => tokenURICall { id }.abi_encode(),
        };
        let uri = match self.call_at_head(token, data.into()).await? {
            CallOutcome::Success(out) => tokenURICall::abi_decode_returns(&out).ok().and_then(|u| clean_uri(&u)),
            CallOutcome::Revert(_) => None,
        };
        if shared {
            let mut uris = self.item_uris.lock();
            if uris.len() >= TOKEN_METAS {
                uris.clear();
            }
            uris.insert((token, id), uri.clone());
        }
        Ok(uri)
    }

    /// A token contract's metadata as its holdings carry it: the store's, or read from the
    /// contract at the index's head (and kept in the store) when the store has none.
    async fn token_meta(&self, token: Address, token_type: TokenType) -> Result<TokenMeta> {
        if let Some(meta) = self.token_metas.lock().get(&token) {
            return Ok(meta.clone());
        }
        let cold = self.store.cold();
        let found = match cold.token_metadata(token)? {
            Some(m) if m.resolved_at > 0 => m,
            _ => {
                let chain = self.chain_id.into();
                let m = self
                    .at_head(|_| {
                        megarpc_metadata::resolve_token(&*self.caller, chain, token, token_type, BlockRef::IndexedHead)
                    })
                    .await?;
                cold.set_token_metadata(&m)?;
                m
            }
        };
        let meta = TokenMeta::new(found.decimals, &found.symbol, &found.name);
        let mut metas = self.token_metas.lock();
        if metas.len() >= TOKEN_METAS {
            metas.clear();
        }
        metas.insert(token, meta.clone());
        Ok(meta)
    }

    /// `balanceOf(owner)` at the indexed head. An answer that isn't a uint256 (no code there, a
    /// short or garbled return) counts as none, as a revert does, so one token's contract can't
    /// stop the table from following the chain.
    async fn balance_of(&self, owner: Address, token: Address) -> Result<U256> {
        let data = balanceOfCall { owner }.abi_encode();
        Ok(match self.call_at_head(token, data.into()).await? {
            CallOutcome::Success(out) => balanceOfCall::abi_decode_returns(&out).unwrap_or_default(),
            CallOutcome::Revert(_) => U256::ZERO,
        })
    }

    /// An ERC-1155's `balanceOf(owner, id)` at the indexed head, read as [`Self::balance_of`] reads
    /// an ERC-20's.
    async fn balance_of_id(&self, owner: Address, token: Address, id: U256) -> Result<U256> {
        let data = erc1155::balanceOfCall { owner, id }.abi_encode();
        Ok(match self.call_at_head(token, data.into()).await? {
            CallOutcome::Success(out) => erc1155::balanceOfCall::abi_decode_returns(&out).unwrap_or_default(),
            CallOutcome::Revert(_) => U256::ZERO,
        })
    }

    /// Calls `token` at the index's head, [waiting](Self::at_head) for the node to have it.
    async fn call_at_head(&self, token: Address, data: alloy_primitives::Bytes) -> Result<CallOutcome> {
        self.at_head(|_| self.caller.call(token, data.clone(), BlockRef::IndexedHead)).await
    }

    /// Reads with `read` at the index's head (given it), again while the node says it hasn't the
    /// state, for up to [`HEAD_WAIT`]: the index's head can be a block the node has just
    /// reorganized away, until the index reverts it.
    async fn at_head<T, E, F, Fut>(&self, mut read: F) -> Result<T>
    where
        F: FnMut((u64, B256)) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<T, E>>,
        Error: From<E>,
    {
        let started = Instant::now();
        loop {
            let head = self.head()?;
            match read(head).await.map_err(Error::from) {
                Err(Error::Backend(BackendError::Unavailable(_))) if started.elapsed() < HEAD_WAIT => {
                    tokio::time::sleep(POLL).await;
                }
                r => return r,
            }
        }
    }

    /// `owner`'s pages as the index has them now (none if it holds nothing), and whether the
    /// owners holding state-read tokens changed.
    async fn pages_of(&self, owner: Address) -> Result<(Vec<HoldingsPage>, bool)> {
        let (holdings, from_state) = self.holdings_of(owner).await?;
        let changed = {
            let mut owners = self.state_query_owners.lock();
            if from_state { owners.insert(owner) } else { owners.remove(&owner) }
        };
        Ok((if holdings.is_empty() { Vec::new() } else { HoldingsPage::paginate(holdings)? }, changed))
    }

    /// Keeps the owners holding state-read tokens on disk (written before the update that
    /// relies on them, so a crash leaves the set a superset).
    fn save_state_owners(&self) -> Result<()> {
        let bytes: Vec<u8> = self.state_query_owners.lock().iter().flat_map(|a| a.0.0).collect();
        std::fs::create_dir_all(&self.settings.dir).map_err(|e| Error::Storage(e.to_string()))?;
        write_atomic(&self.settings.dir.join("state-owners"), &bytes)
    }

    /// Writes owners' pages and the head into the holdings table in one update (which commits it
    /// with `follow` and signs the table's root at the head).
    async fn write_owners(
        &self,
        table: &Arc<Table>,
        owners: Vec<(Address, Vec<HoldingsPage>)>,
        head: (u64, B256),
        follow: Follow,
    ) -> Result<UpdateReport> {
        let table = table.clone();
        let signer = self.signer.clone();
        blocking(move || {
            table.update(
                |t| {
                    let mut report = UpdateReport::default();
                    for (owner, pages) in owners {
                        let entries = pages
                            .iter()
                            .enumerate()
                            .map(|(p, page)| Ok((holdings_key(&owner.0.0, p as u16), page.encode()?)))
                            .collect::<Result<Vec<_>>>()?;
                        let r = t.set_owner(&owner_key(owner), entries)?;
                        report.relaid |= r.relaid;
                        report.needs_larger |= r.needs_larger;
                    }
                    t.set_block((head.0, head.1.0));
                    Ok(report)
                },
                |root| Ok(signer.sign(Context::TableRoot, root)?),
                &follow.encode(),
            )
        })
        .await
    }

    /// Applies change-log events to the accounts table; why it must be built again, if it must.
    async fn apply_accounts(
        &self,
        table: &Arc<Table>,
        events: Vec<StoreEvent>,
        follow: Follow,
    ) -> Result<Option<&'static str>> {
        let source = self.source.clone().ok_or(Error::BadRequest("this chain's node can't list its accounts"))?;
        let mut dirty = BTreeSet::new();
        let mut reverted = Vec::new();
        let mut blocks = false;
        for event in events {
            match event {
                StoreEvent::Applied { number, hash, .. } => {
                    blocks = true;
                    let s = source.clone();
                    let Some(changed) = blocking(move || s.changed(number).map_err(Error::from)).await? else {
                        return Ok(Some(PRUNED));
                    };
                    remember(&self.settings.dir, number, hash, &changed)?;
                    reverted.retain(|n| *n != number);
                    dirty.extend(changed);
                }
                StoreEvent::Reverted { number, hash, .. } => {
                    blocks = true;
                    match recall(&self.settings.dir, number, hash) {
                        Some(changed) => {
                            dirty.extend(changed);
                            reverted.push(number);
                        }
                        None => return Ok(Some(UNKNOWN_REVERT)),
                    }
                }
                StoreEvent::Corrected { .. } | StoreEvent::Reset | StoreEvent::Switched { .. } => {}
            }
        }
        if !blocks {
            return Ok(None);
        }
        let report = self.reread_accounts_at_head(table, dirty, follow).await?;
        for n in reverted {
            let _ = std::fs::remove_file(touched_path(&self.settings.dir, n));
        }
        if report.needs_larger {
            return Ok(Some("a bucket outgrew the accounts table's layout"));
        }
        if report.relaid {
            self.resign(TableKind::Accounts)?;
        }
        Ok(None)
    }

    /// Applies change-log events to the holdings table, which then follows from `to` (`from`
    /// until the last of several updates); why it must be built again, if it must.
    async fn apply_holdings(
        &self,
        table: &Arc<Table>,
        events: Vec<StoreEvent>,
        from: Follow,
        to: Follow,
    ) -> Result<Option<&'static str>> {
        let mut dirty = BTreeSet::new();
        let mut switched = BTreeSet::new();
        let mut blocks = 0u64;
        for event in events {
            match event {
                StoreEvent::Applied { owners, .. } => {
                    blocks += 1;
                    dirty.extend(owners);
                }
                StoreEvent::Reverted { owners, .. } | StoreEvent::Corrected { owners } => dirty.extend(owners),
                StoreEvent::Switched { tokens } => switched.extend(tokens),
                StoreEvent::Reset => return Ok(Some(RESET)),
            }
        }
        if !switched.is_empty() {
            let store = self.store.clone();
            dirty.extend(blocking(move || Ok(store.hot().holders_of(&switched)?)).await?);
        }
        let refresh = {
            let mut since = self.blocks_since_refresh.lock();
            *since += blocks;
            if *since >= STATE_QUERY_REFRESH {
                *since = 0;
                true
            } else {
                false
            }
        };
        if refresh {
            dirty.extend(self.state_query_owners.lock().iter().copied());
        }
        let owners: Vec<Address> = dirty.into_iter().collect();
        let chunks: Vec<&[Address]> =
            if owners.is_empty() { vec![&[]] } else { owners.chunks(ENTRIES_PER_UPDATE).collect() };
        let last = chunks.len() - 1;
        for (i, chunk) in chunks.into_iter().enumerate() {
            // a crash before the last update reads these events again
            let follow = if i == last { to } else { from };
            let report = self.write_holders(table, chunk.to_vec(), follow).await?;
            if report.needs_larger {
                return Ok(Some("a bucket outgrew the holdings table's layout"));
            }
            if report.relaid {
                self.resign(TableKind::Holdings)?;
            }
        }
        Ok(None)
    }

    /// Reads `owners` again from the index and writes them, with the index's head, into the
    /// holdings table in one update (committed with `follow`).
    async fn write_holders(&self, table: &Arc<Table>, owners: Vec<Address>, follow: Follow) -> Result<UpdateReport> {
        let owners: BTreeSet<Address> = owners.into_iter().collect();
        let mut pages = Vec::with_capacity(owners.len());
        let mut owners_changed = false;
        for owner in owners {
            let (owner_pages, changed) = self.pages_of(owner).await?;
            owners_changed |= changed;
            pages.push((owner, owner_pages));
        }
        if owners_changed {
            self.save_state_owners()?;
        }
        let head = self.head()?;
        self.write_owners(table, pages, head, follow).await
    }

    /// Builds every enabled table afresh at the index's head and publishes it. ([`Self::run`]
    /// builds, opens, resumes and follows by itself; tests drive the tables with this and
    /// [`Self::apply`].)
    pub async fn build_all(&self) -> Result<()> {
        let (_never, shutdown) = watch::channel(false);
        for kind in self.kinds().collect::<Vec<_>>() {
            TableBuilder::discard(&self.build_dir(kind));
            match self.build(kind, &shutdown).await? {
                Built::Done(table, _) => {
                    self.publish(table)?;
                }
                Built::Stopped => return Err(Error::Internal("a build stopped unasked")),
                Built::Stale(why) => return Err(Error::Failed(why.to_owned())),
            }
        }
        Ok(())
    }

    /// Applies the change log's events up to sequence number `next` to every enabled table;
    /// `false` if one must be built again.
    pub async fn apply(&self, events: Vec<StoreEvent>, next: u64) -> Result<bool> {
        let follow = Follow { log_id: self.store.hot().change_log_id(), seq: next };
        for kind in self.kinds().collect::<Vec<_>>() {
            let table = self.table(kind).ok_or(Error::NotReady)?;
            let rebuild = match kind {
                TableKind::Accounts => self.apply_accounts(&table, events.clone(), follow).await?,
                TableKind::Holdings => self.apply_holdings(&table, events.clone(), follow, follow).await?,
            };
            if rebuild.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Waits `d`; `true` if shutdown came first.
async fn wait(shutdown: &mut watch::Receiver<bool>, d: Duration) -> bool {
    tokio::select! {
        () = tokio::time::sleep(d) => *shutdown.borrow(),
        r = shutdown.changed() => r.is_err() || *shutdown.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, I256, address};
    use alloy_sol_types::SolValue;
    use megarpc_types::{BackendError, BalanceDelta, ChainId, IndexedBlock, SyncState, TokenType};

    use super::*;

    const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
    const ITEMS: Address = address!("0x76BE3b62873462d2142405439777e971754E8E77");
    const GARBLED: Address = address!("0x000000000000000000000000000000000000dEaD");

    /// Answers an ERC-1155's `balanceOf(owner, id)`: 12 of item #3, none of the rest; anything
    /// else with one byte, which isn't a uint256.
    struct Items;

    #[async_trait::async_trait]
    impl ContractCaller for Items {
        async fn call(
            &self,
            _to: Address,
            data: Bytes,
            _at: BlockRef,
        ) -> std::result::Result<CallOutcome, BackendError> {
            Ok(match data.get(..4) {
                Some([0x00, 0xfd, 0xd5, 0x8e]) => {
                    let held = if U256::from_be_slice(&data[36..68]) == U256::from(3) { 12u64 } else { 0 };
                    CallOutcome::Success(U256::from(held).to_be_bytes::<32>().to_vec().into())
                }
                // name() and symbol()
                Some([0x06, 0xfd, 0xde, 0x03]) => {
                    CallOutcome::Success(("Items\n of the realm".to_owned(),).abi_encode_params().into())
                }
                Some([0x95, 0xd8, 0x9b, 0x41]) => CallOutcome::Success(("ITM".to_owned(),).abi_encode_params().into()),
                // uri(id)
                Some([0x0e, 0x89, 0x34, 0x1c]) => {
                    CallOutcome::Success((" https://items.example/{id}.json".to_owned(),).abi_encode_params().into())
                }
                _ => CallOutcome::Success(Bytes::from_static(&[1])),
            })
        }
    }

    /// Fails its first `failing` calls as a node does at a block it has reorganized away, then
    /// answers 7.
    struct Reorged {
        failing: Mutex<u32>,
    }

    #[async_trait::async_trait]
    impl ContractCaller for Reorged {
        async fn call(
            &self,
            _to: Address,
            _data: Bytes,
            _at: BlockRef,
        ) -> std::result::Result<CallOutcome, BackendError> {
            let mut failing = self.failing.lock();
            if *failing > 0 {
                *failing -= 1;
                return Err(BackendError::Unavailable("state at block 1: no state found for block 0x01".into()));
            }
            Ok(CallOutcome::Success(U256::from(7).to_be_bytes::<32>().to_vec().into()))
        }
    }

    #[tokio::test]
    async fn a_read_at_a_head_the_node_reorganized_away_waits_for_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let chain = ChainId::evm(1);
        let store = Arc::new(ChainStore::open(chain, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        let block = IndexedBlock { chain_id: chain, number: 1, ..Default::default() };
        let state = SyncState { chain_id: chain, last_block: 1, ..Default::default() };
        store.apply(std::slice::from_ref(&block), &state, 0).unwrap();
        let keys = crate::keys::ServerKeys::load_or_create(&dir.path().join("keys"), 86_400, 1).unwrap();
        let settings = TableSettings {
            accounts: false,
            holdings: true,
            max_bins_log2: 5,
            stash_bytes: 4096,
            dir: dir.path().join("tables"),
            checkpoint_every: CHECKPOINT_EVERY,
        };
        let caller = Arc::new(Reorged { failing: Mutex::new(3) });
        let tables = ChainTables::new(1, settings, store, None, caller.clone(), keys.signer.clone());
        assert_eq!(tables.balance_of(OWNER, ITEMS).await.unwrap(), U256::from(7));
        assert_eq!(*caller.failing.lock(), 0);
    }

    #[tokio::test]
    async fn holdings_of_tokens_answered_from_state_are_the_states() {
        let dir = tempfile::tempdir().unwrap();
        let chain = ChainId::evm(1);
        let store = Arc::new(ChainStore::open(chain, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        let position = |token, token_type, id: Option<u64>, amount: i64| BalanceDelta {
            chain_id: chain,
            owner: OWNER,
            token_address: token,
            token_id: id.map(U256::from),
            token_type,
            delta: I256::try_from(amount).unwrap(),
            block_number: 1,
        };
        // by the logs: 10 of item #3, 5 of item #4, 7 of an ERC-20 whose balanceOf answers garbage
        let deltas = vec![
            position(ITEMS, TokenType::Erc1155, Some(3), 10),
            position(ITEMS, TokenType::Erc1155, Some(4), 5),
            position(GARBLED, TokenType::Erc20, None, 7),
        ];
        let block = IndexedBlock { chain_id: chain, number: 1, deltas, ..Default::default() };
        let state = SyncState { chain_id: chain, last_block: 1, ..Default::default() };
        store.apply(std::slice::from_ref(&block), &state, 0).unwrap();
        for token in [ITEMS, GARBLED] {
            store.hot().set_balance_source(token, BalanceSource::StateQuery).unwrap();
        }

        let keys = crate::keys::ServerKeys::load_or_create(&dir.path().join("keys"), 86_400, 1).unwrap();
        let settings = TableSettings {
            accounts: false,
            holdings: true,
            max_bins_log2: 5,
            stash_bytes: 4096,
            dir: dir.path().join("tables"),
            checkpoint_every: CHECKPOINT_EVERY,
        };
        let tables = ChainTables::new(1, settings, store.clone(), None, Arc::new(Items), keys.signer.clone());
        let (holdings, from_state) = tables.holdings_of(OWNER).await.unwrap();
        assert!(from_state);
        // item #3 as the state has it, with its contract's metadata (cleaned up); item #4 (none)
        // and the garbled ERC-20 left out
        let meta = Some(TokenMeta { decimals: 0, symbol: "ITM".into(), name: "Items of the realm".into() });
        assert_eq!(
            holdings,
            vec![Holding {
                kind: HoldingKind::Erc1155,
                token: ITEMS.0.0,
                id: vec![3],
                amount: vec![12],
                acquired: 0,
                meta,
                uri: Some("https://items.example/{id}.json".into())
            }]
        );
        // what was read from the contract is kept in the store
        let kept = store.cold().token_metadata(ITEMS).unwrap().unwrap();
        assert_eq!((kept.symbol.as_str(), kept.name.as_str()), ("ITM", "Items\n of the realm"));
    }
}
