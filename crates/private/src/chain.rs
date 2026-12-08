//! One chain's private tables and the tasks that keep them at the index's block.
//!
//! - The **accounts** table is read from the chain's node: a full scan of its hashed account state
//!   when the table is built, then, block by block, the accounts each block's change set names,
//!   re-read at the index's block.
//! - The **holdings** table is read from the index (the hot store), owner by owner, as the API's
//!   `megarpc_getHoldings` reads it; the store's change log names the owners each block touched.
//!
//! Each table follows the store's change log on its own ([`ChainTables::run`]), so it's at the
//! block the index has applied (within a poll of it), and one table being built doesn't hold the
//! other back.
//!
//! **Restarts.** Tables, builds and each table's place in the change log are kept on disk, and the
//! store keeps its change log across restarts: after a restart each table opens as it was and
//! catches up from the log, and a build that was interrupted resumes from its last checkpoint. A
//! failed update is retried from the table on disk, which is consistent at every step. A table is
//! built again only when it can't catch up: the change log or the node's change sets no longer
//! reach back to it, a block was reverted whose changes it doesn't know, a bucket outgrew its
//! layout, or holdings changed in ways only reading them all again finds.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use megarpc_private_proto::signed::{Context, Signed, Signer};
use megarpc_private_proto::tables::{
    AccountRecord, Holding, HoldingKind, HoldingsPage, TableKind, account_key, holdings_key,
};
use megarpc_store::{BalanceSource, ChainStore, StoreEvent};
use megarpc_types::{AccountSource, AccountView, BlockRef, CallOutcome, ContractCaller};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::table::{LayoutSpec, Resumed, Table, TableBuilder, UpdateReport, write_atomic};
use crate::{Error, Result};

sol! {
    function balanceOf(address owner) returns (uint256);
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
    log_id: [u8; 16],
    /// The change log's next event when the build began: the table follows from there.
    start_seq: u64,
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
}

impl std::fmt::Debug for ChainTables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainTables").field("chain_id", &self.chain_id).finish_non_exhaustive()
    }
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
                match follow {
                    Some(follow) if self.can_follow(&follow)? => {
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
                    // it can't catch up: serve it while another is built
                    _ => {
                        self.publish(table)?;
                    }
                }
            }
        } else if self.table(kind).is_none()
            && let Some((table, _)) = self.open_latest(kind).await?
        {
            self.publish(table)?;
        }
        match self.build(kind, shutdown).await? {
            Some((table, seq)) => {
                let old = self.publish(table.clone())?;
                self.remove_others(kind, &table, old.as_deref());
                Ok(Step::Started(seq))
            }
            None => Ok(Step::Stopped),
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
            return Ok(Step::Rebuild("it fell behind the store's change log"));
        };
        if events.is_empty() {
            return Ok(Step::Idle);
        }
        let table = self.table(kind).ok_or(Error::NotReady)?;
        if table.is_broken() {
            return Err(Error::Failed("its last update didn't reach the disk".into()));
        }
        let follow = Follow { log_id: hot.change_log_id(), seq: next };
        let rebuild = match kind {
            TableKind::Accounts => self.apply_accounts(&table, events, follow).await?,
            TableKind::Holdings => self.apply_holdings(&table, events, follow).await?,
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
    /// catch up; `None` if shutdown came first. The table follows from where the build began.
    async fn build(&self, kind: TableKind, shutdown: &watch::Receiver<bool>) -> Result<Option<(Arc<Table>, u64)>> {
        let dir = self.build_dir(kind);
        let hot = self.store.hot();
        let resumed = {
            let (d, out) = (dir.clone(), self.settings.dir.clone());
            match blocking(move || TableBuilder::resume(&d, &out)).await {
                Ok(Some((stage, extra))) => match Progress::decode(&extra) {
                    Some(progress) if self.resumable(kind, &progress).await? => Some((stage, progress)),
                    _ => {
                        tracing::info!(
                            chain = self.chain_id,
                            table = kind.as_str(),
                            "an earlier build can't catch up any more; starting over"
                        );
                        None
                    }
                },
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(chain = self.chain_id, table = kind.as_str(), error = %e, "an earlier build doesn't resume; starting over");
                    None
                }
            }
        };
        let (stage, mut progress) = match resumed {
            Some((stage, progress)) => {
                tracing::info!(chain = self.chain_id, table = kind.as_str(), "resuming a private table's build");
                (stage, progress)
            }
            None => {
                let progress =
                    Progress { log_id: hot.change_log_id(), start_seq: hot.change_seq(), ..Default::default() };
                let (d, out, chain_id) = (dir.clone(), self.settings.dir.clone(), self.chain_id);
                let builder = blocking(move || TableBuilder::create(&d, &out, kind, chain_id)).await?;
                (Resumed::Adding(builder), progress)
            }
        };
        let started = std::time::Instant::now();
        let table = match stage {
            Resumed::Laid(table) => table,
            Resumed::Laying(builder) => match self.lay_out(builder, &progress, shutdown).await? {
                Some(table) => table,
                None => return Ok(None),
            },
            Resumed::Adding(builder) => {
                let (builder, finished) = match kind {
                    TableKind::Accounts => self.add_accounts(builder, &mut progress, shutdown).await?,
                    TableKind::Holdings => self.add_holdings(builder, &mut progress, shutdown).await?,
                };
                if !finished {
                    return Ok(None);
                }
                match self.lay_out(builder, &progress, shutdown).await? {
                    Some(table) => table,
                    None => return Ok(None),
                }
            }
        };
        let table = Arc::new(table);
        // bring it to the index's head; it follows the log from where the build began
        let follow = Follow { log_id: progress.log_id, seq: progress.start_seq };
        let head = self.head()?;
        match kind {
            TableKind::Accounts => {
                let source =
                    self.source.clone().ok_or(Error::BadRequest("this chain's node can't list its accounts"))?;
                // the scan read state at or after `first_block`; accounts changed between it and
                // the index's head are read again at the head
                let first = progress.first_block.unwrap_or(head.0);
                let (low, high) = (first.min(head.0), first.max(head.0));
                let dirty = blocking(move || {
                    let mut dirty = BTreeSet::new();
                    for n in low + 1..=high {
                        match source.changed(n)? {
                            Some(addresses) => dirty.extend(addresses),
                            None => return Err(Error::Failed(format!("block {n}'s account changes are pruned"))),
                        }
                    }
                    Ok(dirty)
                })
                .await?;
                self.reread_accounts(&table, dirty, head, follow).await?;
            }
            TableKind::Holdings => {
                *self.state_query_owners.lock() = progress.state_owners.iter().map(|a| Address::from(*a)).collect();
                self.save_state_owners()?;
                self.write_owners(&table, Vec::new(), head, follow).await?;
            }
        }
        TableBuilder::discard(&dir);
        tracing::info!(
            chain = self.chain_id,
            table = kind.as_str(),
            entries = table.len(),
            buckets = table.shape().buckets,
            bins = table.shape().pir.records(),
            disk_bytes = table.disk_bytes(),
            block = head.0,
            elapsed = ?started.elapsed(),
            "private table built"
        );
        Ok(Some((table, progress.start_seq)))
    }

    /// Whether an earlier build can still be finished and catch up.
    async fn resumable(&self, kind: TableKind, progress: &Progress) -> Result<bool> {
        let hot = self.store.hot();
        if progress.log_id != hot.change_log_id() || hot.changes_since(progress.start_seq, 0)?.is_none() {
            return Ok(false);
        }
        if kind == TableKind::Accounts
            && let (Some(first), Some(source)) = (progress.first_block, self.source.clone())
        {
            return blocking(move || Ok(source.changed(first + 1)?.is_some())).await;
        }
        Ok(true)
    }

    /// Adds every account of the node's state after the build's cursor, saving progress every
    /// `checkpoint_every` accounts; whether it got to the end (else shutdown came).
    async fn add_accounts(
        &self,
        builder: TableBuilder,
        progress: &mut Progress,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<(TableBuilder, bool)> {
        let source = self.source.clone().ok_or(Error::BadRequest("this chain's node can't list its accounts"))?;
        let every = self.settings.checkpoint_every.max(1);
        let stop = shutdown.clone();
        let p = std::mem::take(progress);
        let (builder, p, finished) = blocking(move || {
            let (mut builder, mut p) = (builder, p);
            // before reading, so a scan cut short still knows the oldest state it read
            let block = source.state_block()?;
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
                    Ok(()) => !*stop.borrow(),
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
    /// owners; whether it got to the end (else shutdown came).
    async fn add_holdings(
        &self,
        mut builder: TableBuilder,
        progress: &mut Progress,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<(TableBuilder, bool)> {
        let hot = self.store.hot();
        let every = self.settings.checkpoint_every.max(1);
        let mut since = 0;
        loop {
            if *shutdown.borrow() {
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
                for (p, page) in HoldingsPage::paginate(holdings).iter().enumerate() {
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
    /// shutdown came first.
    async fn lay_out(
        &self,
        builder: TableBuilder,
        progress: &Progress,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<Option<Table>> {
        let head = self.head()?;
        let spec = LayoutSpec {
            epoch: now_millis(),
            max_bins_log2: self.settings.max_bins_log2,
            growth: GROWTH,
            stash_bytes: self.settings.stash_bytes,
            block: (head.0, head.1.0),
        };
        let extra = progress.encode();
        let stop = shutdown.clone();
        blocking(move || builder.finish(&spec, &extra, &|| *stop.borrow())).await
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

    /// An owner's holdings as `megarpc_getHoldings` lists them (without the native balance), and
    /// whether any comes from state.
    async fn holdings_of(&self, owner: Address) -> Result<(Vec<Holding>, bool)> {
        let hot = self.store.hot();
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
            out.push(Holding {
                kind: HoldingKind::Erc1155,
                token: p.token_address.0.0,
                id: trimmed(p.token_id),
                amount: trimmed(balance),
                acquired: 0,
            });
        }
        for n in hot.nfts_for_owner(owner)? {
            out.push(Holding {
                kind: HoldingKind::Erc721,
                token: n.token_address.0.0,
                id: trimmed(n.token_id),
                amount: Vec::new(),
                acquired: n.block_number,
            });
        }
        Ok((out, from_state))
    }

    /// `balanceOf(owner)` at the indexed head. An answer that isn't a uint256 (no code there, a
    /// short or garbled return) counts as none, as a revert does, so one token's contract can't
    /// stop the table from following the chain.
    async fn balance_of(&self, owner: Address, token: Address) -> Result<U256> {
        let data = balanceOfCall { owner }.abi_encode();
        Ok(match self.caller.call(token, data.into(), BlockRef::IndexedHead).await? {
            CallOutcome::Success(out) => balanceOfCall::abi_decode_returns(&out).unwrap_or_default(),
            CallOutcome::Revert(_) => U256::ZERO,
        })
    }

    /// An ERC-1155's `balanceOf(owner, id)` at the indexed head, read as [`Self::balance_of`] reads
    /// an ERC-20's.
    async fn balance_of_id(&self, owner: Address, token: Address, id: U256) -> Result<U256> {
        let data = erc1155::balanceOfCall { owner, id }.abi_encode();
        Ok(match self.caller.call(token, data.into(), BlockRef::IndexedHead).await? {
            CallOutcome::Success(out) => erc1155::balanceOfCall::abi_decode_returns(&out).unwrap_or_default(),
            CallOutcome::Revert(_) => U256::ZERO,
        })
    }

    /// `owner`'s pages as the index has them now (none if it holds nothing), and whether the
    /// owners holding state-read tokens changed.
    async fn pages_of(&self, owner: Address) -> Result<(Vec<HoldingsPage>, bool)> {
        let (holdings, from_state) = self.holdings_of(owner).await?;
        let changed = {
            let mut owners = self.state_query_owners.lock();
            if from_state { owners.insert(owner) } else { owners.remove(&owner) }
        };
        Ok((if holdings.is_empty() { Vec::new() } else { HoldingsPage::paginate(holdings) }, changed))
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
                        // the owner's page count as the table has it (page 0 records it)
                        let old = match t.get(&holdings_key(&owner.0.0, 0))? {
                            Some(first) => HoldingsPage::decode(&first)?.pages,
                            None => 0,
                        };
                        for (p, page) in pages.iter().enumerate() {
                            let r = t.upsert(holdings_key(&owner.0.0, p as u16), Some(page.encode()?))?;
                            report.relaid |= r.relaid;
                            report.needs_larger |= r.needs_larger;
                        }
                        for p in pages.len() as u16..old {
                            t.upsert(holdings_key(&owner.0.0, p), None)?;
                        }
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

    fn touched_path(&self, number: u64) -> PathBuf {
        self.settings.dir.join("touched").join(number.to_string())
    }

    /// Keeps a block's changed accounts on disk, for when it's reverted.
    fn remember(&self, number: u64, hash: B256, changed: &[Address]) -> Result<()> {
        let path = self.touched_path(number);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| Error::Storage(e.to_string()))?;
        }
        let mut bytes = hash.to_vec();
        for a in changed {
            bytes.extend_from_slice(a.as_slice());
        }
        write_atomic(&path, &bytes)?;
        if let Some(old) = number.checked_sub(REMEMBERED_BLOCKS) {
            let _ = std::fs::remove_file(self.touched_path(old));
        }
        Ok(())
    }

    /// The accounts block `number` (with `hash`) changed, if remembered.
    fn recall(&self, number: u64, hash: B256) -> Option<Vec<Address>> {
        let bytes = std::fs::read(self.touched_path(number)).ok()?;
        let (h, rest) = bytes.split_at_checked(32)?;
        (h == hash.as_slice()).then(|| addresses(rest)).flatten()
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
                        return Ok(Some("a block's account changes are pruned from the node"));
                    };
                    self.remember(number, hash, &changed)?;
                    reverted.retain(|n| *n != number);
                    dirty.extend(changed);
                }
                StoreEvent::Reverted { number, hash, .. } => {
                    blocks = true;
                    match self.recall(number, hash) {
                        Some(changed) => {
                            dirty.extend(changed);
                            reverted.push(number);
                        }
                        None => return Ok(Some("a block was reverted whose account changes it doesn't know")),
                    }
                }
                StoreEvent::Corrected { .. } | StoreEvent::Reset => {}
            }
        }
        if !blocks {
            return Ok(None);
        }
        let head = self.head()?;
        let report = self.reread_accounts(table, dirty, head, follow).await?;
        for n in reverted {
            let _ = std::fs::remove_file(self.touched_path(n));
        }
        if report.needs_larger {
            return Ok(Some("a bucket outgrew the accounts table's layout"));
        }
        if report.relaid {
            self.resign(TableKind::Accounts)?;
        }
        Ok(None)
    }

    /// Applies change-log events to the holdings table; why it must be built again, if it must.
    async fn apply_holdings(
        &self,
        table: &Arc<Table>,
        events: Vec<StoreEvent>,
        follow: Follow,
    ) -> Result<Option<&'static str>> {
        let mut dirty = BTreeSet::new();
        let mut blocks = 0u64;
        for event in events {
            match event {
                StoreEvent::Applied { owners, .. } => {
                    blocks += 1;
                    dirty.extend(owners);
                }
                StoreEvent::Reverted { owners, .. } | StoreEvent::Corrected { owners } => dirty.extend(owners),
                StoreEvent::Reset => return Ok(Some("holdings changed in ways only reading them all again finds")),
            }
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
        let mut pages = Vec::with_capacity(dirty.len());
        let mut owners_changed = false;
        for owner in dirty {
            let (owner_pages, changed) = self.pages_of(owner).await?;
            owners_changed |= changed;
            pages.push((owner, owner_pages));
        }
        if owners_changed {
            self.save_state_owners()?;
        }
        let head = self.head()?;
        let report = self.write_owners(table, pages, head, follow).await?;
        if report.needs_larger {
            return Ok(Some("a bucket outgrew the holdings table's layout"));
        }
        if report.relaid {
            self.resign(TableKind::Holdings)?;
        }
        Ok(None)
    }

    /// Builds every enabled table afresh at the index's head and publishes it. ([`Self::run`]
    /// builds, opens, resumes and follows by itself; tests drive the tables with this and
    /// [`Self::apply`].)
    pub async fn build_all(&self) -> Result<()> {
        let (_never, shutdown) = watch::channel(false);
        for kind in self.kinds().collect::<Vec<_>>() {
            TableBuilder::discard(&self.build_dir(kind));
            let (table, _) = self.build(kind, &shutdown).await?.ok_or(Error::Internal("a build stopped unasked"))?;
            self.publish(table)?;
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
                TableKind::Holdings => self.apply_holdings(&table, events.clone(), follow).await?,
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
                _ => CallOutcome::Success(Bytes::from_static(&[1])),
            })
        }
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
        let tables = ChainTables::new(1, settings, store, None, Arc::new(Items), keys.signer.clone());
        let (holdings, from_state) = tables.holdings_of(OWNER).await.unwrap();
        assert!(from_state);
        // item #3 as the state has it; item #4 (none) and the garbled ERC-20 left out
        assert_eq!(
            holdings,
            vec![Holding { kind: HoldingKind::Erc1155, token: ITEMS.0.0, id: vec![3], amount: vec![12], acquired: 0 }]
        );
    }
}
