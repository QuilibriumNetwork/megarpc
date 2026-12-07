//! A node's first state copied from another reth node's datadir, for a chain whose state is
//! published as a datadir rather than a dump (Mantle's): the source's hashed state at its head
//! (its `HashedAccounts`, `HashedStorages` and `Bytecodes`, which both of reth's storage layouts
//! keep whole), written into the node's storage as its hashed state, with the trie rebuilt and its
//! root checked against the first state's header.
//!
//! Hashed state needs no address or slot preimages, which a state dump does: Mantle's state has
//! accounts whose addresses no node knows (mantle-reth reads those through a patch to reth's
//! provider). The node reads its state hashed (reth's storage v2, megarpc's default), so it reads
//! them as any others. A storage layout that reads state by address can't take this import.
//!
//! The state-root computation is reth's `init_from_state_dump`'s (reth v2.11.0,
//! `crates/storage/db-common/src/init.rs`, MIT OR Apache-2.0), committing as it goes.

use std::path::Path;

use alloy_consensus::Header;
use alloy_primitives::{B256, keccak256};
use eyre::{WrapErr, bail, ensure};
use reth_db::DatabaseEnv;
use reth_db::mdbx::{DatabaseArguments, MaxReadTransactionDuration};
use reth_db_api::cursor::{DbCursorRO, DbCursorRW, DbDupCursorRW};
use reth_db_api::models::ClientVersion;
use reth_db_api::tables;
use reth_db_api::transaction::{DbTx, DbTxMut};
use reth_db_api::Database;
use reth_db_common::init::init_genesis_with_settings;
use reth_node_core::node_config::NodeConfig;
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::SealedHeader;
use reth_provider::{
    BlockNumReader, DBProvider, DatabaseProviderFactory, StageCheckpointWriter, StorageSettingsCache, TrieWriter,
};
use reth_stages_types::{StageCheckpoint, StageId};
use reth_tasks::Runtime;
use reth_trie::{IntermediateStateRootState, StateRoot, StateRootProgress};
use reth_trie_db::DatabaseStateRoot;

/// Written to the datadir once the state is in.
const MARKER: &str = "datadir-state.imported";
/// Written before the import writes anything, and removed with [`MARKER`]'s writing.
const IMPORTING: &str = "datadir-state.importing";

/// Entries written between commits, bounding MDBX's dirty pages.
const COMMIT_EVERY: usize = 100_000;
/// Trie updates kept before the root computation commits its progress (reth's).
const STATE_ROOT_COMMIT_THRESHOLD: u64 = 25_000;

type DbStateRoot<'a, TX, A> =
    StateRoot<reth_trie_db::DatabaseTrieCursorFactory<&'a TX, A>, reth_trie_db::DatabaseHashedCursorFactory<&'a TX>>;

/// What a copy wrote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    pub accounts: u64,
    pub slots: u64,
    pub bytecodes: u64,
}

/// The source datadir's database: its `db` directory, or the directory itself.
fn source_db(source: &Path) -> std::path::PathBuf {
    let db = source.join("db");
    if db.join("mdbx.dat").exists() { db } else { source.to_path_buf() }
}

/// A geth (op-geth) chaindata under `source`, if that's what it is: the directory itself, its
/// `chaindata`, or its `geth/chaindata` (Pebble's `CURRENT` names its manifest).
fn geth_chaindata(source: &Path) -> Option<std::path::PathBuf> {
    [source.to_path_buf(), source.join("chaindata"), source.join("geth").join("chaindata")]
        .into_iter()
        .find(|dir| dir.join("CURRENT").exists() && !dir.join("mdbx.dat").exists())
}

/// Imports `first`'s state, the head state of the reth datadir at `source`, into the node's empty
/// datadir; a no-op once done. The node's chain spec has `first` as its genesis.
pub fn import_datadir_with<N>(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    source: Option<&Path>,
    first: SealedHeader<Header>,
) -> eyre::Result<()>
where
    N: reth_provider::providers::NodeTypesForProvider<
            ChainSpec = OpChainSpec,
            Primitives: reth_primitives_traits::NodePrimitives<BlockHeader = Header>,
        >,
{
    let datadir = config.datadir();
    let marker = datadir.data_dir().join(MARKER);
    if marker.exists() {
        return Ok(());
    }
    let importing = datadir.data_dir().join(IMPORTING);
    if importing.exists() {
        bail!(
            "an earlier import of a datadir's state into {} didn't finish: empty that directory and start again",
            datadir.data_dir().display()
        );
    }
    if !config.storage_settings().use_hashed_state() {
        bail!("a datadir's state goes into a node that reads state hashed (reth's storage v2)");
    }
    let factory = crate::bedrock::factory::<N>(config, db, runtime)?;
    init_genesis_with_settings(&factory, config.storage_settings()).wrap_err("writing the genesis block")?;
    ensure!(
        factory.provider()?.cached_storage_settings().use_hashed_state(),
        "the datadir was made for a node that reads state by address (reth's storage v1): a datadir's state goes \
         into one that reads it hashed"
    );
    let last = factory.provider()?.last_block_number()?;
    if last > first.number {
        // Synced past the first state already.
        return Ok(());
    }
    ensure!(last == first.number, "the datadir holds blocks to {last}, not the first state {}: it must start empty", first.number);
    let Some(source) = source else {
        bail!(
            "chain {} starts from its state at block {}: set execution.state_dump to a reth datadir holding it",
            config.chain.chain(),
            first.number
        );
    };

    let copied = if let Some(chaindata) = geth_chaindata(source) {
        // an op-geth chaindata: its flat state, which must be of the first state's root
        let flat = megarpc_node_core::geth::state::FlatState::open(&chaindata)?;
        let root = flat.root()?;
        ensure!(
            root == first.state_root,
            "{}'s flat state is of root {root}, not block {}'s ({}): its head isn't execution.state_block",
            chaindata.display(),
            first.number,
            first.state_root
        );
        std::fs::write(&importing, "").wrap_err_with(|| format!("writing {}", importing.display()))?;
        tracing::info!(source = %chaindata.display(), block = first.number, "copying an op-geth flat state (this takes a while)");
        copy_geth_state(&flat, &factory)?
    } else {
        std::fs::write(&importing, "").wrap_err_with(|| format!("writing {}", importing.display()))?;
        let source_path = source_db(source);
        // the copy reads the whole state in one transaction; mdbx otherwise ends it after five minutes
        let args = DatabaseArguments::new(ClientVersion::default())
            .with_max_read_transaction_duration(Some(MaxReadTransactionDuration::Unbounded));
        let source_env = reth_db::open_db_read_only(&source_path, args)
            .wrap_err_with(|| format!("opening {} read-only", source_path.display()))?;
        tracing::info!(source = %source_path.display(), block = first.number, "copying a datadir's state (this takes a while)");
        let copied = copy_state(&source_env, &factory)?;
        drop(source_env);
        copied
    };
    tracing::info!(accounts = copied.accounts, slots = copied.slots, bytecodes = copied.bytecodes,
        "state copied; computing its root (this takes a while)");

    {
        let provider_rw = factory.database_provider_rw()?;
        provider_rw.tx_ref().clear::<tables::AccountsTrie>()?;
        provider_rw.tx_ref().clear::<tables::StoragesTrie>()?;
        provider_rw.commit()?;
    }
    let root = state_root(&factory)?;
    if root != first.state_root {
        bail!(
            "{} holds state root {root}, not block {}'s ({}): its head isn't execution.state_block (the datadir must \
             be emptied before another try)",
            source.display(),
            first.number,
            first.state_root
        );
    }
    {
        let provider_rw = factory.database_provider_rw()?;
        for stage in StageId::STATE_REQUIRED {
            provider_rw.save_stage_checkpoint(stage, StageCheckpoint::new(first.number))?;
        }
        provider_rw.commit()?;
    }
    drop(factory);
    std::fs::write(&marker, root.to_string()).wrap_err_with(|| format!("writing {}", marker.display()))?;
    std::fs::remove_file(&importing).wrap_err_with(|| format!("removing {}", importing.display()))?;
    tracing::info!(block = first.number, %root, "state imported");
    Ok(())
}

/// Copies the source's hashed accounts, hashed storage and bytecodes (each checked against its
/// hash) into the node's empty tables, in key order.
pub fn copy_state<PF>(source: &DatabaseEnv, factory: &PF) -> eyre::Result<Copied>
where
    PF: DatabaseProviderFactory<ProviderRW: DBProvider<Tx: DbTxMut>>,
{
    let mut copied = Copied::default();
    let tx = source.tx()?;

    // accounts
    let mut provider_rw = factory.database_provider_rw()?;
    let mut since = 0;
    for entry in tx.cursor_read::<tables::HashedAccounts>()?.walk(None)? {
        let (key, account) = entry?;
        provider_rw.tx_ref().cursor_write::<tables::HashedAccounts>()?.append(key, &account)?;
        copied.accounts += 1;
        since += 1;
        if since >= COMMIT_EVERY {
            provider_rw.commit()?;
            provider_rw = factory.database_provider_rw()?;
            since = 0;
        }
    }
    provider_rw.commit()?;

    // storage
    let mut provider_rw = factory.database_provider_rw()?;
    let mut since = 0;
    let mut cursor = tx.cursor_dup_read::<tables::HashedStorages>()?;
    for entry in cursor.walk(None)? {
        let (key, slot) = entry?;
        provider_rw.tx_ref().cursor_dup_write::<tables::HashedStorages>()?.append_dup(key, slot)?;
        copied.slots += 1;
        since += 1;
        if since >= COMMIT_EVERY {
            provider_rw.commit()?;
            provider_rw = factory.database_provider_rw()?;
            since = 0;
        }
    }
    provider_rw.commit()?;

    // code
    let mut provider_rw = factory.database_provider_rw()?;
    let mut since = 0;
    for entry in tx.cursor_read::<tables::Bytecodes>()?.walk(None)? {
        let (hash, code) = entry?;
        let actual = keccak256(code.original_byte_slice());
        ensure!(actual == hash, "the source's bytecode under {hash} hashes to {actual}");
        provider_rw.tx_ref().put::<tables::Bytecodes>(hash, code)?;
        copied.bytecodes += 1;
        since += 1;
        if since >= COMMIT_EVERY {
            provider_rw.commit()?;
            provider_rw = factory.database_provider_rw()?;
            since = 0;
        }
    }
    provider_rw.commit()?;
    Ok(copied)
}

/// Copies a geth database's flat state (accounts and slots by hash, code by hash, checked) into
/// the node's empty hashed tables, in key order: an op-geth chaindata as a first state.
pub fn copy_geth_state<PF>(flat: &megarpc_node_core::geth::state::FlatState, factory: &PF) -> eyre::Result<Copied>
where
    PF: DatabaseProviderFactory<ProviderRW: DBProvider<Tx: DbTxMut>>,
{
    let mut copied = Copied::default();
    let mut accounts = flat.accounts()?;
    let mut codes = std::collections::BTreeSet::new();
    let mut provider_rw = factory.database_provider_rw()?;
    let mut since = 0;
    while let Some((hash, account)) = accounts.next_account()? {
        let bytecode_hash = account.has_code().then_some(account.code_hash);
        #[allow(clippy::needless_update)] // the extension field exists when reth's `account-ext` is on
        let entry = reth_primitives_traits::Account {
            nonce: account.nonce,
            balance: account.balance,
            bytecode_hash,
            ..Default::default()
        };
        provider_rw.tx_ref().cursor_write::<tables::HashedAccounts>()?.append(hash, &entry)?;
        copied.accounts += 1;
        since += 1;
        if account.has_storage() {
            while let Some((slot, value)) = accounts.next_slot(hash)? {
                let entry = reth_primitives_traits::StorageEntry { key: slot, value };
                provider_rw.tx_ref().cursor_dup_write::<tables::HashedStorages>()?.append_dup(hash, entry)?;
                copied.slots += 1;
                since += 1;
            }
        }
        if let Some(code_hash) = bytecode_hash
            && codes.insert(code_hash)
        {
            let code = flat.code(code_hash)?;
            provider_rw.tx_ref().put::<tables::Bytecodes>(code_hash, reth_primitives_traits::Bytecode::new_raw(code))?;
            copied.bytecodes += 1;
        }
        if since >= COMMIT_EVERY {
            provider_rw.commit()?;
            provider_rw = factory.database_provider_rw()?;
            since = 0;
        }
    }
    provider_rw.commit()?;
    ensure!(accounts.orphan_slots == 0, "the flat state has {} slots of accounts it doesn't hold", accounts.orphan_slots);
    Ok(copied)
}

/// The state root of the node's hashed state, its trie written as it's computed (reth's
/// `compute_state_root_chunked`).
pub fn state_root<PF>(factory: &PF) -> eyre::Result<B256>
where
    PF: DatabaseProviderFactory<ProviderRW: DBProvider<Tx: DbTxMut> + TrieWriter + StorageSettingsCache>,
{
    let provider_rw = factory.database_provider_rw()?;
    reth_trie_db::with_adapter!(&provider_rw, |A| {
        drop(provider_rw);
        state_root_inner::<PF, A>(factory)
    })
}

fn state_root_inner<PF, A>(factory: &PF) -> eyre::Result<B256>
where
    PF: DatabaseProviderFactory<ProviderRW: DBProvider<Tx: DbTxMut> + TrieWriter + StorageSettingsCache>,
    A: reth_trie_db::TrieTableAdapter,
{
    let mut intermediate: Option<IntermediateStateRootState> = None;
    loop {
        let provider_rw = factory.database_provider_rw()?;
        let tx = provider_rw.tx_ref();
        let computer = DbStateRoot::<_, A>::from_tx(tx)
            .with_intermediate_state(intermediate.take())
            .with_threshold(STATE_ROOT_COMMIT_THRESHOLD);
        match computer.root_with_progress()? {
            StateRootProgress::Progress(state, _, updates) => {
                provider_rw.write_trie_updates(updates)?;
                tracing::info!(last_account_key = %state.account_root_state.last_hashed_key, "computing the state root");
                intermediate = Some(*state);
                provider_rw.commit()?;
            }
            StateRootProgress::Complete(root, _, updates) => {
                provider_rw.write_trie_updates(updates)?;
                provider_rw.commit()?;
                return Ok(root);
            }
        }
    }
}
