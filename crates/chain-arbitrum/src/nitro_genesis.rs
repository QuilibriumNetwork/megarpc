//! Arbitrum One's start: its state at Nitro's genesis, imported once (as OP Mainnet's at Bedrock,
//! `chain-op`'s `bedrock.rs`, which this follows). Classic ran on the AVM and isn't executed: the
//! chain below Nitro's genesis is placeholder headers, Nitro's genesis header is appended, and
//! the dump's accounts are written at it and checked against its state root.
//!
//! The state comes from geth's `dump --iterative` (a root line, then one account a line) or,
//! as Arbitrum publishes it, from a Nitro database (`snapshot.arbitrum.foundation/arb1/
//! nitro-genesis-pebble.tar`, extracted: Pebble, read by [`crate::snapshot`]). That database
//! keeps geth's flat state, accounts and slots keyed by their hashes, and no preimages, so its
//! accounts go into reth's hashed tables only (storage v2's state; see [`import_flat_state`]).
//! Neither needs trusting: its root must be the header's, and so must the root of its accounts.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_consensus::Header;
use alloy_genesis::GenesisAccount;
use alloy_primitives::map::B256Set;
use alloy_primitives::{Address, B256, keccak256};
use eyre::{WrapErr, bail};
use reth_chainspec::EthChainSpec;
use reth_config::config::EtlConfig;
use reth_db::DatabaseEnv;
use reth_db_api::tables;
use reth_db_api::transaction::{DbTx, DbTxMut};
use reth_db_common::init::{init_from_state_dump, init_genesis_with_settings};
use reth_node_api::NodeTypesWithDBAdapter;
use reth_node_core::node_config::NodeConfig;
use reth_primitives_traits::SealedHeader;
use reth_primitives_traits::{Account, Bytecode, StorageEntry};
use reth_provider::providers::RocksDBProvider;
use reth_provider::{
    BlockNumReader, DBProvider, DatabaseProviderFactory, ProviderFactory, StaticFileProviderBuilder,
    StaticFileProviderFactory, StaticFileWriter, StoragePath, StorageSettingsCache,
};
use reth_provider::{PruneCheckpointWriter, StageCheckpointWriter, StaticFileSegment, TrieWriter};
use reth_prune_types::{PruneCheckpoint, PruneSegment};
use reth_stages::stages::slot_preimages::SlotPreimages;
use reth_stages::{StageCheckpoint, StageId};
use reth_tasks::Runtime;
use reth_trie::{IntermediateStateRootState, StateRoot, StateRootProgress};
use reth_trie_db::{DatabaseHashedCursorFactory, DatabaseStateRoot, DatabaseTrieCursorFactory};
use serde::Deserialize;

use crate::node::ArbNode;
use crate::snapshot::state::FlatState;
use crate::spec::ArbChainSpec;

const MARKER: &str = "nitro-genesis-state.imported";

/// Written to the datadir before the import writes anything, and removed with [`MARKER`]'s
/// writing: found at a start, an import stopped part way (a crash, or a dump whose accounts
/// didn't add up to its root), and what it wrote can't be built on.
const IMPORTING: &str = "nitro-genesis-state.importing";

/// The magic number zstd frames start with.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

type Factory = ProviderFactory<NodeTypesWithDBAdapter<ArbNode, DatabaseEnv>>;

/// Where the state comes from.
enum Source {
    /// geth's `dump --iterative`: accounts by address.
    Dump(PathBuf),
    /// A Nitro database's flat state: accounts by hash.
    Database(FlatState),
}

/// A dump file, or a Nitro database: `l2chaindata` itself or the extracted snapshot holding it.
fn source(path: &Path) -> eyre::Result<Source> {
    if !path.is_dir() {
        return Ok(Source::Dump(path.to_path_buf()));
    }
    let dir = if path.join("CURRENT").exists() { path.to_path_buf() } else { path.join("l2chaindata") };
    if !dir.join("CURRENT").exists() {
        bail!("{} is a directory but not a Nitro database (no CURRENT, nor l2chaindata/CURRENT)", path.display());
    }
    Ok(Source::Database(FlatState::open(&dir)?))
}

/// Makes sure the node has the state at `transition` (Nitro's genesis), importing it from `dump`
/// (a JSON line with the state root, then one per account; or a Nitro database) into an empty
/// datadir. A no-op once imported, or for a datadir already past it.
pub fn import(
    config: &NodeConfig<ArbChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    dump: Option<&Path>,
    transition: SealedHeader<Header>,
) -> eyre::Result<()> {
    let datadir = config.datadir();
    let marker = datadir.data_dir().join(MARKER);
    if marker.exists() {
        return Ok(());
    }
    let importing = datadir.data_dir().join(IMPORTING);
    if importing.exists() {
        bail!(
            "an earlier import of the state dump into {} didn't finish: empty that directory and start again",
            datadir.data_dir().display()
        );
    }
    // The factory holds the static files and RocksDB open: it is dropped before the node opens
    // them.
    let factory = factory(config, db, runtime)?;
    init_genesis_with_settings(&factory, config.storage_settings()).wrap_err("writing the genesis block")?;

    let last = factory.provider()?.last_block_number()?;
    if last > transition.number {
        // Synced past the transition already.
        return Ok(());
    }
    let (number, state_root) = (transition.number, transition.state_root);
    let Some(dump) = dump else {
        bail!(
            "chain {} starts from its state at block {number}: set execution.state_dump to a dump of it \
             (geth's `dump --iterative` of it) or to a Nitro database holding it",
            config.chain.chain(),
        );
    };
    if last != 0 && last != number {
        bail!("the datadir holds blocks to {last}, below the transition block {number}: it must start empty");
    }
    // A dump of some other state is turned away before anything is written.
    let source = source(dump)?;
    let root = match &source {
        Source::Dump(path) => dump_root(path)?,
        Source::Database(state) => state.root()?,
    };
    if root != transition.state_root {
        bail!("{} is a dump of state root {root}, not of block {number}'s ({})", dump.display(), transition.state_root);
    }
    if matches!(source, Source::Database(_)) && !factory.provider()?.cached_storage_settings().use_hashed_state() {
        bail!(
            "a Nitro database's accounts are known only by their hashes: importing it needs reth's v2 storage (hashed state)"
        );
    }

    std::fs::write(&importing, "").wrap_err_with(|| format!("writing {}", importing.display()))?;
    if last == 0 {
        tracing::info!(block = number, "filling the chain below the transition block with placeholder headers");
        let provider_rw = factory.database_provider_rw()?;
        reth_cli_commands::init_state::without_evm::setup_without_evm(&provider_rw, transition, |number| Header {
            number,
            ..Default::default()
        })?;
        // The transition header must be readable before the state goes in.
        provider_rw.static_file_provider().commit()?;
        provider_rw.commit()?;
    }

    tracing::info!(dump = %dump.display(), block = number, "importing the state dump (this takes a while)");
    let root = match source {
        Source::Dump(dump) => {
            let etl = EtlConfig { dir: Some(EtlConfig::from_datadir(datadir.data_dir())), ..Default::default() };
            let root = init_from_state_dump(open_dump(&dump)?, &factory, etl)
                .wrap_err("importing the state dump (the datadir must be emptied before another try)")?;
            let provider = factory.provider()?;
            if provider.cached_storage_settings().use_hashed_state() {
                seed_slot_preimages(&provider.storage_path().join("preimage"), &dump)?;
            }
            root
        }
        Source::Database(state) => import_flat_state(&factory, &state, number, state_root)
            .wrap_err("importing Nitro's database (the datadir must be emptied before another try)")?,
    };
    drop(factory);

    std::fs::write(&marker, root.to_string()).wrap_err_with(|| format!("writing {}", marker.display()))?;
    std::fs::remove_file(&importing).wrap_err_with(|| format!("removing {}", importing.display()))?;
    tracing::info!(block = number, %root, "state imported");
    Ok(())
}

/// Entries written between commits (a few in tests, so they commit too).
const COMMIT_EVERY: usize = if cfg!(test) { 2 } else { 1_000_000 };

type ProviderRw = reth_provider::DatabaseProvider<
    <DatabaseEnv as reth_db_api::Database>::TXMut,
    NodeTypesWithDBAdapter<ArbNode, DatabaseEnv>,
>;

/// The open transaction of a chunked write.
fn open(provider_rw: &Option<ProviderRw>) -> &ProviderRw {
    provider_rw.as_ref().expect("a transaction is open between commits")
}

/// Writes a Nitro database's flat state at block `number` (of state root `expected`):
/// accounts, slots and code into the hashed tables, which storage v2 reads state from. With no address known, nothing keyed by
/// address can be written (plain state, changesets, history), so:
/// - every block's changesets to the transition's are empty;
/// - account and storage history count as pruned below the transition: a later read that finds
///   no history for a key (untouched since) then reads the state, and one whose first write came
///   after the block read reads that write's changeset (its value before), not "absent";
/// - no slot preimages are seeded (for pre-Cancun wipes in the execution stage, which this
///   node's engine-driven sync doesn't run).
///
/// The trie is then built from the hashed state, and its root must be the header's.
fn import_flat_state(factory: &Factory, state: &FlatState, number: u64, expected: B256) -> eyre::Result<B256> {
    let provider_rw = factory.database_provider_rw()?;
    let tx = provider_rw.tx_ref();
    if tx.entries::<tables::HashedAccounts>()? != 0 || tx.entries::<tables::HashedStorages>()? != 0 {
        bail!("the datadir already holds state");
    }
    empty_changesets(&provider_rw, number)?;
    provider_rw.static_file_provider().commit()?;
    provider_rw.commit()?;

    let mut accounts = state.accounts()?;
    let mut provider_rw = Some(factory.database_provider_rw()?);
    let (mut written, mut slots, mut codes, mut pending) = (0u64, 0u64, 0u64, 0usize);
    let mut seen_code = B256Set::default();
    // MDBX has one writer at a time: a chunk is committed before the next transaction opens.
    let commit = |provider_rw: &mut Option<ProviderRw>, pending: &mut usize| -> eyre::Result<()> {
        if *pending >= COMMIT_EVERY {
            provider_rw.take().expect("a transaction is open between commits").commit()?;
            *provider_rw = Some(factory.database_provider_rw()?);
            *pending = 0;
        }
        Ok(())
    };
    while let Some((hash, account)) = accounts.next_account()? {
        let bytecode_hash = account.has_code().then_some(account.code_hash);
        if let Some(code_hash) = bytecode_hash
            && seen_code.insert(code_hash)
        {
            let code = state.code(code_hash)?;
            open(&provider_rw).tx_ref().put::<tables::Bytecodes>(code_hash, Bytecode::new_raw(code))?;
            codes += 1;
        }
        // Defaults fill what features add (Avalanche's `account-ext`, in a workspace build),
        // unused here; built alone, there's nothing to fill.
        #[allow(clippy::needless_update)]
        let entry = Account { nonce: account.nonce, balance: account.balance, bytecode_hash, ..Default::default() };
        open(&provider_rw).tx_ref().put::<tables::HashedAccounts>(hash, entry)?;
        let mut account_slots = 0u64;
        while let Some((slot, value)) = accounts.next_slot(hash)? {
            open(&provider_rw).tx_ref().put::<tables::HashedStorages>(hash, StorageEntry { key: slot, value })?;
            account_slots += 1;
            pending += 1;
            commit(&mut provider_rw, &mut pending)?;
        }
        if (account_slots > 0) != account.has_storage() {
            bail!("account {hash} has {account_slots} slots but storage root {}", account.storage_root);
        }
        slots += account_slots;
        written += 1;
        pending += 1;
        commit(&mut provider_rw, &mut pending)?;
        if written.is_multiple_of(1_000_000) {
            let progress =
                f64::from(u32::from_be_bytes(hash[..4].try_into().expect("four bytes"))) / f64::from(u32::MAX);
            tracing::info!(
                accounts = written,
                slots,
                codes,
                progress = format!("{:.1}%", progress * 100.0),
                "importing accounts"
            );
        }
    }
    provider_rw.take().expect("a transaction is open between commits").commit()?;
    if accounts.orphan_slots > 0 || accounts.odd_keys > 0 {
        tracing::warn!(
            orphan_slots = accounts.orphan_slots,
            odd_keys = accounts.odd_keys,
            "flat-state entries skipped"
        );
    }
    tracing::info!(accounts = written, slots, codes, "accounts written; building the trie (this takes a while)");

    let root = state_root(factory)?;
    if root != expected {
        bail!("the database's accounts make state root {root}, not block {number}'s ({expected})");
    }
    let provider_rw = factory.database_provider_rw()?;
    if let Some(below) = number.checked_sub(1) {
        for segment in [PruneSegment::AccountHistory, PruneSegment::StorageHistory] {
            provider_rw.save_prune_checkpoint(segment, PruneCheckpoint::pruned_through(below))?;
        }
    }
    for stage in StageId::STATE_REQUIRED {
        provider_rw.save_stage_checkpoint(stage, StageCheckpoint::new(number))?;
    }
    provider_rw.commit()?;
    Ok(root)
}

/// Empty account and storage changesets for every block to `number`, `number`'s begun (as
/// reth's v2 dump import lays them out, less the entries). Changeset files below `number`'s
/// range, holding only the genesis block's, are dropped first rather than padded across.
fn empty_changesets<P>(provider_rw: &P, number: u64) -> eyre::Result<()>
where
    P: StaticFileProviderFactory<Primitives = crate::primitives::ArbPrimitives>,
{
    let static_files = provider_rw.static_file_provider();
    for segment in [StaticFileSegment::AccountChangeSets, StaticFileSegment::StorageChangeSets] {
        if number > 0 && static_files.get_highest_static_file_block(segment).is_some_and(|highest| highest < number) {
            static_files.delete_segment(segment)?;
        }
        let mut writer = static_files.get_writer(number, segment)?;
        for block in writer.next_block_number()..number {
            if segment == StaticFileSegment::AccountChangeSets {
                writer.append_account_changeset(Vec::new(), block)?;
            } else {
                writer.append_storage_changeset(Vec::new(), block)?;
            }
        }
        if segment == StaticFileSegment::AccountChangeSets {
            writer.begin_account_changeset(number)?;
        } else {
            writer.begin_storage_changeset(number)?;
        }
    }
    Ok(())
}

/// The state root of the hashed tables, built from scratch and its trie written as it goes
/// (committing every so often, as reth's own import does).
fn state_root(factory: &Factory) -> eyre::Result<B256> {
    let provider_rw = factory.database_provider_rw()?;
    reth_trie_db::with_adapter!(&provider_rw, |A| {
        drop(provider_rw);
        state_root_with::<A>(factory)
    })
}

fn state_root_with<A: reth_trie_db::TrieTableAdapter>(factory: &Factory) -> eyre::Result<B256> {
    const THRESHOLD: u64 = 25_000;
    let mut intermediate: Option<IntermediateStateRootState> = None;
    loop {
        let provider_rw = factory.database_provider_rw()?;
        let tx = provider_rw.tx_ref();
        let root = StateRoot::<DatabaseTrieCursorFactory<_, A>, DatabaseHashedCursorFactory<_>>::from_tx(tx)
            .with_intermediate_state(intermediate.take())
            .with_threshold(THRESHOLD);
        match root.root_with_progress()? {
            StateRootProgress::Progress(state, _, updates) => {
                provider_rw.write_trie_updates(updates)?;
                tracing::info!(last = %state.account_root_state.last_hashed_key, "trie progress");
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

/// Opens a state dump, decompressing it if it is zstd-compressed (as OP publishes it).
fn open_dump(path: &Path) -> eyre::Result<Box<dyn BufRead>> {
    let mut file = BufReader::new(File::open(path).wrap_err_with(|| format!("opening {}", path.display()))?);
    if file.fill_buf()?.starts_with(&ZSTD_MAGIC) {
        return Ok(Box::new(BufReader::new(zstd::Decoder::with_buffer(file)?)));
    }
    Ok(Box::new(file))
}

/// The state root on a dump's first line.
fn dump_root(path: &Path) -> eyre::Result<B256> {
    #[derive(Deserialize)]
    struct Root {
        root: B256,
    }
    let mut line = String::new();
    open_dump(path)?.read_line(&mut line).wrap_err_with(|| format!("reading {}", path.display()))?;
    let root: Root = serde_json::from_str(&line)
        .wrap_err_with(|| format!("{} doesn't start with a state root line ({{\"root\": ...}})", path.display()))?;
    Ok(root.root)
}

/// A provider factory on the node's storage, opened as the node opens it.
fn factory(config: &NodeConfig<ArbChainSpec>, db: &DatabaseEnv, runtime: &Runtime) -> eyre::Result<Factory> {
    let datadir = config.datadir();
    let static_files = StaticFileProviderBuilder::read_write(datadir.static_files())
        .with_genesis_block_number(config.chain.genesis().number.unwrap_or_default())
        .build()?;
    let rocksdb = RocksDBProvider::builder(datadir.rocksdb()).with_default_tables().build()?;
    Ok(ProviderFactory::new(db.clone(), Arc::clone(&config.chain), static_files, rocksdb, runtime.clone())?)
}

/// Arbitrum One's Classic genesis block, where its history before Nitro starts.
const CLASSIC_GENESIS_HASH: B256 =
    alloy_primitives::b256!("0x7ee576b35482195fc49205cec9af72ce14f003b9ae69f6ba0faef4514be8b442");

/// Imports Arbitrum One's Classic history (the blocks before Nitro's genesis) into megarpc's
/// index (see [`megarpc_node_core::legacy`]), checked against Nitro's genesis state, which the
/// node holds; a no-op once done. Runs before the node starts, while that state is its latest.
pub(crate) async fn import_legacy(
    config: &NodeConfig<ArbChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    legacy: &megarpc_config::LegacyConfig,
    store: Arc<megarpc_store::ChainStore>,
    nitro: &SealedHeader<Header>,
) -> eyre::Result<()> {
    let (chain, caller) = legacy_parts(config, db, runtime, nitro)?;
    megarpc_node_core::legacy::import(&chain, legacy, store, caller).await
}

/// Arbitrum One's Classic history as the import takes it, and calls against Nitro's genesis
/// state (holding the node's storage open until dropped).
pub fn legacy_parts(
    config: &NodeConfig<ArbChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    nitro: &SealedHeader<Header>,
) -> eyre::Result<(megarpc_node_core::legacy::LegacyChain, Arc<dyn megarpc_types::ContractCaller>)> {
    use megarpc_node_core::legacy::{FreezerFormat, LegacyChain, ReceiptEncoding, UnsignedTxHash};
    let chain_id = config.chain.chain().id();
    let chain = LegacyChain {
        chain_id: megarpc_types::ChainId::evm(chain_id),
        genesis_hash: CLASSIC_GENESIS_HASH,
        first_state: nitro.number,
        first_state_hash: nitro.hash(),
        first_state_parent: nitro.parent_hash,
        first_state_timestamp: nitro.timestamp,
        native_token_logs: Vec::new(),
        unsigned_tx_hash: UnsignedTxHash::MessageId,
        receipts: ReceiptEncoding::PostStateZero,
        freezer: Some(FreezerFormat::NitroClassic),
        blocks: None,
        first_state_in_history: false,
    };
    let caller = Arc::new(megarpc_node_core::StateCaller::new(
        reth_provider::providers::BlockchainProvider::new(factory(config, db, runtime)?)?,
        crate::config::ArbEvmConfig::new(crate::executor::ArbBlockExecutorFactory::new(chain_id)),
        nitro.number,
    ));
    Ok((chain, caller))
}

/// One account of a state dump; only its storage keys are read.
#[derive(Deserialize)]
struct DumpAccount {
    #[serde(flatten)]
    account: GenesisAccount,
    #[allow(dead_code)]
    address: Address,
}

/// Records `keccak256(slot) -> slot` for every storage slot in the dump (after its root line).
fn seed_slot_preimages(dir: &Path, dump: &Path) -> eyre::Result<()> {
    const FLUSH: usize = 1_000_000;
    std::fs::create_dir_all(dir).wrap_err_with(|| format!("creating {}", dir.display()))?;
    let preimages = SlotPreimages::open(dir)?;
    let mut reader = open_dump(dump)?;
    let mut root = String::new();
    reader.read_line(&mut root)?;

    let flush = |batch: &mut Vec<(B256, B256)>| -> eyre::Result<()> {
        batch.sort_unstable_by_key(|(hashed, _)| *hashed);
        preimages.insert_preimages(batch)?;
        batch.clear();
        Ok(())
    };
    let mut batch = Vec::with_capacity(FLUSH);
    let mut slots = 0u64;
    for account in serde_json::Deserializer::from_reader(reader).into_iter::<DumpAccount>() {
        let Some(storage) = account?.account.storage else { continue };
        for slot in storage.keys() {
            batch.push((keccak256(slot), *slot));
            slots += 1;
            if batch.len() >= FLUSH {
                flush(&mut batch)?;
            }
        }
    }
    flush(&mut batch)?;
    tracing::info!(slots, "slot preimages recorded");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{KECCAK256_EMPTY, U256, address, bytes, hex};
    use reth_node_core::args::DatadirArgs;
    use reth_provider::providers::BlockchainProvider;
    use reth_provider::{AccountReader, PruneCheckpointReader, StateProvider, StateProviderFactory};

    use super::*;
    use crate::snapshot::db::tests::{log, manifest, write_batch};
    use crate::snapshot::state::SlimAccount;

    const EOA: Address = address!("0x00000000000000000000000000000000000000a1");
    const CONTRACT: Address = address!("0x00000000000000000000000000000000000000c1");

    fn slot(n: u64) -> B256 {
        B256::from(U256::from(n))
    }

    fn accounts() -> BTreeMap<Address, GenesisAccount> {
        [
            (EOA, GenesisAccount::default().with_balance(U256::from(9_212_872_435_130u64)).with_nonce(Some(4))),
            (
                CONTRACT,
                GenesisAccount::default()
                    .with_nonce(Some(1))
                    .with_code(Some(bytes!("0x6001600055")))
                    .with_storage(Some(BTreeMap::from([(slot(1), slot(9)), (slot(2), slot(0x0100_edf6))]))),
            ),
        ]
        .into()
    }

    /// A Nitro database (its log alone, as when nothing was flushed) holding `accounts` as
    /// geth's flat state of `root`, its generator `done` or still at work.
    fn write_database(dir: &Path, root: B256, accounts: &BTreeMap<Address, GenesisAccount>, done: bool) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("CURRENT"), "MANIFEST-000002\n").unwrap();
        std::fs::write(dir.join("MANIFEST-000002"), manifest(&[], 5)).unwrap();
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (address, account) in accounts {
            let hash = keccak256(address);
            let storage: Vec<(B256, U256)> =
                account.storage.iter().flatten().map(|(k, v)| (*k, U256::from_be_bytes(v.0))).collect();
            let storage_root = reth_trie_common::root::storage_root_unhashed(storage.clone());
            let code_hash = account.code.as_ref().map_or(KECCAK256_EMPTY, keccak256);
            let slim = SlimAccount {
                nonce: account.nonce.unwrap_or_default(),
                balance: account.balance,
                storage_root,
                code_hash,
            };
            entries.push(([&b"a"[..], hash.as_slice()].concat(), slim.encode()));
            for (key, value) in storage {
                entries
                    .push(([&b"o"[..], hash.as_slice(), keccak256(key).as_slice()].concat(), alloy_rlp::encode(value)));
            }
            if let Some(code) = &account.code {
                entries.push(([&b"c"[..], code_hash.as_slice()].concat(), code.to_vec()));
            }
        }
        entries.push((b"SnapshotRoot".to_vec(), root.to_vec()));
        // journalGenerator: wiping, done, marker, counts.
        let generator = if done {
            hex!("c6800180808080").to_vec()
        } else {
            [&hex!("e68080a0")[..], &[0x11; 32], &hex!("808080")].concat()
        };
        entries.push((b"SnapshotGenerator".to_vec(), generator));
        let ops: Vec<(u8, &[u8], &[u8])> = entries.iter().map(|(k, v)| (1u8, k.as_slice(), v.as_slice())).collect();
        std::fs::write(dir.join("000005.log"), log(&[write_batch(1, &ops)])).unwrap();
    }

    struct Node {
        config: NodeConfig<ArbChainSpec>,
        db: DatabaseEnv,
        runtime: Runtime,
    }

    impl Node {
        fn new(dir: &Path) -> eyre::Result<Self> {
            let config = NodeConfig::new(Arc::new(ArbChainSpec::mainnet()))
                .with_datadir_args(DatadirArgs { datadir: dir.to_path_buf().into(), ..Default::default() });
            let db = reth_db::init_db(config.datadir().db(), reth_db::mdbx::DatabaseArguments::test())?;
            Ok(Self { config, db, runtime: Runtime::test() })
        }

        fn import(&self, dump: Option<&Path>, transition: &SealedHeader<Header>) -> eyre::Result<()> {
            import(&self.config, &self.db, &self.runtime, dump, transition.clone())
        }
    }

    fn transition() -> SealedHeader<Header> {
        let root = reth_trie_common::root::state_root_ref_unhashed(&accounts());
        SealedHeader::seal_slow(Header { number: 5, state_root: root, ..Default::default() })
    }

    /// The database's accounts are written by hash and read by address; with no history for
    /// them, history counts as pruned below the transition, so there's no state below it and a
    /// later read with no history for a key reads the state.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_nitro_database_is_imported_by_hash() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let transition = transition();
        let node = Node::new(&dir.path().join("node"))?;

        // A flat state still being generated lacks accounts and is turned away, as is one of
        // another root.
        let partial = dir.path().join("partial");
        write_database(&partial.join("l2chaindata"), transition.state_root, &accounts(), false);
        let refused = node.import(Some(&partial), &transition).unwrap_err();
        assert!(format!("{refused:#}").contains("still being generated"), "{refused:#}");
        let other = dir.path().join("other");
        write_database(&other, B256::repeat_byte(7), &accounts(), true);
        let wrong = node.import(Some(&other), &transition).unwrap_err();
        assert!(format!("{wrong:#}").contains("not of block 5's"), "{wrong:#}");

        // As the snapshot extracts: a directory holding l2chaindata.
        let snapshot = dir.path().join("snapshot");
        write_database(&snapshot.join("l2chaindata"), transition.state_root, &accounts(), true);
        node.import(Some(&snapshot), &transition)?;

        let factory = factory(&node.config, &node.db, &node.runtime)?;
        let provider = factory.provider()?;
        assert_eq!(provider.last_block_number()?, 5);
        for segment in [PruneSegment::AccountHistory, PruneSegment::StorageHistory] {
            assert_eq!(provider.get_prune_checkpoint(segment)?, Some(PruneCheckpoint::pruned_through(4)));
        }
        drop(provider);
        let chain = BlockchainProvider::new(factory.clone())?;
        for state in [chain.latest()?, chain.history_by_block_number(5)?] {
            let eoa = state.basic_account(&EOA)?.expect("the EOA");
            assert_eq!((eoa.balance, eoa.nonce), (U256::from(9_212_872_435_130u64), 4));
            assert_eq!(state.basic_account(&CONTRACT)?.map(|a| a.nonce), Some(1));
            assert_eq!(state.storage(CONTRACT, slot(1))?, Some(U256::from(9)));
            assert_eq!(state.storage(CONTRACT, slot(2))?, Some(U256::from(0x0100_edf6)));
            assert_eq!(state.account_code(&CONTRACT)?.map(|c| c.original_bytes()), Some(bytes!("0x6001600055")));
            assert_eq!(state.basic_account(&Address::repeat_byte(0x42))?, None);
        }
        // Below the transition: placeholders, no state.
        assert!(chain.history_by_block_number(4).and_then(|state| state.basic_account(&EOA)).is_err());
        drop(chain);
        drop(factory);
        assert!(!node.config.datadir().data_dir().join(IMPORTING).exists());
        node.import(None, &transition)?;
        Ok(())
    }

    /// Accounts that don't add up to the root the database names fail the import.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_database_whose_accounts_miss_its_root_fails() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let transition = transition();
        let node = Node::new(&dir.path().join("node"))?;
        let mut tampered = accounts();
        tampered.get_mut(&EOA).unwrap().balance += U256::from(1);
        let db = dir.path().join("l2chaindata");
        write_database(&db, transition.state_root, &tampered, true);
        let failed = node.import(Some(&db), &transition).unwrap_err();
        assert!(format!("{failed:#}").contains("make state root"), "{failed:#}");
        assert!(format!("{failed:#}").contains("emptied"), "{failed:#}");
        Ok(())
    }
}
