//! OP Mainnet's start: its state at Bedrock, imported once.
//!
//! OP Mainnet ran on the OVM before Bedrock (block 105,235,063), and nothing on the EVM can
//! execute those blocks, so an OP Mainnet node starts from Bedrock's state, imported from a dump
//! of it, as op-reth's `init-state --without-ovm` does: the chain below Bedrock is filled with
//! empty placeholder headers, Bedrock's header is appended, and the dump's accounts are written
//! at it and checked against its state root. From there the node syncs from its peers.
//! (megarpc's history before Bedrock comes from its legacy import, not from the node.)
//!
//! With reth's hashed state layout, the plain storage keys of the dump's slots are kept as
//! preimages, as upstream keeps them: before Cancun a `SELFDESTRUCT` wipes a contract's storage,
//! and the execution stage records the wiped slots by their plain keys.
//!
//! The dump is op-geth's `dump --iterative` of block 105,235,063: OP publishes it, zstd-compressed,
//! at <https://datadirs.optimism.io/op-mainnet-pre-bedrockstate.zst> (it is read compressed or
//! not). It needn't be trusted: its root line must be Bedrock's state root, and so must the root
//! computed from its accounts.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;

use alloy_consensus::Header;
use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256, keccak256};
use eyre::{WrapErr, bail};
use reth_chainspec::EthChainSpec;
use reth_config::config::EtlConfig;
use reth_db::DatabaseEnv;
use reth_db_common::init::{init_from_state_dump, init_genesis_with_settings};
use reth_node_api::NodeTypesWithDBAdapter;
use reth_node_core::node_config::NodeConfig;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::OpNode;
use reth_optimism_primitives::bedrock::{BEDROCK_HEADER, BEDROCK_HEADER_HASH};
use reth_primitives_traits::SealedHeader;
use reth_provider::providers::RocksDBProvider;
use reth_provider::{
    BlockNumReader, DBProvider, DatabaseProviderFactory, ProviderFactory, StaticFileProviderBuilder,
    StaticFileProviderFactory, StaticFileWriter, StoragePath, StorageSettingsCache,
};
use reth_stages::stages::slot_preimages::SlotPreimages;
use reth_tasks::Runtime;
use serde::Deserialize;

/// Written to the datadir once the state is in.
const MARKER: &str = "bedrock-state.imported";

/// Written to the datadir before the import writes anything, and removed with [`MARKER`]'s
/// writing: found at a start, an import stopped part way (a crash, or a dump whose accounts
/// didn't add up to its root), and what it wrote can't be built on.
const IMPORTING: &str = "bedrock-state.importing";

/// The magic number zstd frames start with.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// OP Mainnet's Bedrock block, where its node's history starts (`BEDROCK_HEADER`'s number).
pub const BEDROCK_BLOCK: u64 = 105_235_063;

/// Makes sure the node has OP Mainnet's Bedrock state, importing it from `dump` (op-reth's
/// `init-state` input: a JSON line with the state root, then one per account) into an empty
/// datadir. A no-op once imported, or for a datadir already past Bedrock.
pub(crate) fn ensure_state(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    dump: Option<&Path>,
) -> eyre::Result<()> {
    import(config, db, runtime, dump, SealedHeader::new(BEDROCK_HEADER, BEDROCK_HEADER_HASH))
}

/// [`ensure_state`] at any transition block: the chain below `transition` is filled with
/// placeholder headers and the dump's state written at it.
pub fn import(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    dump: Option<&Path>,
    transition: SealedHeader<Header>,
) -> eyre::Result<()> {
    import_with::<OpNode>(config, db, runtime, dump, transition, &open_dump)
}

/// [`import`] for any OP node's storage, reading the dump through `open` (which may rewrite it on
/// the way, as Celo's cutover adds its L2 accounts to Celo L1's final state).
pub fn import_with<N>(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    dump: Option<&Path>,
    transition: SealedHeader<Header>,
    open: &dyn Fn(&Path) -> eyre::Result<Box<dyn BufRead>>,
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
            "an earlier import of the state dump into {} didn't finish: empty that directory and start again",
            datadir.data_dir().display()
        );
    }
    // The factory holds the static files and RocksDB open: it is dropped before the node opens
    // them.
    let factory = factory::<N>(config, db, runtime)?;
    init_genesis_with_settings(&factory, config.storage_settings()).wrap_err("writing the genesis block")?;

    let last = factory.provider()?.last_block_number()?;
    if last > transition.number {
        // Synced past the transition already (a datadir from op-reth, say).
        return Ok(());
    }
    let number = transition.number;
    let Some(dump) = dump else {
        bail!(
            "chain {} starts from its state at block {number}: set execution.state_dump to a dump of it \
             (op-reth's init-state input)",
            config.chain.chain(),
        );
    };
    if last != 0 && last != number {
        bail!("the datadir holds blocks to {last}, below the transition block {number}: it must start empty");
    }
    // A dump of some other state is turned away before anything is written.
    let root = dump_root(open(dump)?).wrap_err_with(|| format!("reading {}", dump.display()))?;
    if root != transition.state_root {
        bail!("{} is a dump of state root {root}, not of block {number}'s ({})", dump.display(), transition.state_root);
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
    let etl = EtlConfig { dir: Some(EtlConfig::from_datadir(datadir.data_dir())), ..Default::default() };
    let root = init_from_state_dump(open(dump)?, &factory, etl)
        .wrap_err("importing the state dump (the datadir must be emptied before another try)")?;

    let provider = factory.provider()?;
    if provider.cached_storage_settings().use_hashed_state() {
        seed_slot_preimages(&provider.storage_path().join("preimage"), open(dump)?)?;
    }
    drop(provider);
    drop(factory);

    std::fs::write(&marker, root.to_string()).wrap_err_with(|| format!("writing {}", marker.display()))?;
    std::fs::remove_file(&importing).wrap_err_with(|| format!("removing {}", importing.display()))?;
    tracing::info!(block = number, %root, "state imported");
    Ok(())
}

/// OVM_ETH, which kept OP Mainnet's ether balances before Bedrock: its Transfer events moved
/// ether.
const OVM_ETH: alloy_primitives::Address = alloy_primitives::address!("0xDeadDeAddeAddEAddeadDEaDDEAdDeaDDeAD0000");

/// The genesis block of OP Mainnet's chain before Bedrock (l2geth's, from the 2021 regenesis).
const LEGACY_GENESIS_HASH: alloy_primitives::B256 =
    alloy_primitives::b256!("0x7ca38a1916c42007829c55e69d3e9a73265554b586a499015373241b8a3fa48b");

/// Imports OP Mainnet's history before Bedrock into megarpc's index (see
/// [`megarpc_node_core::legacy`]), checked against the Bedrock state the node holds; a no-op once
/// done. Runs before the node starts, while Bedrock's state is its latest.
pub(crate) async fn import_legacy(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    legacy: &megarpc_config::LegacyConfig,
    store: Arc<megarpc_store::ChainStore>,
) -> eyre::Result<()> {
    use megarpc_node_core::legacy::{LegacyChain, ReceiptEncoding, UnsignedTxHash};
    let chain = LegacyChain {
        chain_id: megarpc_types::ChainId::evm(10),
        genesis_hash: LEGACY_GENESIS_HASH,
        first_state: BEDROCK_BLOCK,
        first_state_hash: BEDROCK_HEADER_HASH,
        first_state_parent: BEDROCK_HEADER.parent_hash,
        first_state_timestamp: BEDROCK_HEADER.timestamp,
        native_token_logs: vec![OVM_ETH],
        unsigned_tx_hash: UnsignedTxHash::Encoding,
        receipts: ReceiptEncoding::Standard,
        // op-geth's freezer layout for these blocks isn't read yet: RPCs only.
        freezer: None,
        blocks: None,
        first_state_in_history: false,
    };
    let caller = Arc::new(megarpc_node_core::StateCaller::new(
        reth_provider::providers::BlockchainProvider::new(factory::<OpNode>(config, db, runtime)?)?,
        reth_optimism_evm::OpEvmConfig::optimism(config.chain.clone()),
        BEDROCK_BLOCK,
    ));
    // The caller holds the factory (the static files and RocksDB) until it's dropped here,
    // before the node opens them.
    megarpc_node_core::legacy::import(&chain, legacy, store, caller).await
}

/// Opens a state dump, decompressing it if it is zstd-compressed (as OP publishes it).
pub fn open_dump(path: &Path) -> eyre::Result<Box<dyn BufRead>> {
    let mut file = BufReader::new(File::open(path).wrap_err_with(|| format!("opening {}", path.display()))?);
    if file.fill_buf()?.starts_with(&ZSTD_MAGIC) {
        return Ok(Box::new(BufReader::new(zstd::Decoder::with_buffer(file)?)));
    }
    Ok(Box::new(file))
}

/// The state root on a dump's first line.
pub fn dump_root(mut dump: impl BufRead) -> eyre::Result<B256> {
    #[derive(Deserialize)]
    struct Root {
        root: B256,
    }
    let mut line = String::new();
    dump.read_line(&mut line)?;
    let root: Root =
        serde_json::from_str(&line).wrap_err("the dump doesn't start with a state root line ({\"root\": ...})")?;
    Ok(root.root)
}

/// A provider factory on the node's storage, opened as the node opens it.
pub fn factory<N: reth_provider::providers::NodeTypesForProvider<ChainSpec = OpChainSpec>>(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
) -> eyre::Result<ProviderFactory<NodeTypesWithDBAdapter<N, DatabaseEnv>>> {
    let datadir = config.datadir();
    let static_files = StaticFileProviderBuilder::read_write(datadir.static_files())
        .with_genesis_block_number(config.chain.genesis().number.unwrap_or_default())
        .build()?;
    let rocksdb = RocksDBProvider::builder(datadir.rocksdb()).with_default_tables().build()?;
    Ok(ProviderFactory::new(db.clone(), Arc::clone(&config.chain), static_files, rocksdb, runtime.clone())?)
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
fn seed_slot_preimages(dir: &Path, mut reader: Box<dyn BufRead>) -> eyre::Result<()> {
    const FLUSH: usize = 1_000_000;
    std::fs::create_dir_all(dir).wrap_err_with(|| format!("creating {}", dir.display()))?;
    let preimages = SlotPreimages::open(dir)?;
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

    use alloy_primitives::{U256, address, hex};
    use reth_node_core::args::DatadirArgs;
    use reth_optimism_chainspec::OpChainSpecBuilder;
    use reth_provider::{AccountReader, HeaderProvider};
    use serde_json::json;

    use super::*;

    #[test]
    fn bedrock_is_op_mainnets_transition() {
        assert_eq!(BEDROCK_BLOCK, BEDROCK_HEADER.number);
    }

    fn slot(n: u64) -> B256 {
        B256::from(U256::from(n))
    }

    const EOA: Address = address!("0x00000000000000000000000000000000000000a1");
    const CONTRACT: Address = address!("0x00000000000000000000000000000000000000c1");

    fn accounts() -> BTreeMap<Address, GenesisAccount> {
        [
            (EOA, GenesisAccount::default().with_balance(U256::from(9_212_872_435_130u64)).with_nonce(Some(4))),
            (
                CONTRACT,
                GenesisAccount::default()
                    .with_nonce(Some(1))
                    .with_code(Some(alloy_primitives::bytes!("0x6001600055")))
                    .with_storage(Some(BTreeMap::from([(slot(1), slot(9)), (slot(2), slot(0x0100_edf6))]))),
            ),
        ]
        .into()
    }

    /// A dump as op-geth's `dump --iterative` writes it (and as OP publishes Bedrock's): a root
    /// line, then an account a line, with decimal balances, storage values without their leading
    /// zero bytes or a `0x`, and fields the import doesn't read (the storage root, code hash and
    /// hashed address).
    fn write_dump(path: &Path, root: B256, accounts: &BTreeMap<Address, GenesisAccount>, compress: bool) {
        let mut text = format!("{}\n", json!({ "root": root }));
        for (address, account) in accounts {
            let mut line = json!({
                "balance": account.balance.to_string(),
                "nonce": account.nonce.unwrap_or_default(),
                "root": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "codeHash": keccak256(account.code.clone().unwrap_or_default()),
                "address": address,
                "key": keccak256(address),
            });
            if let Some(code) = &account.code {
                line["code"] = json!(code);
            }
            if let Some(storage) = &account.storage {
                let storage: serde_json::Map<_, _> = storage
                    .iter()
                    .map(|(key, value)| {
                        let start = value.iter().position(|b| *b != 0).unwrap_or(32);
                        (key.to_string(), json!(hex::encode(&value[start..])))
                    })
                    .collect();
                line["storage"] = storage.into();
            }
            text.push_str(&format!("{line}\n"));
        }
        let bytes = if compress { zstd::encode_all(text.as_bytes(), 3).unwrap() } else { text.into_bytes() };
        std::fs::write(path, bytes).unwrap();
    }

    struct Node {
        config: NodeConfig<OpChainSpec>,
        db: DatabaseEnv,
        runtime: Runtime,
    }

    impl Node {
        fn new(dir: &Path) -> eyre::Result<Self> {
            let spec = Arc::new(OpChainSpecBuilder::optimism_mainnet().build());
            let config = NodeConfig::new(spec)
                .with_datadir_args(DatadirArgs { datadir: dir.to_path_buf().into(), ..Default::default() });
            let db = reth_db::init_db(config.datadir().db(), reth_db::mdbx::DatabaseArguments::test())?;
            Ok(Self { config, db, runtime: Runtime::test() })
        }

        fn import(&self, dump: Option<&Path>, transition: &SealedHeader<Header>) -> eyre::Result<()> {
            import(&self.config, &self.db, &self.runtime, dump, transition.clone())
        }
    }

    /// A transition block at 5 whose state root is the accounts': the import fills blocks 1 to 4
    /// and writes the state at 5.
    fn transition() -> SealedHeader<Header> {
        let root = reth_trie_common::root::state_root_ref_unhashed(&accounts());
        SealedHeader::seal_slow(Header { number: 5, state_root: root, ..Default::default() })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_state_dump_is_imported_at_the_transition_block() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let transition = transition();
        let node = Node::new(&dir.path().join("node"))?;

        // No dump: an error naming the setting.
        let missing = node.import(None, &transition).unwrap_err();
        assert!(format!("{missing:#}").contains("execution.state_dump"), "{missing:#}");

        // A dump of another state is turned away before anything is written.
        let other = dir.path().join("other.jsonl");
        write_dump(&other, B256::repeat_byte(7), &accounts(), false);
        let wrong = node.import(Some(&other), &transition).unwrap_err();
        assert!(format!("{wrong:#}").contains("not of block 5's"), "{wrong:#}");

        // Compressed, as OP publishes it.
        let dump = dir.path().join("state.jsonl.zst");
        write_dump(&dump, transition.state_root, &accounts(), true);
        node.import(Some(&dump), &transition)?;

        let factory = factory::<OpNode>(&node.config, &node.db, &node.runtime)?;
        let provider = factory.provider()?;
        assert_eq!(provider.last_block_number()?, 5);
        assert_eq!(provider.sealed_header(5)?.map(|h| h.hash()), Some(transition.hash()));
        drop(provider);
        let state = factory.latest()?;
        let eoa = state.basic_account(&EOA)?.expect("the EOA");
        assert_eq!((eoa.balance, eoa.nonce), (U256::from(9_212_872_435_130u64), 4));
        assert_eq!(state.basic_account(&CONTRACT)?.map(|a| a.nonce), Some(1));
        assert_eq!(state.storage(CONTRACT, slot(1))?, Some(U256::from(9)));
        assert_eq!(state.storage(CONTRACT, slot(2))?, Some(U256::from(0x0100_edf6)));
        drop(state);
        drop(factory);
        assert!(!node.config.datadir().data_dir().join(IMPORTING).exists());

        // Once imported, a no-op, with or without the dump.
        node.import(None, &transition)?;
        Ok(())
    }

    /// A dump whose accounts don't add up to its root fails the import, and the datadir it wrote
    /// to is refused until emptied.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_import_that_stopped_part_way_is_refused() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let transition = transition();
        let node = Node::new(&dir.path().join("node"))?;

        let mut tampered = accounts();
        tampered.get_mut(&EOA).unwrap().balance += U256::from(1);
        let bad = dir.path().join("bad.jsonl");
        write_dump(&bad, transition.state_root, &tampered, false);
        let failed = node.import(Some(&bad), &transition).unwrap_err();
        assert!(format!("{failed:#}").contains("emptied"), "{failed:#}");

        let good = dir.path().join("good.jsonl");
        write_dump(&good, transition.state_root, &accounts(), false);
        let refused = node.import(Some(&good), &transition).unwrap_err();
        assert!(format!("{refused:#}").contains("didn't finish"), "{refused:#}");
        Ok(())
    }
}
