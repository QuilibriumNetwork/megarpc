//! A Mantle node's first state from an op-geth chaindata (Mantle publishes op-geth snapshots):
//! geth's flat state, by hash, copied into the node's hashed state, its trie rebuilt and its root
//! checked against the anchor's. The chaindata here is a synthetic Pebble database holding the
//! flat state in its write-ahead log (node-core's test helpers), under `geth/chaindata` as a
//! datadir extracts.

use std::collections::BTreeMap;
use std::path::Path;

use alloy_consensus::Header;
use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, address, bytes, hex, keccak256};
use megarpc_node_core::geth::db::tests::{log, manifest, write_batch};
use megarpc_node_core::geth::state::SlimAccount;
use reth_node_core::args::DatadirArgs;
use reth_node_core::node_config::NodeConfig;
use reth_primitives_traits::SealedHeader;
use reth_provider::providers::BlockchainProvider;
use reth_provider::{AccountReader, StateProvider, StateProviderFactory};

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

/// An op-geth chaindata in `dir` holding `accounts` as the flat state of `root`.
fn write_chaindata(dir: &Path, root: B256, accounts: &BTreeMap<Address, GenesisAccount>) {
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
        let slim = SlimAccount { nonce: account.nonce.unwrap_or_default(), balance: account.balance, storage_root, code_hash };
        entries.push(([&b"a"[..], hash.as_slice()].concat(), slim.encode()));
        for (key, value) in storage {
            entries.push(([&b"o"[..], hash.as_slice(), keccak256(key).as_slice()].concat(), alloy_rlp::encode(value)));
        }
        if let Some(code) = &account.code {
            entries.push(([&b"c"[..], code_hash.as_slice()].concat(), code.to_vec()));
        }
    }
    entries.push((b"SnapshotRoot".to_vec(), root.to_vec()));
    // journalGenerator: wiping, done, marker, counts
    entries.push((b"SnapshotGenerator".to_vec(), hex!("c6800180808080").to_vec()));
    let ops: Vec<(u8, &[u8], &[u8])> = entries.iter().map(|(k, v)| (1u8, k.as_slice(), v.as_slice())).collect();
    std::fs::write(dir.join("000005.log"), log(&[write_batch(1, &ops)])).unwrap();
}

/// An anchor in Everest's era (before Skadi) with the accounts' root.
fn anchor() -> SealedHeader<Header> {
    let root = reth_trie_common::root::state_root_ref_unhashed(&accounts());
    SealedHeader::seal_slow(Header { number: 77_200_000, timestamp: 1_742_600_000, state_root: root, ..Default::default() })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_op_geth_chaindata_is_imported_by_hash() -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    let anchor = anchor();
    let spec = megarpc_chain_mantle::node::spec::spec(5000, anchor.clone());
    let config = NodeConfig::new(spec)
        .with_datadir_args(DatadirArgs { datadir: dir.path().join("node").into(), ..Default::default() });
    let db = reth_db::init_db(config.datadir().db(), reth_db::mdbx::DatabaseArguments::test())?;
    let runtime = reth_tasks::Runtime::test();

    // a flat state of another root is turned away before anything is written
    let other = dir.path().join("other");
    write_chaindata(&other.join("geth").join("chaindata"), B256::repeat_byte(7), &accounts());
    let refused = megarpc_chain_mantle::node::anchor::ensure_state(&config, &db, &runtime, Some(&other), anchor.clone())
        .unwrap_err();
    assert!(format!("{refused:#}").contains("isn't execution.state_block"), "{refused:#}");

    let source = dir.path().join("mantle");
    write_chaindata(&source.join("geth").join("chaindata"), anchor.state_root, &accounts());
    megarpc_chain_mantle::node::anchor::ensure_state(&config, &db, &runtime, Some(&source), anchor.clone())?;

    let factory = megarpc_chain_op::bedrock::factory::<megarpc_chain_mantle::node::MantleNode>(&config, &db, &runtime)?;
    let chain = BlockchainProvider::new(factory)?;
    let state = chain.latest()?;
    let eoa = state.basic_account(&EOA)?.expect("the EOA");
    assert_eq!((eoa.balance, eoa.nonce), (U256::from(9_212_872_435_130u64), 4));
    assert_eq!(state.storage(CONTRACT, slot(1))?, Some(U256::from(9)));
    assert_eq!(state.storage(CONTRACT, slot(2))?, Some(U256::from(0x0100_edf6)));
    assert_eq!(state.account_code(&CONTRACT)?.map(|c| c.original_bytes()), Some(bytes!("0x6001600055")));
    Ok(())
}
