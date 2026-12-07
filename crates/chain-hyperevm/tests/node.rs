//! The node end to end, from mainnet's genesis: blocks 1–5,000 laid out as an hl-node's local
//! files (`tests/fixtures/records/1-5000.jsonl.zst`, records rebuilt from the RPCs: user
//! transactions and receipts, system transactions with their senders, and their receipts from an
//! archive endpoint that serves them), read by the driver, executed by the engine on the node's
//! rules and indexed with native tracing on. The chain's head must hash to mainnet's, every block
//! must reconcile (the system transactions' HYPE credits included), and the node's state must hold
//! what the archive RPC answers after block 5,000.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{Address, U256, address, b256};
use megarpc_chain_hyperevm::record::{decode_hourly_line, hourly_path};
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, ChainId};

const LAST: u64 = 5_000;

/// The archive RPC's balances after block 5,000.
const AFTER: [(Address, u128); 3] = [
    // the HYPE system address: 10^27 less its 33 credits, plus 1 wei sent back
    (address!("2222222222222222222222222222222222222222"), 999_997_892_393_427_920_000_000_001),
    // the coinbase: the priority fees
    (Address::ZERO, 11_533_757_953_705),
    // the first credit's recipient (block 1,533), after its own transactions
    (address!("58c3b96d5eed8b01172a394d8916245f4fe04edf"), 699_978_977_499_789_775),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_follows_hl_nodes_files_from_genesis() -> eyre::Result<()> {
    let _ = tracing_subscriber::fmt().with_env_filter("warn,megarpc_chain_hyperevm=info").with_test_writer().try_init();
    let dir = tempfile::tempdir()?;
    let files = dir.path().join("evm_block_and_receipts");
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/records/1-5000.jsonl.zst");
    let text = String::from_utf8(zstd::decode_all(std::fs::File::open(fixture)?)?)?;
    let mut count = 0;
    for line in text.lines() {
        let record = decode_hourly_line(line)?;
        let path = files.join(hourly_path(record.header.timestamp));
        std::fs::create_dir_all(path.parent().unwrap())?;
        writeln!(std::fs::OpenOptions::new().create(true).append(true).open(path)?, "{line}")?;
        count += 1;
    }
    assert_eq!(count, LAST);

    let config = format!(
        "chains:\n  - chain_id: 999\n    enabled: true\n    trace_native: true\n    execution:\n      datadir: \"{}\"\n      p2p_port: 31313\n      archive:\n        local: \"{}\"\n",
        dir.path().join("node").display(),
        files.display(),
    );
    let config = megarpc_config::Config::parse(&config)?;
    let store = Arc::new(ChainStore::open(
        ChainId::evm(999),
        dir.path().join("store/hot"),
        dir.path().join("store/cold.db"),
        8,
    )?);
    let launched = megarpc_chain_hyperevm::launch(&config.chains[0], store.clone(), None).await?;

    let started = Instant::now();
    loop {
        if let Some(error) = launched.status.error() {
            panic!("the indexer stopped: {error}");
        }
        if let Some(problem) = launched.status.head_problem().filter(|p| p.contains("stopped")) {
            panic!("{problem}");
        }
        let indexed = store.hot().sync_state()?.unwrap_or_default();
        if indexed.last_block >= LAST && store.trace_cursor()? >= LAST {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(900), "indexed {} of {LAST} in 15 minutes", indexed.last_block);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let head = store.hot().sync_state()?.unwrap();
    assert_eq!(head.last_block, LAST);
    assert_eq!(head.last_hash, b256!("d2fdae633b0e14d5dc14e41a0f67cdf9293013b96a3587f641c024ac02b7e3d3"));
    assert_eq!(store.cold().mismatch_count()?, 0, "every block reconciles");
    for (account, balance) in AFTER {
        let at = launched.backend.native_balance(account, BlockRef::Number(LAST)).await?;
        assert_eq!(at.balance, U256::from(balance), "{account}'s balance after block {LAST}");
    }
    let health = launched.backend.health();
    assert!(health.healthy && health.detail.contains(megarpc_chain_hyperevm::TRUST), "{}", health.detail);
    launched.shutdown().await;
    Ok(())
}
