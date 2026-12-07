//! Runs a Bitcoin chain as megarpc does (Core's kernel, megarpc's P2P client, the follower on
//! a holdings store), printing its progress, until the store reaches a height or the time is up.
//! The follower checks the store's UTXO set against Core's assumeutxo hashes as it passes them.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-bitcoin --example node -- \
//!     <mainnet|testnet4|signet> <datadir> [--until <height>] [--secs <n>] [--dbcache-mb <n>] [--sample <n>]
//! ```
//!
//! `--sample <n>`: once the store reaches the kernel's tip with the node synced, print up to `n`
//! addresses paid in the tip block, each with its balance and output count in the store (as
//! `sample` lines, to compare with an explorer), and stop.
//!
//! Each block's BRC-20 hashes (from the first inscription height) are appended to
//! `<datadir>/brc20-heads.csv`: height, block event hash, cumulative event hash, block trace
//! hash, cumulative trace hash, as OPI nodes report them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eyre::eyre;
use megarpc_store::HoldingsStore;

fn du(path: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else { return 0 };
    entries
        .flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => du(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// Prints the balances of up to `n` addresses the block at `height` paid.
fn print_sample(
    launched: &megarpc_chain_bitcoin::Launched,
    store: &HoldingsStore,
    height: u64,
    n: usize,
    network: &str,
) -> eyre::Result<()> {
    let net = match network {
        "mainnet" => bitcoin::Network::Bitcoin,
        "testnet4" => bitcoin::Network::Testnet4,
        _ => bitcoin::Network::Signet,
    };
    let block = launched.kernel.connected_block(height)?.ok_or_else(|| eyre!("no block at {height}"))?;
    let mut seen = std::collections::BTreeSet::new();
    for tx in &block.block.txdata {
        for o in &tx.output {
            let Ok(address) = bitcoin::Address::from_script(&o.script_pubkey, net) else { continue };
            if seen.len() >= n || !seen.insert(address.to_string()) {
                continue;
            }
            let account = megarpc_types::AccountId::new(o.script_pubkey.to_bytes());
            let balance = store.balance(&account, &megarpc_types::AssetId::Native)?;
            let outputs = store.utxos(&account, None, 100_000)?.len();
            println!("sample height={height} address={address} balance={balance} outputs={outputs}");
        }
    }
    Ok(())
}

fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,brc20_prog=warn".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage =
        || eyre!("usage: node <mainnet|testnet4|signet> <datadir> [--until <height>] [--secs <n>] [--dbcache-mb <n>]");
    let [network, datadir, rest @ ..] = &args[..] else { return Err(usage()) };
    let chain_id = match network.as_str() {
        "mainnet" => megarpc_types::ChainId::BITCOIN,
        "testnet4" => megarpc_types::ChainId::BITCOIN_TESTNET4,
        "signet" => megarpc_types::ChainId::BITCOIN_SIGNET,
        _ => return Err(usage()),
    };
    let flag = |name: &str| -> eyre::Result<Option<u64>> {
        rest.iter()
            .position(|a| a == name)
            .map(|i| rest.get(i + 1).ok_or_else(usage)?.parse().map_err(Into::into))
            .transpose()
    };
    let until = flag("--until")?;
    let secs = flag("--secs")?.unwrap_or(u64::MAX);
    let dbcache = flag("--dbcache-mb")?.unwrap_or(1024);
    let sample = flag("--sample")?;
    let config = megarpc_config::Config::parse(&format!(
        "chains:\n  - chain_id: \"{}\"\n    enabled: true\n    execution:\n      datadir: {datadir}/node\n    bitcoin:\n      dbcache_mb: {dbcache}\n",
        chain_id.caip2()
    ))?;
    let chain = &config.chains[0];
    let store_dir = std::path::Path::new(datadir).join("holdings");
    let store = Arc::new(HoldingsStore::open(&store_dir, chain_id, 256, chain.activity_window())?);
    let heads = std::sync::Mutex::new(std::io::LineWriter::new(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(std::path::Path::new(datadir).join("brc20-heads.csv"))?,
    ));
    let observer: megarpc_chain_bitcoin::Brc20Observer = Box::new(move |h| {
        use std::io::Write;
        let _ = writeln!(
            heads.lock().expect("heads"),
            "{},{},{},{},{}",
            h.height,
            h.block_events,
            h.cumulative_events,
            h.block_traces,
            h.cumulative_traces
        );
    });
    let launched = megarpc_chain_bitcoin::launch_with(chain, store.clone(), Some(observer))?;
    let started = Instant::now();
    let node_dir = std::path::Path::new(datadir).join("node");
    let mut last = Instant::now() - Duration::from_secs(60);
    let result = loop {
        std::thread::sleep(Duration::from_secs(1));
        let head = store.sync_state()?.map_or(0, |s| s.last_block);
        let health = launched.backend.health();
        if last.elapsed() >= Duration::from_secs(10) {
            last = Instant::now();
            let p2p = launched.p2p_status().unwrap_or_default();
            let (tip, _) = launched.kernel.tip();
            tracing::info!(
                peers = p2p.peers,
                headers = p2p.best_header,
                requested = p2p.requested,
                kernel_tip = tip,
                progress = format!("{:.4}", launched.kernel.events.progress()),
                store = head,
                node_mb = du(&node_dir) >> 20,
                store_mb = du(&store_dir) >> 20,
                healthy = health.healthy,
                detail = %health.detail,
                elapsed = started.elapsed().as_secs(),
                "progress"
            );
        }
        if health.detail.contains("Core's") || health.detail.contains("pruned") {
            break Err(eyre!("{}", health.detail));
        }
        if let Some(n) = sample
            && health.healthy
            && head == launched.kernel.tip().0
        {
            print_sample(&launched, &store, head, n as usize, network)?;
            break Ok(());
        }
        if until.is_some_and(|u| head >= u) {
            tracing::info!(height = head, secs = started.elapsed().as_secs(), "reached the height asked for");
            break Ok(());
        }
        if started.elapsed().as_secs() >= secs {
            break Ok(());
        }
    };
    launched.shutdown();
    result
}
