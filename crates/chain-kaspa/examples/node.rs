//! Runs a Kaspa node in process with megarpc's follower on a holdings store, printing its
//! progress: peers, sync, and what the store holds.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-kaspa --example node -- <mainnet|testnet-10> <datadir> [seconds]
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use eyre::eyre;
use megarpc_config::ChainConfig;
use megarpc_store::HoldingsStore;
use megarpc_types::ChainId;

fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || eyre!("usage: node <mainnet|testnet-10> <datadir> [seconds]");
    let [network, datadir, rest @ ..] = &args[..] else { return Err(usage()) };
    let chain_id = match network.as_str() {
        "mainnet" => ChainId::KASPA,
        "testnet-10" => ChainId::KASPA_TESTNET_10,
        _ => return Err(usage()),
    };
    let seconds: u64 = rest.first().map(|s| s.parse()).transpose()?.unwrap_or(120);
    let config = megarpc_config::Config::parse(&format!(
        "chains:\n  - chain_id: {}\n    enabled: true\n    execution:\n      datadir: {datadir}/node\n",
        chain_id.caip2()
    ))?;
    let chain: &ChainConfig = &config.chains[0];
    let store = Arc::new(HoldingsStore::open(
        std::path::Path::new(datadir).join("holdings"),
        chain_id,
        64,
        chain.activity_window(),
    )?);
    let launched = megarpc_chain_kaspa::launch(chain, store.clone())?;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(seconds) {
        std::thread::sleep(Duration::from_secs(10));
        let health = launched.backend.health();
        let state = store.sync_state()?;
        let node = launched.node_status();
        println!(
            "{:>4}s  node: {}  healthy={} {}  store at {}",
            started.elapsed().as_secs(),
            node.map_or("stopped".to_owned(), |n| format!(
                "{} peers, ibd={}, sink blue score {}",
                n.peers, n.ibd_running, n.sink_blue_score
            )),
            health.healthy,
            health.detail,
            state.map_or("(not started)".to_owned(), |s| format!("blue score {} ({})", s.last_block, s.last_hash)),
        );
        if let Some(head) = megarpc_chain_kaspa::krc20::Head::load(&store)? {
            println!(
                "       krc20: {} op {} checkpoint {}",
                if head.active { "following," } else { "waiting for the snapshot's block," },
                head.op_score,
                head.checkpoint
            );
        }
    }
    launched.shutdown();
    Ok(())
}
