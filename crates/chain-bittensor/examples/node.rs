//! Runs subtensor's node in process and prints its progress: peers, the best and finalized
//! blocks, the consensus mode.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-bittensor --example node -- <finney|testnet> <datadir> [--full] [--secs <n>] [--port <p>]
//! ```

use std::time::{Duration, Instant};

use eyre::eyre;
use megarpc_chain_bittensor::node::{Node, NodeSettings, Sync, tap::Tap};
use megarpc_types::ChainId;

fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || eyre!("usage: node <finney|testnet> <datadir> [--full] [--secs <n>] [--port <p>]");
    let [network, datadir, rest @ ..] = &args[..] else { return Err(usage()) };
    let chain_id = match network.as_str() {
        "finney" => ChainId::BITTENSOR,
        "testnet" => ChainId::BITTENSOR_TESTNET,
        _ => return Err(usage()),
    };
    let full = rest.iter().any(|a| a == "--full");
    let flag = |name: &str| rest.iter().position(|a| a == name).and_then(|i| rest.get(i + 1));
    let secs: u64 = flag("--secs").map_or(Ok(600), |s| s.parse())?;
    let port: u16 = flag("--port").map_or(Ok(30333), |s| s.parse())?;
    let tap = Tap::new(false);
    let node = Node::start(
        NodeSettings {
            chain_id,
            datadir: datadir.into(),
            sync: if full { Sync::Full } else { Sync::Warp },
            p2p_port: port,
            bootnodes: Vec::new(),
            discovery: true,
            in_peers: 8,
            out_peers: 16,
            threads: 4,
            trie_cache_mb: 256,
        },
        tap.clone(),
    )?;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_secs(10));
        let s = node.status();
        // Nothing follows here: what the node taps is let go once final.
        tap.discard_through(u32::try_from(s.finalized).unwrap_or(u32::MAX));
        println!(
            "{:>5}s  {} peers, best {}, finalized {}, syncing={}, mode {:?}, tapped {}",
            started.elapsed().as_secs(),
            s.peers,
            s.best,
            s.finalized,
            s.major_syncing,
            s.mechanism,
            tap.len()
        );
        if let Some(reason) = node.exit_reason() {
            println!("the node stopped: {reason}");
            break;
        }
    }
    node.shutdown();
    Ok(())
}
