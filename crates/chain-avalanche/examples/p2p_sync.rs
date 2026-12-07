//! Tries the C-Chain's p2p sync on mainnet without a node: checks the accepted chain down
//! `depth` blocks from the accepted tip (the downward pass), refetches it upwards in windows,
//! and compares sampled blocks with an RPC's hashes; then runs a downward pass from an old block
//! (its hash from the RPC) to see how fast deep history comes.
//!
//!   cargo run --release -p megarpc-chain-avalanche --example p2p_sync -- [rpc] [depth] [old block]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use futures::StreamExt;
use megarpc_chain_avalanche::chainspec;
use megarpc_chain_avalanche::p2p::follower::{Follower, current_validators};
use megarpc_chain_avalanche::p2p::identity::{Identity, parse_node_id};
use megarpc_chain_avalanche::p2p::network::Network;
use megarpc_chain_avalanche::p2p::sync::{Fetcher, MemorySyncStore, Pass, WINDOWS_AHEAD};
use serde::Deserialize;

#[derive(Deserialize)]
struct Bootstrapper {
    id: String,
    ip: String,
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let rpc = args.next().unwrap_or_else(|| "https://api.avax.network/ext/bc/C/rpc".to_owned());
    let depth: u64 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(50_000);
    let old: u64 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(30_000_000);
    let chain = chainspec::mainnet()?;
    let network = Network::new(
        Arc::new(Identity::generate()?),
        chain.network_id,
        chain.fork_time(chainspec::Fork::Helicon).unwrap_or_default(),
    )?;
    let bootstrappers: std::collections::HashMap<String, Vec<Bootstrapper>> =
        serde_json::from_str(include_str!("../src/data/bootstrappers.json"))?;
    network.add_known(
        bootstrappers["mainnet"]
            .iter()
            .filter_map(|b| Some((parse_node_id(&b.id).ok()?, b.ip.parse::<SocketAddr>().ok()?))),
    );
    let client = reqwest::Client::builder().user_agent("curl/8").build()?;
    let validators = Arc::new(current_validators(&client, "https://api.avax.network/ext/bc/P").await?);
    let wanted = validators.clone();
    tokio::spawn(network.clone().maintain(validators.weights.len() + 64, move |id| wanted.weights.contains_key(id)));
    let follower = Follower { network: network.clone(), chain_id: chain.blockchain_id, threshold: 0.5 };

    let tip = loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if let Ok(Some(tip)) = follower.accepted_tip(&validators, 0).await {
            break tip.tip;
        }
        println!("{} peers; no accepted tip yet", network.peers().len());
    };
    let top = tip.block.header.inner.number;
    println!("accepted tip {top} ({}); {} peers", tip.hash, network.peers().len());

    let fetcher = Fetcher::new(&follower);
    let (rate, _) = check(&client, &rpc, &fetcher, top, tip.hash, depth, true).await?;
    println!("at the tip: {rate}");
    let old_hash = rpc_hash(&client, &rpc, old).await?;
    let (rate, _) = check(&client, &rpc, &fetcher, old, old_hash, depth, false).await?;
    println!("from block {old}: {rate}");
    Ok(())
}

/// A downward pass from `top` (hash `top_hash`) `depth` blocks down, then (if `up`) the upward
/// refetch with RPC-sampled hashes.
async fn check(
    client: &reqwest::Client,
    rpc: &str,
    fetcher: &Fetcher<'_>,
    top: u64,
    top_hash: B256,
    depth: u64,
    up: bool,
) -> eyre::Result<(String, ())> {
    let store = MemorySyncStore::default();
    let stop = top - depth;
    let mut pass = Pass::begin(&store, top, top_hash, stop, rpc_hash(client, rpc, stop).await?)?;
    let started = Instant::now();
    fetcher.down(&store, &mut pass).await?;
    let down = started.elapsed().as_secs_f64();
    let mut out =
        format!("down {depth} blocks in {down:.1}s ({:.0} blocks/s; peers {:?})", depth as f64 / down, fetcher.stats());
    if !up {
        return Ok((out, ()));
    }
    let started = Instant::now();
    let (mut expected, mut bytes, mut samples) = (stop + 1, 0usize, Vec::new());
    let mut windows = fetcher.windows_up(&store, &pass, stop + 1)?.into_iter();
    let mut fetching = futures::stream::FuturesOrdered::new();
    loop {
        while fetching.len() < WINDOWS_AHEAD
            && let Some((below, below_hash, checkpoint)) = windows.next()
        {
            fetching.push_back(fetcher.window_up(below, below_hash, checkpoint));
        }
        let Some(window) = fetching.next().await else { break };
        for b in window? {
            eyre::ensure!(b.number == expected, "block {} came where {expected} should", b.number);
            let block = b.decode()?;
            expected += 1;
            bytes += b.bytes.len();
            if b.number % 997 == 0 || b.number == top {
                samples.push((b.number, b.hash, block.body.transactions.len()));
            }
        }
    }
    let up = started.elapsed().as_secs_f64();
    let mut same = 0;
    for (number, hash, _) in &samples {
        if rpc_hash(client, rpc, *number).await? == *hash {
            same += 1;
        }
    }
    out += &format!(
        "; up in {up:.1}s ({:.0} blocks/s, {} MiB); {same} of {} sampled hashes match the RPC",
        depth as f64 / up,
        bytes >> 20,
        samples.len()
    );
    Ok((out, ()))
}

async fn rpc_hash(client: &reqwest::Client, rpc: &str, number: u64) -> eyre::Result<B256> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [format!("{number:#x}"), false]});
    let response: serde_json::Value = client.post(rpc).json(&body).send().await?.json().await?;
    Ok(serde_json::from_value(response["result"]["hash"].clone())?)
}
