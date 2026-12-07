//! Joins Avalanche mainnet's network as a follower and reports the C-Chain's accepted tip as
//! validators holding most of the stake see it, checked against an RPC's block at that height.
//!
//!   cargo run --release -p megarpc-chain-avalanche --example p2p_probe -- [rpc] [seconds]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
use megarpc_chain_avalanche::chainspec;
use megarpc_chain_avalanche::p2p::follower::{Follower, current_validators};
use megarpc_chain_avalanche::p2p::identity::{Identity, parse_node_id};
use megarpc_chain_avalanche::p2p::network::Network;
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
    let seconds: u64 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(60);
    let chain = chainspec::mainnet()?;
    let identity = Arc::new(Identity::generate()?);
    println!("probing as {}", megarpc_chain_avalanche::p2p::identity::node_id_string(&identity.node_id));
    let helicon = chain.fork_time(chainspec::Fork::Helicon).unwrap_or_default();
    let network = Network::new(identity, chain.network_id, helicon)?;
    let bootstrappers: std::collections::HashMap<String, Vec<Bootstrapper>> =
        serde_json::from_str(include_str!("../src/data/bootstrappers.json"))?;
    network.add_known(
        bootstrappers["mainnet"]
            .iter()
            .filter_map(|b| Some((parse_node_id(&b.id).ok()?, b.ip.parse::<SocketAddr>().ok()?))),
    );
    let client = reqwest::Client::builder().user_agent("curl/8").build()?;
    let validators = Arc::new(current_validators(&client, "https://api.avax.network/ext/bc/P").await?);
    println!("{} validators, {} nAVAX staked", validators.weights.len(), validators.total);
    let wanted = validators.clone();
    tokio::spawn(network.clone().maintain(400, move |id| wanted.weights.contains_key(id)));
    let follower = Follower { network: network.clone(), chain_id: chain.blockchain_id, threshold: 0.5 };

    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(seconds) {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let peers = network.peers();
        let staked: u128 =
            peers.iter().filter_map(|p| validators.weights.get(&p.node_id)).map(|w| u128::from(*w)).sum();
        println!(
            "{:>4}s: {} peers, {} validators, {:.1}% of stake connected",
            start.elapsed().as_secs(),
            peers.len(),
            peers.iter().filter(|p| validators.weights.contains_key(&p.node_id)).count(),
            staked as f64 * 100.0 / validators.total as f64
        );
        match follower.accepted_tip(&validators, 0).await {
            Ok(Some(tip)) => {
                let number = tip.tip.block.header.inner.number;
                let rpc_hash = rpc_hash(&client, &rpc, number).await.ok();
                println!(
                    "  accepted tip {number} {} ({:.1}% of stake), {} blocks fetched; the RPC's block {number}: {}",
                    tip.tip.hash,
                    tip.weight as f64 * 100.0 / tip.total as f64,
                    tip.segment.len(),
                    match rpc_hash {
                        Some(h) if h == tip.tip.hash => "same".to_owned(),
                        Some(h) => format!("DIFFERENT ({h})"),
                        None => "unavailable".to_owned(),
                    }
                );
            }
            Ok(None) => println!("  no block has the stake yet"),
            Err(e) => println!("  {e:#}"),
        }
    }
    Ok(())
}

async fn rpc_hash(client: &reqwest::Client, rpc: &str, number: u64) -> eyre::Result<B256> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [format!("{number:#x}"), false]});
    let response: serde_json::Value = client.post(rpc).json(&body).send().await?.json().await?;
    Ok(serde_json::from_value(response["result"]["hash"].clone())?)
}
