//! Joins a Taiko network's preconfirmation gossip, as megarpc's driver does,
//! and checks the blocks the sequencers publish against the chain.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-taiko --example preconf -- <l1-rpc> <taiko-rpc> [seconds]
//! ```
//!
//! Every message that passes the network's own validation (a whitelisted
//! sequencer's signature, a well-formed payload) is printed. When the run
//! ends, each block is looked up on the chain: a preconfirmation is ground
//! truth only until its proposal lands on L1, so a different canonical hash
//! means it was reorged out.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::B256;
use eyre::{bail, eyre};
use megarpc_chain_taiko::driver::{preconf_network, preconf_whitelist};
use megarpc_node_core::rpc::JsonRpc;
use serde_json::{Value, json};
use taiko_preconf::observe::{ObservedPreconf, observe};
use taiko_rpc::SubscriptionSource;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (l1, taiko, seconds) = match &args[..] {
        [l1, taiko] => (l1, taiko, 120),
        [l1, taiko, seconds] => (l1, taiko, seconds.parse()?),
        _ => bail!("usage: preconf <l1-rpc> <taiko-rpc> [seconds]"),
    };
    let rpc = JsonRpc::new([taiko.clone()]);
    let chain_id: alloy_primitives::U64 =
        rpc.call("eth_chainId", json!([])).await?.ok_or_else(|| eyre!("no chain id"))?;
    let chain_id = chain_id.to::<u64>();
    let whitelist = preconf_whitelist(chain_id).ok_or_else(|| eyre!("no PreconfWhitelist for chain {chain_id}"))?;
    let datadir = tempfile::tempdir()?;
    let network = preconf_network(chain_id, None, 4001, datadir.path())?.ok_or_else(|| eyre!("preconf off"))?;
    let l1 = SubscriptionSource::try_from(l1.as_str())
        .map_err(|e| eyre!("{e}"))?
        .to_provider()
        .await
        .map_err(|e| eyre!("{e}"))?;

    let (peer_id, mut observed, network) = observe(chain_id, network, whitelist, l1).await.map_err(|e| eyre!("{e}"))?;
    println!("joined chain {chain_id}'s preconfirmation network as {peer_id}; listening {seconds}s");

    let mut seen: BTreeMap<u64, Vec<ObservedPreconf>> = BTreeMap::new();
    let deadline = tokio::time::sleep(Duration::from_secs(seconds));
    tokio::pin!(deadline);
    tokio::pin!(network);
    loop {
        tokio::select! {
            () = &mut deadline => break,
            result = &mut network => bail!("network stopped: {result:?}"),
            Some(block) = observed.recv() => {
                println!(
                    "{} #{} {} parent {} txs {} signer {} eos {} from {}",
                    block.topic,
                    block.block_number,
                    block.block_hash,
                    block.parent_hash,
                    block.transactions,
                    block.signer.map_or("?".to_owned(), |s| s.to_string()),
                    block.end_of_sequencing,
                    block.from,
                );
                seen.entry(block.block_number).or_default().push(block);
            }
        }
    }

    // Let the latest preconfirmations reach the RPC's own node.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let (mut canonical, mut replaced, mut missing) = (0, 0, 0);
    for (number, blocks) in &seen {
        let block: Option<Value> = rpc.call("eth_getBlockByNumber", json!([format!("{number:#x}"), false])).await?;
        let hash: Option<B256> = block.and_then(|b| serde_json::from_value(b["hash"].clone()).ok());
        for block in blocks {
            match hash {
                Some(hash) if hash == block.block_hash => canonical += 1,
                Some(hash) => {
                    replaced += 1;
                    println!("#{number}: gossiped {} but the chain has {hash}", block.block_hash);
                }
                None => missing += 1,
            }
        }
    }
    println!(
        "{} preconfirmations over {} heights: {canonical} canonical, {replaced} replaced, {missing} not on the RPC yet",
        seen.values().map(Vec::len).sum::<usize>(),
        seen.len()
    );
    if seen.is_empty() {
        bail!("no preconfirmations received");
    }
    Ok(())
}
