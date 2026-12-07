//! Joins an OP Stack chain's gossip network, as kona does in megarpc (the same network settings),
//! and checks the unsafe blocks the sequencer publishes against the chain.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-op --example gossip -- <l1-rpc> <l2-rpc> [seconds]
//! ```
//!
//! kona's network validates every block before it hands it on: the signature must be the
//! unsafe block signer's (read from the chain's `SystemConfig` on L1), and the payload well
//! formed and timely. Each block it accepts is printed; when the run ends, each is looked up on
//! the chain, where an unsafe block is final once its batch derives it.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::B256;
use async_trait::async_trait;
use eyre::{bail, eyre};
use kona_node_service::{EngineClientResult, NetworkActor, NetworkBuilder, NetworkEngineClient, NodeActor};
use megarpc_chain_op::driver::{network_config, network_settings};
use megarpc_chain_op::rollup_config;
use megarpc_node_core::rpc::JsonRpc;
use op_alloy_rpc_types_engine::OpExecutionPayloadEnvelope;
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// Hands the network's blocks to the example instead of an engine.
#[derive(Debug)]
struct Collect(mpsc::UnboundedSender<OpExecutionPayloadEnvelope>);

#[async_trait]
impl NetworkEngineClient for Collect {
    async fn send_unsafe_block(&self, block: OpExecutionPayloadEnvelope) -> EngineClientResult<()> {
        let _ = self.0.send(block);
        Ok(())
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (l1, l2, seconds) = match &args[..] {
        [l1, l2] => (l1, l2, 120),
        [l1, l2, seconds] => (l1, l2, seconds.parse()?),
        _ => bail!("usage: gossip <l1-rpc> <l2-rpc> [seconds]"),
    };
    let rpc = JsonRpc::new([l2.clone()]);
    let chain_id: alloy_primitives::U64 =
        rpc.call("eth_chainId", json!([])).await?.ok_or_else(|| eyre!("no chain id"))?;
    let chain_id = chain_id.to::<u64>();
    let rollup = rollup_config(chain_id).ok_or_else(|| eyre!("no rollup config for chain {chain_id}"))?;

    let dir = tempfile::tempdir()?;
    let exec = serde_yaml_ng::from_str(&format!("datadir: {}", dir.path().display()))?;
    let settings = network_settings(chain_id, None, &exec, dir.path())?;
    let l1 = kona_providers_alloy::AlloyChainProvider::new(
        kona_sources::rpc::l1(l1.parse()?),
        std::num::NonZeroUsize::new(64).expect("nonzero"),
        true,
    );
    let config = network_config(&settings, &rollup, &l1).await?;
    println!(
        "chain {chain_id}: {} bootnodes, unsafe block signer {}",
        settings.bootnodes.len(),
        config.unsafe_block_signer
    );

    let handler = NetworkBuilder::from(config).build()?.start().await?;
    let (blocks_tx, mut blocks) = mpsc::unbounded_channel();
    let (_commands, commands_rx) = mpsc::channel(16);
    let (_admin, admin_rx) = mpsc::channel(16);
    let (_publish, publish_rx) = mpsc::channel(16);
    let mut actor = NetworkActor::new(Collect(blocks_tx), handler, commands_rx, admin_rx, publish_rx);
    tokio::spawn(async move {
        loop {
            if let Err(e) = actor.step().await {
                eprintln!("network stopped: {e}");
                return;
            }
        }
    });

    let mut seen = BTreeMap::<u64, B256>::new();
    let deadline = tokio::time::sleep(Duration::from_secs(seconds));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            () = &mut deadline => break,
            Some(envelope) = blocks.recv() => {
                let (payload, _) = envelope.into_parts();
                let (number, hash) = (payload.block_number(), payload.block_hash());
                println!("block {number} {hash} ({} txs)", payload.as_v1().transactions.len());
                seen.insert(number, hash);
            }
        }
    }

    println!("{} blocks gossiped", seen.len());
    if seen.is_empty() {
        bail!("no blocks gossiped in {seconds}s");
    }
    // Let the last of them reach the RPC.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut differ = 0;
    for (number, hash) in &seen {
        let block: Option<Value> = rpc.call("eth_getBlockByNumber", json!([format!("{number:#x}"), false])).await?;
        let canonical = block.as_ref().and_then(|b| b["hash"].as_str()).map(str::to_owned);
        if canonical.as_deref() != Some(&hash.to_string()) {
            differ += 1;
            println!("block {number}: gossiped {hash}, chain {canonical:?}");
        }
    }
    println!("{} of {} on the chain", seen.len() - differ, seen.len());
    if differ > 0 {
        bail!("{differ} gossiped blocks differ from the chain");
    }
    Ok(())
}
