//! Test tool: seeds a node's store with a p2p sync pass from genesis up to a block whose hash an
//! RPC gives, so the next start of the node resumes it (checking the chain down to genesis, then
//! feeding the blocks upwards) without first checking down from today's tip.
//!
//!   cargo run --release -p megarpc-chain-avalanche --example seed_sync -- <config.yaml> <block> [rpc]

use std::sync::Arc;

use megarpc_chain_avalanche::chainspec;
use megarpc_chain_avalanche::driver::RpcBlocks;
use megarpc_chain_avalanche::p2p::sync::{Pass, StoreSync};
use megarpc_node_core::rpc::JsonRpc;
use megarpc_store::ChainStore;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = || eyre::eyre!("usage: seed_sync <config.yaml> <block> [rpc]");
    let config = megarpc_config::Config::load(args.next().ok_or_else(usage)?)?;
    let top: u64 = args.next().ok_or_else(usage)?.parse()?;
    let rpc = args.next().unwrap_or_else(|| "https://api.avax.network/ext/bc/C/rpc".to_owned());
    let chain = chainspec::mainnet()?;
    let id = megarpc_types::ChainId::evm(chain.chain_id);
    let store = Arc::new(ChainStore::open(
        id,
        config.storage.pebble.chain_dir(id),
        config.storage.sqlite.chain_path(id),
        config.storage.pebble.cache_size_mb,
    )?);
    let (_, hash) = RpcBlocks::new(JsonRpc::new([rpc])).block(top).await?;
    let pass = Pass::begin(&StoreSync::new(store), top, hash, 0, chain.genesis_hash)?;
    println!("seeded {pass:?}");
    Ok(())
}
