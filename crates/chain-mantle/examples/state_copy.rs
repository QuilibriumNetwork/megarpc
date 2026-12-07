//! Imports the head state of a reth datadir into a fresh Mantle node datadir (the anchor import of
//! `execution.state_dump` naming a datadir), and checks that the copied state's root is the
//! header's: any storage-v1 or v2 reth datadir works as the source, with its head block's header
//! from an RPC.
//!
//!   cargo run --release -p megarpc-chain-mantle --example state_copy -- <source datadir> <new datadir> <rpc> <head block>

use std::path::PathBuf;
use std::time::Instant;

use eyre::{Result, bail, ensure, eyre};
use megarpc_chain_mantle::node::MantleNode;
use megarpc_config::Config;
use megarpc_node_core::launch;
use megarpc_node_core::rpc::JsonRpc;
use reth_primitives_traits::SealedHeader;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::new("info")).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [source, dest, rpc, block] = args.as_slice() else {
        bail!("usage: state_copy <source datadir> <new datadir> <rpc> <head block>");
    };
    let (source, dest, number) = (PathBuf::from(source), PathBuf::from(dest), block.parse::<u64>()?);
    ensure!(!dest.exists(), "{} exists: the import goes into a new datadir", dest.display());

    let rpc = JsonRpc::new(vec![rpc.clone()]);
    let header: alloy_rpc_types_eth::Header = rpc
        .call("eth_getBlockByNumber", serde_json::json!([format!("{number:#x}"), false]))
        .await?
        .ok_or_else(|| eyre!("no block {number}"))?;
    ensure!(header.inner.hash_slow() == header.hash, "block {number}'s header doesn't hash to its hash");
    let anchor = SealedHeader::new(header.inner, header.hash);
    println!("block {number}: {} (state root {})", anchor.hash(), anchor.state_root);

    let yaml = format!(
        "chains:\n  - chain_id: 5000\n    enabled: true\n    execution:\n      datadir: {}\n      state_block: {number}\n",
        dest.display()
    );
    let cfg = Config::parse(&yaml)?;
    let chain = &cfg.chains[0];
    let exec = chain.execution.as_ref().expect("an execution section");
    let spec = megarpc_chain_mantle::node::spec::mainnet_spec(anchor.clone());
    let config = launch::node_config(chain, exec, spec)?;
    let database = launch::open_database(&config)?;
    let runtime = launch::runtime(exec)?;
    let started = Instant::now();
    megarpc_chain_op::state_copy::import_datadir_with::<MantleNode>(&config, &database, &runtime, Some(&source), anchor)?;
    println!("imported and checked in {}s: the copied state's root is block {number}'s", started.elapsed().as_secs());
    Ok(())
}
