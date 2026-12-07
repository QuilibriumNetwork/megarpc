//! Decodes Arbitrum One blocks from an RPC and checks every transaction's hash, the
//! transactions root and the header hash.
//!
//!   cargo run -p megarpc-chain-arbitrum --example blocks -- <rpc> <block>...

use eyre::{Result, eyre};
use megarpc_chain_arbitrum::rpc;
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::json;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let rpc_url = args.next().ok_or_else(|| eyre!("usage: blocks <rpc> <block>..."))?;
    let client = JsonRpc::new([rpc_url]);
    let runtime = tokio::runtime::Runtime::new()?;
    for number in args {
        let number: u64 = number.parse()?;
        let json: serde_json::Value = runtime
            .block_on(call(&client, "eth_getBlockByNumber", json!([format!("{number:#x}"), true])))?
            .ok_or_else(|| eyre!("no block {number}"))?;
        let block = rpc::block(&json)?;
        let mut types = std::collections::BTreeMap::<u8, usize>::new();
        for tx in &block.body.transactions {
            *types.entry(alloy_eips::Typed2718::ty(tx)).or_default() += 1;
        }
        println!(
            "block {number}: header, transactions root and {} transaction hashes match {types:?}",
            block.body.transactions.len()
        );
    }
    Ok(())
}
