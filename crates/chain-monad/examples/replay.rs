//! Re-executes real Monad mainnet blocks with megarpc's executor on their parents' state read
//! from an archive RPC, and compares each outcome with the chain's: the block's gas, receipts
//! root and logs bloom, every receipt, and the balance, nonce, code and storage of every account
//! the block changed.
//!
//!   cargo run --release -p megarpc-chain-monad --example replay -- <archive-rpc> <block>...
//!
//! https://rpc.monad.xyz and https://rpc-mainnet.monadinfra.com serve historical state. The two
//! blocks before each one are read for the reserve balance's senders and authorities.

use std::sync::Arc;

use eyre::{Result, eyre};
use megarpc_chain_monad::chainspec;
use megarpc_chain_monad::config::{MonadEvmConfig, senders_and_authorities};
use megarpc_node_core::replay::{fetch_block, replay_block};
use megarpc_node_core::rpc::JsonRpc;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let usage = || eyre!("usage: replay <archive-rpc> <block>...");
    let rpc = JsonRpc::new([args.next().ok_or_else(usage)?]);
    let blocks = args.map(|b| b.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle().clone();
    let chain = chainspec::mainnet();
    let config = MonadEvmConfig::new(Arc::new(chain.clone()));
    let mut clean = true;
    for number in blocks {
        // The reserve balance's context: who sent and authorized in the two blocks before.
        for back in [2, 1] {
            let Some(n) = number.checked_sub(back) else { continue };
            let earlier = runtime.block_on(fetch_block(&rpc, n))?;
            let (senders, authorities) = senders_and_authorities(&earlier.body().transactions)?;
            let set = std::sync::Arc::new(megarpc_chain_monad::reserve::block_set(&senders, &authorities));
            config.recent.remember(earlier.hash(), earlier.header().parent_hash, n, set);
        }
        let block = runtime.block_on(fetch_block(&rpc, number))?;
        let revision = chain.revision(block.header().timestamp);
        let report = replay_block(&config, &rpc, &handle, &block)?;
        if report.mismatches.is_empty() {
            println!(
                "block {number} ({revision:?}): matches ({} txs, {} accounts, {} slots checked)",
                report.transactions, report.accounts, report.slots
            );
        } else {
            clean = false;
            println!("block {number} ({revision:?}): {} mismatches", report.mismatches.len());
            for m in report.mismatches.iter().take(20) {
                println!("  {m}");
            }
        }
    }
    if !clean {
        return Err(eyre!("some blocks don't match"));
    }
    Ok(())
}
