//! Re-executes Arbitrum One blocks on their parents' state read from an archive RPC and compares
//! the outcome with the chain's: the block's gas, receipts root and bloom, each receipt (status,
//! cumulative gas, logs, L1 gas) and every changed account's balance, nonce, code and storage.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example replay -- <archive-rpc> <block>...

mod common;

use common::{Chain, chain_id, compare_receipts, kinds};
use eyre::{Result, eyre};
use megarpc_chain_arbitrum::executor::{arbos_version_of, execute_block};
use megarpc_node_core::replay::RpcState;

fn main() -> Result<()> {
    // RUST_LOG=megarpc_chain_arbitrum=debug shows each precompile call.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let mut args = std::env::args().skip(1);
    let chain = Chain::new(args.next().ok_or_else(|| eyre!("usage: replay <archive-rpc> <block>..."))?)?;
    let mut failed = 0;
    for number in args {
        let number: u64 = number.parse()?;
        let block = chain.block(number)?;
        // The version the block ends on (an upgrade at its start applies to it all), as reth's
        // executor runs it.
        let arbos = arbos_version_of(&block.header);
        let transactions = block
            .body
            .transactions
            .iter()
            .map(|tx| Ok((tx.clone(), tx.sender().map_err(|e| eyre!("sender: {e}"))?)))
            .collect::<Result<Vec<_>>>()?;
        let receipts = chain.receipts(number, &block.body.transactions)?;

        let state = RpcState::new(chain.rpc.clone(), chain.runtime.handle().clone(), number - 1);
        let started = std::time::Instant::now();
        let (output, l1_gas) =
            execute_block(evm2::evm::Db::new(state), chain_id(), &block.header, arbos, &transactions)
                .map_err(|e| eyre!("block {number}: {e}"))?;
        let elapsed = started.elapsed();

        let mut mismatches = Vec::new();
        compare_receipts(
            &block.header,
            &output.result.receipts,
            &l1_gas,
            output.result.gas_used,
            &receipts,
            &mut mismatches,
        );
        let (accounts, slots) = chain.compare_state(number, &output.state, &mut mismatches)?;
        println!(
            "block {number} (ArbOS {arbos}, {} txs [{}], {accounts} accounts, {slots} slots, {elapsed:.1?}): {}",
            transactions.len(),
            kinds(&block.body.transactions),
            if mismatches.is_empty() { "ok".to_string() } else { format!("{} mismatches", mismatches.len()) }
        );
        for m in &mismatches {
            println!("  {m}");
        }
        failed += usize::from(!mismatches.is_empty());
    }
    if failed > 0 {
        return Err(eyre!("{failed} blocks differ"));
    }
    Ok(())
}
