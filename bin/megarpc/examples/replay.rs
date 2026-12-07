//! Re-executes real blocks with megarpc's execution rules on their parents'
//! state read from an archive RPC, and compares each outcome with the
//! chain's (see `megarpc_node_core::replay`).
//!
//!   cargo run --release -p megarpc --example replay -- <chain-id> <archive-rpc> <block>...
//!
//! Chains: 1 (Ethereum), 100 (Gnosis, post-merge blocks), 167000 (Taiko).

use megarpc_chain_gnosis::evm::GnosisEvmConfig;
use megarpc_node_core::replay::{ReplayReport, fetch_block, replay_block};
use megarpc_node_core::rpc::JsonRpc;
use reth_primitives_traits::{RecoveredBlock, SealedBlock};

fn main() -> eyre::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = || eyre::eyre!("usage: replay <chain-id> <archive-rpc> <block>...");
    let chain: u64 = args.next().ok_or_else(usage)?.parse()?;
    let rpc = JsonRpc::new([args.next().ok_or_else(usage)?]);
    let blocks = args.map(|b| b.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle();

    let mut clean = true;
    for number in blocks {
        let block = runtime.block_on(fetch_block(&rpc, number))?;
        let report = match chain {
            1 => replay_block(&reth_evm_ethereum::EthEvmConfig::mainnet(), &rpc, handle, &block)?,
            100 => {
                let senders = block.senders().to_vec();
                let gnosis = megarpc_chain_gnosis::engine::from_ethereum(block.into_block());
                let gnosis = RecoveredBlock::new_sealed(SealedBlock::seal_slow(gnosis), senders);
                let config = GnosisEvmConfig::new(megarpc_chain_gnosis::chainspec::GNOSIS.clone());
                replay_block(&config, &rpc, handle, &gnosis)?
            }
            167000 => {
                let config =
                    alethia_reth_block::config::TaikoEvmConfig::new(alethia_reth_chainspec::TAIKO_MAINNET.clone());
                replay_block(&config, &rpc, handle, &block)?
            }
            other => eyre::bail!("no replay for chain {other}"),
        };
        print(number, &report);
        clean &= report.mismatches.is_empty();
    }
    if !clean {
        eyre::bail!("blocks differ from the chain");
    }
    Ok(())
}

fn print(number: u64, report: &ReplayReport) {
    let ReplayReport { transactions, accounts, slots, mismatches } = report;
    let verdict = if mismatches.is_empty() { "matches" } else { "DIFFERS" };
    println!("block {number}: {verdict} ({transactions} txs, {accounts} accounts, {slots} slots checked)");
    for m in mismatches {
        println!("  {m}");
    }
}
