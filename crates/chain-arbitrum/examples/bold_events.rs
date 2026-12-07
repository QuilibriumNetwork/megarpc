//! Reads BoLD's rollup events from Ethereum over an L1 block range and runs them through the
//! node's assertion checker: every assertion's hash and parent link recomputed, every
//! confirmation matched to its assertion (no L2 blocks are compared here; the node does that as
//! it derives).
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example bold_events -- <l1 rpc> <from> <to>

use alloy_primitives::{B256, Bytes, LogData};
use eyre::{Result, eyre};
use megarpc_chain_arbitrum::assertions::AssertionChecker;
use megarpc_chain_arbitrum::l1::{self, RollupEvent};
use megarpc_node_core::rpc::JsonRpc;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Log {
    address: alloy_primitives::Address,
    topics: Vec<B256>,
    data: Bytes,
    block_number: alloy_primitives::U64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [rpc, from, to] = args.as_slice() else { return Err(eyre!("usage: bold_events <l1 rpc> <from> <to>")) };
    let (from, to): (u64, u64) = (from.parse()?, to.parse()?);
    let rpc = JsonRpc::new([rpc.clone()]);
    let mut checker = AssertionChecker::new(22_207_817);
    let (mut created, mut confirmed, mut other) = (0u64, 0u64, 0u64);
    let window = std::env::var("WINDOW").ok().and_then(|w| w.parse().ok()).unwrap_or(1_000u64);
    for start in (from..=to).step_by(window as usize) {
        let end = (start + window - 1).min(to);
        let params = json!([{ "fromBlock": format!("{start:#x}"), "toBlock": format!("{end:#x}"),
            "address": [l1::BOLD_ROLLUP], "topics": [l1::ROLLUP_TOPICS] }]);
        let mut attempt = 0;
        let logs: Vec<Log> = loop {
            match rpc.call("eth_getLogs", params.clone()).await {
                Ok(logs) => break logs.unwrap_or_default(),
                Err(e) if attempt < 10 => {
                    attempt += 1;
                    eprintln!("blocks {start}..={end}: {e:#}; trying again");
                    tokio::time::sleep(std::time::Duration::from_secs(2 * attempt)).await;
                }
                Err(e) => return Err(e),
            }
        };
        for log in logs {
            assert_eq!(log.address, l1::BOLD_ROLLUP);
            let number = log.block_number.to::<u64>();
            let Some(event) = RollupEvent::from_log(&LogData::new_unchecked(log.topics, log.data), number)? else {
                continue;
            };
            match &event {
                RollupEvent::AssertionCreated(_) => created += 1,
                RollupEvent::AssertionConfirmed { .. } => confirmed += 1,
                _ => other += 1,
            }
            checker.add(event)?;
        }
    }
    println!("L1 blocks {from}..={to}: {created} assertions (hashes and parent links check), {confirmed} confirmations (each of an assertion read, claiming its state), {other} other events");
    Ok(())
}
