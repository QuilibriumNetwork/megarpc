//! Prints the rollup's node events (`l1::RollupEvent`) from an L1 block on: the first `count`.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example rollup_probe -- <l1-rpc> <from> <count>

use alloy_primitives::{B256, Bytes, LogData, U64};
use eyre::{Result, bail};
use megarpc_chain_arbitrum::l1::{ROLLUP, ROLLUP_TOPICS, RollupEvent};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Log {
    topics: Vec<B256>,
    data: Bytes,
    block_number: U64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, from, count] = args.as_slice() else { bail!("usage: rollup_probe <l1-rpc> <from> <count>") };
    let (rpc, mut from, count): (_, u64, usize) = (JsonRpc::new([url.clone()]), from.parse()?, count.parse()?);
    let mut found = 0;
    while found < count {
        let to = from + 99;
        let logs: Vec<Log> = serde_json::from_value(
            call::<Value>(&rpc, "eth_getLogs", json!([{ "fromBlock": format!("{from:#x}"), "toBlock": format!("{to:#x}"), "address": ROLLUP, "topics": [ROLLUP_TOPICS] }]))
                .await?
                .unwrap_or_default(),
        )?;
        for log in logs {
            let data = LogData::new_unchecked(log.topics, log.data);
            if let Some(event) = RollupEvent::from_log(&data, log.block_number.to())? {
                println!("L1 {}: {event:?}", log.block_number);
                found += 1;
            }
        }
        from = to + 1;
    }
    Ok(())
}
