//! Reads Arbitrum One's sequencer feed live and checks each message against the L2 block it
//! made (once the RPC has it): its transactions, poster, time and delayed messages read.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example feed -- <l2-rpc> <messages>

use alloy_primitives::{U64, U256};
use eyre::{Result, bail, eyre};
use megarpc_chain_arbitrum::feed::{ARBITRUM_ONE_FEED, FeedEvent, subscribe};
use megarpc_chain_arbitrum::rpc;
use megarpc_chain_arbitrum::spec::NITRO_GENESIS_BLOCK;
use megarpc_chain_arbitrum::tx::ArbTxEnvelope;
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::{Value, json};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [l2_url, count] = args.as_slice() else { bail!("usage: feed <l2-rpc> <messages>") };
    let count: usize = count.parse()?;
    let l2 = JsonRpc::new([l2_url.clone()]);
    let latest: U64 = call(&l2, "eth_blockNumber", json!([])).await?.ok_or_else(|| eyre!("no tip"))?;
    let next = latest.to::<u64>() - NITRO_GENESIS_BLOCK - 10;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1024);
    tokio::spawn(subscribe(ARBITRUM_ONE_FEED.to_string(), next, tx));
    let (mut seen, mut differing, mut confirmed) = (0, 0, None);
    while seen < count {
        let Some(event) = rx.recv().await else { bail!("the feed stopped") };
        let feed = match event {
            FeedEvent::Message(feed) => feed,
            FeedEvent::Confirmed(n) => {
                confirmed = Some(n);
                continue;
            }
        };
        let number = NITRO_GENESIS_BLOCK + feed.sequence_number;
        let raw = loop {
            match call::<Value>(&l2, "eth_getBlockByNumber", json!([format!("{number:#x}"), true])).await? {
                Some(raw) if !raw.is_null() => break raw,
                _ => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
            }
        };
        let block = rpc::block(&raw)?;
        let header = &feed.message.message.header;
        let mut differences = Vec::new();
        if header.poster != block.header.beneficiary {
            differences.push(format!("poster {} (coinbase {})", header.poster, block.header.beneficiary));
        }
        if header.timestamp > block.header.timestamp {
            differences.push(format!("timestamp {} after the block's {}", header.timestamp, block.header.timestamp));
        }
        if feed.message.delayed_messages_read != u64::from_be_bytes(block.header.nonce.0) {
            differences
                .push(format!("delayed read {} (nonce {})", feed.message.delayed_messages_read, block.header.nonce));
        }
        let parsed = feed.message.message.parse_l2_transactions(
            U256::from(42161),
            megarpc_chain_arbitrum::executor::arbos_version_of(&block.header),
            &mut |_, _| Vec::new(),
        );
        let included: Vec<_> = block.body.transactions[1..]
            .iter()
            .filter(|tx| !matches!(tx, ArbTxEnvelope::Retry(_)))
            .map(ArbTxEnvelope::hash)
            .collect();
        match parsed {
            Ok(txs) => {
                let parsed: Vec<_> = txs.iter().map(ArbTxEnvelope::hash).collect();
                // A transaction the sequencer couldn't apply is in its message but not its block.
                let missing: Vec<_> = included.iter().filter(|h| !parsed.contains(h)).collect();
                if !missing.is_empty() {
                    differences.push(format!("block transactions not in the message: {missing:?}"));
                }
            }
            Err(e) => differences.push(format!("message doesn't parse: {e}")),
        }
        println!(
            "message {} → block {number} (kind {}, {} txs): {}",
            feed.sequence_number,
            header.kind,
            included.len(),
            if differences.is_empty() { "ok".to_string() } else { differences.join("; ") }
        );
        seen += 1;
        differing += usize::from(!differences.is_empty());
    }
    println!("{seen} messages, {differing} differ, last confirmed {confirmed:?}");
    Ok(())
}
