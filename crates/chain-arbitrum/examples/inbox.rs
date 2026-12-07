//! Follows Arbitrum One's inbox on Ethereum from the rollup's deployment, as the node does
//! (`follower.rs`), and checks each message against the chain: its transactions, poster, time,
//! L1 block and base fee and its delayed messages read must be the L2 block's (its poster the
//! coinbase, its L1 block and base fee the start-block transaction's, its delayed count the
//! nonce, the block's time the later of its own and the parent's).
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example inbox -- <l1-rpc> <l2-rpc> <batches>
//!
//! With `FROM_TX=<hash>` it starts at the batch that L1 transaction posted (a blob posting,
//! `addSequencerL2BatchFromBlobs` or its `DelayProof` form), its checkpoint made from L1: the batch's previous accumulator,
//! the message count the posting names, the previous batch's delayed count and the Bridge's
//! delayed accumulator there. `BEACON` (and `BLOB_SERVER`) set where blobs are read.

use alloy_primitives::{B256, U256};
use alloy_sol_types::{SolCall, SolEvent, sol};
use eyre::{Result, bail, eyre};
use megarpc_chain_arbitrum::blobs::BlobSource;
use megarpc_chain_arbitrum::evm::internal::startBlockCall;
use megarpc_chain_arbitrum::follower::{Checkpoint, InboxConfig, InboxFollower};
use megarpc_chain_arbitrum::l1::{self, SequencerBatch, SequencerBatchDelivered};
use megarpc_chain_arbitrum::rpc;
use megarpc_chain_arbitrum::spec::NITRO_GENESIS_BLOCK;
use megarpc_chain_arbitrum::tx::ArbTxEnvelope;
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::{Value, json};

const CHAIN_ID: u64 = 42161;

sol! {
    function delayedInboxAccs(uint256 index) external view returns (bytes32);
}

/// A batch's event in an L1 receipt or log list.
fn batch_event(logs: &Value, number: Option<u64>) -> Result<SequencerBatch> {
    for log in logs.as_array().into_iter().flatten() {
        let topics: Vec<B256> = serde_json::from_value(log["topics"].clone())?;
        if topics.first() != Some(&SequencerBatchDelivered::SIGNATURE_HASH) {
            continue;
        }
        let data = alloy_primitives::LogData::new_unchecked(topics, serde_json::from_value(log["data"].clone())?);
        let block: alloy_primitives::U64 = serde_json::from_value(log["blockNumber"].clone())?;
        let batch = SequencerBatch::from_log(
            &data,
            block.to(),
            serde_json::from_value(log["blockHash"].clone())?,
            serde_json::from_value(log["transactionHash"].clone())?,
        )?;
        if number.is_none_or(|n| n == batch.sequence_number) {
            return Ok(batch);
        }
    }
    bail!("no batch event")
}

/// The checkpoint before the batch an L1 blob posting carries.
async fn checkpoint_before(l1: &JsonRpc, tx: B256) -> Result<Checkpoint> {
    let get = |method: &'static str, params: Value| async move {
        call::<Value>(l1, method, params).await?.ok_or_else(|| eyre!("{method}: no result"))
    };
    let receipt = get("eth_getTransactionByHash", json!([tx])).await?;
    let input: alloy_primitives::Bytes = serde_json::from_value(receipt["input"].clone())?;
    // addSequencerL2BatchFromBlobs, and its DelayProof form: the same five arguments first.
    if input.len() < 4 + 5 * 32
        || ![[0x3e, 0x5a, 0xa0, 0x82], [0x91, 0x7c, 0xf8, 0xac]].contains(&[input[0], input[1], input[2], input[3]])
    {
        bail!("{tx} isn't an addSequencerL2BatchFromBlobs");
    }
    let word = |i: usize| U256::from_be_slice(&input[4 + 32 * i..4 + 32 * (i + 1)]);
    let messages: u64 = word(3).try_into()?;
    let batch = batch_event(&get("eth_getTransactionReceipt", json!([tx])).await?["logs"], None)?;
    // The previous batch, a little before.
    let mut to = batch.block_number;
    let previous = loop {
        let from = to.saturating_sub(99);
        let logs = get(
            "eth_getLogs",
            json!([{ "address": l1::SEQUENCER_INBOX, "fromBlock": format!("{from:#x}"), "toBlock": format!("{to:#x}"),
                     "topics": [SequencerBatchDelivered::SIGNATURE_HASH, B256::from(U256::from(batch.sequence_number - 1))] }]),
        )
        .await?;
        if let Ok(previous) = batch_event(&logs, Some(batch.sequence_number - 1)) {
            break previous;
        }
        to = from - 1;
    };
    let delayed = previous.after_delayed_count;
    let acc = get(
        "eth_call",
        json!([{ "to": l1::BRIDGE, "data": alloy_primitives::Bytes::from(delayedInboxAccsCall { index: U256::from(delayed - 1) }.abi_encode()) },
               format!("{:#x}", batch.block_number)]),
    )
    .await?;
    let delayed_acc: alloy_primitives::Bytes = serde_json::from_value(acc)?;
    Ok(Checkpoint {
        batches: batch.sequence_number,
        batch_acc: batch.before_acc,
        delayed,
        delayed_acc: B256::from_slice(&delayed_acc),
        messages,
        // Delayed messages are delivered well before a batch reads them.
        rescan_from: batch.block_number - 1200,
        ..Default::default()
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [l1_url, l2_url, count] = args.as_slice() else {
        bail!("usage: inbox <l1-rpc> <l2-rpc> <batches>");
    };
    let count: u64 = count.parse()?;
    let l2 = JsonRpc::new([l2_url.clone()]);
    let l1 = JsonRpc::new([l1_url.clone()]);
    let checkpoint = match std::env::var("FROM_TX") {
        Ok(tx) => Some(checkpoint_before(&l1, tx.parse()?).await?),
        Err(_) => None,
    };
    if let Some(c) = &checkpoint {
        println!(
            "starting at batch {} (message {}, delayed {}, L1 from {})",
            c.batches, c.messages, c.delayed, c.rescan_from
        );
    }
    let url = |key: &str| std::env::var(key).ok().map(|v| v.parse::<reqwest::Url>()).transpose();
    let mut follower = InboxFollower::new(l1, InboxConfig::arbitrum_one(), checkpoint)
        .with_blobs(BlobSource::new(url("BEACON")?, url("BLOB_SERVER")?));
    let (mut messages, mut differing) = (0, 0);
    let mut parent_timestamp = None;
    for _ in 0..count {
        let batch = follower.next_batch().await?;
        let mut kinds = std::collections::BTreeMap::<u8, usize>::new();
        let mut batch_differing = 0;
        for (index, message) in &batch.messages {
            *kinds.entry(message.message.header.kind).or_default() += 1;
            if *index == 0 {
                // Nitro's genesis: made from the init message, not produced.
                continue;
            }
            let number = NITRO_GENESIS_BLOCK + index;
            let raw: Value = call(&l2, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
                .await?
                .ok_or_else(|| eyre!("no L2 block {number}"))?;
            let block = rpc::block(&raw)?;
            let parent_ts = match parent_timestamp {
                Some(ts) => ts,
                None => {
                    let parent: alloy_consensus::Header = serde_json::from_value(
                        call::<Value>(&l2, "eth_getBlockByNumber", json!([format!("{:#x}", number - 1), false]))
                            .await?
                            .ok_or_else(|| eyre!("no parent"))?,
                    )?;
                    parent.timestamp
                }
            };
            let mut differences = Vec::new();
            let header = &message.message.header;
            if header.poster != block.header.beneficiary {
                differences.push(format!("poster {} (coinbase {})", header.poster, block.header.beneficiary));
            }
            if header.timestamp.max(parent_ts) != block.header.timestamp {
                differences.push(format!("timestamp {} (block {})", header.timestamp, block.header.timestamp));
            }
            if message.delayed_messages_read != u64::from_be_bytes(block.header.nonce.0) {
                differences
                    .push(format!("delayed read {} (nonce {})", message.delayed_messages_read, block.header.nonce));
            }
            match block.body.transactions.first() {
                Some(ArbTxEnvelope::Internal(start)) => {
                    let start = startBlockCall::abi_decode(&start.data)?;
                    if start.l1BlockNumber != header.block_number {
                        differences.push(format!("L1 block {} (block's {})", header.block_number, start.l1BlockNumber));
                    }
                    if start.l1BaseFee != header.l1_base_fee.unwrap_or_default() {
                        differences.push(format!("L1 base fee {:?} (block's {})", header.l1_base_fee, start.l1BaseFee));
                    }
                }
                _ => differences.push("no start-block transaction".into()),
            }
            let parsed: Vec<_> = message
                .message
                .parse_l2_transactions(
                    U256::from(CHAIN_ID),
                    megarpc_chain_arbitrum::executor::arbos_version_of(&block.header),
                    &mut |_, _| Vec::new(),
                )
                .unwrap_or_default()
                .iter()
                .map(ArbTxEnvelope::hash)
                .collect();
            let included: Vec<_> = block.body.transactions[1..]
                .iter()
                .filter(|tx| !matches!(tx, ArbTxEnvelope::Retry(_)))
                .map(ArbTxEnvelope::hash)
                .collect();
            if parsed != included {
                differences.push(format!("transactions {parsed:?} (block's {included:?})"));
            }
            if !differences.is_empty() {
                println!("  message {index} → block {number}: {}", differences.join("; "));
                batch_differing += 1;
            }
            parent_timestamp = Some(block.header.timestamp);
        }
        let checkpoint = batch.checkpoint;
        println!(
            "batch {} (messages to {}, delayed {}, kinds {kinds:?}, L1 from {}): {}",
            batch.number,
            checkpoint.messages,
            checkpoint.delayed,
            checkpoint.rescan_from,
            if batch_differing == 0 { "ok".to_string() } else { format!("{batch_differing} differ") }
        );
        messages += batch.messages.len();
        differing += batch_differing;
    }
    println!("{messages} messages, {differing} differ");
    if differing > 0 {
        bail!("{differing} messages differ");
    }
    Ok(())
}
