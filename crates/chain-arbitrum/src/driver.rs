//! What feeds the node's engine: blocks fetched from RPCs (following their finalized chain), or
//! blocks the node produces itself from messages on its own state (`produce.rs`), sealed with
//! the state root reth computes, then validated again by the engine as it inserts them.

use std::collections::VecDeque;
use std::time::Duration;

use alloy_consensus::{Header, Signed, TxEip1559};
use alloy_primitives::{Address, B256, Bytes, TxKind, U64, U256};
use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatus, PayloadStatusEnum};
use alloy_signer::SignerSync;
use eyre::{WrapErr, eyre};
use futures::StreamExt;
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use reth_evm::database::StateProviderDatabase;
use reth_node_api::ConsensusEngineHandle;
use reth_primitives_traits::{SealedBlock, SealedHeader};
use reth_provider::{BlockNumReader, HeaderProvider, StateProviderFactory};
use reth_storage_api::{HashedPostStateProvider, StateRootProvider};
use serde_json::json;

use crate::arbos::pricing::BATCH_POSTER_ADDRESS;
use crate::engine::{ArbEngineTypes, ArbExecutionData};
use crate::message::{
    L1_MESSAGE_TYPE_ETH_DEPOSIT, L1_MESSAGE_TYPE_L2_MESSAGE, L1IncomingMessage, L1IncomingMessageHeader,
};
use crate::primitives::{ArbBlock, ArbBlockBody};
use crate::produce::produce_block;
use crate::tx::ArbTxEnvelope;

const BATCH: u64 = 64;
const CONCURRENCY: usize = 16;
const POLL: Duration = Duration::from_millis(250);
const PAYLOADS_AHEAD: usize = 32;

type Engine = ConsensusEngineHandle<ArbEngineTypes>;

type Answer<'e> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<PayloadStatus, reth_engine_primitives::BeaconOnNewPayloadError>>
            + Send
            + 'e,
    >,
>;

fn check(number: u64, hash: B256, status: PayloadStatus) -> eyre::Result<()> {
    match status.status {
        PayloadStatusEnum::Valid | PayloadStatusEnum::Accepted => Ok(()),
        PayloadStatusEnum::Invalid { validation_error } => {
            Err(eyre!("block {number} ({hash}) is invalid: {validation_error}"))
        }
        PayloadStatusEnum::Syncing => Err(eyre!("the engine lacks block {number}'s parent")),
    }
}

/// Sends blocks to the engine in order, a few answers outstanding; the last one's hash.
async fn feed(engine: &Engine, blocks: Vec<SealedBlock<ArbBlock>>) -> eyre::Result<Option<B256>> {
    let mut last = None;
    let mut sent: VecDeque<(u64, B256, Answer<'_>)> = VecDeque::new();
    for block in blocks {
        let (number, hash) = (block.header().number, block.hash());
        let mut answer: Answer<'_> = Box::pin(engine.new_payload(ArbExecutionData::new(block)));
        // Polling once sends the payload, so payloads reach the engine in order.
        if let std::task::Poll::Ready(status) = futures::poll!(answer.as_mut()) {
            check(number, hash, status?)?;
        } else {
            sent.push_back((number, hash, answer));
        }
        while sent.len() >= PAYLOADS_AHEAD {
            let (number, hash, answer) = sent.pop_front().expect("non-empty");
            check(number, hash, answer.await?)?;
        }
        last = Some(hash);
    }
    while let Some((number, hash, answer)) = sent.pop_front() {
        check(number, hash, answer.await?)?;
    }
    Ok(last)
}

async fn set_head(engine: &Engine, head: B256) -> eyre::Result<()> {
    let state = ForkchoiceState { head_block_hash: head, safe_block_hash: head, finalized_block_hash: head };
    let updated = engine.fork_choice_updated(state, None).await?;
    if updated.is_invalid() {
        return Err(eyre!("the engine rejected head {head}: {:?}", updated.payload_status));
    }
    Ok(())
}

async fn fetch(rpc: &JsonRpc, number: u64) -> SealedBlock<ArbBlock> {
    let mut wait = Duration::from_millis(250);
    for attempt in 1.. {
        let block = call::<serde_json::Value>(rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
            .await
            .and_then(|raw| crate::rpc::block(&raw.ok_or_else(|| eyre!("no block {number}"))?));
        match block {
            Ok(block) => return SealedBlock::seal_slow(block),
            Err(e) if attempt >= 4 => {
                tracing::warn!(block = number, attempt, error = %format!("{e:#}"), "fetching a block; retrying")
            }
            Err(e) => tracing::debug!(block = number, error = %format!("{e:#}"), "fetching a block; retrying"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(30));
    }
    unreachable!("the attempts don't end")
}

/// Follows `rpc`'s finalized chain from block `next`.
pub async fn rpc_follow(engine: Engine, rpc: JsonRpc, mut next: u64) -> eyre::Result<()> {
    loop {
        let tip = match call::<serde_json::Value>(&rpc, "eth_getBlockByNumber", json!(["finalized", false])).await {
            Ok(block) => {
                block.and_then(|b| serde_json::from_value::<U64>(b["number"].clone()).ok()).map_or(0, |n| n.to::<u64>())
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "reading the finalized tip");
                tokio::time::sleep(POLL).await;
                continue;
            }
        };
        if next > tip {
            tokio::time::sleep(POLL).await;
            continue;
        }
        let end = (next + BATCH - 1).min(tip);
        let blocks: Vec<SealedBlock<ArbBlock>> =
            futures::stream::iter(next..=end).map(|n| fetch(&rpc, n)).buffered(CONCURRENCY).collect().await;
        if let Some(head) = feed(&engine, blocks).await? {
            set_head(&engine, head).await?;
            tracing::debug!(block = end, %head, "Arbitrum head");
        }
        next = end + 1;
    }
}

/// `message` made into the block after `parent` on the node's state, sealed with its state root.
pub fn produce_on<P>(
    provider: &P,
    chain_id: u64,
    parent: &SealedHeader<Header>,
    message: &L1IncomingMessage,
    delayed_messages_read: u64,
) -> eyre::Result<SealedBlock<ArbBlock>>
where
    P: StateProviderFactory,
{
    let state = provider.state_by_block_hash(parent.hash())?;
    let produced = {
        let db = evm2::evm::Db::new(StateProviderDatabase::new(reth_storage_api::EvmStateProviderAdapter(&state)));
        produce_block(db, chain_id, parent.header(), message, delayed_messages_read, &mut |_, _| Vec::new())?
    };
    for (hash, reason) in &produced.skipped {
        tracing::debug!(tx = %hash, %reason, "transaction left out of the block");
    }
    let hashed = state.hashed_post_state(&produced.output.state)?;
    let mut header = produced.header;
    header.state_root = state.state_root(hashed).wrap_err("the produced block's state root")?;
    let transactions = produced.transactions.into_iter().map(|(tx, _)| tx).collect();
    Ok(SealedBlock::seal_slow(ArbBlock {
        header,
        body: ArbBlockBody { transactions, ommers: Vec::new(), withdrawals: None },
    }))
}

/// The dev chain's sequencer: every `interval` a block, each with a transfer from the dev
/// account (signed with its well-known key) and every fifth a deposit through the delayed inbox.
pub async fn dev<P>(engine: Engine, provider: P, chain_id: u64, interval: Duration) -> eyre::Result<()>
where
    P: StateProviderFactory + BlockNumReader + HeaderProvider<Header = Header> + Clone + Send + Sync + 'static,
{
    let key: alloy_signer_local::PrivateKeySigner =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().expect("the dev key");
    loop {
        tokio::time::sleep(interval).await;
        let provider = provider.clone();
        let key = key.clone();
        let block = tokio::task::spawn_blocking(move || -> eyre::Result<SealedBlock<ArbBlock>> {
            let best = provider.best_block_number()?;
            let parent = provider.sealed_header(best)?.ok_or_else(|| eyre!("no header {best}"))?;
            let number = parent.number + 1;
            let delayed = u64::from_be_bytes(parent.nonce.0);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default()
                .max(parent.timestamp);
            let (message, delayed) = if number.is_multiple_of(5) {
                let mut l2 = Vec::new();
                l2.extend(Address::repeat_byte(0xde).as_slice());
                l2.extend(U256::from(1_000_000_000_000_000u64).to_be_bytes::<32>());
                let message = L1IncomingMessage {
                    header: L1IncomingMessageHeader {
                        kind: L1_MESSAGE_TYPE_ETH_DEPOSIT,
                        poster: Address::repeat_byte(0x11),
                        block_number: number,
                        timestamp,
                        request_id: Some(B256::from(U256::from(delayed))),
                        l1_base_fee: Some(U256::from(1_000_000_000u64)),
                    },
                    l2_msg: l2.into(),
                    batch_gas_cost: None,
                    batch_data_stats: None,
                };
                (message, delayed + 1)
            } else {
                let nonce = provider
                    .state_by_block_hash(parent.hash())?
                    .account_nonce(&crate::genesis::DEV_ACCOUNT)?
                    .unwrap_or_default();
                let tx = TxEip1559 {
                    chain_id,
                    nonce,
                    gas_limit: 3_000_000,
                    max_fee_per_gas: 1_000_000_000,
                    max_priority_fee_per_gas: 0,
                    to: TxKind::Call(Address::with_last_byte((number % 200) as u8 + 1)),
                    value: U256::from(number),
                    ..Default::default()
                };
                let signature = key.sign_hash_sync(&alloy_consensus::SignableTransaction::signature_hash(&tx))?;
                let signed = ArbTxEnvelope::Eip1559(Signed::new_unhashed(tx, signature));
                let mut segment = vec![4u8];
                segment.extend(alloy_eips::Encodable2718::encoded_2718(&signed));
                let mut l2 = vec![3u8];
                l2.extend((segment.len() as u64).to_be_bytes());
                l2.extend(segment);
                let message = L1IncomingMessage {
                    header: L1IncomingMessageHeader {
                        kind: L1_MESSAGE_TYPE_L2_MESSAGE,
                        poster: BATCH_POSTER_ADDRESS,
                        block_number: number,
                        timestamp,
                        request_id: None,
                        l1_base_fee: Some(U256::ZERO),
                    },
                    l2_msg: Bytes::from(l2),
                    batch_gas_cost: None,
                    batch_data_stats: None,
                };
                (message, delayed)
            };
            produce_on(&provider, chain_id, &parent, &message, delayed)
        })
        .await??;
        let (number, txs) = (block.header().number, block.body().transactions.len());
        if let Some(head) = feed(&engine, vec![block]).await? {
            set_head(&engine, head).await?;
            tracing::info!(block = number, txs, %head, "dev block");
        }
    }
}

/// Sets the engine's head, and what L1 has confirmed (safe and finalized: the inbox is read from
/// finalized L1 blocks).
async fn set_forkchoice(engine: &Engine, head: B256, confirmed: B256) -> eyre::Result<()> {
    let state = ForkchoiceState { head_block_hash: head, safe_block_hash: confirmed, finalized_block_hash: confirmed };
    let updated = engine.fork_choice_updated(state, None).await?;
    if updated.is_invalid() {
        return Err(eyre!("the engine rejected head {head}: {:?}", updated.payload_status));
    }
    Ok(())
}

/// A block made from a feed message L1 hasn't confirmed yet (its message unknown when it was
/// made before a restart).
#[derive(Debug, Clone)]
struct Unconfirmed {
    message: Option<crate::inbox::MessageWithMetadata>,
    hash: B256,
}

/// Whether two messages are the same (`MessageWithMetadata`'s equality; a batch posting
/// report's gas cost and batch counts count only when both know them).
fn same_message(a: &crate::inbox::MessageWithMetadata, b: &crate::inbox::MessageWithMetadata) -> bool {
    let (x, y) = (&a.message, &b.message);
    // The feed sends a sequencer message's base fee as null; the inbox's is zero.
    let (mut hx, mut hy) = (x.header.clone(), y.header.clone());
    hx.l1_base_fee.get_or_insert_default();
    hy.l1_base_fee.get_or_insert_default();
    a.delayed_messages_read == b.delayed_messages_read
        && hx == hy
        && x.l2_msg == y.l2_msg
        && (x.batch_gas_cost.is_none() || y.batch_gas_cost.is_none() || x.batch_gas_cost == y.batch_gas_cost)
        && (x.batch_data_stats.is_none() || y.batch_data_stats.is_none() || x.batch_data_stats == y.batch_data_stats)
}

/// How recent a batch's last message must be for the feed to be worth following.
const FEED_AFTER: Duration = Duration::from_secs(2 * 60 * 60);

/// Arbitrum One's own derivation: the inbox on Ethereum (`follower.rs`), read from finalized L1
/// blocks, confirms the chain; the sequencer's feed (`feed.rs`), once L1 is near the present,
/// extends it ahead of L1. A feed block L1 disagrees with is replaced (a reorg). Each batch's
/// checkpoint is kept in `checkpoints`, so a restart resumes from the last batch the node has.
#[allow(clippy::too_many_arguments)]
pub async fn native<P>(
    engine: Engine,
    provider: P,
    chain_id: u64,
    l1: JsonRpc,
    config: crate::follower::InboxConfig,
    blobs: crate::blobs::BlobSource,
    checkpoints: std::path::PathBuf,
    genesis_block: u64,
    feed_url: Option<String>,
) -> eyre::Result<()>
where
    P: StateProviderFactory + BlockNumReader + HeaderProvider<Header = Header> + Clone + Send + Sync + 'static,
{
    use std::collections::BTreeMap;

    use crate::feed::{FeedEvent, subscribe};
    use crate::follower::{CheckpointLog, InboxFollower};

    let header = |number: u64| -> eyre::Result<SealedHeader<Header>> {
        provider.sealed_header(number)?.ok_or_else(|| eyre!("no header {number}"))
    };
    let head = provider.best_block_number()?;
    let mut tip = header(head)?;
    let next_message =
        head.checked_sub(genesis_block).ok_or_else(|| eyre!("the head {head} is below Nitro's genesis"))? + 1;
    let mut log = CheckpointLog::open(&checkpoints)?;
    let checkpoint = log.resume(next_message)?;
    // What the rollup's validators assert, checked against the blocks L1 confirms.
    let mut rollup =
        crate::assertions::AssertionChecker::new(genesis_block).with_log(&checkpoints.with_extension("assertions"))?;
    for record in log.records() {
        rollup.record_batch(record.batches - 1, record.messages, record.batch_acc);
    }
    let confirmed_messages = checkpoint.map_or(1, |c| c.messages);
    let mut confirmed = header(genesis_block + confirmed_messages - 1)?;
    // Blocks past what L1 confirmed came from the feed.
    let mut unconfirmed: BTreeMap<u64, Unconfirmed> = BTreeMap::new();
    for number in confirmed.number + 1..=tip.number {
        unconfirmed.insert(number - genesis_block, Unconfirmed { message: None, hash: header(number)?.hash() });
    }
    tracing::info!(
        head,
        confirmed = confirmed.number,
        from_batch = checkpoint.map_or(0, |c| c.batches),
        "following the inbox on L1"
    );

    let (batch_tx, mut batches) = tokio::sync::mpsc::channel(4);
    let mut follower = InboxFollower::new(l1, config, checkpoint).with_blobs(blobs);
    follower.remember(log.records());
    tokio::spawn(async move {
        loop {
            match follower.next_batch().await {
                Ok(batch) => {
                    if batch_tx.send(batch).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "reading the inbox on L1");
                    return;
                }
            }
        }
    });
    let (feed_tx, mut feed) = tokio::sync::mpsc::channel(4096);
    let mut feed_tx = Some(feed_tx);

    let produce = |parent: SealedHeader<Header>, message: crate::inbox::MessageWithMetadata| {
        let provider = provider.clone();
        tokio::task::spawn_blocking(move || {
            produce_on(&provider, chain_id, &parent, &message.message, message.delayed_messages_read)
        })
    };

    loop {
        tokio::select! {
            batch = batches.recv() => {
                let Some(batch) = batch else { return Err(eyre!("the inbox reader stopped")) };
                let mut last_timestamp = 0;
                for (index, message) in batch.messages {
                    last_timestamp = message.message.header.timestamp;
                    let number = genesis_block + index;
                    if number <= confirmed.number {
                        continue;
                    }
                    let agrees = match unconfirmed.remove(&index) {
                        Some(Unconfirmed { message: Some(fed), .. }) => same_message(&fed, &message),
                        // Made before a restart: made again from L1's message to compare.
                        Some(Unconfirmed { message: None, hash }) => {
                            produce(header(number - 1)?, message.clone()).await??.hash() == hash
                        }
                        None => false,
                    };
                    if agrees {
                        confirmed = header(number)?;
                        continue;
                    }
                    if number <= tip.number {
                        tracing::warn!(block = number, "the feed's block differs from L1's: reorganizing");
                        unconfirmed.retain(|i, _| *i < index);
                        tip = header(number - 1)?;
                    }
                    if number != tip.number + 1 {
                        return Err(eyre!("message {index} would make block {number} on block {}", tip.number));
                    }
                    let block = produce(tip.clone(), message).await??;
                    tip = block.sealed_header().clone();
                    confirmed = tip.clone();
                    feed_block(&engine, block).await?;
                    // The next block is made on this one's state, which the node serves once the
                    // block is canonical.
                    set_forkchoice(&engine, tip.hash(), confirmed.hash()).await?;
                }
                set_forkchoice(&engine, tip.hash(), confirmed.hash()).await?;
                log.append(batch.checkpoint)?;
                tracing::info!(batch = batch.number, confirmed = confirmed.number, head = tip.number, "inbox batch applied");
                rollup.record_batch(batch.number, batch.checkpoint.messages, batch.checkpoint.batch_acc);
                for event in batch.rollup {
                    rollup.add(event)?;
                }
                let block = |number: u64| -> eyre::Result<crate::assertions::Block> {
                    let header = header(number)?;
                    let send_root = B256::try_from(header.extra_data.as_ref()).unwrap_or_default();
                    Ok((header.hash(), send_root))
                };
                for outcome in rollup.check(confirmed.number, block)? {
                    match outcome {
                        crate::assertions::Outcome::Matches { node, block } => {
                            tracing::info!(node, block, "the rollup's assertion matches the node's block");
                        }
                        crate::assertions::Outcome::Differs { node, block } => {
                            tracing::warn!(node, block, "an unconfirmed rollup assertion differs from the node's block");
                        }
                        crate::assertions::Outcome::AssertionMatches { hash, block } => {
                            tracing::info!(%hash, block, "BoLD's assertion matches the node's chain");
                        }
                        crate::assertions::Outcome::AssertionDiffers { hash, block, reason } => {
                            tracing::warn!(%hash, block, reason, "an unconfirmed BoLD assertion differs from the node's chain");
                        }
                    }
                }
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
                if let (Some(url), Some(tx)) = (feed_url.as_ref(), feed_tx.as_ref())
                    && last_timestamp + FEED_AFTER.as_secs() >= now
                {
                    let next = tip.number - genesis_block + 1;
                    tokio::spawn(subscribe(url.clone(), next, tx.clone()));
                    feed_tx = None;
                }
            }
            Some(event) = feed.recv() => {
                let FeedEvent::Message(fed) = event else { continue };
                let number = genesis_block + fed.sequence_number;
                if number <= tip.number {
                    continue;
                }
                if number != tip.number + 1 {
                    tracing::debug!(block = number, head = tip.number, "a feed message past the head");
                    continue;
                }
                let block = produce(tip.clone(), fed.message.clone()).await??;
                tip = block.sealed_header().clone();
                unconfirmed.insert(fed.sequence_number, Unconfirmed { message: Some(fed.message), hash: tip.hash() });
                feed_block(&engine, block).await?;
                set_forkchoice(&engine, tip.hash(), confirmed.hash()).await?;
            }
        }
    }
}

async fn feed_block(engine: &Engine, block: SealedBlock<ArbBlock>) -> eyre::Result<()> {
    feed(engine, vec![block]).await.map(drop)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256};

    use super::*;
    use crate::inbox::MessageWithMetadata;

    #[test]
    fn a_feed_message_is_its_inbox_message() {
        let message = |base_fee: Option<U256>, data: &'static [u8]| MessageWithMetadata {
            message: L1IncomingMessage {
                header: L1IncomingMessageHeader {
                    kind: L1_MESSAGE_TYPE_L2_MESSAGE,
                    poster: BATCH_POSTER_ADDRESS,
                    block_number: 7,
                    timestamp: 8,
                    request_id: None,
                    l1_base_fee: base_fee,
                },
                l2_msg: Bytes::from_static(data),
                batch_gas_cost: None,
                batch_data_stats: None,
            },
            delayed_messages_read: 3,
        };
        assert!(same_message(&message(None, b"tx"), &message(Some(U256::ZERO), b"tx")));
        assert!(!same_message(&message(None, b"tx"), &message(None, b"other")));
        let mut later = message(None, b"tx");
        later.delayed_messages_read = 4;
        assert!(!same_message(&message(None, b"tx"), &later));
        let mut poster = message(None, b"tx");
        poster.message.header.poster = Address::ZERO;
        assert!(!same_message(&message(None, b"tx"), &poster));
    }
}
