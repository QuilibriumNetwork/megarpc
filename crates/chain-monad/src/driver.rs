//! Hands the engine Monad's blocks, in order, from the node's head on, as the chain's RPCs serve
//! them (`head.source: rpc_follow`). MonadBFT's finalized blocks don't revert, so the driver only
//! extends the chain; the engine checks each block against its parent and its header's
//! commitments, so the RPC is trusted only for which blocks are final.
//!
//! At TEN the driver stops after TEN's parent, waits until the engine has persisted it and holds
//! no block in memory, and has the state moved into pages ([`crate::migrate`]) before going on.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::transaction::SignerRecoverable;
use alloy_primitives::{B256, U64};
use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatus, PayloadStatusEnum};
use eyre::eyre;
use futures::StreamExt;
use megarpc_node_core::replay::{call, fetch_block};
use megarpc_node_core::rpc::JsonRpc;
use reth_ethereum_primitives::Block;
use reth_node_api::ConsensusEngineHandle;
use reth_primitives_traits::SealedBlock;
use serde_json::json;

use crate::engine::{MonadEngineTypes, MonadExecutionData};

/// Blocks fetched at once, in parallel requests.
const BATCH: u64 = 64;
const CONCURRENCY: usize = 16;
/// How often the driver looks for new blocks at the tip.
const POLL: Duration = Duration::from_millis(400);
/// Payloads the driver has sent the engine at most before their answers.
const PAYLOADS_AHEAD: usize = 32;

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

/// Submits blocks (in order) to the engine, payloads sent ahead of their answers; the last one's
/// hash.
async fn feed(
    engine: &ConsensusEngineHandle<MonadEngineTypes>,
    blocks: Vec<SealedBlock<Block>>,
) -> eyre::Result<Option<B256>> {
    let mut last = None;
    let mut sent: VecDeque<(u64, B256, Answer<'_>)> = VecDeque::new();
    for block in blocks {
        let (number, hash) = (block.header().number, block.hash());
        if let Some(bad) = block.body().transactions.iter().position(|tx| tx.recover_signer().is_err()) {
            return Err(eyre!("block {number}'s transaction {bad} has no recoverable sender"));
        }
        let mut answer: Answer<'_> = Box::pin(engine.new_payload(MonadExecutionData::new(block)));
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

/// A block from the RPCs, retried with backoff until they serve it (public endpoints answer
/// bursts with 429s).
async fn fetch(rpc: &JsonRpc, number: u64) -> SealedBlock<Block> {
    let mut wait = Duration::from_millis(250);
    for attempt in 1.. {
        match fetch_block(rpc, number).await {
            Ok(block) => return block.into_sealed_block(),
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

/// Makes `head` the engine's head and finalized block.
async fn set_head(engine: &ConsensusEngineHandle<MonadEngineTypes>, head: B256) -> eyre::Result<()> {
    let state = ForkchoiceState { head_block_hash: head, safe_block_hash: head, finalized_block_hash: head };
    let updated = engine.fork_choice_updated(state, None).await?;
    if updated.is_invalid() {
        return Err(eyre!("the engine rejected head {head}: {:?}", updated.payload_status));
    }
    Ok(())
}

/// The node's side of MIP-8's move into pages.
pub trait PageMove: Send + Sync + 'static {
    /// The database's last persisted block.
    fn persisted(&self) -> eyre::Result<u64>;
    /// Canonical blocks the engine holds in memory, not yet persisted.
    fn in_memory(&self) -> usize;
    /// Whether the state is in pages.
    fn migrated(&self) -> eyre::Result<bool>;
    /// Moves the state into pages (blocking); the paged state root.
    fn migrate(&self) -> eyre::Result<B256>;
}

/// MIP-8's move into pages, before TEN's first block: once the engine has persisted TEN's parent
/// and holds nothing in memory.
async fn into_pages(pages: &Arc<dyn PageMove>, ten: u64) -> eyre::Result<()> {
    if pages.migrated()? {
        return Ok(());
    }
    let mut waited = false;
    while pages.persisted()? < ten - 1 || pages.in_memory() > 0 {
        if !waited {
            tracing::info!(block = ten - 1, "MIP-8: waiting for TEN's parent to be persisted");
            waited = true;
        }
        tokio::time::sleep(POLL).await;
    }
    tracing::info!(block = ten - 1, "MIP-8: moving the state into pages");
    let mover = pages.clone();
    let root = tokio::task::spawn_blocking(move || mover.migrate()).await??;
    tracing::info!(block = ten - 1, %root, "MIP-8: the state is in pages");
    Ok(())
}

/// Feeds the engine from `next` on, forever, following the RPC's finalized tip; `ten` is TEN's
/// first block, where the state moves into pages.
pub async fn run(
    engine: ConsensusEngineHandle<MonadEngineTypes>,
    rpc: JsonRpc,
    mut next: u64,
    ten: Option<u64>,
    pages: Arc<dyn PageMove>,
) -> eyre::Result<()> {
    if let Some(ten) = ten
        && next >= ten
    {
        if next > ten && !pages.migrated()? {
            return Err(eyre!("the database holds blocks past TEN ({ten}) without the state in pages"));
        }
        into_pages(&pages, ten).await?;
    }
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
        let mut end = (next + BATCH - 1).min(tip);
        // Stop at TEN's parent, to move the state into pages before TEN.
        if let Some(ten) = ten
            && next < ten
            && end >= ten
        {
            end = ten - 1;
        }
        let blocks: Vec<SealedBlock<Block>> =
            futures::stream::iter(next..=end).map(|n| fetch(&rpc, n)).buffered(CONCURRENCY).collect().await;
        if let Some(head) = feed(&engine, blocks).await? {
            set_head(&engine, head).await?;
            tracing::debug!(block = end, %head, "Monad head");
        }
        next = end + 1;
        if ten == Some(next) {
            into_pages(&pages, next).await?;
        }
    }
}
