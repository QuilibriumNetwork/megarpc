//! Hands the engine the C-Chain's accepted blocks, in order, from the node's head on. Snowman's
//! accepted blocks are final, so the driver only ever extends the chain; the engine checks each
//! block against its parent, its header's commitments and its execution, so the block source
//! needn't be trusted for content, only for which blocks are accepted.
//!
//! From Helicon a block's own state root is committed by the later header that settles it; the
//! driver looks ahead and gives a block that root when it has the header ([`crate::root`]).
//!
//! The blocks come from Avalanche's validators over p2p ([`run_p2p`]), or from a C-Chain JSON-RPC
//! (an avalanchego node's, which serves blocks with their ext data as `blockExtraData`, [`run`]).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{EthereumTxEnvelope, TxEip4844};
use alloy_primitives::B256;
use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatusEnum};
use eyre::{WrapErr, eyre};
use futures::{StreamExt, TryStreamExt};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use reth_ethereum_primitives::TransactionSigned;
use reth_node_api::ConsensusEngineHandle;
use reth_primitives_traits::SealedBlock;
use serde_json::{Value, json};

use crate::chainspec::{AvalancheChain, Fork};
use crate::engine::{AvalancheEngineTypes, AvalancheExecutionData};
use crate::header::AvalancheHeader;
use crate::p2p::follower::{Follower, current_validators};
use crate::p2p::sync::{Fetcher, Pass, RawBlock, SyncStore, WINDOWS_AHEAD};
use crate::primitives::{AvalancheBlock, AvalancheBlockBody};

/// Blocks fetched at once, and how many past them are read for settlement.
const BATCH: u64 = 64;
const LOOKAHEAD: u64 = 32;
/// Parallel block requests.
const CONCURRENCY: usize = 16;
/// How often the driver looks for new accepted blocks at the tip.
const POLL: Duration = Duration::from_millis(500);

/// A source of accepted C-Chain blocks.
#[derive(Clone, Debug)]
pub struct RpcBlocks {
    rpc: JsonRpc,
}

impl RpcBlocks {
    pub fn new(rpc: JsonRpc) -> Self {
        Self { rpc }
    }

    /// The newest accepted (and executed) block's number.
    pub async fn tip(&self) -> eyre::Result<u64> {
        let tip: alloy_primitives::U64 =
            call(&self.rpc, "eth_blockNumber", json!([])).await?.ok_or_else(|| eyre!("no block number"))?;
        Ok(tip.to())
    }

    /// Block `number` and its hash, checked against its header (the engine checks its
    /// transactions against the transactions root).
    pub async fn block(&self, number: u64) -> eyre::Result<(AvalancheBlock, B256)> {
        let mut raw: Value = call(&self.rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
            .await?
            .ok_or_else(|| eyre!("no block {number}"))?;
        let hash: B256 = serde_json::from_value(raw["hash"].clone())?;
        let txs = raw["transactions"].as_array_mut().map(std::mem::take).unwrap_or_default();
        let transactions = txs
            .into_iter()
            .map(|tx| {
                let tx: alloy_rpc_types_eth::Transaction<EthereumTxEnvelope<TxEip4844>> =
                    serde_json::from_value(tx).wrap_err("decoding a transaction")?;
                Ok(tx.inner.into_inner())
            })
            .collect::<eyre::Result<Vec<TransactionSigned>>>()?;
        let header: AvalancheHeader = serde_json::from_value(raw).wrap_err("decoding a header")?;
        if header.hash_slow() != hash {
            return Err(eyre!("block {number} hashes to {} locally, {hash} on the RPC", header.hash_slow()));
        }
        let body = AvalancheBlockBody { transactions, ommers: Vec::new(), withdrawals: None };
        Ok((AvalancheBlock { header, body }, hash))
    }
}

/// Gives each post-Helicon block its own state root from the header that settles it, among
/// `blocks` (in order).
fn set_own_roots(chain: &AvalancheChain, blocks: &mut [(AvalancheBlock, B256)]) {
    let committed: BTreeMap<u64, B256> = blocks
        .iter()
        .filter_map(|(b, _)| {
            let settled = b.header.settled();
            (!settled.is_self()).then_some((settled.height, b.header.inner.state_root))
        })
        .collect();
    for (block, _) in blocks.iter_mut() {
        let header = &mut block.header;
        if chain.is_active(Fork::Helicon, header.inner.timestamp) {
            header.own_state_root = committed.get(&header.inner.number).copied();
        }
    }
}

/// Payloads the driver has sent the engine at most before their answers.
const PAYLOADS_AHEAD: usize = 32;

/// Submits blocks (in order) to the engine; the last one's hash. Payloads are sent ahead of their
/// answers (the engine takes them in order), so the engine needn't wait for the driver.
async fn feed(
    engine: &ConsensusEngineHandle<AvalancheEngineTypes>,
    blocks: Vec<(AvalancheBlock, B256)>,
) -> eyre::Result<Option<B256>> {
    type Answer<'e> = std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        alloy_rpc_types_engine::PayloadStatus,
                        reth_engine_primitives::BeaconOnNewPayloadError,
                    >,
                > + Send
                + 'e,
        >,
    >;
    let check = |number: u64, hash: B256, status: alloy_rpc_types_engine::PayloadStatus| match status.status {
        PayloadStatusEnum::Valid | PayloadStatusEnum::Accepted => Ok(()),
        PayloadStatusEnum::Invalid { validation_error } => {
            Err(eyre!("block {number} ({hash}) is invalid: {validation_error}"))
        }
        PayloadStatusEnum::Syncing => Err(eyre!("the engine lacks block {number}'s parent")),
    };
    let mut last = None;
    let mut sent: std::collections::VecDeque<(u64, B256, Answer<'_>)> = std::collections::VecDeque::new();
    for (block, hash) in blocks {
        let number = block.header.inner.number;
        let block = SealedBlock::new_unchecked(block, hash);
        // Senders are recovered by the engine; a block whose signatures don't recover is invalid.
        if let Some(bad) = block.body().transactions.iter().position(|tx| tx.recover_signer().is_err()) {
            return Err(eyre!("block {number}'s transaction {bad} has no recoverable sender"));
        }
        let mut answer: Answer<'_> = Box::pin(engine.new_payload(AvalancheExecutionData::new(block)));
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

/// Makes `head` the engine's head (and, Snowman's blocks being final, its finalized block).
async fn set_head(engine: &ConsensusEngineHandle<AvalancheEngineTypes>, head: B256) -> eyre::Result<()> {
    let state = ForkchoiceState { head_block_hash: head, safe_block_hash: head, finalized_block_hash: head };
    let updated = engine.fork_choice_updated(state, None).await?;
    if updated.is_invalid() {
        return Err(eyre!("the engine rejected head {head}: {:?}", updated.payload_status));
    }
    Ok(())
}

/// Blocks `from..=to` from the RPC, with own roots from the headers up to `ahead`.
async fn fetch_rpc(
    chain: &AvalancheChain,
    source: &RpcBlocks,
    from: u64,
    to: u64,
    ahead: u64,
) -> eyre::Result<Vec<(AvalancheBlock, B256)>> {
    let mut blocks: Vec<(AvalancheBlock, B256)> = futures::stream::iter(from..=ahead.max(to))
        .map(|n| {
            let source = source.clone();
            async move { source.block(n).await }
        })
        .buffered(CONCURRENCY)
        .try_collect()
        .await?;
    set_own_roots(chain, &mut blocks);
    blocks.truncate((to - from + 1) as usize);
    Ok(blocks)
}

/// Feeds the engine from `next` on, forever (until the engine goes away), following the RPC's
/// accepted tip.
pub async fn run(
    chain: Arc<AvalancheChain>,
    engine: ConsensusEngineHandle<AvalancheEngineTypes>,
    source: RpcBlocks,
    mut next: u64,
) -> eyre::Result<()> {
    loop {
        let tip = match source.tip().await {
            Ok(tip) => tip,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "reading the accepted tip");
                tokio::time::sleep(POLL).await;
                continue;
            }
        };
        if next > tip {
            tokio::time::sleep(POLL).await;
            continue;
        }
        let end = (next + BATCH - 1).min(tip);
        let blocks = fetch_rpc(&chain, &source, next, end, (end + LOOKAHEAD).min(tip)).await?;
        if let Some(head) = feed(&engine, blocks).await? {
            set_head(&engine, head).await?;
            tracing::debug!(block = end, %head, "C-Chain head");
        }
        next = end + 1;
    }
}

/// How far behind the accepted tip the node follows block by block; further back, it syncs
/// ([`crate::p2p::sync`]).
const P2P_WINDOW: u64 = 4_096;
/// How often the validator set is re-read.
const VALIDATORS_EVERY: Duration = Duration::from_secs(600);

/// Feeds the engine blocks (oldest first), making the last one the head.
async fn feed_blocks(
    chain: &AvalancheChain,
    engine: &ConsensusEngineHandle<AvalancheEngineTypes>,
    mut blocks: Vec<(AvalancheBlock, B256)>,
) -> eyre::Result<()> {
    set_own_roots(chain, &mut blocks);
    if let Some(head) = feed(engine, blocks).await? {
        set_head(engine, head).await?;
    }
    Ok(())
}

/// Decodes fetched blocks' bodies.
fn decode_all(raw: Vec<RawBlock>) -> eyre::Result<Vec<(AvalancheBlock, B256)>> {
    raw.into_iter().map(|b| Ok((b.decode()?, b.hash))).collect()
}

/// Runs a sync pass (resumed or new) to its end; the block after its top.
async fn sync(
    chain: &AvalancheChain,
    engine: &ConsensusEngineHandle<AvalancheEngineTypes>,
    fetcher: &Fetcher<'_>,
    store: &dyn SyncStore,
    mut pass: Pass,
    next: u64,
) -> eyre::Result<u64> {
    tracing::info!(from = next, to = pass.top, "syncing the C-Chain over p2p");
    fetcher.down(store, &mut pass).await?;
    let (started, mut logged) = (std::time::Instant::now(), std::time::Instant::now());
    let mut windows = fetcher.windows_up(store, &pass, next)?.into_iter();
    let mut fetching = futures::stream::FuturesOrdered::new();
    loop {
        while fetching.len() < WINDOWS_AHEAD
            && let Some((below, below_hash, checkpoint)) = windows.next()
        {
            fetching.push_back(fetcher.window_up(below, below_hash, checkpoint));
        }
        let Some(window) = fetching.next().await else { break };
        let blocks: Vec<RawBlock> = window?.into_iter().filter(|b| b.number >= next).collect();
        let Some(last) = blocks.last().map(|b| b.number) else { continue };
        feed_blocks(chain, engine, decode_all(blocks)?).await?;
        if logged.elapsed() > Duration::from_secs(30) {
            let rate = (last + 1 - next) as f64 / started.elapsed().as_secs_f64().max(1e-3);
            tracing::info!(
                block = last,
                top = pass.top,
                blocks_per_second = rate as u64,
                eta_minutes = ((pass.top - last) as f64 / rate.max(1.0) / 60.0) as u64,
                "syncing the C-Chain"
            );
            logged = std::time::Instant::now();
        }
    }
    pass.clear(store);
    tracing::info!(block = pass.top, "synced the C-Chain to the accepted tip it started from");
    Ok(pass.top + 1)
}

/// Feeds the engine from `next` on, following the accepted chain as Avalanche's validators report
/// it ([`crate::p2p::follower`]); a node further behind than [`P2P_WINDOW`] syncs to the accepted
/// tip first ([`crate::p2p::sync`], resuming a pass `store` holds). `canonical` gives the node's
/// own block hashes, which a sync starts from.
pub async fn run_p2p(
    chain: Arc<AvalancheChain>,
    engine: ConsensusEngineHandle<AvalancheEngineTypes>,
    follower: Follower,
    p_chain_api: String,
    store: Arc<dyn SyncStore>,
    canonical: impl Fn(u64) -> eyre::Result<Option<B256>> + Send,
    mut next: u64,
) -> eyre::Result<()> {
    let client = reqwest::Client::builder().user_agent("curl/8").build()?;
    let mut validators = current_validators(&client, &p_chain_api).await?;
    let mut read_at = std::time::Instant::now();
    let fetcher = Fetcher::new(&follower);
    let head_hash = |n: u64| -> eyre::Result<B256> { canonical(n)?.ok_or_else(|| eyre!("the node has no block {n}")) };
    if let Some(pass) = Pass::load(&*store) {
        if next <= pass.stop {
            // The node lost blocks the pass had fed (they weren't persisted): start over.
            tracing::warn!(
                next,
                pass_stop = pass.stop,
                "the node is below the sync it was running; starting a new one"
            );
            pass.clear(&*store);
        } else {
            next = sync(&chain, &engine, &fetcher, &*store, pass, next).await?;
        }
    }
    loop {
        if read_at.elapsed() > VALIDATORS_EVERY {
            match current_validators(&client, &p_chain_api).await {
                Ok(v) => validators = v,
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "reading the validator set"),
            }
            read_at = std::time::Instant::now();
        }
        let tip = match follower.accepted_tip(&validators, next).await {
            Ok(Some(tip)) => tip,
            Ok(None) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "finding the accepted tip");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let tip_height = tip.tip.block.header.inner.number;
        if tip_height < next {
            tokio::time::sleep(POLL).await;
            continue;
        }
        if tip_height - next > P2P_WINDOW {
            let pass = Pass::begin(&*store, tip_height, tip.tip.hash, next - 1, head_hash(next - 1)?)?;
            next = sync(&chain, &engine, &fetcher, &*store, pass, next).await?;
            continue;
        }
        // Blocks from `next` to the tip: the follower's segment, below it fetched by height.
        let segment: Vec<(AvalancheBlock, B256)> = tip
            .segment
            .into_iter()
            .filter(|c| c.block.header.inner.number >= next)
            .map(|c| (c.block, c.hash))
            .collect();
        let mut blocks = match segment.first() {
            Some((oldest, _)) if oldest.header.inner.number > next => {
                let below = fetcher.window(next, oldest.header.inner.number - 1).await?;
                if below.last().map(|b| b.hash) != Some(oldest.header.inner.parent_hash) {
                    return Err(eyre!(
                        "blocks {next}.. don't link to the accepted block {}",
                        oldest.header.inner.number
                    ));
                }
                decode_all(below)?
            }
            Some(_) => Vec::new(),
            None => {
                tokio::time::sleep(POLL).await;
                continue;
            }
        };
        blocks.extend(segment);
        let parent = head_hash(next - 1)?;
        if blocks.first().map(|(b, _)| b.header.inner.parent_hash) != Some(parent) {
            return Err(eyre!("the accepted block {next} isn't a child of this node's block {} ({parent})", next - 1));
        }
        feed_blocks(&chain, &engine, blocks).await?;
        tracing::debug!(block = tip_height, hash = %tip.tip.hash, "C-Chain head");
        next = tip_height + 1;
    }
}
