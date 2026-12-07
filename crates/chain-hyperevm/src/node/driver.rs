//! Hands the engine HyperEVM's blocks, in order, from the node's head on, as hl-node's block
//! archive records them: an hl-node's local files first, Hyperliquid's S3 archive for what they
//! don't have. Each record is checked (its number, its header's hash, its parent link) and its
//! inputs recorded before the engine executes it; the engine checks the block's transactions,
//! receipts and gas against the header. Mainnet's blocks don't revert, so the driver only extends
//! the chain.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::{BlockHeader, Header};
use alloy_primitives::B256;
use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatus, PayloadStatusEnum};
use eyre::eyre;
use futures::StreamExt;
use megarpc_node_core::ChainStatus;
use reth_ethereum_primitives::{Block, BlockBody, TransactionSigned};
use reth_node_api::ConsensusEngineHandle;
use reth_primitives_traits::SealedBlock;

use super::consensus::{is_big, next_base_fee};
use super::data::BlockData;
use super::engine::{HyperEngineTypes, HyperExecutionData};
use super::s3::S3Archive;
use super::source::{Local, LocalFiles};
use crate::executor::{HyperBlockInput, TokenLinks};
use crate::record::BlockRecord;
use crate::spec::Network;

/// Blocks taken at once.
const BATCH: u64 = 64;
/// S3 objects fetched at once.
const CONCURRENCY: usize = 16;
/// How often the driver looks for new blocks at the tip.
const POLL: Duration = Duration::from_millis(250);
/// Payloads sent to the engine ahead of their answers.
const PAYLOADS_AHEAD: usize = 32;

/// Where records come from.
pub struct Sources {
    pub local: Option<LocalFiles>,
    pub s3: Option<S3Archive>,
}

impl Sources {
    /// Up to `count` consecutive records from block `next` on; empty if no source has `next` yet.
    async fn batch(&mut self, next: u64, count: u64) -> Vec<BlockRecord> {
        let mut records = Vec::new();
        if let Some(local) = &mut self.local {
            while (records.len() as u64) < count {
                let n = next + records.len() as u64;
                match tokio::task::block_in_place(|| local.read(n)) {
                    Ok(Local::Record(record)) => records.push(*record),
                    Ok(Local::NotYet) => break,
                    Ok(Local::Unreadable(why)) => {
                        tracing::warn!(block = n, %why, "hl-node's line for the block doesn't read; trying S3");
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(block = n, error = %e, "reading hl-node's files");
                        break;
                    }
                }
            }
        }
        if !records.is_empty() {
            return records;
        }
        let Some(s3) = &self.s3 else { return records };
        let fetched: Vec<Result<Option<BlockRecord>, String>> =
            futures::stream::iter(next..next + count).map(|n| s3.get(n)).buffered(CONCURRENCY).collect().await;
        for (i, result) in fetched.into_iter().enumerate() {
            match result {
                Ok(Some(record)) => records.push(record),
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(block = next + i as u64, error = %e, "reading the S3 archive");
                    break;
                }
            }
        }
        records
    }
}

fn check(number: u64, hash: B256, status: PayloadStatus) -> eyre::Result<()> {
    match status.status {
        PayloadStatusEnum::Valid | PayloadStatusEnum::Accepted => Ok(()),
        PayloadStatusEnum::Invalid { validation_error } => Err(eyre!("block {number} ({hash}) is invalid: {validation_error}")),
        PayloadStatusEnum::Syncing => Err(eyre!("the engine lacks block {number}'s parent")),
    }
}

type Answer<'e> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<PayloadStatus, reth_engine_primitives::BeaconOnNewPayloadError>> + Send + 'e>,
>;

/// Submits blocks (in order) to the engine, payloads sent ahead of their answers.
async fn feed(engine: &ConsensusEngineHandle<HyperEngineTypes>, blocks: Vec<SealedBlock<Block>>) -> eyre::Result<()> {
    let mut sent: VecDeque<(u64, B256, Answer<'_>)> = VecDeque::new();
    for block in blocks {
        let (number, hash) = (block.header().number(), block.hash());
        let mut answer: Answer<'_> = Box::pin(engine.new_payload(HyperExecutionData::new(block)));
        // polling once sends the payload, so payloads reach the engine in order
        if let std::task::Poll::Ready(status) = futures::poll!(answer.as_mut()) {
            check(number, hash, status?)?;
        } else {
            sent.push_back((number, hash, answer));
        }
        while sent.len() >= PAYLOADS_AHEAD {
            let (number, hash, answer) = sent.pop_front().expect("non-empty");
            check(number, hash, answer.await?)?;
        }
    }
    while let Some((number, hash, answer)) = sent.pop_front() {
        check(number, hash, answer.await?)?;
    }
    Ok(())
}

async fn set_head(engine: &ConsensusEngineHandle<HyperEngineTypes>, head: B256) -> eyre::Result<()> {
    let state = ForkchoiceState { head_block_hash: head, safe_block_hash: head, finalized_block_hash: head };
    let updated = engine.fork_choice_updated(state, None).await?;
    if updated.is_invalid() {
        return Err(eyre!("the engine rejected head {head}: {:?}", updated.payload_status));
    }
    Ok(())
}

/// The token links, fetched when a system transaction needs them.
pub struct Links {
    pub client: reqwest::Client,
    pub url: String,
    pub links: Option<TokenLinks>,
}

impl Links {
    async fn refresh(&mut self, network: &Network) -> eyre::Result<()> {
        let links = super::links::fetch(&self.client, &self.url, network).await.map_err(|e| eyre!(e))?;
        tracing::info!(tokens = links.0.len(), "fetched the token links");
        self.links = Some(links);
        Ok(())
    }

    /// A record's inputs, fetching the links if a sender needs them and they're missing or stale.
    async fn input(&mut self, network: &Network, record: &BlockRecord) -> eyre::Result<HyperBlockInput> {
        let empty = TokenLinks::for_network(network, Default::default());
        let first = HyperBlockInput::from_record(network, record, self.links.as_ref().unwrap_or(&empty));
        match first {
            Ok(input) => Ok(input),
            Err(_) => {
                self.refresh(network).await?;
                HyperBlockInput::from_record(network, record, self.links.as_ref().expect("fetched"))
                    .map_err(|e| eyre!("block {}: {e}", record.header.number))
            }
        }
    }
}

/// The latest earlier block of each kind, for the base-fee check.
#[derive(Default)]
struct LastOfKind {
    small: Option<Header>,
    big: Option<Header>,
}

impl LastOfKind {
    /// Warns when a header's base fee isn't [`next_base_fee`]'s and remembers it; only once a block
    /// of its kind has been seen since the start.
    fn check(&mut self, header: &Header) {
        let slot = if is_big(header) { &mut self.big } else { &mut self.small };
        if let Some(parent) = slot.as_ref() {
            let expected = next_base_fee(Some(parent));
            if header.base_fee_per_gas != Some(expected) {
                tracing::warn!(
                    block = header.number,
                    base_fee = ?header.base_fee_per_gas,
                    expected,
                    "the base fee isn't the observed rule's"
                );
            }
        }
        *slot = Some(header.clone());
    }
}

/// A record as the engine's block, checked against its hash and parent.
fn block(record: BlockRecord, n: u64, parent: B256) -> eyre::Result<SealedBlock<Block>> {
    let header = record.header;
    if header.number != n {
        return Err(eyre!("the record for block {n} is block {}'s", header.number));
    }
    let hash = header.hash_slow();
    if hash != record.hash {
        return Err(eyre!("block {n}'s header hashes to {hash}, not its record's {}", record.hash));
    }
    if header.parent_hash != parent {
        return Err(eyre!("block {n}'s parent is {}, not the node's {parent}", header.parent_hash));
    }
    if record.receipts.len() != record.transactions.len() {
        return Err(eyre!("block {n} has {} receipts for {} transactions", record.receipts.len(), record.transactions.len()));
    }
    let transactions: Vec<TransactionSigned> = record.transactions.into_iter().map(Into::into).collect();
    let body = BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(Default::default()) };
    Ok(SealedBlock::new_unchecked(Block { header, body }, hash))
}

/// Feeds the engine from block `next` (whose parent is `parent`) on, forever.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    engine: ConsensusEngineHandle<HyperEngineTypes>,
    mut sources: Sources,
    network: Network,
    data: BlockData,
    mut links: Links,
    mut next: u64,
    mut parent: B256,
    status: Arc<ChainStatus>,
) -> eyre::Result<()> {
    let mut last = LastOfKind::default();
    let mut idle_since = std::time::Instant::now();
    loop {
        let records = sources.batch(next, BATCH).await;
        if records.is_empty() {
            if idle_since.elapsed() > Duration::from_secs(120) {
                status.set_head_problem(Some(format!("no source has block {next} after two minutes")));
            }
            tokio::time::sleep(POLL).await;
            continue;
        }
        idle_since = std::time::Instant::now();
        status.set_head_problem(None);
        let mut blocks = Vec::with_capacity(records.len());
        for record in records {
            let n = next + blocks.len() as u64;
            // a sender the links can't give yet (the API unreachable, or a token not linked yet)
            // holds the block back, visibly, until they can
            let input = loop {
                match links.input(&network, &record).await {
                    Ok(input) => break input,
                    Err(e) => {
                        tracing::warn!(block = n, error = %format!("{e:#}"), "a system transaction's sender");
                        status.set_head_problem(Some(format!("block {n}: {e:#}")));
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                }
            };
            last.check(&record.header);
            let (calls, highest) = (record.precompile_calls.clone(), record.highest_precompile_address);
            let sealed = block(record, n, parent)?;
            data.put(n, sealed.hash(), &input, &calls, highest).map_err(|e| eyre!("block {n}'s inputs: {e}"))?;
            parent = sealed.hash();
            blocks.push(sealed);
        }
        let count = blocks.len() as u64;
        feed(&engine, blocks).await?;
        set_head(&engine, parent).await?;
        next += count;
        tracing::debug!(block = next - 1, head = %parent, "HyperEVM head");
    }
}
