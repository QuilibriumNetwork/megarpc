//! Following the chain's inbox on Ethereum (Nitro v2.0.8 `arbnode/inbox_reader.go` and
//! `inbox_tracker.go`): batches and delayed messages read from L1's finalized blocks, each
//! checked against the Bridge's accumulators, made into the chain's numbered messages one batch
//! at a time. Reading only finalized L1 blocks leaves no L1 reorgs to undo.
//!
//! Each batch's outcome is a [`Checkpoint`] (as Nitro's `BatchMetadata`): its accumulator, the
//! delayed messages and messages read after it, and where to read L1 again from to resume after
//! it. The node keeps them in an append-only file and resumes from the last batch its head has.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, LogData, U64, keccak256};
use alloy_sol_types::SolEvent;
use eyre::{WrapErr, bail, eyre};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde::Deserialize;
use serde_json::json;

use crate::inbox::{InboxBackend, InboxMultiplexer, MessageWithMetadata};
use crate::l1::{
    self, BATCH_DATA_BLOB, BATCH_DATA_NONE, BATCH_DATA_SEPARATE_EVENT, BATCH_DATA_TX_INPUT, DelayedDelivery,
    InboxMessageDelivered, InboxMessageDeliveredFromOrigin, MessageDelivered, SequencerBatch, SequencerBatchData,
    SequencerBatchDelivered,
};
use crate::message::{BatchDataStats, L1IncomingMessage};

/// A chain's contracts on Ethereum and where they start.
#[derive(Clone, Debug)]
pub struct InboxConfig {
    pub sequencer_inbox: Address,
    pub bridge: Address,
    /// The rollup, whose node events are read alongside (see [`crate::assertions`]).
    pub rollup: Option<Address>,
    /// BoLD's rollup, which took over from it; its assertion events are read alongside too.
    pub bold_rollup: Option<Address>,
    /// The L1 block the rollup was deployed at.
    pub deployed_at: u64,
    /// The widest log query the L1 endpoints serve.
    pub window: u64,
}

impl InboxConfig {
    /// Arbitrum One's (Nitro's `applyArbitrumOneParameters`).
    pub const fn arbitrum_one() -> Self {
        Self {
            sequencer_inbox: l1::SEQUENCER_INBOX,
            bridge: l1::BRIDGE,
            rollup: Some(l1::ROLLUP),
            bold_rollup: Some(l1::BOLD_ROLLUP),
            deployed_at: 15_411_056,
            window: 100,
        }
    }
}

/// Where the inbox stood after a batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    /// The batches read (the next batch's number).
    pub batches: u64,
    /// The last batch's accumulator.
    pub batch_acc: B256,
    /// The delayed messages the batches read, and the delayed accumulator after the last.
    pub delayed: u64,
    pub delayed_acc: B256,
    /// The messages the batches made (the next message's number).
    pub messages: u64,
    /// The L1 block to read again from to find what comes after.
    pub rescan_from: u64,
    /// The last batch's data hash and L1 gas, for the batch posting report pricing it, which
    /// can come long after (Arbitrum One's first, for batch 0) and after a restart; and its
    /// data's counts, which ArbOS 50's reports price it by (none in a checkpoint from before
    /// they were kept).
    pub batch_data_hash: B256,
    pub batch_gas: u64,
    pub batch_stats: Option<BatchDataStats>,
}

/// A checkpoint record, and the one before batch counts were kept (which a file without
/// [`CHECKPOINT_MAGIC`] holds).
const CHECKPOINT_BYTES: usize = OLD_CHECKPOINT_BYTES + 16;
const OLD_CHECKPOINT_BYTES: usize = 8 + 32 + 8 + 32 + 8 + 8 + 32 + 8;
/// The first eight bytes of a checkpoint file with batch counts (an old file starts with its
/// first batch count, which is small).
const CHECKPOINT_MAGIC: [u8; 8] = *b"ARBCKPT2";

impl Checkpoint {
    fn encode(&self) -> [u8; CHECKPOINT_BYTES] {
        let mut out = [0u8; CHECKPOINT_BYTES];
        out[..8].copy_from_slice(&self.batches.to_be_bytes());
        out[8..40].copy_from_slice(self.batch_acc.as_slice());
        out[40..48].copy_from_slice(&self.delayed.to_be_bytes());
        out[48..80].copy_from_slice(self.delayed_acc.as_slice());
        out[80..88].copy_from_slice(&self.messages.to_be_bytes());
        out[88..96].copy_from_slice(&self.rescan_from.to_be_bytes());
        out[96..128].copy_from_slice(self.batch_data_hash.as_slice());
        out[128..136].copy_from_slice(&self.batch_gas.to_be_bytes());
        let (length, nonzeros) = self.batch_stats.map_or((u64::MAX, u64::MAX), |s| (s.length, s.nonzeros));
        out[136..144].copy_from_slice(&length.to_be_bytes());
        out[144..152].copy_from_slice(&nonzeros.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Self {
        let u64_at = |i: usize| u64::from_be_bytes(bytes[i..i + 8].try_into().expect("eight bytes"));
        Self {
            batches: u64_at(0),
            batch_acc: B256::from_slice(&bytes[8..40]),
            delayed: u64_at(40),
            delayed_acc: B256::from_slice(&bytes[48..80]),
            messages: u64_at(80),
            rescan_from: u64_at(88),
            batch_data_hash: B256::from_slice(&bytes[96..128]),
            batch_gas: u64_at(128),
            batch_stats: (bytes.len() >= CHECKPOINT_BYTES && u64_at(136) != u64::MAX)
                .then(|| BatchDataStats { length: u64_at(136), nonzeros: u64_at(144) }),
        }
    }
}

/// The batches' checkpoints, one fixed-size record each, appended as batches are applied.
#[derive(Debug)]
pub struct CheckpointLog {
    path: PathBuf,
    records: Vec<Checkpoint>,
}

impl CheckpointLog {
    pub fn open(path: &Path) -> eyre::Result<Self> {
        let mut records = Vec::new();
        if path.exists() {
            let mut bytes = Vec::new();
            std::fs::File::open(path)?.read_to_end(&mut bytes)?;
            if let Some(body) = bytes.strip_prefix(&CHECKPOINT_MAGIC) {
                for chunk in body.as_chunks::<CHECKPOINT_BYTES>().0 {
                    records.push(Checkpoint::decode(chunk));
                }
                // A torn last record (a crash mid-write) is cut off, so appends stay aligned.
                if !body.len().is_multiple_of(CHECKPOINT_BYTES) {
                    let len = CHECKPOINT_MAGIC.len() + records.len() * CHECKPOINT_BYTES;
                    std::fs::OpenOptions::new().write(true).open(path)?.set_len(len as u64)?;
                }
            } else {
                // A file from before batch counts were kept: its records rewritten without them.
                for chunk in bytes.as_chunks::<OLD_CHECKPOINT_BYTES>().0 {
                    records.push(Checkpoint::decode(chunk));
                }
                let mut out = CHECKPOINT_MAGIC.to_vec();
                for record in &records {
                    out.extend_from_slice(&record.encode());
                }
                let temporary = path.with_extension("migrating");
                std::fs::write(&temporary, &out)?;
                std::fs::rename(&temporary, path)?;
            }
        }
        Ok(Self { path: path.to_owned(), records })
    }

    /// Each batch's checkpoint, in order (batch `i`'s is the `i`th).
    pub fn records(&self) -> &[Checkpoint] {
        &self.records
    }

    pub fn append(&mut self, checkpoint: Checkpoint) -> eyre::Result<()> {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        if file.metadata()?.len() == 0 {
            file.write_all(&CHECKPOINT_MAGIC)?;
        }
        file.write_all(&checkpoint.encode())?;
        file.sync_data()?;
        self.records.push(checkpoint);
        Ok(())
    }

    /// The latest checkpoint whose messages the node has (the next message `next_message`).
    pub fn resume(&mut self, next_message: u64) -> eyre::Result<Option<Checkpoint>> {
        let keep = self.records.partition_point(|c| c.messages <= next_message);
        if keep < self.records.len() {
            // Batches the node's blocks don't reach (lost from memory in a crash) are read again.
            self.records.truncate(keep);
            let file = std::fs::OpenOptions::new().write(true).open(&self.path)?;
            file.set_len((CHECKPOINT_MAGIC.len() + keep * CHECKPOINT_BYTES) as u64)?;
        }
        Ok(self.records.last().copied())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcLog {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
    block_number: U64,
    block_hash: B256,
    transaction_hash: B256,
}

impl RpcLog {
    fn log_data(&self) -> LogData {
        LogData::new_unchecked(self.topics.clone(), self.data.clone())
    }
}

/// A batch read and checked, with the messages it made.
#[derive(Debug)]
pub struct ReadBatch {
    pub number: u64,
    /// The messages, numbered from the checkpoint before it.
    pub messages: Vec<(u64, MessageWithMetadata)>,
    /// Where the inbox stands after it, once its messages are applied.
    pub checkpoint: Checkpoint,
    /// The rollup's node events read since the last batch (some may be about later batches).
    pub rollup: Vec<l1::RollupEvent>,
}

/// A delayed message read and checked: its message and accumulator, and its L1 block.
#[derive(Debug, Clone)]
struct Delayed {
    message: L1IncomingMessage,
    acc: B256,
    l1_block: u64,
}

/// What a batch posting report prices a batch by: its L1 gas and its data's counts (unknown for
/// a batch from a checkpoint older than them).
#[derive(Clone, Copy, Debug, Default)]
struct BatchPrice {
    gas: u64,
    stats: Option<BatchDataStats>,
}

impl BatchPrice {
    fn of(data: &[u8]) -> Self {
        let stats = BatchDataStats::of(data);
        Self { gas: stats.legacy_gas(), stats: Some(stats) }
    }
}

/// Follows the inbox from a checkpoint.
pub struct InboxFollower {
    rpc: JsonRpc,
    config: InboxConfig,
    state: Checkpoint,
    /// The next L1 block to read.
    next_l1: u64,
    batches: BTreeMap<u64, (SequencerBatch, Vec<u8>)>,
    delayed: BTreeMap<u64, Delayed>,
    /// The delayed messages read in order: the next one's index and the accumulator before it.
    delayed_next: (u64, B256),
    /// The rollup's node events read, until the next batch carries them.
    rollup_events: Vec<l1::RollupEvent>,
    /// Each recent batch's data hash and L1 gas, for the batch posting reports that price it
    /// (Nitro's `FillInBatchGasCost`): kept past a batch's applying, and read again for batches
    /// a rescan meets below the checkpoint (a report can follow its batch's applying, and does
    /// after a restart).
    batch_gas: BTreeMap<u64, (B256, BatchPrice)>,
    /// Batches a rescan met below the checkpoint, their data not read yet.
    rescanned: BTreeMap<u64, SequencerBatch>,
    /// Where blob batches' blobs are read.
    blob_source: Option<crate::blobs::BlobSource>,
    /// Blob batches' payloads, read with their data.
    blob_payloads: BTreeMap<u64, Vec<u8>>,
}

impl std::fmt::Debug for InboxFollower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboxFollower")
            .field("state", &self.state)
            .field("next_l1", &self.next_l1)
            .finish_non_exhaustive()
    }
}

const POLL: Duration = Duration::from_secs(12);

/// Batches behind the latest whose gas is kept for reports.
const BATCH_GAS_KEPT: u64 = 256;

impl InboxFollower {
    /// From `checkpoint`, or the rollup's deployment when there's none.
    pub fn new(rpc: JsonRpc, config: InboxConfig, checkpoint: Option<Checkpoint>) -> Self {
        let state = checkpoint.unwrap_or(Checkpoint { rescan_from: config.deployed_at, ..Default::default() });
        Self {
            rpc,
            next_l1: state.rescan_from,
            delayed_next: (state.delayed, state.delayed_acc),
            state,
            config,
            batches: BTreeMap::new(),
            delayed: BTreeMap::new(),
            rollup_events: Vec::new(),
            batch_gas: BTreeMap::new(),
            rescanned: BTreeMap::new(),
            blob_source: None,
            blob_payloads: BTreeMap::new(),
        }
    }

    /// Where blob batches' blobs come from (from Atlas, Arbitrum One's batches are blobs).
    pub fn with_blobs(mut self, source: crate::blobs::BlobSource) -> Self {
        self.blob_source = source.is_configured().then_some(source);
        self
    }

    /// Batches applied before (their checkpoints'), for the reports still to price them.
    pub fn remember(&mut self, checkpoints: &[Checkpoint]) {
        let from = checkpoints.len().saturating_sub(BATCH_GAS_KEPT as usize);
        for c in &checkpoints[from..] {
            self.batch_gas
                .insert(c.batches - 1, (c.batch_data_hash, BatchPrice { gas: c.batch_gas, stats: c.batch_stats }));
        }
    }

    pub const fn checkpoint(&self) -> &Checkpoint {
        &self.state
    }

    async fn get(&self, method: &str, params: serde_json::Value) -> eyre::Result<serde_json::Value> {
        call::<serde_json::Value>(&self.rpc, method, params).await?.ok_or_else(|| eyre!("{method}: no result"))
    }

    async fn finalized(&self) -> eyre::Result<u64> {
        let block = self.get("eth_getBlockByNumber", json!(["finalized", false])).await?;
        Ok(serde_json::from_value::<U64>(block["number"].clone())?.to())
    }

    async fn input(&self, tx: B256) -> eyre::Result<Bytes> {
        let tx = self.get("eth_getTransactionByHash", json!([tx])).await?;
        Ok(serde_json::from_value(tx["input"].clone())?)
    }

    async fn blob_hashes(&self, tx: B256) -> eyre::Result<Vec<B256>> {
        let tx = self.get("eth_getTransactionByHash", json!([tx])).await?;
        serde_json::from_value(tx["blobVersionedHashes"].clone()).wrap_err("a blob batch's transaction's blob hashes")
    }

    /// A blob batch's payload, from its blobs. Blobs that don't decode give an empty payload (a
    /// batch without segments, as one whose brotli doesn't decompress).
    async fn blob_payload(&self, batch: &SequencerBatch, serialized: &[u8]) -> eyre::Result<Vec<u8>> {
        let number = batch.sequence_number;
        let Some(source) = &self.blob_source else {
            bail!(
                "batch {number} is in blobs: set execution.l1.beacon (and blob_server for blobs past the beacon's retention)"
            );
        };
        let hashes: Vec<B256> = serialized[41..].as_chunks::<32>().0.iter().map(|h| B256::from(*h)).collect();
        let block = self.get("eth_getBlockByNumber", json!([format!("{:#x}", batch.block_number), false])).await?;
        let timestamp = serde_json::from_value::<U64>(block["timestamp"].clone())?.to();
        let blobs = source.blobs(timestamp, &hashes).await.wrap_err_with(|| format!("batch {number}'s blobs"))?;
        Ok(match crate::blobs::decode(&blobs) {
            Ok(payload) => payload,
            Err(e) => {
                tracing::warn!(batch = number, error = %e, "a blob batch's blobs don't decode");
                Vec::new()
            }
        })
    }

    /// Reads L1 blocks `from..=to`: their batches, delayed messages and the data of both.
    async fn read(&mut self, from: u64, to: u64) -> eyre::Result<()> {
        let topics = [
            SequencerBatchDelivered::SIGNATURE_HASH,
            SequencerBatchData::SIGNATURE_HASH,
            MessageDelivered::SIGNATURE_HASH,
            InboxMessageDelivered::SIGNATURE_HASH,
            InboxMessageDeliveredFromOrigin::SIGNATURE_HASH,
        ];
        // Delayed messages' data comes from their inboxes, which the Bridge's events name; the
        // known ones (the Inbox, and the SequencerInbox for batch posting reports) are asked
        // with the rest.
        let mut addresses = vec![self.config.sequencer_inbox, self.config.bridge, l1::INBOX];
        let mut topics = topics.to_vec();
        addresses.extend(self.config.rollup.iter().chain(&self.config.bold_rollup));
        if self.config.rollup.is_some() || self.config.bold_rollup.is_some() {
            topics.extend(l1::ROLLUP_TOPICS);
        }
        let value = self
            .get(
                "eth_getLogs",
                json!([{ "fromBlock": format!("{from:#x}"), "toBlock": format!("{to:#x}"), "address": addresses, "topics": [topics] }]),
            )
            .await?;
        let logs: Vec<RpcLog> = serde_json::from_value(value)?;
        let mut deliveries = Vec::new();
        let mut data: HashMap<u64, (Option<Bytes>, B256)> = HashMap::new();
        let mut separate: HashMap<u64, Bytes> = HashMap::new();
        for log in logs {
            let number = log.block_number.to::<u64>();
            match log.topics.first() {
                Some(&SequencerBatchDelivered::SIGNATURE_HASH) if log.address == self.config.sequencer_inbox => {
                    let batch =
                        SequencerBatch::from_log(&log.log_data(), number, log.block_hash, log.transaction_hash)?;
                    if batch.sequence_number >= self.state.batches {
                        self.batches.insert(batch.sequence_number, (batch, Vec::new()));
                    } else if !self.batch_gas.contains_key(&batch.sequence_number) {
                        self.rescanned.insert(batch.sequence_number, batch);
                    }
                }
                Some(&SequencerBatchData::SIGNATURE_HASH) if log.address == self.config.sequencer_inbox => {
                    let event = SequencerBatchData::decode_log_data(&log.log_data())?;
                    separate.insert(event.batchSequenceNumber.to(), event.data);
                }
                Some(&MessageDelivered::SIGNATURE_HASH) if log.address == self.config.bridge => {
                    deliveries.push(DelayedDelivery::from_log(&log.log_data(), number, log.block_hash)?);
                }
                Some(topic)
                    if (Some(log.address) == self.config.rollup || Some(log.address) == self.config.bold_rollup)
                        && l1::ROLLUP_TOPICS.contains(topic) =>
                {
                    if let Some(event) = l1::RollupEvent::from_log(&log.log_data(), number)? {
                        self.rollup_events.push(event);
                    }
                }
                Some(_) => {
                    if let Ok((index, payload)) = l1::delayed_data_from_event(&log.log_data()) {
                        data.insert(index, (payload, log.transaction_hash));
                    }
                }
                None => {}
            }
        }
        // The batches' data, checked when the batch is applied.
        let numbers: Vec<u64> = self.batches.iter().filter(|(_, (_, d))| d.is_empty()).map(|(n, _)| *n).collect();
        for number in numbers {
            let Some(serialized) = self.batch_data(&self.batches[&number].0, &separate).await? else { continue };
            if self.batches[&number].0.data_location == BATCH_DATA_BLOB {
                let payload = self.blob_payload(&self.batches[&number].0, &serialized).await?;
                self.blob_payloads.insert(number, payload);
            }
            self.batch_gas.insert(number, (keccak256(&serialized), BatchPrice::of(&serialized)));
            self.batches.get_mut(&number).expect("listed").1 = serialized;
        }
        // Batches below the checkpoint met again: only their gas, for reports still to come.
        let numbers: Vec<u64> = self.rescanned.keys().copied().collect();
        for number in numbers {
            let Some(serialized) = self.batch_data(&self.rescanned[&number], &separate).await? else { continue };
            self.rescanned.remove(&number);
            self.batch_gas.insert(number, (keccak256(&serialized), BatchPrice::of(&serialized)));
        }
        // The delayed messages, in order, each extending the accumulator.
        deliveries.sort_by_key(|d| d.message_index);
        for delivery in deliveries {
            let index = delivery.message_index;
            if index < self.delayed_next.0 {
                continue;
            }
            if index != self.delayed_next.0 || delivery.before_inbox_acc != self.delayed_next.1 {
                bail!(
                    "delayed message {index} doesn't follow message {} (accumulator {})",
                    self.delayed_next.0,
                    self.delayed_next.1
                );
            }
            let found = match data.remove(&index) {
                Some(found) => found,
                None => self.data_from(&delivery).await?,
            };
            let payload = match found {
                (Some(payload), _) => payload,
                (None, tx) => l1::delayed_data_from_input(&self.input(tx).await?)?,
            };
            let mut message = delivery.message(payload)?;
            // A batch posting report prices the batch it reports, by its data. Data that
            // doesn't hash to the report's hash counts as none, as `ProduceBlock`'s batch
            // fetcher has it, so a report naming a zero hash (no data hashes to it; Arbitrum
            // One's early reports name batch 0 so, from delayed message 1 on) prices empty data.
            if let Ok((batch, hash)) = message.batch_posting_report_batch() {
                let price = match self.batch_gas.get(&batch) {
                    _ if hash.is_zero() => {
                        tracing::debug!(delayed = index, batch, "a batch posting report naming no data");
                        BatchPrice::of(&[])
                    }
                    Some((data_hash, price)) if *data_hash == hash => *price,
                    Some((data_hash, _)) => {
                        tracing::warn!(delayed = index, batch, %hash, %data_hash, "a batch posting report's hash isn't its batch's");
                        BatchPrice::of(&[])
                    }
                    None => bail!(
                        "delayed message {index} reports batch {batch} (data {hash}), whose data hasn't been read"
                    ),
                };
                match price.stats {
                    Some(stats) => message.fill_in_batch_data_stats(stats),
                    // Kept from before batch counts were: enough for reports before ArbOS 50.
                    None => message.batch_gas_cost = Some(price.gas),
                }
            }
            let acc = l1::after_inbox_acc(delivery.before_inbox_acc, &message);
            self.delayed.insert(index, Delayed { message, acc, l1_block: delivery.block_number });
            self.delayed_next = (index + 1, acc);
        }
        Ok(())
    }

    /// A delayed message's data from the inbox its delivery names (one not asked with the rest).
    async fn data_from(&self, delivery: &DelayedDelivery) -> eyre::Result<(Option<Bytes>, B256)> {
        let block = format!("{:#x}", delivery.block_number);
        let index = B256::from(alloy_primitives::U256::from(delivery.message_index));
        let topics = [InboxMessageDelivered::SIGNATURE_HASH, InboxMessageDeliveredFromOrigin::SIGNATURE_HASH];
        let value = self
            .get(
                "eth_getLogs",
                json!([{ "fromBlock": block, "toBlock": block, "address": delivery.inbox, "topics": [topics, [index]] }]),
            )
            .await?;
        let logs: Vec<RpcLog> = serde_json::from_value(value)?;
        let log = logs.first().ok_or_else(|| {
            eyre!("no data for delayed message {} from inbox {}", delivery.message_index, delivery.inbox)
        })?;
        let (_, payload) = l1::delayed_data_from_event(&log.log_data())?;
        Ok((payload, log.transaction_hash))
    }

    /// The next batch, read and checked, and the messages it makes; waits for L1 to finalize it.
    pub async fn next_batch(&mut self) -> eyre::Result<ReadBatch> {
        loop {
            let number = self.state.batches;
            if let Some((batch, serialized)) = self.batches.get(&number)
                && !serialized.is_empty()
                && self.delayed_next.0 >= batch.after_delayed_count
            {
                return self.apply(number);
            }
            let finalized = self.finalized().await?;
            if self.next_l1 > finalized {
                tokio::time::sleep(POLL).await;
                continue;
            }
            let to = (self.next_l1 + self.config.window - 1).min(finalized);
            self.read(self.next_l1, to).await.wrap_err_with(|| format!("reading L1 blocks {}..={to}", self.next_l1))?;
            self.next_l1 = to + 1;
        }
    }

    /// A batch's serialized data: its header and payload (`None` while its separate data event
    /// hasn't been read).
    async fn batch_data(
        &self,
        batch: &SequencerBatch,
        separate: &HashMap<u64, Bytes>,
    ) -> eyre::Result<Option<Vec<u8>>> {
        let number = batch.sequence_number;
        let payload = match batch.data_location {
            BATCH_DATA_TX_INPUT => l1::batch_data_from_input(&self.input(batch.transaction_hash).await?)?,
            BATCH_DATA_SEPARATE_EVENT => match separate.get(&number) {
                Some(data) => data.clone(),
                None => return Ok(None),
            },
            BATCH_DATA_NONE => Bytes::new(),
            BATCH_DATA_BLOB => {
                let mut payload = vec![crate::blobs::BLOB_HASHES_HEADER_BYTE];
                for hash in self.blob_hashes(batch.transaction_hash).await? {
                    payload.extend_from_slice(hash.as_slice());
                }
                payload.into()
            }
            other => bail!("batch {number} has data location {other}"),
        };
        Ok(Some(batch.serialize(&payload)))
    }

    fn apply(&mut self, number: u64) -> eyre::Result<ReadBatch> {
        // Reports follow their batches closely; older batches' gas is let go.
        self.batch_gas = self.batch_gas.split_off(&number.saturating_sub(BATCH_GAS_KEPT));
        let (batch, serialized) = self.batches.remove(&number).expect("checked");
        if batch.before_acc != self.state.batch_acc {
            bail!(
                "batch {number}'s previous accumulator {} isn't batch {}'s {}",
                batch.before_acc,
                number.wrapping_sub(1),
                self.state.batch_acc
            );
        }
        if !batch.verify(&serialized) {
            bail!("batch {number}'s data doesn't match its accumulator");
        }
        if batch.after_delayed_count < self.state.delayed {
            bail!("batch {number}'s delayed message count went backwards");
        }
        if batch.after_delayed_count > 0 {
            let acc = self
                .delayed
                .get(&(batch.after_delayed_count - 1))
                .map(|d| d.acc)
                .or((batch.after_delayed_count == self.state.delayed).then_some(self.state.delayed_acc))
                .ok_or_else(|| eyre!("batch {number} reads delayed messages not read"))?;
            if acc != batch.delayed_acc {
                bail!("batch {number}'s delayed accumulator {} isn't the delayed inbox's {acc}", batch.delayed_acc);
            }
        }
        let blob_payload = self.blob_payloads.remove(&number);
        let backend = OneBatch { number, data: Some(serialized), blob_payload, within: 0, delayed: &self.delayed };
        let mut inbox = InboxMultiplexer::new(backend, self.state.delayed);
        let mut messages = Vec::new();
        let mut next = self.state.messages;
        while inbox.backend.data.is_some() {
            let message = inbox.pop().map_err(|e| eyre!("batch {number}: {e}"))?;
            messages.push((next, message));
            next += 1;
        }
        let delayed = inbox.delayed_messages_read();
        if delayed != batch.after_delayed_count {
            bail!("batch {number} read {delayed} delayed messages, not {}", batch.after_delayed_count);
        }
        let delayed_acc = if delayed == 0 {
            B256::ZERO
        } else {
            self.delayed.get(&(delayed - 1)).map_or(self.state.delayed_acc, |d| d.acc)
        };
        // Delayed messages read are done with.
        self.delayed = self.delayed.split_off(&delayed);
        let rescan_from = self
            .delayed
            .values()
            .map(|d| d.l1_block)
            .chain(self.batches.values().map(|(b, _)| b.block_number))
            .min()
            .unwrap_or(batch.block_number + 1)
            .min(batch.block_number + 1);
        let (batch_data_hash, price) = self.batch_gas.get(&number).copied().unwrap_or_default();
        self.state = Checkpoint {
            batches: number + 1,
            batch_acc: batch.after_acc,
            delayed,
            delayed_acc,
            messages: next,
            rescan_from,
            batch_data_hash,
            batch_gas: price.gas,
            batch_stats: price.stats,
        };
        Ok(ReadBatch { number, messages, checkpoint: self.state, rollup: std::mem::take(&mut self.rollup_events) })
    }
}

/// One batch for the multiplexer, and the delayed messages read so far.
struct OneBatch<'d> {
    number: u64,
    /// Gone once the multiplexer moves past the batch.
    data: Option<Vec<u8>>,
    blob_payload: Option<Vec<u8>>,
    within: u64,
    delayed: &'d BTreeMap<u64, Delayed>,
}

impl InboxBackend for OneBatch<'_> {
    type Error = String;

    fn peek_sequencer_inbox(&mut self) -> Result<Vec<u8>, String> {
        self.data.clone().ok_or_else(|| format!("past batch {}", self.number))
    }

    fn sequencer_inbox_position(&self) -> u64 {
        if self.data.is_some() { self.number } else { self.number + 1 }
    }

    fn advance_sequencer_inbox(&mut self) {
        self.data = None;
        self.blob_payload = None;
    }

    fn position_within_message(&self) -> u64 {
        self.within
    }

    fn set_position_within_message(&mut self, position: u64) {
        self.within = position;
    }

    fn read_delayed_inbox(&mut self, sequence_number: u64) -> Result<L1IncomingMessage, String> {
        self.delayed
            .get(&sequence_number)
            .map(|d| d.message.clone())
            .ok_or_else(|| format!("delayed message {sequence_number} not read"))
    }

    fn peek_blob_payload(&mut self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.blob_payload.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoints_resume_at_the_nodes_head() {
        let dir = std::env::temp_dir().join(format!("arb-checkpoints-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("inbox.bin");
        let _ = std::fs::remove_file(&path);
        let mut log = CheckpointLog::open(&path).unwrap();
        for (batches, messages) in [(1, 1), (2, 40), (3, 90)] {
            log.append(Checkpoint {
                batches,
                messages,
                batch_acc: B256::repeat_byte(batches as u8),
                ..Default::default()
            })
            .unwrap();
        }
        // The node has messages to 60: batch 2's checkpoint, batch 3 read again.
        let mut reopened = CheckpointLog::open(&path).unwrap();
        let resume = reopened.resume(60).unwrap().unwrap();
        assert_eq!((resume.batches, resume.messages), (2, 40));
        assert_eq!(CheckpointLog::open(&path).unwrap().records.len(), 2);
        // A torn record is dropped.
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1, 2, 3]).unwrap();
        assert_eq!(CheckpointLog::open(&path).unwrap().records.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checkpoints_from_before_batch_counts_are_rewritten_without_them() {
        let dir = std::env::temp_dir().join(format!("arb-checkpoints-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("inbox.bin");
        let old = Checkpoint { batches: 7, messages: 9, batch_gas: 43_554, ..Default::default() };
        std::fs::write(&path, &old.encode()[..OLD_CHECKPOINT_BYTES]).unwrap();
        let mut log = CheckpointLog::open(&path).unwrap();
        assert_eq!(log.records(), &[Checkpoint { batch_stats: None, ..old }]);
        let stats = BatchDataStats { length: 137, nonzeros: 116 };
        log.append(Checkpoint { batches: 8, batch_stats: Some(stats), ..old }).unwrap();
        let reopened = CheckpointLog::open(&path).unwrap();
        assert_eq!(reopened.records().len(), 2);
        assert_eq!(reopened.records()[1].batch_stats, Some(stats));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
