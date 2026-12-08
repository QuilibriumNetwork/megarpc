//! History from before a node's first state.
//!
//! OP Mainnet's node starts at Bedrock and Arbitrum One's at Nitro's genesis, each from an
//! imported state, and neither can execute the blocks before it (l2geth's and Arbitrum Classic's).
//! megarpc's index covers them all the same: before the indexer starts, their blocks and receipts
//! are read from archive RPCs and their transfers indexed as imported history
//! ([`Provenance::Imported`]). Each block is checked against the chain's own commitments: its
//! header hashes to its hash and links to its parent, from the genesis block to the first
//! state's parent, and its transactions and receipts hash to the header's roots.
//!
//! Native balances have no history here: there is no state before the first one, and internal
//! transfers need execution. A transaction's own value is kept as a transfer, as is the native
//! currency a contract that kept native balances moved (OP's OVM_ETH).
//!
//! At the end, every token balance the history summed is compared with the token's own answer
//! in the first state (`balanceOf`; `ownerOf` for an ERC-721). A token whose balances differ
//! moved them without events, or held balances from before the history (OP's regenesis carried
//! its earlier chain's state over). Such a token is answered from state from then on, and the
//! holders the history knows get the state's balances.

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_consensus::proofs::ordered_trie_root_with_encoder;
use alloy_consensus::{Eip658Value, Receipt, ReceiptEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, I256, Log, U64, U256, keccak256, logs_bloom};
use alloy_rlp::{Decodable, Encodable};
use eyre::{Result, WrapErr, bail, ensure, eyre};
use futures::{StreamExt, TryStreamExt, stream};
use megarpc_config::LegacyConfig;
use megarpc_index::{IndexPipeline, PipelineConfig};
use megarpc_store::{BalanceSource, ChainStore};
use megarpc_types::{
    BlockRef, CallOutcome, ChainEvent, ChainId, ContractCaller, ExecutedBlock, ExecutedTx, Header, LogEntry, Provenance,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::freezer::ChainFreezer;
use crate::rpc::JsonRpc;

/// Set in the hot store's family data once the import and its check at the first state are done.
const DONE_KEY: &[u8] = b"megarpc.legacy.done";

/// How often progress is logged.
const PROGRESS_EVERY: Duration = Duration::from_secs(30);

/// How many times a failed batch is tried again before the import gives up.
const RETRIES: u32 = 8;

/// Token positions checked at the first state per page, and calls in flight.
const CHECK_PAGE: usize = 4096;
const CHECK_CALLS: usize = 64;

/// A chain's history before its node's first state, and how to check it.
#[derive(Clone, Debug)]
pub struct LegacyChain {
    pub chain_id: ChainId,
    /// The genesis block's hash, where the history's chain of hashes starts.
    pub genesis_hash: B256,
    /// The node's first block, whose state it holds: history is imported below it.
    pub first_state: u64,
    pub first_state_hash: B256,
    /// The first state's parent: the history's last block.
    pub first_state_parent: B256,
    /// The first state block's time (Unix seconds).
    pub first_state_timestamp: u64,
    /// Contracts whose Transfer events move the native currency.
    pub native_token_logs: Vec<Address>,
    /// What its unsigned transactions are named by.
    pub unsigned_tx_hash: UnsignedTxHash,
    /// How its receipts are encoded under the receipt roots.
    pub receipts: ReceiptEncoding,
    /// How a freezer holding its history stores the blocks, if one can be read.
    pub freezer: Option<FreezerFormat>,
    /// The chain's own rules for its blocks, where Ethereum's don't fit (Celo L1's headers and
    /// transactions): they replace `unsigned_tx_hash`, `receipts` and `freezer`.
    pub blocks: Option<Arc<dyn LegacyBlocks>>,
    /// Whether the first state's block is history too: a block with transactions, whose state
    /// the node starts from (Mantle's anchor). The history then runs to it, its hash must be
    /// `first_state_hash`, and no empty boundary block joins it to the node's chain. Otherwise the
    /// first state's block carries no transactions (Bedrock's, Nitro's genesis, Cel2's cutover)
    /// and joins the history as one.
    pub first_state_in_history: bool,
}

impl LegacyChain {
    /// Where the history ends (exclusive).
    pub fn history_end(&self) -> u64 {
        self.first_state + u64::from(self.first_state_in_history)
    }
}

/// A chain's own rules for reading and checking its history's blocks.
pub trait LegacyBlocks: std::fmt::Debug + Send + Sync + 'static {
    /// One block from an archive RPC's answers (`eth_getBlockByNumber` with transactions, and its
    /// receipts in order), checked against its own commitments (its header hashes to its hash,
    /// its transactions and receipts to the header's roots), as the index takes it.
    fn rpc_block(&self, chain_id: ChainId, block: &Value, receipts: &[Value]) -> Result<CheckedBlock>;

    /// One block from a freezer of the chain's node (its canonical hash, and its header, body and
    /// receipts as the node stores them), checked as [`Self::rpc_block`] checks.
    fn frozen_block(
        &self,
        chain_id: ChainId,
        number: u64,
        hash: B256,
        header: &[u8],
        body: &[u8],
        receipts: &[u8],
    ) -> Result<CheckedBlock> {
        let _ = (chain_id, hash, header, body, receipts);
        bail!("block {number}: this chain's history can't be read from a freezer")
    }
}

/// A block of history, checked.
#[derive(Clone, Debug)]
pub struct CheckedBlock {
    pub hash: B256,
    pub parent_hash: B256,
    pub block: ExecutedBlock,
}

/// How a chain's receipts were encoded under its blocks' receipt roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptEncoding {
    /// Ethereum's legacy receipt: status (or a pre-Byzantium state root), cumulative gas, bloom,
    /// logs.
    Standard,
    /// The same with a one-byte post-state of zero where the status goes, whatever the status
    /// (Arbitrum Classic's: its receipts carry both, and the post-state is what's encoded).
    PostStateZero,
}

/// What a chain's unsigned transactions (its L1 messages, with a zero signature) are named by.
/// Every transaction is a legacy one, its encoding rebuilt from the fields the RPC serves, so
/// those fields are what the block's transaction root covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsignedTxHash {
    /// Their encoding's hash, as a signed transaction's (OP's l2geth).
    Encoding,
    /// A message id, which no encoding hashes to (Arbitrum Classic).
    MessageId,
}

/// A block as an archive RPC serves it.
#[derive(Debug, Deserialize)]
struct RpcBlock {
    #[serde(flatten)]
    header: alloy_rpc_types_eth::Header,
    transactions: Vec<RpcTx>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcTx {
    hash: B256,
    /// The sender: an RPC's word, checked against the signature; from a freezer, the
    /// signature's (or an unsigned transaction's recorded sender).
    #[serde(default)]
    from: Option<Address>,
    to: Option<Address>,
    value: U256,
    nonce: U64,
    gas: U64,
    #[serde(default)]
    gas_price: Option<U256>,
    input: Bytes,
    #[serde(default)]
    v: Option<U256>,
    #[serde(default)]
    r: Option<U256>,
    #[serde(default)]
    s: Option<U256>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReceipt {
    transaction_hash: B256,
    #[serde(default)]
    status: Option<U64>,
    #[serde(default)]
    root: Option<B256>,
    cumulative_gas_used: U64,
    #[serde(default)]
    gas_used: Option<U64>,
    #[serde(default)]
    effective_gas_price: Option<U256>,
    #[serde(default)]
    contract_address: Option<Address>,
    logs: Vec<RpcLog>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcLog {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
    log_index: U64,
}

/// A block and its receipts, fetched.
struct Fetched {
    number: u64,
    block: RpcBlock,
    receipts: Vec<RpcReceipt>,
}

/// Reads blocks `numbers` and their receipts, in order, from the RPCs from the `first`th on.
/// Receipts come by block where the RPC serves `eth_getBlockReceipts`, else by transaction.
async fn fetch(rpc: &JsonRpc, first: usize, numbers: Range<u64>) -> Result<Vec<Fetched>> {
    let calls: Vec<(&str, Value)> = numbers
        .clone()
        .flat_map(|n| {
            let tag = format!("{n:#x}");
            [("eth_getBlockByNumber", json!([tag.clone(), true])), ("eth_getBlockReceipts", json!([tag]))]
        })
        .collect();
    let answers = rpc.batch_from(first, &calls).await?;
    let mut out = Vec::with_capacity(answers.len() / 2);
    let mut missing = Vec::new();
    for (number, pair) in numbers.zip(answers.chunks(2)) {
        let block = match &pair[0] {
            Ok(Value::Null) => bail!("the RPC doesn't have block {number}"),
            Ok(value) => {
                serde_json::from_value::<RpcBlock>(value.clone()).wrap_err_with(|| format!("block {number}"))?
            }
            Err(e) => bail!("block {number}: {e}"),
        };
        let receipts = match &pair[1] {
            Ok(value @ Value::Array(_)) => {
                serde_json::from_value(value.clone()).wrap_err_with(|| format!("block {number}'s receipts"))?
            }
            // Not served by block (or null): ask by transaction below.
            _ => {
                missing.push(out.len());
                Vec::new()
            }
        };
        out.push(Fetched { number, block, receipts });
    }
    if !missing.is_empty() {
        let calls: Vec<(&str, Value)> = missing
            .iter()
            .flat_map(|&i| out[i].block.transactions.iter().map(|tx| ("eth_getTransactionReceipt", json!([tx.hash]))))
            .collect();
        if !calls.is_empty() {
            let mut answers = rpc.batch_from(first, &calls).await?.into_iter();
            for &i in &missing {
                for tx in 0..out[i].block.transactions.len() {
                    let answer = answers.next().ok_or_else(|| eyre!("a receipt is missing from the batch"))?;
                    let hash = out[i].block.transactions[tx].hash;
                    let receipt = match answer {
                        Ok(Value::Null) => bail!("the RPC has no receipt for {hash}"),
                        Ok(value) => serde_json::from_value(value).wrap_err_with(|| format!("{hash}'s receipt"))?,
                        Err(e) => bail!("{hash}'s receipt: {e}"),
                    };
                    out[i].receipts.push(receipt);
                }
            }
        }
    }
    Ok(out)
}

/// Reads blocks `numbers` and their receipts as the RPCs answer them, for a chain with its own
/// block rules. Receipts come by block where the RPC serves `eth_getBlockReceipts`, else by
/// transaction.
async fn fetch_raw(rpc: &JsonRpc, first: usize, numbers: Range<u64>) -> Result<Vec<(u64, Value, Vec<Value>)>> {
    let calls: Vec<(&str, Value)> = numbers
        .clone()
        .flat_map(|n| {
            let tag = format!("{n:#x}");
            [("eth_getBlockByNumber", json!([tag.clone(), true])), ("eth_getBlockReceipts", json!([tag]))]
        })
        .collect();
    let answers = rpc.batch_from(first, &calls).await?;
    let mut out = Vec::with_capacity(answers.len() / 2);
    for (number, pair) in numbers.zip(answers.chunks(2)) {
        let block = match &pair[0] {
            Ok(Value::Null) => bail!("the RPC doesn't have block {number}"),
            Ok(value) => value.clone(),
            Err(e) => bail!("block {number}: {e}"),
        };
        let receipts = match &pair[1] {
            Ok(Value::Array(receipts)) => receipts.clone(),
            _ => {
                let hashes: Vec<Value> = block["transactions"]
                    .as_array()
                    .ok_or_else(|| eyre!("block {number} without its transactions"))?
                    .iter()
                    .map(|tx| tx["hash"].clone())
                    .collect();
                let calls: Vec<(&str, Value)> =
                    hashes.iter().map(|hash| ("eth_getTransactionReceipt", json!([hash]))).collect();
                let mut receipts = Vec::with_capacity(calls.len());
                if !calls.is_empty() {
                    for (hash, answer) in hashes.iter().zip(rpc.batch_from(first, &calls).await?) {
                        match answer {
                            Ok(Value::Null) => bail!("the RPC has no receipt for {hash}"),
                            Ok(value) => receipts.push(value),
                            Err(e) => bail!("{hash}'s receipt: {e}"),
                        }
                    }
                }
                receipts
            }
        };
        out.push((number, block, receipts));
    }
    Ok(out)
}

/// [`fetch`], tried again with growing waits when the RPCs fail. Each batch starts at the next
/// RPC in turn (by its first block), so the batches spread over every RPC's rate limit.
async fn fetch_retrying(rpc: &JsonRpc, batch: usize, numbers: Range<u64>) -> Result<Vec<Fetched>> {
    let mut wait = Duration::from_secs(1);
    let mut attempt = 0;
    let first = (numbers.start / batch.max(1) as u64) as usize;
    loop {
        match fetch(rpc, first + attempt as usize, numbers.clone()).await {
            Ok(fetched) => return Ok(fetched),
            Err(e) if attempt < RETRIES => {
                attempt += 1;
                tracing::warn!(from = numbers.start, to = numbers.end - 1, attempt, error = %format!("{e:#}"),
                    "fetching history failed; trying again");
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(60));
            }
            Err(e) => return Err(e.wrap_err(format!("fetching blocks {}..{}", numbers.start, numbers.end))),
        }
    }
}

/// How a chain's freezer stores its history's blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezerFormat {
    /// Nitro's geth fork's, as Arbitrum's Nitro genesis database holds Classic: transactions as
    /// Arbitrum legacy transactions (type 0x78: the legacy transaction, its Classic hash, its
    /// effective gas price, its L1 block, and an unsigned one's sender), receipts in the fork's
    /// Arbitrum-legacy storage form (post-state 0, cumulative gas, gas, L1 gas, status, contract
    /// address, logs).
    NitroClassic,
}

/// Where the history comes from.
enum Source {
    Rpc(JsonRpc),
    Freezer(Arc<ChainFreezer>, FreezerFormat),
    /// RPCs, read by the chain's own rules.
    Custom(JsonRpc, Arc<dyn LegacyBlocks>),
    /// A freezer, read by the chain's own rules.
    CustomFreezer(Arc<ChainFreezer>, Arc<dyn LegacyBlocks>),
}

impl Source {
    fn new(chain: &LegacyChain, cfg: &LegacyConfig) -> Result<Self> {
        if let Some(blocks) = &chain.blocks {
            return Ok(match &cfg.freezer {
                Some(dir) => Self::CustomFreezer(Arc::new(open_freezer(chain, dir)?), blocks.clone()),
                None => Self::Custom(JsonRpc::new(cfg.rpcs.iter().cloned()), blocks.clone()),
            });
        }
        match &cfg.freezer {
            Some(dir) => {
                let format = chain.freezer.ok_or_else(|| {
                    eyre!("chain {}'s history can't be read from a freezer yet: import it from RPCs", chain.chain_id)
                })?;
                Ok(Self::Freezer(Arc::new(open_freezer(chain, dir)?), format))
            }
            None => Ok(Self::Rpc(JsonRpc::new(cfg.rpcs.iter().cloned()))),
        }
    }

    async fn fetch(&self, batch: usize, numbers: Range<u64>) -> Result<Vec<Fetched>> {
        match self {
            Self::Rpc(rpc) => fetch_retrying(rpc, batch, numbers).await,
            Self::Freezer(freezer, format) => {
                let (freezer, format) = (freezer.clone(), *format);
                tokio::task::spawn_blocking(move || numbers.map(|n| read_frozen(&freezer, format, n)).collect()).await?
            }
            Self::Custom(..) | Self::CustomFreezer(..) => {
                unreachable!("a chain with its own block rules is read by `checked`")
            }
        }
    }

    /// Blocks `numbers`, checked: by Ethereum's rules and `chain`'s encodings, or by the chain's
    /// own.
    async fn checked(&self, chain: &LegacyChain, batch: usize, numbers: Range<u64>) -> Result<Vec<CheckedBlock>> {
        if let Self::CustomFreezer(freezer, blocks) = self {
            let (freezer, blocks, chain_id) = (freezer.clone(), blocks.clone(), chain.chain_id);
            return tokio::task::spawn_blocking(move || {
                numbers
                    .map(|number| {
                        let hash = B256::try_from(freezer.hashes.get(number)?.as_slice())
                            .map_err(|_| eyre!("block {number}'s hash"))?;
                        blocks
                            .frozen_block(
                                chain_id,
                                number,
                                hash,
                                &freezer.headers.get(number)?,
                                &freezer.bodies.get(number)?,
                                &freezer.receipts.get(number)?,
                            )
                            .wrap_err_with(|| format!("block {number}"))
                    })
                    .collect()
            })
            .await?;
        }
        if let Self::Custom(rpc, blocks) = self {
            let mut wait = Duration::from_secs(1);
            let mut attempt = 0;
            let first = (numbers.start / batch.max(1) as u64) as usize;
            let fetched = loop {
                match fetch_raw(rpc, first + attempt as usize, numbers.clone()).await {
                    Ok(fetched) => break fetched,
                    Err(e) if attempt < RETRIES => {
                        attempt += 1;
                        tracing::warn!(from = numbers.start, to = numbers.end - 1, attempt, error = %format!("{e:#}"),
                            "fetching history failed; trying again");
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(Duration::from_secs(60));
                    }
                    Err(e) => return Err(e.wrap_err(format!("fetching blocks {}..{}", numbers.start, numbers.end))),
                }
            };
            let (blocks, chain_id) = (blocks.clone(), chain.chain_id);
            return tokio::task::spawn_blocking(move || {
                fetched
                    .into_iter()
                    .map(|(number, block, receipts)| {
                        let checked = blocks
                            .rpc_block(chain_id, &block, &receipts)
                            .wrap_err_with(|| format!("block {number}"))?;
                        ensure!(
                            checked.block.header.number == number,
                            "asked for block {number}, got {}",
                            checked.block.header.number
                        );
                        Ok(checked)
                    })
                    .collect()
            })
            .await?;
        }
        let fetched = self.fetch(batch, numbers).await?;
        fetched
            .into_iter()
            .map(|mut block| {
                let hash = check(&mut block, chain.unsigned_tx_hash, chain.receipts)?;
                let parent_hash = block.block.header.inner.parent_hash;
                Ok(CheckedBlock { hash, parent_hash, block: executed(chain.chain_id, block) })
            })
            .collect()
    }
}

/// A freezer holding the whole history before `chain`'s first state.
fn open_freezer(chain: &LegacyChain, dir: &std::path::Path) -> Result<ChainFreezer> {
    let freezer = ChainFreezer::open(dir)?;
    let blocks = freezer.blocks();
    ensure!(
        blocks.start == 0 && blocks.end >= chain.history_end(),
        "the freezer at {} holds blocks {}..{}, not the history 0..{}",
        dir.display(),
        blocks.start,
        blocks.end,
        chain.history_end()
    );
    Ok(freezer)
}

/// A list's payload, advancing past it.
fn rlp_list<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let header = alloy_rlp::Header::decode(buf)?;
    ensure!(header.list, "expected an RLP list");
    let (payload, rest) = buf.split_at_checked(header.payload_length).ok_or_else(|| eyre!("short RLP list"))?;
    *buf = rest;
    Ok(payload)
}

/// The next item, list or string, whole (header included), advancing past it.
fn rlp_item<'a>(buf: &mut &'a [u8]) -> Result<(bool, &'a [u8], &'a [u8])> {
    let all = *buf;
    let header = alloy_rlp::Header::decode(buf)?;
    let (payload, rest) = buf.split_at_checked(header.payload_length).ok_or_else(|| eyre!("short RLP item"))?;
    *buf = rest;
    Ok((header.list, payload, &all[..all.len() - rest.len()]))
}

fn rlp_address(buf: &mut &[u8]) -> Result<Option<Address>> {
    let bytes = Bytes::decode(buf)?;
    match bytes.len() {
        0 => Ok(None),
        20 => Ok(Some(Address::from_slice(&bytes))),
        n => bail!("an address of {n} bytes"),
    }
}

/// Block `number` from a freezer, as an RPC would serve it.
fn read_frozen(freezer: &ChainFreezer, format: FreezerFormat, number: u64) -> Result<Fetched> {
    let FreezerFormat::NitroClassic = format;
    let hash = B256::try_from(freezer.hashes.get(number)?.as_slice()).map_err(|_| eyre!("block {number}'s hash"))?;
    let header = alloy_consensus::Header::decode(&mut freezer.headers.get(number)?.as_slice())
        .wrap_err_with(|| format!("block {number}'s header"))?;

    // The body: [transactions, uncles].
    let body = freezer.bodies.get(number)?;
    let mut buf = body.as_slice();
    let mut fields = rlp_list(&mut buf).wrap_err_with(|| format!("block {number}'s body"))?;
    let mut list = rlp_list(&mut fields)?;
    let mut transactions = Vec::new();
    let mut effective_prices = Vec::new();
    while !list.is_empty() {
        let (is_list, payload, whole) = rlp_item(&mut list)?;
        let (mut legacy, rest) = if is_list {
            (payload, None)
        } else {
            ensure!(payload.first() == Some(&0x78), "block {number}: a transaction of type {:?}", payload.first());
            let mut inner = &payload[1..];
            let mut fields = rlp_list(&mut inner)?;
            let legacy = rlp_list(&mut fields)?;
            (legacy, Some(fields))
        };
        let nonce = u64::decode(&mut legacy)?;
        let gas_price = U256::decode(&mut legacy)?;
        let gas = u64::decode(&mut legacy)?;
        let to = rlp_address(&mut legacy)?;
        let value = U256::decode(&mut legacy)?;
        let input = Bytes::decode(&mut legacy)?;
        let (v, r, s) = (U256::decode(&mut legacy)?, U256::decode(&mut legacy)?, U256::decode(&mut legacy)?);
        let (hash, effective, from) = match rest {
            Some(mut fields) => {
                let hash = B256::decode(&mut fields)?;
                let effective = u64::decode(&mut fields)?;
                let _l1_block = u64::decode(&mut fields)?;
                let sender = if fields.is_empty() { None } else { rlp_address(&mut fields)? };
                (hash, Some(U256::from(effective)), sender)
            }
            // A plain legacy transaction is named by its encoding's hash.
            None => (keccak256(whole), None, None),
        };
        effective_prices.push(effective);
        transactions.push(RpcTx {
            hash,
            from,
            to,
            value,
            nonce: U64::from(nonce),
            gas: U64::from(gas),
            gas_price: Some(gas_price),
            input,
            v: Some(v),
            r: Some(r),
            s: Some(s),
        });
    }

    // The receipts, in the fork's storage form.
    let stored = freezer.receipts.get(number)?;
    let mut buf = stored.as_slice();
    let mut list = rlp_list(&mut buf).wrap_err_with(|| format!("block {number}'s receipts"))?;
    let mut receipts = Vec::new();
    let mut log_index = 0u64;
    while !list.is_empty() {
        let mut fields = rlp_list(&mut list)?;
        let post_state = Bytes::decode(&mut fields)?;
        ensure!(post_state.as_ref() == [0], "block {number}: a receipt not in Arbitrum-legacy form");
        let cumulative = u64::decode(&mut fields)?;
        let gas_used = u64::decode(&mut fields)?;
        let _l1_gas = u64::decode(&mut fields)?;
        let status = u64::decode(&mut fields)?;
        let contract = rlp_address(&mut fields)?.filter(|a| *a != Address::ZERO);
        let mut logs_list = rlp_list(&mut fields)?;
        let mut logs = Vec::new();
        while !logs_list.is_empty() {
            let mut log = rlp_list(&mut logs_list)?;
            let address = rlp_address(&mut log)?.ok_or_else(|| eyre!("a log without an address"))?;
            let mut topic_list = rlp_list(&mut log)?;
            let mut topics = Vec::new();
            while !topic_list.is_empty() {
                topics.push(B256::decode(&mut topic_list)?);
            }
            let data = Bytes::decode(&mut log)?;
            logs.push(RpcLog { address, topics, data, log_index: U64::from(log_index) });
            log_index += 1;
        }
        let i = receipts.len();
        let tx = transactions.get(i).ok_or_else(|| eyre!("block {number} has more receipts than transactions"))?;
        receipts.push(RpcReceipt {
            transaction_hash: tx.hash,
            status: Some(U64::from(status)),
            root: None,
            cumulative_gas_used: U64::from(cumulative),
            gas_used: Some(U64::from(gas_used)),
            effective_gas_price: effective_prices[i].or(tx.gas_price),
            contract_address: contract,
            logs,
        });
    }
    let header = alloy_rpc_types_eth::Header { hash, inner: header, total_difficulty: None, size: None };
    Ok(Fetched { number, block: RpcBlock { header, transactions }, receipts })
}

/// A transaction's encoding under its block's transaction root: a legacy transaction rebuilt
/// from its fields, the signature's v as given (an unsigned one's zeros too). A signed one must
/// hash to its hash and its signature must recover its sender, so every field the index reads
/// is covered.
fn tx_encoding(tx: &RpcTx, unsigned_hash: UnsignedTxHash) -> Result<(Vec<u8>, Option<Address>)> {
    let (Some(v), Some(r), Some(s)) = (tx.v, tx.r, tx.s) else {
        bail!("transaction {} has no signature", tx.hash);
    };
    let to = tx.to.map_or(Bytes::new(), |to| Bytes::copy_from_slice(to.as_slice()));
    let nonce: u64 = tx.nonce.to();
    let gas: u64 = tx.gas.to();
    let gas_price = tx.gas_price.unwrap_or_default();
    let payload_length = nonce.length()
        + gas_price.length()
        + gas.length()
        + to.length()
        + tx.value.length()
        + tx.input.length()
        + v.length()
        + r.length()
        + s.length();
    let mut out = Vec::with_capacity(payload_length + 4);
    alloy_rlp::Header { list: true, payload_length }.encode(&mut out);
    nonce.encode(&mut out);
    gas_price.encode(&mut out);
    gas.encode(&mut out);
    to.encode(&mut out);
    tx.value.encode(&mut out);
    tx.input.encode(&mut out);
    v.encode(&mut out);
    r.encode(&mut out);
    s.encode(&mut out);

    if v.is_zero() && r.is_zero() && s.is_zero() {
        // An L1 message: its sender is the source's word (nothing signs it).
        if unsigned_hash == UnsignedTxHash::Encoding {
            ensure!(keccak256(&out) == tx.hash, "transaction {} doesn't encode to its hash", tx.hash);
        }
        return Ok((out, None));
    }
    ensure!(keccak256(&out) == tx.hash, "transaction {} doesn't encode to its hash", tx.hash);
    let v: u64 = v.try_into().map_err(|_| eyre!("transaction {}'s v is {v}", tx.hash))?;
    // EIP-155's v carries the chain id; 27 and 28 don't.
    let (chain_id, odd) = match v {
        27 | 28 => (None, v == 28),
        v if v >= 35 => (Some((v - 35) / 2), (v - 35) % 2 == 1),
        _ => bail!("transaction {}'s v is {v}", tx.hash),
    };
    let unsigned = alloy_consensus::TxLegacy {
        chain_id,
        nonce,
        gas_price: gas_price.try_into().map_err(|_| eyre!("transaction {}'s gas price is too large", tx.hash))?,
        gas_limit: gas,
        to: tx.to.map_or(alloy_primitives::TxKind::Create, alloy_primitives::TxKind::Call),
        value: tx.value,
        input: tx.input.clone(),
    };
    let signer = alloy_primitives::Signature::new(r, s, odd)
        .recover_address_from_prehash(&alloy_consensus::SignableTransaction::signature_hash(&unsigned))
        .map_err(|e| eyre!("transaction {}'s signature: {e}", tx.hash))?;
    Ok((out, Some(signer)))
}

/// A receipt's consensus encoding (a legacy receipt's: status or post-state root, cumulative
/// gas, bloom, logs).
fn receipt_encoding(receipt: &RpcReceipt, encoding: ReceiptEncoding) -> Result<Vec<u8>> {
    if encoding == ReceiptEncoding::PostStateZero {
        let logs: Vec<Log> = receipt
            .logs
            .iter()
            .map(|log| Log::new_unchecked(log.address, log.topics.clone(), log.data.clone()))
            .collect();
        let bloom = logs_bloom(logs.iter());
        let post_state = Bytes::from_static(&[0]);
        let cumulative: u64 = receipt.cumulative_gas_used.to();
        let payload_length = post_state.length() + cumulative.length() + bloom.length() + logs.length();
        let mut out = Vec::with_capacity(payload_length + 4);
        alloy_rlp::Header { list: true, payload_length }.encode(&mut out);
        post_state.encode(&mut out);
        cumulative.encode(&mut out);
        bloom.encode(&mut out);
        logs.encode(&mut out);
        return Ok(out);
    }
    let status = match (receipt.status, receipt.root) {
        (Some(status), _) => Eip658Value::Eip658(status == U64::from(1)),
        (None, Some(root)) => Eip658Value::PostState(root),
        (None, None) => bail!("receipt of {} has neither status nor root", receipt.transaction_hash),
    };
    let logs =
        receipt.logs.iter().map(|log| Log::new_unchecked(log.address, log.topics.clone(), log.data.clone())).collect();
    let receipt = Receipt { status, cumulative_gas_used: receipt.cumulative_gas_used.to(), logs };
    Ok(ReceiptEnvelope::Legacy(receipt.with_bloom()).encoded_2718())
}

/// One block from an archive RPC's answers (as [`LegacyBlocks::rpc_block`] gets them) checked by
/// Ethereum's rules for legacy transactions with the given encodings: the default path, for a
/// chain's own rules to use for the blocks it shares with it (Mantle's before its Bedrock
/// migration, as OP's were).
pub fn standard_rpc_block(
    chain_id: ChainId,
    block: &Value,
    receipts: &[Value],
    unsigned_hash: UnsignedTxHash,
    receipt_encoding: ReceiptEncoding,
) -> Result<CheckedBlock> {
    let block: RpcBlock = serde_json::from_value(block.clone()).wrap_err("the block")?;
    let receipts: Vec<RpcReceipt> = receipts
        .iter()
        .map(|r| serde_json::from_value(r.clone()))
        .collect::<Result<_, _>>()
        .wrap_err("its receipts")?;
    let mut fetched = Fetched { number: block.header.number, block, receipts };
    let hash = check(&mut fetched, unsigned_hash, receipt_encoding)?;
    let parent_hash = fetched.block.header.inner.parent_hash;
    Ok(CheckedBlock { hash, parent_hash, block: executed(chain_id, fetched) })
}

/// Checks a fetched block against its header: the header's hash, the transactions and the
/// receipts under its roots. Returns the block's hash.
fn check(fetched: &mut Fetched, unsigned_hash: UnsignedTxHash, receipt_encoding: ReceiptEncoding) -> Result<B256> {
    let Fetched { number, block, receipts } = fetched;
    let header = &block.header.inner;
    ensure!(header.number == *number, "asked for block {number}, got {}", header.number);
    let hash = header.hash_slow();
    ensure!(
        hash == block.header.hash,
        "block {number}'s header hashes to {hash}, not to its hash {}",
        block.header.hash
    );

    let mut txs = Vec::with_capacity(block.transactions.len());
    for tx in &mut block.transactions {
        let (encoded, signer) = tx_encoding(tx, unsigned_hash)?;
        match (signer, tx.from) {
            (Some(signer), Some(from)) if signer != from => {
                bail!("transaction {} is signed by {signer}, not by its sender {from}", tx.hash)
            }
            (Some(signer), _) => tx.from = Some(signer),
            (None, None) => bail!("unsigned transaction {} has no sender", tx.hash),
            (None, Some(_)) => {}
        }
        txs.push(encoded);
    }
    let header = &block.header.inner;
    let root = ordered_trie_root_with_encoder(&txs, |tx, buf| buf.extend_from_slice(tx));
    ensure!(
        root == header.transactions_root,
        "block {number}'s transactions hash to {root}, not to its root {}",
        header.transactions_root
    );

    ensure!(
        receipts.len() == block.transactions.len(),
        "block {number} has {} transactions but {} receipts",
        block.transactions.len(),
        receipts.len()
    );
    for (tx, receipt) in block.transactions.iter().zip(receipts.iter()) {
        ensure!(receipt.transaction_hash == tx.hash, "block {number}'s receipts are out of order");
    }
    let encoded = receipts.iter().map(|r| self::receipt_encoding(r, receipt_encoding)).collect::<Result<Vec<_>>>()?;
    let root = ordered_trie_root_with_encoder(&encoded, |r, buf| buf.extend_from_slice(r));
    ensure!(
        root == header.receipts_root,
        "block {number}'s receipts hash to {root}, not to its root {}",
        header.receipts_root
    );
    Ok(hash)
}

/// A checked block as the index takes it.
fn executed(chain_id: ChainId, fetched: Fetched) -> ExecutedBlock {
    let Fetched { block, receipts, .. } = fetched;
    let header = &block.header.inner;
    let txs = block
        .transactions
        .into_iter()
        .zip(receipts)
        .enumerate()
        .map(|(index, (tx, receipt))| ExecutedTx {
            hash: tx.hash,
            index: index as u32,
            from: tx.from.unwrap_or_default(),
            to: tx.to,
            created: receipt.contract_address,
            value: tx.value,
            // A pre-Byzantium receipt (a state root, no status) says nothing of failure.
            success: receipt.status.is_none_or(|s| s == U64::from(1)),
            mint: None,
            gas_used: receipt.gas_used.map_or(0, |g| g.to()),
            effective_gas_price: receipt.effective_gas_price.or(tx.gas_price),
            blob_gas_used: 0,
            blob_gas_price: None,
            logs: receipt
                .logs
                .into_iter()
                .map(|log| LogEntry {
                    index: log.log_index.to(),
                    address: log.address,
                    topics: log.topics,
                    data: log.data,
                })
                .collect(),
            extra_fees: Vec::new(),
        })
        .collect();
    ExecutedBlock {
        chain_id,
        header: Header {
            number: header.number,
            hash: block.header.hash,
            parent_hash: header.parent_hash,
            timestamp: header.timestamp,
            coinbase: header.beneficiary,
            base_fee: header.base_fee_per_gas.map(U256::from),
            difficulty: header.difficulty,
            extra_data: header.extra_data.clone(),
        },
        txs,
        withdrawals: Vec::new(),
        uncles: Vec::new(),
        account_diffs: Vec::new(),
        system_credits: Vec::new(),
    }
}

/// Calls against the first state, whatever block they name: the history's own blocks have no
/// state, and a contract's kind is the same at the first state.
struct AtFirstState(Arc<dyn ContractCaller>, u64);

#[async_trait::async_trait]
impl ContractCaller for AtFirstState {
    async fn call(&self, to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, megarpc_types::BackendError> {
        self.0.call(to, data, BlockRef::Number(self.1)).await
    }
}

/// What the check at the first state found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckReport {
    /// Positions compared (ERC-20 and ERC-1155 balances, ERC-721 owners).
    pub checked: u64,
    /// Positions whose state differed, set to the state's.
    pub corrected: u64,
    /// ERC-20s and ERC-1155s answered from state from now on.
    pub to_state: BTreeSet<Address>,
}

/// Imports `chain`'s history before its first state into `store`, unless done already. `caller`
/// runs calls against the first state (the node's state before it runs any later block).
pub async fn import(
    chain: &LegacyChain,
    cfg: &LegacyConfig,
    store: Arc<ChainStore>,
    caller: Arc<dyn ContractCaller>,
) -> Result<()> {
    if store.hot().family_data(DONE_KEY)?.is_some() {
        return Ok(());
    }
    import_until(chain, cfg, store, caller, chain.history_end()).await
}

/// [`import`], stopping before block `until` when it comes before the first state (a test's or
/// an example's partial run: no join to the node's chain, no check at the first state).
pub async fn import_until(
    chain: &LegacyChain,
    cfg: &LegacyConfig,
    store: Arc<ChainStore>,
    caller: Arc<dyn ContractCaller>,
    until: u64,
) -> Result<()> {
    let end = chain.history_end();
    let until = until.min(end);
    let hot = store.hot();
    let source = Source::new(chain, cfg)?;
    let (mut next, mut parent) = match hot.sync_state()? {
        None => {
            // The hash chain starts at the genesis block, which has no transfers to index.
            let genesis = source.checked(chain, 1, 0..1).await?.pop().ok_or_else(|| eyre!("no genesis block"))?;
            let hash = genesis.hash;
            ensure!(hash == chain.genesis_hash, "the source's genesis block is {hash}, not {}", chain.genesis_hash);
            (1, hash)
        }
        Some(s) if s.start_block == 0 && s.last_block <= chain.first_state => (s.last_block + 1, s.last_hash),
        Some(s) => bail!(
            "the index already holds blocks {}..={} from the node: the history before block {} has to be imported \
             first, into an empty store",
            s.start_block + 1,
            s.last_block,
            chain.first_state
        ),
    };

    let caller: Arc<dyn ContractCaller> = Arc::new(AtFirstState(caller, chain.first_state));
    let pipeline = IndexPipeline::new(
        PipelineConfig {
            start_block: 0,
            provenance: Provenance::Imported,
            native_token_logs: chain.native_token_logs.clone(),
            ..PipelineConfig::new(chain.chain_id)
        },
        store.clone(),
        Some(caller.clone()),
        None,
    );

    if next < until {
        tracing::info!(chain = %chain.chain_id, from = next, to = until - 1,
            "importing the history before the node's first state");
    }
    let started = Instant::now();
    let (first, mut logged) = (next, Instant::now());
    let batches = stream::iter((next..until).step_by(cfg.batch))
        .map(|from| source.checked(chain, cfg.batch, from..(from + cfg.batch as u64).min(until)))
        .buffered(cfg.concurrency);
    futures::pin_mut!(batches);
    while let Some(checked) = batches.try_next().await? {
        let mut blocks = Vec::with_capacity(checked.len());
        for CheckedBlock { hash, parent_hash, block } in checked {
            let number = block.header.number;
            ensure!(
                parent_hash == parent,
                "block {number}'s parent is {parent_hash}, not block {}'s hash {parent}",
                number - 1
            );
            parent = hash;
            next = number + 1;
            blocks.push(block);
        }
        let last = next - 1;
        pipeline.handle(ChainEvent::Commit { blocks, finalized: Some(last) }).await?;
        if logged.elapsed() >= PROGRESS_EVERY {
            logged = Instant::now();
            let rate = (next - first) as f64 / started.elapsed().as_secs_f64();
            tracing::info!(chain = %chain.chain_id, block = last, of = end - 1,
                blocks_per_second = rate as u64, "importing history");
        }
    }

    if until < end {
        return Ok(());
    }
    if chain.first_state_in_history && next == end {
        ensure!(
            parent == chain.first_state_hash,
            "the history ends at {parent}, but the node's first state is block {}'s, {}: the RPC's chain is not the \
             node's",
            chain.first_state,
            chain.first_state_hash
        );
        tracing::info!(chain = %chain.chain_id, blocks = end - first,
            seconds = started.elapsed().as_secs(), "history imported; checking it against the first state");
    } else if next == chain.first_state {
        ensure!(
            parent == chain.first_state_parent,
            "the history ends at {parent}, but block {}'s parent is {}: the RPC's chain is not the node's",
            chain.first_state,
            chain.first_state_parent
        );
        // The first state's block joins the history to the node's chain; it has no transactions.
        let boundary = ExecutedBlock {
            chain_id: chain.chain_id,
            header: Header {
                number: chain.first_state,
                hash: chain.first_state_hash,
                parent_hash: parent,
                timestamp: chain.first_state_timestamp,
                ..Header::default()
            },
            ..ExecutedBlock::default()
        };
        pipeline.handle(ChainEvent::Commit { blocks: vec![boundary], finalized: Some(chain.first_state) }).await?;
        tracing::info!(chain = %chain.chain_id, blocks = chain.first_state - first,
            seconds = started.elapsed().as_secs(), "history imported; checking it against the first state");
    }

    let report = check_first_state(&store, caller.as_ref(), chain.first_state).await?;
    tracing::info!(chain = %chain.chain_id, checked = report.checked, corrected = report.corrected,
        tokens_from_state = report.to_state.len(), "history checked against the first state");
    hot.set_family_data(DONE_KEY, &[1])?;
    Ok(())
}

fn balance_of(owner: Address) -> Bytes {
    let mut data = vec![0x70, 0xa0, 0x82, 0x31];
    data.extend_from_slice(&[0; 12]);
    data.extend_from_slice(owner.as_slice());
    data.into()
}

fn owner_of(id: U256) -> Bytes {
    let mut data = vec![0x63, 0x52, 0x21, 0x1e];
    data.extend_from_slice(&id.to_be_bytes::<32>());
    data.into()
}

fn balance_of_id(owner: Address, id: U256) -> Bytes {
    let mut data = vec![0x00, 0xfd, 0xd5, 0x8e];
    data.extend_from_slice(&[0; 12]);
    data.extend_from_slice(owner.as_slice());
    data.extend_from_slice(&id.to_be_bytes::<32>());
    data.into()
}

/// A call's answer as one word; anything else (a revert, no code, a short answer) as none.
async fn word(caller: &dyn ContractCaller, to: Address, data: Bytes) -> Result<Option<U256>> {
    match caller.call(to, data, BlockRef::IndexedHead).await? {
        CallOutcome::Success(out) if out.len() >= 32 => Ok(Some(U256::from_be_slice(&out[..32]))),
        _ => Ok(None),
    }
}

fn signed(v: U256) -> I256 {
    I256::try_from(v).unwrap_or(I256::MAX)
}

/// Compares every token position the store holds with the token's own answer at the first
/// state, setting each that differs to the state's; an ERC-20 or ERC-1155 with any difference is
/// answered from state from then on.
pub async fn check_first_state(
    store: &ChainStore,
    caller: &dyn ContractCaller,
    first_state: u64,
) -> Result<CheckReport> {
    let hot = store.hot();
    let mut report = CheckReport::default();

    let mut after = None;
    loop {
        let page = hot.erc20_page(after, CHECK_PAGE)?;
        let Some(&(owner, token, _)) = page.last() else { break };
        after = Some((owner, token));
        let answers: Vec<_> = stream::iter(page)
            .map(|(owner, token, balance)| async move {
                let state = word(caller, token, balance_of(owner)).await?.unwrap_or_default();
                Ok::<_, eyre::Report>((owner, token, balance, state))
            })
            .buffered(CHECK_CALLS)
            .try_collect()
            .await?;
        for (owner, token, balance, state) in answers {
            report.checked += 1;
            if balance != signed(state) {
                hot.correct_erc20(owner, token, state)?;
                report.corrected += 1;
                if report.to_state.insert(token) {
                    hot.set_balance_source(token, BalanceSource::StateQuery)?;
                }
            }
        }
    }

    let mut after = None;
    loop {
        let page = hot.erc721_page(after, CHECK_PAGE)?;
        let Some(&(token, id, _)) = page.last() else { break };
        after = Some((token, id));
        let answers: Vec<_> = stream::iter(page)
            .map(|(token, id, owner)| async move {
                let state = word(caller, token, owner_of(id)).await?.map(|w| Address::from_word(w.into()));
                Ok::<_, eyre::Report>((token, id, owner, state.filter(|a| *a != Address::ZERO)))
            })
            .buffered(CHECK_CALLS)
            .try_collect()
            .await?;
        for (token, id, owner, state) in answers {
            report.checked += 1;
            if state != Some(owner) {
                hot.correct_erc721(token, id, state, first_state)?;
                report.corrected += 1;
            }
        }
    }

    let mut after = None;
    loop {
        let page = hot.erc1155_page(after, CHECK_PAGE)?;
        let Some(&(owner, token, id, _)) = page.last() else { break };
        after = Some((owner, token, id));
        let answers: Vec<_> = stream::iter(page)
            .map(|(owner, token, id, balance)| async move {
                let state = word(caller, token, balance_of_id(owner, id)).await?.unwrap_or_default();
                Ok::<_, eyre::Report>((owner, token, id, balance, state))
            })
            .buffered(CHECK_CALLS)
            .try_collect()
            .await?;
        for (owner, token, id, balance, state) in answers {
            report.checked += 1;
            if balance != signed(state) {
                hot.correct_erc1155(owner, token, id, state)?;
                report.corrected += 1;
                if report.to_state.insert(token) {
                    hot.set_balance_source(token, BalanceSource::StateQuery)?;
                }
            }
        }
    }
    Ok(report)
}

/// Fetches and checks blocks `numbers` without indexing them (`examples/legacy_check.rs`).
pub async fn check_range(
    rpc: &JsonRpc,
    numbers: Range<u64>,
    unsigned_tx_hash: UnsignedTxHash,
    receipts: ReceiptEncoding,
) -> Result<Vec<(u64, B256)>> {
    let fetched = fetch_retrying(rpc, 1, numbers).await?;
    fetched.into_iter().map(|mut f| Ok((f.number, check(&mut f, unsigned_tx_hash, receipts)?))).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use alloy_consensus::EMPTY_OMMER_ROOT_HASH;
    use alloy_primitives::{address, b256};
    use megarpc_types::{BackendError, TokenType, TransferQuery};

    use super::*;

    /// OP Mainnet's block 16,777,216 (l2geth, before Bedrock), as mainnet.optimism.io served it,
    /// trimmed to the fields read.
    fn op_block() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/op-legacy-16777216.json")).unwrap()
    }

    fn fetched(value: &Value, number: u64) -> Fetched {
        Fetched {
            number,
            block: serde_json::from_value(value["block"].clone()).unwrap(),
            receipts: serde_json::from_value(value["receipts"].clone()).unwrap(),
        }
    }

    #[test]
    fn an_op_legacy_block_checks_against_its_header() {
        let value = op_block();
        let block = fetched(&value, 16_777_216);
        let hash = block.block.header.hash;
        let mut block = block;
        assert_eq!(check(&mut block, UnsignedTxHash::Encoding, ReceiptEncoding::Standard).unwrap(), hash);

        // A changed log no longer matches the receipts root.
        let mut changed = value.clone();
        changed["receipts"][0]["logs"][0]["data"] = json!("0x01");
        let err =
            check(&mut fetched(&changed, 16_777_216), UnsignedTxHash::Encoding, ReceiptEncoding::Standard).unwrap_err();
        assert!(err.to_string().contains("receipts hash"), "{err}");
        // So does a changed value, and a changed sender no longer signed it.
        let mut changed = value.clone();
        changed["block"]["transactions"][0]["value"] = json!("0x1");
        let err =
            check(&mut fetched(&changed, 16_777_216), UnsignedTxHash::Encoding, ReceiptEncoding::Standard).unwrap_err();
        assert!(err.to_string().contains("encode to its hash"), "{err}");
        let mut changed = value.clone();
        changed["block"]["transactions"][0]["from"] = json!(Address::with_last_byte(1));
        let err =
            check(&mut fetched(&changed, 16_777_216), UnsignedTxHash::Encoding, ReceiptEncoding::Standard).unwrap_err();
        assert!(err.to_string().contains("is signed by"), "{err}");
    }

    const CHAIN: ChainId = ChainId::evm(10);
    const ALICE: Address = address!("0xa11ce00000000000000000000000000000000001");
    const BOB: Address = address!("0xb0b0000000000000000000000000000000000002");
    const TOKEN: Address = address!("0x7070000000000000000000000000000000000003");
    const NFT: Address = address!("0x4f70000000000000000000000000000000000004");
    const OVM_ETH: Address = address!("0xdeaddeaddeaddeaddeaddeaddeaddeaddead0000");
    const TRANSFER: B256 = b256!("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

    fn topic(a: Address) -> Value {
        json!(B256::left_padding_from(a.as_slice()))
    }

    fn amount(v: u64) -> Value {
        json!(Bytes::from(U256::from(v).to_be_bytes::<32>().to_vec()))
    }

    /// A chain of blocks 0..`blocks` as an RPC serves them, each block's transactions (from, to,
    /// value, logs as (address, topics, data)) given, every hash and root computed as the
    /// import checks them. Returns the blocks and receipts by number.
    #[allow(clippy::type_complexity)]
    fn chain(txs: Vec<Vec<(Address, Address, u64, Vec<(Address, Vec<Value>, Value)>)>>) -> Vec<(Value, Value)> {
        let mut parent = B256::ZERO;
        let mut out = Vec::new();
        let mut log_index = 0u64;
        for (number, block_txs) in txs.into_iter().enumerate() {
            let mut rpc_txs = Vec::new();
            let mut receipts = Vec::new();
            for (nonce, (from, to, value, logs)) in block_txs.into_iter().enumerate() {
                let mut tx = json!({
                    "hash": B256::ZERO, "from": from, "to": to, "value": U256::from(value),
                    "nonce": U64::from(nonce), "gas": U64::from(21_000), "gasPrice": U256::ZERO,
                    "input": "0x", "v": "0x0", "r": "0x0", "s": "0x0",
                });
                let parsed: RpcTx = serde_json::from_value(tx.clone()).unwrap();
                // An unsigned legacy transaction hashes to its encoding's hash.
                let hash = keccak256(tx_encoding(&parsed, UnsignedTxHash::MessageId).unwrap().0);
                tx["hash"] = json!(hash);
                let logs: Vec<Value> = logs
                    .into_iter()
                    .map(|(address, topics, data)| {
                        log_index += 1;
                        json!({"address": address, "topics": topics, "data": data, "logIndex": U64::from(log_index)})
                    })
                    .collect();
                receipts.push(json!({
                    "transactionHash": hash, "status": "0x1", "cumulativeGasUsed": U64::from(21_000 * (nonce + 1)),
                    "gasUsed": "0x5208", "logs": logs,
                }));
                rpc_txs.push(tx);
            }
            let parsed_txs: Vec<RpcTx> = serde_json::from_value(json!(rpc_txs)).unwrap();
            let parsed_receipts: Vec<RpcReceipt> = serde_json::from_value(json!(receipts)).unwrap();
            let encoded_txs: Vec<_> =
                parsed_txs.iter().map(|t| tx_encoding(t, UnsignedTxHash::Encoding).unwrap().0).collect();
            let encoded_receipts: Vec<_> =
                parsed_receipts.iter().map(|r| receipt_encoding(r, ReceiptEncoding::Standard).unwrap()).collect();
            let header = alloy_consensus::Header {
                parent_hash: parent,
                ommers_hash: EMPTY_OMMER_ROOT_HASH,
                transactions_root: ordered_trie_root_with_encoder(&encoded_txs, |t, buf| buf.extend_from_slice(t)),
                receipts_root: ordered_trie_root_with_encoder(&encoded_receipts, |r, buf| buf.extend_from_slice(r)),
                number: number as u64,
                gas_limit: 15_000_000,
                timestamp: 1_000 + number as u64,
                ..Default::default()
            };
            let hash = header.hash_slow();
            let mut block = serde_json::to_value(alloy_rpc_types_eth::Header {
                hash,
                inner: header,
                total_difficulty: None,
                size: None,
            })
            .unwrap();
            block["transactions"] = json!(rpc_txs);
            out.push((block, json!(receipts)));
            parent = hash;
        }
        out
    }

    /// Serves `blocks` as an archive RPC does.
    async fn serve(blocks: Vec<(Value, Value)>) -> (jsonrpsee::server::ServerHandle, String) {
        let blocks = Arc::new(blocks);
        let mut module = jsonrpsee::RpcModule::new(());
        let by_number = blocks.clone();
        module
            .register_method("eth_getBlockByNumber", move |params, _, _| {
                let (tag, _full): (U64, bool) = params.parse()?;
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(
                    by_number.get(tag.to::<usize>()).map_or(Value::Null, |(b, _)| b.clone()),
                )
            })
            .unwrap();
        module
            .register_method("eth_getBlockReceipts", move |params, _, _| {
                let (tag,): (U64,) = params.parse()?;
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(
                    blocks.get(tag.to::<usize>()).map_or(Value::Null, |(_, r)| r.clone()),
                )
            })
            .unwrap();
        let server = jsonrpsee::server::Server::builder().build("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        (server.start(module), url)
    }

    /// The first state's answers: calls by (contract, data).
    struct State(HashMap<(Address, Bytes), Bytes>);

    #[async_trait::async_trait]
    impl ContractCaller for State {
        async fn call(&self, to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
            Ok(match self.0.get(&(to, data)) {
                Some(out) => CallOutcome::Success(out.clone()),
                None => CallOutcome::Revert(Bytes::new()),
            })
        }
    }

    fn word_of(v: U256) -> Bytes {
        Bytes::from(v.to_be_bytes::<32>().to_vec())
    }

    #[tokio::test]
    async fn history_is_imported_checked_and_corrected_at_the_first_state() {
        let zero = Address::ZERO;
        let blocks = chain(vec![
            vec![],
            // Alice pays Bob 5 and is minted 100 of TOKEN.
            vec![(ALICE, BOB, 5, vec![(TOKEN, vec![json!(TRANSFER), topic(zero), topic(ALICE)], amount(100))])],
            // Alice sends Bob 30 of TOKEN; Bob is minted NFT 7.
            vec![(
                ALICE,
                TOKEN,
                0,
                vec![
                    (TOKEN, vec![json!(TRANSFER), topic(ALICE), topic(BOB)], amount(30)),
                    (NFT, vec![json!(TRANSFER), topic(zero), topic(BOB), json!(B256::with_last_byte(7))], json!("0x")),
                ],
            )],
            // OVM_ETH mints 9 to Alice: native currency, not a token.
            vec![(BOB, OVM_ETH, 0, vec![(OVM_ETH, vec![json!(TRANSFER), topic(zero), topic(ALICE)], amount(9))])],
        ]);
        let first_state_parent: B256 = serde_json::from_value(blocks[3].0["hash"].clone()).unwrap();
        let genesis_hash: B256 = serde_json::from_value(blocks[0].0["hash"].clone()).unwrap();
        let (_server, url) = serve(blocks).await;

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        // The first state: Alice holds 70 as the history says, Bob 31 (the history says 30: the
        // token moved balances without events); the NFT's owner is Bob; the NFT says it is one.
        let mut answers = HashMap::new();
        answers.insert((TOKEN, balance_of(ALICE)), word_of(U256::from(70)));
        answers.insert((TOKEN, balance_of(BOB)), word_of(U256::from(31)));
        answers.insert((NFT, owner_of(U256::from(7))), word_of(U256::from_be_slice(BOB.as_slice())));
        let mut erc721 = vec![0x01, 0xff, 0xc9, 0xa7, 0x80, 0xac, 0x58, 0xcd];
        erc721.extend_from_slice(&[0; 28]);
        answers.insert((NFT, Bytes::from(erc721)), word_of(U256::from(1)));
        let caller: Arc<dyn ContractCaller> = Arc::new(State(answers));

        let chain = LegacyChain {
            chain_id: CHAIN,
            genesis_hash,
            first_state: 4,
            first_state_hash: B256::with_last_byte(0x44),
            first_state_parent,
            first_state_timestamp: 1_004,
            native_token_logs: vec![OVM_ETH],
            unsigned_tx_hash: UnsignedTxHash::Encoding,
            receipts: ReceiptEncoding::Standard,
            freezer: None,
            blocks: None,
            first_state_in_history: false,
        };
        let cfg = LegacyConfig { rpcs: vec![url], freezer: None, batch: 2, concurrency: 2 };
        import(&chain, &cfg, store.clone(), caller.clone()).await.unwrap();

        let hot = store.hot();
        let state = hot.sync_state().unwrap().unwrap();
        assert_eq!((state.start_block, state.last_block, state.last_hash), (0, 4, chain.first_state_hash));
        // Bob's balance is the state's, and the token is answered from state from now on.
        assert_eq!(hot.erc20_balance(ALICE, TOKEN).unwrap(), U256::from(70));
        assert_eq!(hot.erc20_balance(BOB, TOKEN).unwrap(), U256::from(31));
        assert_eq!(hot.balance_source(TOKEN).unwrap(), BalanceSource::StateQuery);
        assert_eq!(hot.erc721_owner(NFT, U256::from(7)).unwrap(), Some(BOB));
        // OVM_ETH's mint is native history, not a token.
        assert!(hot.erc20_page(None, 10).unwrap().iter().all(|(_, token, _)| *token != OVM_ETH));

        let alice = store.cold().transfers(ALICE, &TransferQuery { limit: 100, ..Default::default() }).unwrap();
        assert!(alice.transfers.iter().all(|t| t.provenance == Provenance::Imported));
        let native: Vec<_> = alice.transfers.iter().filter(|t| t.token_type == TokenType::Native).collect();
        assert_eq!(native.len(), 2, "the value Alice paid and OVM_ETH's mint: {native:?}");
        assert!(native.iter().any(|t| t.block_number == 3 && t.value == U256::from(9) && t.from == zero));

        // Done once: a second run reads nothing.
        drop(_server);
        import(&chain, &cfg, store.clone(), caller.clone()).await.unwrap();
    }

    /// A first state whose block has transactions (Mantle's anchor): the history runs through it.
    #[tokio::test]
    async fn the_first_states_block_can_be_history() {
        let zero = Address::ZERO;
        let blocks = chain(vec![
            vec![],
            vec![(ALICE, BOB, 5, vec![(TOKEN, vec![json!(TRANSFER), topic(zero), topic(ALICE)], amount(100))])],
            // the first state's own block: Alice sends Bob 30 of TOKEN
            vec![(ALICE, TOKEN, 0, vec![(TOKEN, vec![json!(TRANSFER), topic(ALICE), topic(BOB)], amount(30))])],
        ]);
        let first_state_hash: B256 = serde_json::from_value(blocks[2].0["hash"].clone()).unwrap();
        let genesis_hash: B256 = serde_json::from_value(blocks[0].0["hash"].clone()).unwrap();
        let (_server, url) = serve(blocks).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        let mut answers = HashMap::new();
        answers.insert((TOKEN, balance_of(ALICE)), word_of(U256::from(70)));
        answers.insert((TOKEN, balance_of(BOB)), word_of(U256::from(30)));
        let caller: Arc<dyn ContractCaller> = Arc::new(State(answers));
        let mut chain = LegacyChain {
            chain_id: CHAIN,
            genesis_hash,
            first_state: 2,
            first_state_hash: B256::with_last_byte(0x22),
            first_state_parent: B256::ZERO,
            first_state_timestamp: 0,
            native_token_logs: vec![],
            unsigned_tx_hash: UnsignedTxHash::Encoding,
            receipts: ReceiptEncoding::Standard,
            freezer: None,
            blocks: None,
            first_state_in_history: true,
        };
        let cfg = LegacyConfig { rpcs: vec![url], freezer: None, batch: 2, concurrency: 2 };
        // a source whose block 2 isn't the node's first state is turned away
        let err = import(&chain, &cfg, store.clone(), caller.clone()).await.unwrap_err();
        assert!(err.to_string().contains("not the node's"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        chain.first_state_hash = first_state_hash;
        import(&chain, &cfg, store.clone(), caller).await.unwrap();
        let hot = store.hot();
        let state = hot.sync_state().unwrap().unwrap();
        assert_eq!((state.start_block, state.last_block, state.last_hash), (0, 2, first_state_hash));
        assert_eq!(hot.erc20_balance(ALICE, TOKEN).unwrap(), U256::from(70));
        assert_eq!(hot.erc20_balance(BOB, TOKEN).unwrap(), U256::from(30));
        assert_eq!(hot.balance_source(TOKEN).unwrap(), BalanceSource::Logs);
    }

    #[tokio::test]
    async fn an_index_with_node_blocks_refuses_the_import() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        let node_state = megarpc_types::SyncState {
            chain_id: CHAIN,
            start_block: 4,
            last_block: 9,
            last_hash: B256::with_last_byte(9),
            ..Default::default()
        };
        store.hot().set_sync_state(&node_state).unwrap();
        let chain = LegacyChain {
            chain_id: CHAIN,
            genesis_hash: B256::ZERO,
            first_state: 4,
            first_state_hash: B256::ZERO,
            first_state_parent: B256::ZERO,
            first_state_timestamp: 0,
            native_token_logs: vec![],
            unsigned_tx_hash: UnsignedTxHash::Encoding,
            receipts: ReceiptEncoding::Standard,
            freezer: None,
            blocks: None,
            first_state_in_history: false,
        };
        let cfg = LegacyConfig { rpcs: vec!["http://127.0.0.1:1".into()], freezer: None, batch: 2, concurrency: 1 };
        let err = import(&chain, &cfg, store, Arc::new(State(HashMap::new()))).await.unwrap_err();
        assert!(err.to_string().contains("imported first"), "{err}");
    }
}
