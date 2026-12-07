//! Derives Taiko proposals from L1 the way the in-process driver does, builds
//! every derived block with the node's payload builder on its parent's state,
//! and compares each with the chain.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-taiko --example derive -- \
//!     <l1-rpc> <beacon-api> <taiko-archive-rpc>[,<taiko-archive-rpc>...] <l2-block>...
//! ```
//!
//! Each L2 block names the proposal it belongs to, and the whole proposal is
//! derived: the `Proposed` event read from L1, its blobs fetched from the
//! beacon API and checked against their versioned hashes, the manifest
//! decoded and validated, the anchor transaction built and signed, and each
//! block's payload attributes assembled. That is the vendored driver's own
//! pipeline; here the chain stands in for the local node, which it would
//! otherwise read parent blocks and anchor state from. Then, per block:
//!
//! - the attributes' payload id must be the one Taiko's own node recorded
//!   for the block (`taiko_l1OriginByID`), which covers every attribute,
//!   the transaction list included;
//! - the block built from them must hash to the canonical block: alethia's
//!   payload builder runs the transaction list (dropping invalid ones) on
//!   the parent's state, read from the archive RPC. That state can't yield
//!   a state root, so the canonical root is used and the rest of the header,
//!   the transactions, receipts and zk gas must match. (`replay` checks the
//!   state each block writes.)

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use alethia_reth_node::block::config::{TaikoEvmConfig, TaikoNextBlockEnvAttributes};
use alethia_reth_node::chainspec::hardfork::TaikoHardforks;
use alethia_reth_node::chainspec::spec::TaikoChainSpec;
use alethia_reth_node::payload::builder::execution::execute_provided_transactions;
use alethia_reth_node::primitives::payload::attributes::{RpcL1Origin, TaikoPayloadAttributes};
use alethia_reth_node::primitives::payload::builder::TaikoPayloadBuilderAttributes;
use alloy_consensus::{BlockHeader, TxEnvelope};
use alloy_json_rpc::{RequestPacket, Response, ResponsePacket, ResponsePayload, SerializedRequest};
use alloy_primitives::{Address, B256, U256};
use alloy_provider::{Provider, RootProvider};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types::{Filter, Transaction as RpcTransaction, eth::Block as RpcBlock};
use alloy_rpc_types_engine::PayloadId;
use alloy_sol_types::SolEvent;
use alloy_transport::layers::{RetryBackoffLayer, RetryBackoffService};
use alloy_transport::{TransportError, TransportErrorKind, TransportFut};
use alloy_transport_http::Http;
use async_trait::async_trait;
use bindings::inbox::Inbox::Proposed;
use evm2::block::BundleState;
use evm2::bytecode::Bytecode;
use evm2::evm::{AccountInfo, Database};
use eyre::{WrapErr, bail, eyre};
use megarpc_chain_taiko::{chain_spec, head};
use megarpc_node_core::replay::{RpcState, fetch_block};
use megarpc_node_core::rpc::JsonRpc;
use reth_evm::execute::BlockBuilder;
use reth_evm::{ConfigureEvm, EvmEnv as _};
use reth_primitives_traits::{SealedBlock, SealedHeader};
use reth_storage_api::noop::NoopProvider;
use reth_tasks::CancelOnDrop;
use reth_trie_common::updates::TrieUpdates;
use serde_json::{Value, json};
use taiko_driver::derivation::ShastaDerivationPipeline;
use taiko_driver::sync::engine::{EngineBlockOutcome, PayloadApplier};
use taiko_driver::sync::error::EngineSubmissionError;
use taiko_rpc::SubscriptionSource;
use taiko_rpc::blob::BlobDataSource;
use taiko_rpc::client::{Client, ClientConfig};
use tokio::runtime::Handle;
use tower::Layer;

const USAGE: &str = "derive <l1-rpc> <beacon-api> <taiko-archive-rpc> <l2-block>...";

#[tokio::main(flavor = "multi_thread")]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn,derive=info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [l1, beacon, taiko, blocks @ ..] = &args[..] else { bail!("usage: {USAGE}") };
    if blocks.is_empty() {
        bail!("usage: {USAGE}");
    }

    // Several archive RPCs (comma-separated) spread the reads: state reads
    // fail over in order, the pipeline's own reads use the first.
    let taiko_urls: Vec<String> = taiko.split(',').map(str::to_owned).collect();
    let taiko_rpc = JsonRpc::new(taiko_urls.clone());
    let chain_id: alloy_primitives::U64 =
        taiko_rpc.call("eth_chainId", json!([])).await?.ok_or_else(|| eyre!("no chain id"))?;
    let chain_id = chain_id.to::<u64>();
    let spec = chain_spec(chain_id).ok_or_else(|| eyre!("chain {chain_id} is not a Taiko network"))?;
    let inbox = head::inbox(chain_id).ok_or_else(|| eyre!("no Inbox for chain {chain_id}"))?;

    let url: url::Url = taiko_urls[0].parse().wrap_err("taiko rpc")?;
    let shim = Shim {
        http: retrying(Http::new(url.clone())),
        rpc: taiko_rpc.clone(),
        spec: spec.clone(),
        auth: false,
        cache: Default::default(),
    };
    let l2_provider = RootProvider::new(RpcClient::new(shim.clone(), false));
    let l2_auth_provider = RootProvider::new(RpcClient::new(Shim { auth: true, ..shim }, false));
    let client = Client::new(ClientConfig {
        l1_provider_source: SubscriptionSource::try_from(l1.as_str()).map_err(|e| eyre!("l1 rpc: {e}"))?,
        l2_provider,
        l2_auth_provider,
        inbox_address: inbox,
    })
    .await
    .map_err(|e| eyre!("{e}"))?;
    let blob_source = Arc::new(
        BlobDataSource::new(Some(beacon.parse().wrap_err("beacon")?), None, false).await.map_err(|e| eyre!("{e}"))?,
    );
    let pipeline =
        ShastaDerivationPipeline::new(client.clone(), blob_source, U256::ZERO).await.map_err(|e| eyre!("{e}"))?;
    let checker = Arc::new(Checker {
        rpc: taiko_rpc.clone(),
        blocks: RootProvider::new(RpcClient::new(retrying(Http::new(url)), false)),
        evm: TaikoEvmConfig::new(spec),
        results: Mutex::default(),
        state: Mutex::default(),
    });

    let mut proposals = Vec::new();
    for block in blocks {
        let number: u64 = block.parse().wrap_err_with(|| format!("block {block}"))?;
        let proposal = proposal_of(&taiko_rpc, number).await?;
        if !proposals.contains(&proposal) {
            proposals.push(proposal);
        }
    }
    for (proposal, l1_block) in proposals {
        let filter = Filter::new()
            .address(inbox)
            .event_signature(Proposed::SIGNATURE_HASH)
            .topic1(B256::from(U256::from(proposal)))
            .from_block(l1_block)
            .to_block(l1_block);
        let logs = client.l1_provider.get_logs(&filter).await?;
        let log = logs.first().ok_or_else(|| eyre!("no Proposed({proposal}) event in L1 block {l1_block}"))?;
        let before = checker.results.lock().unwrap().len();
        let outcomes = pipeline.process_proposal(log, checker.as_ref()).await.map_err(|e| eyre!("{e}"))?;
        let checked = checker.results.lock().unwrap().len() - before;
        println!("proposal {proposal} (L1 block {l1_block}): {} blocks derived, {checked} built", outcomes.len());
        if checked != outcomes.len() {
            bail!("proposal {proposal}: the pipeline skipped building {} blocks", outcomes.len() - checked);
        }
    }

    let results = checker.results.lock().unwrap();
    let failed: Vec<_> = results.iter().filter(|r| !r.problems.is_empty()).collect();
    for result in results.iter() {
        if result.problems.is_empty() {
            println!("block {}: matches ({} txs, {} skipped)", result.number, result.included, result.skipped);
        } else {
            println!("block {}: MISMATCH {}", result.number, result.problems.join("; "));
        }
    }
    println!("{} blocks checked, {} mismatched", results.len(), failed.len());
    if !failed.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

/// Public RPCs rate limit the reads a derivation makes: back off and retry.
fn retrying(http: Http<reqwest::Client>) -> RetryBackoffService<Http<reqwest::Client>> {
    RetryBackoffLayer::new(20, 500, 50).layer(http)
}

/// Retries a JSON-RPC call through rate limiting, as the transports do.
async fn call<T: serde::de::DeserializeOwned>(rpc: &JsonRpc, method: &str, params: Value) -> eyre::Result<Option<T>> {
    let mut delay = std::time::Duration::from_millis(500);
    for attempt in 0.. {
        match rpc.call(method, params.clone()).await {
            Ok(result) => return Ok(result),
            Err(e) if attempt < 20 => {
                tracing::debug!(method, error = %e, "retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(20));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// The proposal an L2 block belongs to (its header's extra data, bytes
/// 1..7) and the L1 block that proposed it (Taiko's L1 origin record).
async fn proposal_of(rpc: &JsonRpc, number: u64) -> eyre::Result<(u64, u64)> {
    let block: Value = call(rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), false]))
        .await?
        .ok_or_else(|| eyre!("no block {number}"))?;
    let extra: alloy_primitives::Bytes = serde_json::from_value(block["extraData"].clone())?;
    let proposal = proposal_id(&extra).ok_or_else(|| eyre!("block {number}: extra data is not Shasta's"))?;
    let origin: RpcL1Origin = call(rpc, "taiko_l1OriginByID", json!([U256::from(number)]))
        .await?
        .ok_or_else(|| eyre!("block {number} has no L1 origin (a preconfirmation not yet proposed?)"))?;
    let l1_block = origin.l1_block_height.ok_or_else(|| eyre!("block {number}'s L1 origin has no L1 block"))?;
    Ok((proposal, l1_block.to::<u64>()))
}

fn proposal_id(extra: &[u8]) -> Option<u64> {
    let bytes: [u8; 6] = extra.get(1..7)?.try_into().ok()?;
    let mut word = [0u8; 8];
    word[2..].copy_from_slice(&bytes);
    Some(u64::from_be_bytes(word))
}

/// One built block's comparison with the chain.
struct Checked {
    number: u64,
    included: usize,
    skipped: usize,
    problems: Vec<String>,
}

/// Takes the place of the engine: builds each derived block and compares it.
struct Checker {
    rpc: JsonRpc,
    blocks: RootProvider,
    evm: TaikoEvmConfig,
    results: Mutex<Vec<Checked>>,
    /// The state after the last block built, while it matched the chain.
    state: Mutex<Option<Overlay>>,
}

#[async_trait]
impl PayloadApplier for Checker {
    async fn apply_payload(
        &self,
        payload: &TaikoPayloadAttributes,
        parent_hash: B256,
        _finalized_block_hash: Option<B256>,
    ) -> Result<EngineBlockOutcome, EngineSubmissionError> {
        let failed = |e: eyre::Report| EngineSubmissionError::Provider(format!("{e:#}"));
        let number = payload.l1_origin.block_id.to::<u64>();
        let canonical: RpcBlock<TxEnvelope> = self
            .blocks
            .get_block_by_number(number.into())
            .full()
            .await
            .map_err(|e| EngineSubmissionError::Provider(e.to_string()))?
            .ok_or(EngineSubmissionError::MissingInsertedBlock(number))?
            .map_transactions(|tx: RpcTransaction| tx.into());
        let mut problems = Vec::new();

        let origin: Option<RpcL1Origin> =
            call(&self.rpc, "taiko_l1OriginByID", json!([U256::from(number)])).await.map_err(failed)?;
        match origin {
            Some(origin) if origin.build_payload_args_id == payload.l1_origin.build_payload_args_id => {}
            Some(origin) => problems.push(format!(
                "payload id {} (Taiko's {})",
                PayloadId::new(payload.l1_origin.build_payload_args_id),
                PayloadId::new(origin.build_payload_args_id)
            )),
            None => problems.push("Taiko has no L1 origin for the block".to_owned()),
        }
        if canonical.header.parent_hash != parent_hash {
            problems.push(format!("parent {parent_hash} (chain {})", canonical.header.parent_hash));
        }

        let rpc = self.rpc.clone();
        let evm = self.evm.clone();
        let payload_id = PayloadId::new(payload.l1_origin.build_payload_args_id);
        let payload = payload.clone();
        let state_root = canonical.header.state_root;
        // Build on the state the previous block left, if it was the chain's parent.
        let state = self.state.lock().unwrap().take().filter(|state| state.head == parent_hash);
        let built = tokio::task::spawn_blocking(move || build(&evm, &rpc, number, payload, state_root, state))
            .await
            .map_err(|e| EngineSubmissionError::Provider(e.to_string()))?;
        let (included, skipped) = match built {
            Ok((block, offered, state)) => {
                if block.hash() == canonical.header.hash {
                    *self.state.lock().unwrap() = Some(state);
                } else {
                    problems.extend(differences(&block, &canonical));
                    problems.push(format!("hash {} (chain {})", block.hash(), canonical.header.hash));
                }
                let included = block.body().transactions.len();
                (included, offered.saturating_sub(included))
            }
            Err(e) => {
                problems.push(format!("building: {e:#}"));
                (0, 0)
            }
        };
        if problems.is_empty() {
            eprintln!("block {number}: matches ({included} txs, {skipped} skipped)");
        } else {
            eprintln!("block {number}: MISMATCH {}", problems.join("; "));
        }
        self.results.lock().unwrap().push(Checked { number, included, skipped, problems });

        // Carry on from the chain's block, as an engine that built the same one would.
        Ok(EngineBlockOutcome { block: canonical, payload_id })
    }
}

/// Builds block `number` from `payload` the way alethia's payload builder
/// does, on its parent's state (`state`, or read over RPC), sealing it with
/// `state_root`. Also returns how many transactions the payload offered and
/// the state after the block.
fn build(
    evm: &TaikoEvmConfig,
    rpc: &JsonRpc,
    number: u64,
    payload: TaikoPayloadAttributes,
    state_root: B256,
    state: Option<Overlay>,
) -> eyre::Result<(SealedBlock<reth_ethereum_primitives::Block>, usize, Overlay)> {
    let handle = Handle::current();
    let parent = handle.block_on(fetch_block(rpc, number - 1))?;
    let parent: SealedHeader = parent.clone_sealed_header();
    let attributes = TaikoPayloadBuilderAttributes::try_new(parent.hash(), payload)?;
    let mut state =
        state.unwrap_or_else(|| Overlay::new(RpcState::new(rpc.clone(), handle, parent.number), parent.hash()));
    let mut builder = evm
        .builder_for_next_block(
            &mut state,
            &parent,
            TaikoNextBlockEnvAttributes {
                timestamp: attributes.timestamp,
                suggested_fee_recipient: attributes.beneficiary,
                prev_randao: attributes.mix_hash,
                gas_limit: attributes.gas_limit,
                extra_data: attributes.extra_data.clone(),
                base_fee_per_gas: attributes.base_fee_per_gas,
                parent_beacon_block_root: attributes.parent_beacon_block_root,
            },
        )
        .map_err(|e| eyre!("{e:?}"))?;
    builder.apply_pre_execution_changes()?;
    let base_fee = builder.evm_env().block_base_fee();
    let transactions = attributes.transactions.unwrap_or_default();
    execute_provided_transactions(&mut builder, &transactions, base_fee, &CancelOnDrop::default())?;
    let mut bundle = None;
    let outcome = builder.finish_with_state_root(NoopProvider::default(), |output| {
        bundle = Some(output.state.clone());
        Ok(Some((state_root, TrieUpdates::default())))
    })?;
    let block = outcome.block.into_sealed_block();
    state.apply(&bundle.expect("finish passes the output"), number, block.hash());
    Ok((block, transactions.len(), state))
}

/// A parent state: an RPC's state at some block, with the blocks built on
/// it since applied on top.
struct Overlay {
    base: RpcState,
    /// The last block applied (or the base block).
    head: B256,
    accounts: HashMap<Address, Option<AccountInfo>>,
    storage: HashMap<Address, HashMap<U256, U256>>,
    /// Accounts destroyed since the base: storage not written since is zero.
    wiped: HashSet<Address>,
    codes: HashMap<B256, Bytecode>,
    hashes: HashMap<u64, B256>,
}

impl Overlay {
    fn new(base: RpcState, head: B256) -> Self {
        Self {
            base,
            head,
            accounts: HashMap::new(),
            storage: HashMap::new(),
            wiped: HashSet::new(),
            codes: HashMap::new(),
            hashes: HashMap::new(),
        }
    }

    fn apply(&mut self, bundle: &BundleState, number: u64, hash: B256) {
        for (address, account) in &bundle.state {
            if account.was_destroyed() {
                self.storage.remove(address);
                self.wiped.insert(*address);
            }
            if let Some(code) = account.info.as_ref().and_then(|info| info.code.clone()) {
                self.codes.insert(code.hash_slow(), code);
            }
            self.accounts.insert(*address, account.info.clone());
            let slots = self.storage.entry(*address).or_default();
            for (slot, value) in &account.storage {
                slots.insert(*slot, value.present_value());
            }
        }
        self.hashes.insert(number, hash);
        self.head = hash;
    }
}

impl Database for Overlay {
    type Error = <RpcState as Database>::Error;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(account) = self.accounts.get(address) {
            return Ok(account.clone());
        }
        let account = self.base.get_account(address)?;
        if let Some(code) = account.as_ref().and_then(|info| info.code.clone()) {
            self.codes.insert(code.hash_slow(), code);
        }
        self.accounts.insert(*address, account.clone());
        Ok(account)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        match self.codes.get(code_hash) {
            Some(code) => Ok(code.clone()),
            None => self.base.get_code_by_hash(code_hash),
        }
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        if let Some(value) = self.storage.get(address).and_then(|slots| slots.get(key)) {
            return Ok(*value);
        }
        if self.wiped.contains(address) {
            return Ok(U256::ZERO);
        }
        let value = self.base.get_storage(address, key)?;
        self.storage.entry(*address).or_default().insert(*key, value);
        Ok(value)
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Self::Error> {
        match self.hashes.get(&number.to::<u64>()) {
            Some(hash) => Ok(*hash),
            None => self.base.get_block_hash(number),
        }
    }
}

/// What differs between a built block and the chain's.
fn differences(built: &SealedBlock<reth_ethereum_primitives::Block>, chain: &RpcBlock<TxEnvelope>) -> Vec<String> {
    let ours = built.header();
    let theirs = &chain.header.inner;
    let mut out = Vec::new();
    macro_rules! field {
        ($name:literal, $a:expr, $b:expr) => {
            if $a != $b {
                out.push(format!("{} {:?} (chain {:?})", $name, $a, $b));
            }
        };
    }
    field!("transactions", built.body().transactions.len(), chain.transactions.len());
    field!("transactions root", ours.transactions_root(), theirs.transactions_root);
    field!("receipts root", ours.receipts_root(), theirs.receipts_root);
    field!("gas used", ours.gas_used(), theirs.gas_used);
    field!("gas limit", ours.gas_limit(), theirs.gas_limit);
    field!("timestamp", ours.timestamp(), theirs.timestamp);
    field!("coinbase", ours.beneficiary(), theirs.beneficiary);
    field!("mix hash", ours.mix_hash(), Some(theirs.mix_hash));
    field!("extra data", ours.extra_data().clone(), theirs.extra_data);
    field!("base fee", ours.base_fee_per_gas(), theirs.base_fee_per_gas);
    field!("difficulty", ours.difficulty(), theirs.difficulty);
    field!("logs bloom", ours.logs_bloom(), theirs.logs_bloom);
    field!("withdrawals root", ours.withdrawals_root(), theirs.withdrawals_root);
    field!("blob gas used", ours.blob_gas_used(), theirs.blob_gas_used);
    field!("parent beacon root", ours.parent_beacon_block_root(), theirs.parent_beacon_block_root);
    field!("requests hash", ours.requests_hash(), theirs.requests_hash);
    let ours: Vec<B256> = built.body().transactions.iter().map(|tx| *tx.tx_hash()).collect();
    let theirs: Vec<B256> = chain.transactions.txns().map(|tx| *tx.tx_hash()).collect();
    if ours != theirs {
        let first = ours.iter().zip(&theirs).position(|(a, b)| a != b).unwrap_or(ours.len().min(theirs.len()));
        out.push(format!("transaction lists differ from index {first}"));
    }
    out
}

/// The chain's RPC standing in for the local node's: what the pipeline would
/// read from or record in the node. On the public side it hides Taiko's L1
/// origin records, so the pipeline builds every block instead of finding
/// them already canonical; on the authenticated side it answers the
/// `taikoAuth_` lookups from the chain and accepts the writes.
#[derive(Clone)]
struct Shim {
    http: RetryBackoffService<Http<reqwest::Client>>,
    rpc: JsonRpc,
    spec: Arc<TaikoChainSpec>,
    auth: bool,
    cache: Arc<Mutex<HashMap<u64, u64>>>,
}

impl Shim {
    async fn handle(&self, request: SerializedRequest) -> Result<Response, TransportError> {
        let local = match (self.auth, request.method()) {
            (false, "taiko_l1OriginByID" | "taiko_headL1Origin") => Some(Value::Null),
            (true, "taikoAuth_lastBlockIDByBatchID" | "taikoAuth_lastCertainBlockIDByBatchID") => {
                let params = request.params().map(|p| p.get()).unwrap_or("[]");
                let (batch,): (U256,) =
                    serde_json::from_str(params).map_err(|e| TransportError::deser_err(e, params))?;
                let last = self
                    .last_block_of(batch.to())
                    .await
                    .map_err(|e| TransportErrorKind::custom_str(&format!("{e:#}")))?;
                Some(json!(U256::from(last)))
            }
            // Lookups the pipeline can do without, and writes: nothing to record.
            (true, method) if method.starts_with("taikoAuth_") => Some(Value::Null),
            (true, "engine_forkchoiceUpdatedV2") => {
                Some(json!({ "payloadStatus": { "status": "VALID", "latestValidHash": null }, "payloadId": null }))
            }
            (true, method) if method.starts_with("engine_") => {
                return Err(TransportErrorKind::custom_str(&format!("{method} reached the stand-in engine")));
            }
            _ => None,
        };
        match local {
            Some(value) => Ok(Response {
                id: request.id().clone(),
                payload: ResponsePayload::Success(
                    serde_json::value::to_raw_value(&value).map_err(TransportError::ser_err)?,
                ),
            }),
            None => match tower::Service::call(&mut self.http.clone(), RequestPacket::Single(request)).await? {
                ResponsePacket::Single(response) => Ok(response),
                ResponsePacket::Batch(_) => Err(TransportErrorKind::custom_str("batch response to a single request")),
            },
        }
    }

    /// The last L2 block of proposal `batch`: proposal ids rise with block
    /// numbers from Shasta on, so a binary search over the chain finds it.
    async fn last_block_of(&self, batch: u64) -> eyre::Result<u64> {
        if let Some(last) = self.cache.lock().unwrap().get(&batch) {
            return Ok(*last);
        }
        let head: alloy_primitives::U64 =
            call(&self.rpc, "eth_blockNumber", json!([])).await?.ok_or_else(|| eyre!("no head"))?;
        // The first block after `batch`: proposal id above it.
        let (mut lo, mut hi) = (1u64, head.to::<u64>() + 1);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let block: Value = call(&self.rpc, "eth_getBlockByNumber", json!([format!("{mid:#x}"), false]))
                .await?
                .ok_or_else(|| eyre!("no block {mid}"))?;
            let timestamp: alloy_primitives::U64 = serde_json::from_value(block["timestamp"].clone())?;
            let extra: alloy_primitives::Bytes = serde_json::from_value(block["extraData"].clone())?;
            let after =
                self.spec.is_shasta_active(timestamp.to::<u64>()) && proposal_id(&extra).is_some_and(|id| id > batch);
            if after { hi = mid } else { lo = mid + 1 }
        }
        let last = lo - 1;
        self.cache.lock().unwrap().insert(batch, last);
        Ok(last)
    }
}

impl tower::Service<RequestPacket> for Shim {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            match request {
                RequestPacket::Single(request) => Ok(ResponsePacket::Single(this.handle(request).await?)),
                RequestPacket::Batch(requests) => {
                    let mut responses = Vec::with_capacity(requests.len());
                    for request in requests {
                        responses.push(this.handle(request).await?);
                    }
                    Ok(ResponsePacket::Batch(responses))
                }
            }
        })
    }
}
