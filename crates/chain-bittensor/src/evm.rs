//! Bittensor's EVM (Frontier's, chain 964 on finney and 945 on the testnet) as an EVM chain of
//! megarpc's: what each finalized block did in the EVM (its Ethereum block, receipts and
//! statuses, read from Frontier's storage as Frontier's RPC reads them) goes through the EVM
//! index pipeline, so the chain's ERC-20, ERC-721 and ERC-1155 balances are summed from every
//! Transfer since the EVM went live; the EVM's own state (balances as `eth_getBalance` gives
//! them, read-only calls) is read through Frontier's runtime API.
//!
//! Every block from the EVM's first carries an Ethereum block (numbered as the block is), and
//! the first's parent hash is zero. Token balances need all of them, so the index starts there
//! and nowhere else: a store that would start later (a datadir that ran without the EVM index)
//! leaves the EVM unindexed and says why.

use std::sync::{Arc, Mutex, OnceLock};

use alloy_primitives::{Address, B256, Bytes, U256};
use async_trait::async_trait;
use ethereum::{ReceiptV4, TransactionV3};
use fc_storage::{StorageOverride, StorageOverrideHandler};
use fp_rpc::{EthereumRuntimeRPCApi, TransactionStatus};
use megarpc_index::{HandleReport, IndexPipeline, NativeMode, PipelineConfig};
use megarpc_store::ChainStore;
use megarpc_types::{
    BackendError, BalanceAt, BlockRef, CallOutcome, ChainBackend, ChainEvent, ChainHealth, ChainId, ContractCaller,
    ExecutedBlock, ExecutedTx, Header, LogEntry,
};
use node_subtensor_runtime::opaque::Block;
use sc_client_api::HeaderBackend;
use sp_api::{ApiExt, ProvideRuntimeApi};
use sp_core::{H160, H256};
use tokio::sync::{mpsc, watch};

use crate::Status;
use crate::follow::FollowError;
use crate::node::HandlesCell;
use crate::node::client::{FullBackend, FullClient};

/// The EVM's chain id on each Bittensor network.
pub fn evm_chain_id(chain: ChainId) -> Option<ChainId> {
    match chain {
        ChainId::BITTENSOR => Some(ChainId::evm(964)),
        ChainId::BITTENSOR_TESTNET => Some(ChainId::evm(945)),
        _ => None,
    }
}

/// What a block did in the EVM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmData {
    pub block: ethereum::BlockV3,
    pub receipts: Vec<ReceiptV4>,
    pub statuses: Vec<TransactionStatus>,
    /// The base fee its transactions paid (the parent's, as Frontier's RPC prices receipts).
    pub base_fee: sp_core::U256,
}

/// A block's EVM data, from its state; `None` before the EVM (or with the state gone).
pub fn read(client: &Arc<FullClient>, hash: H256, parent: H256) -> Option<EvmData> {
    let api = client.runtime_api();
    if !api.has_api::<dyn EthereumRuntimeRPCApi<Block>>(hash).unwrap_or(false) {
        return None;
    }
    let overrides = StorageOverrideHandler::<Block, FullClient, FullBackend>::new(client.clone());
    let block = overrides.current_block(hash)?;
    let receipts = overrides.current_receipts(hash)?;
    let statuses = overrides.current_transaction_statuses(hash)?;
    let fee_at = if block.header.parent_hash.is_zero() { hash } else { parent };
    let base_fee = api.gas_price(fee_at).unwrap_or_default();
    Some(EvmData { block, receipts, statuses, base_fee })
}

fn address(a: H160) -> Address {
    Address::from(a.0)
}

fn b256(h: H256) -> B256 {
    B256::from(h.0)
}

fn u256(u: sp_core::U256) -> U256 {
    U256::from_limbs(u.0)
}

/// A block's EVM data as megarpc's EVM chains report blocks.
pub fn executed_block(chain_id: ChainId, data: &EvmData) -> ExecutedBlock {
    let header = &data.block.header;
    let mut log_index = 0u32;
    let mut cumulative = sp_core::U256::zero();
    let txs = data
        .block
        .transactions
        .iter()
        .zip(&data.receipts)
        .zip(&data.statuses)
        .map(|((tx, receipt), status)| {
            let (code, used, logs) = match receipt {
                ReceiptV4::Legacy(r) | ReceiptV4::EIP2930(r) | ReceiptV4::EIP1559(r) => {
                    (r.status_code, r.used_gas, &r.logs)
                }
                ReceiptV4::EIP7702(r) => (r.status_code, r.used_gas, &r.logs),
            };
            // Receipts carry the block's gas used so far.
            let gas_used = used.saturating_sub(cumulative);
            cumulative = used;
            let eip1559 = |priority: sp_core::U256, max: sp_core::U256| {
                data.base_fee.checked_add(priority).unwrap_or_else(sp_core::U256::max_value).min(max)
            };
            let (value, price) = match tx {
                TransactionV3::Legacy(t) => (t.value, t.gas_price),
                TransactionV3::EIP2930(t) => (t.value, t.gas_price),
                TransactionV3::EIP1559(t) => (t.value, eip1559(t.max_priority_fee_per_gas, t.max_fee_per_gas)),
                TransactionV3::EIP7702(t) => (t.value, eip1559(t.max_priority_fee_per_gas, t.max_fee_per_gas)),
            };
            let logs = logs
                .iter()
                .map(|l| {
                    let entry = LogEntry {
                        index: log_index,
                        address: address(l.address),
                        topics: l.topics.iter().copied().map(b256).collect(),
                        data: Bytes::from(l.data.clone()),
                    };
                    log_index += 1;
                    entry
                })
                .collect();
            ExecutedTx {
                hash: b256(status.transaction_hash),
                index: status.transaction_index,
                from: address(status.from),
                to: status.to.map(address),
                created: status.contract_address.map(address),
                value: u256(value),
                success: code == 1,
                gas_used: gas_used.low_u64(),
                effective_gas_price: Some(u256(price)),
                logs,
                ..ExecutedTx::default()
            }
        })
        .collect();
    ExecutedBlock {
        chain_id,
        header: Header {
            number: header.number.low_u64(),
            hash: b256(header.hash()),
            parent_hash: b256(header.parent_hash),
            // Frontier keeps the timestamp in milliseconds.
            timestamp: header.timestamp / 1000,
            coinbase: address(header.beneficiary),
            base_fee: Some(u256(data.base_fee)),
            difficulty: U256::ZERO,
            extra_data: Bytes::from(header.extra_data.clone()),
        },
        txs,
        ..ExecutedBlock::default()
    }
}

/// Why the EVM isn't indexed, when it isn't.
#[derive(Default)]
pub struct EvmStatus {
    problem: Mutex<Option<String>>,
}

impl EvmStatus {
    fn set(&self, problem: Option<String>) {
        *self.problem.lock().expect("evm status") = problem;
    }

    fn problem(&self) -> Option<String> {
        self.problem.lock().expect("evm status").clone()
    }
}

/// The EVM's state, as the API and the index read it.
pub struct EvmState {
    chain_id: ChainId,
    node: HandlesCell,
    store: Arc<ChainStore>,
    status: Arc<EvmStatus>,
    chain: Arc<Status>,
}

impl EvmState {
    pub fn new(
        chain_id: ChainId,
        node: HandlesCell,
        store: Arc<ChainStore>,
        status: Arc<EvmStatus>,
        chain: Arc<Status>,
    ) -> Self {
        Self { chain_id, node, store, status, chain }
    }

    /// The node, and the block `at` names: its hash and number.
    fn at(&self, at: BlockRef) -> Result<(Arc<FullClient>, H256, u64), BackendError> {
        let node =
            self.node.get().ok_or_else(|| BackendError::Unavailable("the Bittensor node is restarting".to_owned()))?;
        let client = node.client;
        let number = match at {
            BlockRef::IndexedHead => {
                let state = self.store.hot().sync_state().map_err(|e| BackendError::Internal(e.to_string()))?;
                match state {
                    Some(s) if s.last_hash != B256::ZERO => s.last_block,
                    _ => {
                        return Err(BackendError::Unavailable(format!(
                            "chain {}'s index hasn't started",
                            self.chain_id
                        )));
                    }
                }
            }
            BlockRef::Number(n) => n,
            BlockRef::Finalized => u64::from(client.info().finalized_number),
            BlockRef::Hash(_) => {
                return Err(BackendError::Unavailable(format!("chain {}'s blocks are read by number", self.chain_id)));
            }
        };
        let height = u32::try_from(number).map_err(|_| BackendError::Unavailable(format!("no block {number}")))?;
        let hash = client
            .hash(height)
            .map_err(|e| BackendError::Internal(e.to_string()))?
            .ok_or_else(|| BackendError::Unavailable(format!("the node has no block {number}")))?;
        Ok((client, hash, number))
    }
}

fn unavailable(e: impl std::fmt::Display) -> BackendError {
    BackendError::Unavailable(format!("the EVM's state: {e}"))
}

/// What a call's execution came to.
fn outcome(reason: fp_evm::ExitReason, value: Vec<u8>) -> CallOutcome {
    match reason {
        fp_evm::ExitReason::Succeed(_) => CallOutcome::Success(Bytes::from(value)),
        fp_evm::ExitReason::Revert(_) => CallOutcome::Revert(Bytes::from(value)),
        // Halted (out of gas, an invalid opcode): reverted with nothing, as megarpc's other
        // EVM chains report a halt.
        fp_evm::ExitReason::Error(_) | fp_evm::ExitReason::Fatal(_) => CallOutcome::Revert(Bytes::new()),
    }
}

/// A read-only call at `hash`, in the runtime API's version there (the chain's older runtimes
/// answer older versions, as Frontier's RPC calls them).
#[allow(deprecated)]
fn call_at(client: &FullClient, hash: H256, to: H160, data: Vec<u8>) -> Result<CallOutcome, BackendError> {
    let api = client.runtime_api();
    let version = api
        .api_version::<dyn EthereumRuntimeRPCApi<Block>>(hash)
        .map_err(unavailable)?
        .ok_or_else(|| BackendError::Unavailable("no EVM at this block".to_owned()))?;
    let gas_limit = if version > 1 {
        api.current_block(hash).map_err(unavailable)?.map(|b| b.header.gas_limit)
    } else {
        api.current_block_before_version_2(hash).map_err(unavailable)?.map(|b| b.header.gas_limit)
    }
    .ok_or_else(|| BackendError::Unavailable("no EVM block at this block".to_owned()))?;
    let (from, value) = (H160::zero(), sp_core::U256::zero());
    let failed = |e: sp_runtime::DispatchError| BackendError::Internal(format!("the call didn't run: {e:?}"));
    Ok(match version {
        1 => {
            let info = api
                .call_before_version_2(hash, from, to, data, value, gas_limit, None, None, false)
                .map_err(unavailable)?
                .map_err(failed)?;
            outcome(info.exit_reason, info.value)
        }
        2 | 3 => {
            let info = api
                .call_before_version_4(hash, from, to, data, value, gas_limit, None, None, None, false)
                .map_err(unavailable)?
                .map_err(failed)?;
            outcome(info.exit_reason, info.value)
        }
        4 => {
            let info = api
                .call_before_version_5(hash, from, to, data, value, gas_limit, None, None, None, false, None)
                .map_err(unavailable)?
                .map_err(failed)?;
            outcome(info.exit_reason, info.value)
        }
        5 => {
            let info = api
                .call_before_version_6(hash, from, to, data, value, gas_limit, None, None, None, false, None)
                .map_err(unavailable)?
                .map_err(failed)?;
            outcome(info.exit_reason, info.value)
        }
        _ => {
            let info = api
                .call(hash, from, to, data, value, gas_limit, None, None, None, false, None, None)
                .map_err(unavailable)?
                .map_err(failed)?;
            outcome(info.exit_reason, info.value)
        }
    })
}

/// Runs blocking node work off the async runtime's threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, BackendError> + Send + 'static,
) -> Result<T, BackendError> {
    tokio::task::spawn_blocking(f).await.map_err(|e| BackendError::Internal(e.to_string()))?
}

#[async_trait]
impl ContractCaller for EvmState {
    async fn call(&self, to: Address, data: Bytes, at: BlockRef) -> Result<CallOutcome, BackendError> {
        let (client, hash, _) = self.at(at)?;
        blocking(move || call_at(&client, hash, H160(to.0.0), data.to_vec())).await
    }
}

#[async_trait]
impl ChainBackend for EvmState {
    async fn native_balance(&self, owner: Address, at: BlockRef) -> Result<BalanceAt, BackendError> {
        let (client, hash, number) = self.at(at)?;
        blocking(move || {
            let account = client.runtime_api().account_basic(hash, H160(owner.0.0)).map_err(unavailable)?;
            Ok(BalanceAt { balance: u256(account.balance), block_number: number })
        })
        .await
    }

    fn health(&self) -> ChainHealth {
        if let Some(detail) = self.status.problem() {
            return ChainHealth { healthy: false, detail };
        }
        self.chain.health()
    }
}

/// The EVM's index: the pipeline over its store, fed by the follower.
pub struct EvmIndex {
    chain_id: ChainId,
    store: Arc<ChainStore>,
    caller: Arc<EvmState>,
    status: Arc<EvmStatus>,
    finality_depth: u64,
    /// Made at the EVM's first block (where the store starts) or from the store.
    pipeline: OnceLock<IndexPipeline>,
    runtime: tokio::runtime::Runtime,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    applied: watch::Sender<u64>,
}

impl EvmIndex {
    pub fn new(
        caller: Arc<EvmState>,
        finality_depth: u64,
        reports: Option<mpsc::UnboundedSender<HandleReport>>,
    ) -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (applied, _) = watch::channel(0);
        Ok(Self {
            chain_id: caller.chain_id,
            store: caller.store.clone(),
            status: caller.status.clone(),
            caller,
            finality_depth,
            pipeline: OnceLock::new(),
            runtime,
            reports,
            applied,
        })
    }

    pub fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    /// The last block applied, as the store's safe block (every block applied is final).
    pub fn subscribe_applied(&self) -> watch::Receiver<u64> {
        self.applied.subscribe()
    }

    fn pipeline_from(&self, start_block: u64) -> &IndexPipeline {
        self.pipeline.get_or_init(|| {
            let cfg = PipelineConfig {
                start_block,
                finality_depth: self.finality_depth,
                native_mode: NativeMode::State,
                ..PipelineConfig::new(self.chain_id)
            };
            IndexPipeline::new(cfg, self.store.clone(), Some(self.caller.clone() as Arc<dyn ContractCaller>), None)
        })
    }

    /// The last block the store has, if it has started.
    pub fn head(&self) -> Result<Option<u64>, FollowError> {
        let state = self.store.hot().sync_state().map_err(|e| FollowError::Node(format!("the EVM's store: {e}")))?;
        Ok(state.filter(|s| s.last_hash != B256::ZERO).map(|s| s.last_block))
    }

    /// Whether the EVM is left unindexed (its history starts before the store could).
    pub fn skipped(&self) -> bool {
        self.status.problem().is_some()
    }

    /// Applies blocks, oldest first, all final.
    pub fn apply(&self, blocks: Vec<ExecutedBlock>, finalized: u64) -> Result<(), FollowError> {
        let Some(first) = blocks.first() else { return Ok(()) };
        if self.skipped() {
            return Ok(());
        }
        let pipeline = match (self.pipeline.get(), self.store.hot().sync_state()) {
            (Some(p), _) => p,
            (None, Ok(Some(state))) => self.pipeline_from(state.start_block),
            (None, Ok(None)) if first.header.parent_hash == B256::ZERO => {
                tracing::info!(chain = %self.chain_id, block = first.header.number, "the EVM's first block: its index starts");
                self.pipeline_from(first.header.number - 1)
            }
            (None, Ok(None)) => {
                let problem = format!(
                    "chain {}'s EVM was live before block {}, where its index would start: its token balances need \
                     the EVM's whole history, so it isn't indexed (a full sync from genesis indexes it)",
                    self.chain_id, first.header.number
                );
                tracing::warn!(chain = %self.chain_id, "{problem}");
                self.status.set(Some(problem));
                return Ok(());
            }
            (None, Err(e)) => return Err(FollowError::Node(format!("the EVM's store: {e}"))),
        };
        let last = blocks.last().map_or(0, |b| b.header.number);
        let report =
            self.runtime.block_on(pipeline.handle(ChainEvent::Commit { blocks, finalized: Some(finalized) }))?;
        if let Some(reports) = &self.reports {
            let _ = reports.send(report);
        }
        self.applied.send_replace(last);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
