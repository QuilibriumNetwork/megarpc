//! Executing Polygon blocks as Bor does (`core/state_processor.go`, `core/state_transition.go`,
//! `consensus/bor/bor.go`'s `Finalize`), on evm2's Ethereum executor with [`crate::evm`]'s EVM:
//!
//! 1. from Prague, EIP-2935's parent hash system call (Polygon has no beacon roots);
//! 2. each transaction, with the fee recipient Bor's (the block's signer, or from Rio the
//!    configured recipient): its base fee credited to the fork's burnt contract instead of burned,
//!    its logs with Bor's value-transfer logs in place, and its `LogFeeTransfer` after them;
//! 3. at a sprint's first block, after the transactions (run as Bor's system calls, from the
//!    system address with 2^25 gas and the header's own zero coinbase): before Rio, the next span
//!    committed to the validator contract when the current one ends; then the state-sync event
//!    records Heimdall has for the block committed to the state receiver, as Bor picks them
//!    (consecutive ids, recorded before the block's cut-off, at most the chain's override, and
//!    from Valencia and Austin within byte and gas budgets);
//! 4. the contract code the chain replaces at the block.
//!
//! No block rewards, withdrawals or EIP-7685 requests. The state syncs' logs are outside the
//! receipts before Madhugiri (Bor's separate "bor receipt"); they are handed to the factory's
//! [`StateSyncSink`].
//!
//! Before Austin, Bor runs state syncs on the block's last transaction's access list (it doesn't
//! reset it); evm2 starts each system call fresh. That only changes how much gas state syncs use,
//! which nothing records before Austin, so it shows only where a receiver's call runs within a
//! few thousand gas of the 5,000,000 the state receiver gives it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use alloy_consensus::{Header, Sealed, Transaction};
use alloy_eips::eip7685::Requests;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, B256, Log, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::{self as evm2_eth, EthBlockRules, EthTransactionResultWithState};
use evm2::block::{BlockExecutionOutput as Evm2Output, BlockExecutionResult};
use evm2::bytecode::Bytecode;
use evm2::env::BlockEnvExt;
use evm2::evm::{AccountInfo, Bal, DynDatabase, HISTORY_STORAGE_ADDRESS, PendingState, SystemTx};
use evm2::{EvmTypes, ExecutionConfig, TxResult};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockExecutorFactory, ExecutorTx, GasOutput,
    InternalBlockExecutionError, ReceiptBuilderCtx, RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::{EthEvmEnv, EvmFactory};

use crate::bor::{self, SealError};
use crate::chainspec::{BorFork, CodeChange, PolygonChain};
use crate::evm::{MAX_TX_GAS, PolygonEvmFactory, PolygonEvmTypes, PolygonSpecId, version_at};
use crate::heimdall::{EventRecord, Heimdall, HeimdallError, Span};
use crate::logs::{TransferLogs, fee_log};
use crate::primitives::{PolygonReceipt, PolygonTxEnvelope, PolygonTxType, StateSyncData, TxStateSync};

sol! {
    /// The validator contract: the span in force, and committing the next.
    function getCurrentSpan() returns (uint256 number, uint256 startBlock, uint256 endBlock);
    function commitSpan(uint256 newSpan, uint256 startBlock, uint256 endBlock, bytes validatorBytes, bytes producerBytes);

    /// The state receiver: the last committed event record, and committing one.
    function lastStateId() returns (uint256);
    function commitState(uint256 syncTime, bytes recordBytes) returns (bool success);
}

/// Bor's system caller (`params.BorSystemAddress`), the same as Ethereum's.
pub const BOR_SYSTEM_ADDRESS: Address = evm2::evm::SYSTEM_ADDRESS;

/// The most state-sync record bytes a block commits from Valencia (`MaxStateSyncBytesPerBlock`).
pub const MAX_STATE_SYNC_BYTES: u64 = 1 << 20;
/// The state-sync gas after which a block commits no more records, from Austin
/// (`MaxStateSyncGasPerBlock`).
pub const MAX_STATE_SYNC_GAS: u64 = 30_000_000;

pub(crate) fn fail(message: impl std::fmt::Display) -> BlockExecutionError {
    BlockExecutionError::Internal(InternalBlockExecutionError::Other(message.to_string().into()))
}

impl From<SealError> for BlockExecutionError {
    fn from(e: SealError) -> Self {
        fail(e)
    }
}

impl From<HeimdallError> for BlockExecutionError {
    fn from(e: HeimdallError) -> Self {
        fail(e)
    }
}

/// Timestamps of earlier blocks: before Indore, a sprint's state syncs are those recorded before
/// the block a sprint back.
pub trait BlockTimes: Send + Sync + std::fmt::Debug {
    fn timestamp(&self, number: u64) -> Result<u64, String>;
}

/// A block's state syncs: the records it committed and their logs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateSyncs {
    pub block: u64,
    pub parent_hash: B256,
    /// Whether the block starts a sprint (only those commit state syncs).
    pub sprint_start: bool,
    pub records: Vec<EventRecord>,
    pub logs: Vec<Log>,
}

/// Where executors hand the state syncs of the blocks they execute.
#[derive(Clone)]
pub struct StateSyncSink(pub Arc<dyn Fn(StateSyncs) + Send + Sync>);

impl StateSyncSink {
    pub fn new(f: impl Fn(StateSyncs) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl std::fmt::Debug for StateSyncSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StateSyncSink")
    }
}

/// What executing a block needs beyond its header and transactions.
#[derive(Clone, Copy, Debug)]
pub struct PolygonExecutionCtx {
    pub parent_hash: B256,
    pub number: u64,
    pub timestamp: u64,
    /// The header's own coinbase (zero on Polygon), which system calls see.
    pub header_beneficiary: Address,
    pub tx_count_hint: Option<usize>,
}

impl PolygonExecutionCtx {
    pub fn for_header(header: &Header, tx_count: usize) -> Self {
        Self {
            parent_hash: header.parent_hash,
            number: header.number,
            timestamp: header.timestamp,
            header_beneficiary: header.beneficiary,
            tx_count_hint: Some(tx_count),
        }
    }
}

/// The EVM environment of a block: its spec and version by Bor's forks, the fee recipient Bor's,
/// and `DIFFICULTY` reading the difficulty (Polygon's randomness is its difficulty).
pub fn evm_env(chain: &PolygonChain, header: &Header) -> Result<EthEvmEnv<PolygonEvmTypes>, SealError> {
    let spec = PolygonSpecId::at(chain, header.number);
    let block = BlockEnvExt {
        number: U256::from(header.number),
        beneficiary: bor::fee_recipient(header, chain)?,
        timestamp: U256::from(header.timestamp),
        gas_limit: U256::from(header.gas_limit),
        basefee: U256::from(header.base_fee_per_gas.unwrap_or_default()),
        difficulty: header.difficulty,
        prevrandao: header.difficulty,
        blob_basefee: U256::ZERO,
        ..Default::default()
    };
    Ok(EthEvmEnv::new_with_version(spec, block, version_at(chain, header.number)))
}

/// Builds Polygon receipts from evm2's execution results (as reth's Ethereum builder does).
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonReceiptBuilder;

impl evm2::block::ReceiptBuilder for PolygonReceiptBuilder {
    type Transaction = PolygonTxEnvelope;
    type Receipt = PolygonReceipt;

    fn build_receipt<T: EvmTypes>(&self, ctx: ReceiptBuilderCtx<PolygonTxType, TxResult<T>>) -> PolygonReceipt {
        let ReceiptBuilderCtx { tx_type, result, cumulative_gas_used } = ctx;
        PolygonReceipt { tx_type, success: result.status, cumulative_gas_used, logs: result.logs }
    }
}

/// A transaction's execution, its logs Bor's, and what it owes the burnt contract; or the
/// state-sync transaction, which executes at the block's end.
#[derive(Debug)]
pub enum PolygonTxResult {
    Executed { inner: EthTransactionResultWithState<PolygonEvmTypes, PolygonTxType>, burnt: U256 },
    StateSync { hash: B256, none: evm2::TxResultWithState<PolygonEvmTypes> },
}

impl evm2::block::BlockTransactionResult<PolygonEvmTypes> for PolygonTxResult {
    fn result(&self) -> &evm2::TxResultWithState<PolygonEvmTypes> {
        match self {
            Self::Executed { inner, .. } => inner.result(),
            Self::StateSync { none, .. } => none,
        }
    }

    fn into_result(self) -> evm2::TxResultWithState<PolygonEvmTypes> {
        match self {
            Self::Executed { inner, .. } => inner.into_result(),
            Self::StateSync { none, .. } => none,
        }
    }
}

/// The Polygon block executor.
pub struct PolygonBlockExecutor<'a> {
    inner: evm2_eth::EthBlockExecutor<'a, PolygonEvmTypes, PolygonReceiptBuilder>,
    chain: &'a PolygonChain,
    heimdall: Option<&'a dyn Heimdall>,
    block_times: Option<&'a dyn BlockTimes>,
    sink: Option<&'a StateSyncSink>,
    ctx: PolygonExecutionCtx,
    logs: TransferLogs,
    /// Who the transactions' fees go to.
    fee_recipient: Address,
    /// The block's state-sync transaction (from Madhugiri), and whether one came after it.
    state_sync_tx: Option<B256>,
    after_state_sync_tx: bool,
}

impl std::fmt::Debug for PolygonBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolygonBlockExecutor").field("ctx", &self.ctx).finish_non_exhaustive()
    }
}

fn db_error(error: impl std::fmt::Display) -> BlockExecutionError {
    fail(format!("state: {error}"))
}

/// Bor's sprint-start state-sync batch (`stateSyncBatch`).
struct Batch {
    to: i64,
    last_state_id: u64,
    total_gas: u64,
    total_bytes: u64,
    enforce_bytes: bool,
    enforce_gas: bool,
    stopped: bool,
    records: Vec<EventRecord>,
    logs: Vec<Log>,
}

impl Batch {
    fn gas_budget_full(&self) -> bool {
        self.enforce_gas && self.total_gas >= MAX_STATE_SYNC_GAS
    }
}

impl PolygonBlockExecutor<'_> {
    fn number(&self) -> u64 {
        self.ctx.number
    }

    /// Commits account changes made outside any transaction, given as each account's state
    /// before and after.
    fn commit_accounts(&mut self, accounts: impl IntoIterator<Item = (Address, Option<AccountInfo>, AccountInfo)>) {
        let mut state = PendingState::default();
        for (address, before, after) in accounts {
            state.insert_account(address, before, Some(after));
        }
        if !state.is_empty() {
            self.inner.commit_pending_state(&state);
        }
    }

    fn balance(&mut self, address: &Address) -> Result<U256, BlockExecutionError> {
        Ok(self.inner.evm.read_account_info(address).map_err(db_error)?.map(|a| a.balance).unwrap_or_default())
    }

    fn credit(&mut self, address: Address, amount: U256) -> Result<(), BlockExecutionError> {
        let before = self.inner.evm.read_account_info(&address).map_err(db_error)?;
        let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
        after.balance = after.balance.saturating_add(amount);
        self.commit_accounts([(address, before, after)]);
        Ok(())
    }

    /// Points the block environment's coinbase at `beneficiary`.
    fn set_beneficiary(&mut self, beneficiary: Address) {
        let evm = &mut self.inner.evm;
        if evm.block().beneficiary == beneficiary {
            return;
        }
        let mut block = *evm.block();
        block.beneficiary = beneficiary;
        let config = ExecutionConfig::<PolygonEvmTypes>::for_spec_and_version(evm.config_spec_id(), *evm.version());
        evm.set_block_and_execution_config_within_spec(block, config);
    }

    /// Runs a Bor system call (`statefull.ApplyMessage`), keeping its changes if `commit`; returns
    /// its result and its logs, transfer logs in place.
    fn system_call(
        &mut self,
        to: Address,
        input: Vec<u8>,
        commit: bool,
    ) -> Result<(TxResult<PolygonEvmTypes>, Vec<Log>), BlockExecutionError> {
        self.logs.reset();
        let executed = self
            .inner
            .evm
            .system_call(SystemTx::new(to, input.into()).with_caller(BOR_SYSTEM_ADDRESS).with_gas_limit(MAX_TX_GAS))
            .map_err(|e| fail(format!("system call to {to}: {e}")))?;
        let logs = self.logs.take().map_err(fail)?;
        if !commit {
            return Ok((executed.discard(), Vec::new()));
        }
        let executed = executed.detach();
        self.inner.commit_pending_state(&executed.pending_state);
        Ok((executed.result, logs))
    }

    /// Reads a view of the current state.
    fn view<C: SolCall>(&mut self, to: Address, call: C) -> Result<C::Return, BlockExecutionError> {
        let (result, _) = self.system_call(to, call.abi_encode(), false)?;
        if !result.is_success() {
            return Err(fail(format!("{} on {to} failed: {:?}", C::SIGNATURE, result.stop)));
        }
        C::abi_decode_returns(&result.output).map_err(|e| fail(format!("{} on {to}: {e}", C::SIGNATURE)))
    }

    /// Bor's `checkAndCommitSpan`: commits the next span when the current one has no end, or at
    /// the start of its last sprint (except span 0's).
    fn check_and_commit_span(&mut self) -> Result<(), BlockExecutionError> {
        let number = self.number();
        let contract = self.chain.validator_contract;
        let current = self.view(contract, getCurrentSpanCall {})?;
        let (id, end) = (current.number.saturating_to::<u64>(), current.endBlock.saturating_to::<u64>());
        let sprint = self.chain.sprint.at(number).unwrap_or(1);
        let due = end == 0 || (end > sprint && end - sprint + 1 == number && id != 0);
        if !due {
            return Ok(());
        }
        let heimdall = self.heimdall.ok_or_else(|| fail(format!("block {number} commits a span, from Heimdall")))?;
        let span: Span = heimdall.span(id + 1)?;
        if span.chain_id != self.chain.chain_id.to_string() {
            return Err(fail(format!("span {} is for chain {}", span.id, span.chain_id)));
        }
        let input = commitSpanCall {
            newSpan: U256::from(span.id),
            startBlock: U256::from(span.start_block),
            endBlock: U256::from(span.end_block),
            validatorBytes: alloy_rlp::encode(&span.validators).into(),
            producerBytes: alloy_rlp::encode(&span.producers).into(),
        };
        let (result, _) = self.system_call(contract, input.abi_encode(), true)?;
        if !result.is_success() {
            tracing::warn!(block = number, span = span.id, stop = ?result.stop, "commitSpan failed");
        }
        Ok(())
    }

    /// Bor's `CommitStates`: the event records the block commits, committed.
    fn commit_states(&mut self, heimdall: &dyn Heimdall) -> Result<(Vec<EventRecord>, Vec<Log>), BlockExecutionError> {
        let number = self.number();
        let chain = self.chain;
        let limit = chain.state_sync_limit(number);
        if chain.state_sync_records_in_range.iter().any(|(r, n)| r.contains(&number) && *n == 0) {
            return Ok(Default::default());
        }
        let receiver = chain.state_receiver_contract;
        let last_state_id = self.view(receiver, lastStateIdCall {})?.saturating_to::<u64>();
        let to = if chain.is_active(BorFork::Indore, number) {
            let delay = chain.state_sync_delay.at(number).unwrap_or_default();
            self.ctx.timestamp.saturating_sub(delay)
        } else {
            let sprint = chain.sprint.at(number).unwrap_or(1);
            let times = self.block_times.ok_or_else(|| fail(format!("block {number} needs earlier blocks' times")))?;
            times.timestamp(number.saturating_sub(sprint)).map_err(fail)?
        };
        let mut batch = Batch {
            to: i64::try_from(to).map_err(fail)?,
            last_state_id,
            total_gas: 0,
            total_bytes: 0,
            enforce_bytes: chain.is_active(BorFork::Valencia, number),
            enforce_gas: chain.is_active(BorFork::Austin, number),
            stopped: false,
            records: Vec::new(),
            logs: Vec::new(),
        };
        let mut remaining = limit.unwrap_or(usize::MAX);
        while remaining > 0 && !batch.stopped && !batch.gas_budget_full() {
            let from_id = batch.last_state_id + 1;
            let mut page = heimdall.state_syncs(from_id, batch.to)?;
            page.truncate(remaining);
            remaining -= page.len();
            self.commit_page(&mut batch, page)?;
            if batch.last_state_id < from_id {
                break;
            }
        }
        Ok((batch.records, batch.logs))
    }

    /// Bor's `commitStateSyncPage`.
    fn commit_page(&mut self, batch: &mut Batch, page: Vec<EventRecord>) -> Result<(), BlockExecutionError> {
        let chain_id = self.chain.chain_id.to_string();
        for record in page {
            if record.id <= batch.last_state_id {
                continue;
            }
            // `validateEventRecord`: the next id, this chain's, recorded before the cut-off.
            if batch.last_state_id + 1 != record.id || record.chain_id != chain_id || !record.time.before(batch.to) {
                tracing::debug!(block = self.number(), id = record.id, "state sync not yet due");
                batch.stopped = true;
                return Ok(());
            }
            // `admitStateSync`: the byte budget (from Valencia, past a block's first record) and
            // the gas budget (from Austin).
            let size = record.data.len() as u64;
            if !batch.records.is_empty() && batch.enforce_bytes && batch.total_bytes + size > MAX_STATE_SYNC_BYTES {
                batch.stopped = true;
                return Ok(());
            }
            if batch.gas_budget_full() {
                batch.stopped = true;
                return Ok(());
            }
            batch.total_bytes += size;
            let input = commitStateCall {
                syncTime: U256::from(record.time.secs.max(0) as u64),
                recordBytes: record.commit_bytes().into(),
            };
            let (result, logs) = self.system_call(self.chain.state_receiver_contract, input.abi_encode(), true)?;
            batch.total_gas += result.total_gas_spent;
            batch.last_state_id += 1;
            batch.logs.extend(logs);
            batch.records.push(record);
        }
        Ok(())
    }

    /// Replaces contract code as the block's allocation says (Bor's `changeContractCodeIfNeeded`).
    fn change_code(&mut self) -> Result<(), BlockExecutionError> {
        let Some(changes) = self.chain.code_changes.get(&self.number()) else { return Ok(()) };
        let mut accounts = Vec::with_capacity(changes.len());
        for CodeChange { address, code, balance } in changes {
            let before = self.inner.evm.read_account_info(address).map_err(db_error)?;
            let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
            after.code_hash = keccak256(code);
            after.code = Some(Bytecode::new_raw(code.clone()));
            if after.balance.is_zero() {
                after.balance = *balance;
            }
            accounts.push((*address, before, after));
        }
        self.commit_accounts(accounts);
        Ok(())
    }
}

impl<'a> BlockExecutor for PolygonBlockExecutor<'a> {
    type Transaction = PolygonTxEnvelope;
    type Receipt = PolygonReceipt;
    type Evm = evm2::Evm<'a, PolygonEvmTypes>;
    type TransactionResultWithState = PolygonTxResult;
    type BlockAccessList = Bal;

    fn evm(&self) -> &Self::Evm {
        &self.inner.evm
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        &mut self.inner.evm
    }

    fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.inner.set_state_hook(hook)
    }

    fn convert_block_access_list(block_access_list: &BlockAccessList) -> Result<Bal, BlockExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Bal>) {
        self.inner.set_block_access_list(block_access_list);
    }

    fn set_block_access_index(&mut self, index: BlockAccessIndex) {
        self.inner.set_block_access_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.inner.enable_block_access_list_builder();
    }

    fn take_block_access_list(&mut self) -> Option<BlockAccessList> {
        self.inner.take_block_access_list().map(Into::into)
    }

    /// EIP-2935 from Prague, as Bor's `ProcessParentBlockHash` (a failure doesn't fail the block).
    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        if self.chain.is_eth_active(reth_chainspec::EthereumHardfork::Prague, self.number()) && self.number() > 0 {
            self.logs.reset();
            let executed = self
                .inner
                .evm
                .system_call(SystemTx::new(HISTORY_STORAGE_ADDRESS, self.ctx.parent_hash.0.into()))
                .map_err(|e| fail(format!("EIP-2935 system call: {e}")))?
                .detach();
            self.inner.commit_pending_state(&executed.pending_state);
        }
        Ok(())
    }

    fn into_state(self) -> reth_evm::BundleState {
        self.inner.into_state()
    }

    fn validate_transaction_gas_limit(&mut self, gas_limit: u64) -> Result<(), BlockExecutionError> {
        self.inner.validate_transaction_gas_limit(gas_limit)
    }

    fn execute_transaction_without_commit(
        &mut self,
        transaction: impl ExecutorTx<Self>,
    ) -> Result<PolygonTxResult, BlockExecutionError> {
        let (tx_env, tx) = transaction.into_parts();
        let signed: &PolygonTxEnvelope = tx.tx();
        if self.state_sync_tx.is_some() {
            self.after_state_sync_tx = true;
        }
        if let Some(sync) = signed.as_state_sync() {
            if !self.chain.is_active(BorFork::Madhugiri, self.number()) {
                return Err(fail(format!("block {} has a state-sync transaction before Madhugiri", self.number())));
            }
            let none = evm2::TxResultWithState {
                result: TxResult::<PolygonEvmTypes>::default(),
                pending_state: PendingState::default(),
                _non_exhaustive: (),
            };
            return Ok(PolygonTxResult::StateSync { hash: *sync.hash_ref(), none });
        }
        let sender = *tx.signer();
        let recipient = self.fee_recipient;
        let sender_before = self.balance(&sender)?;
        let recipient_before = self.balance(&recipient)?;
        let london = self.chain.is_eth_active(reth_chainspec::EthereumHardfork::London, self.number());
        let base_fee: u128 = if london { self.inner.evm.block().basefee.saturating_to() } else { 0 };

        self.logs.reset();
        let result = self.inner.execute_transaction_without_commit((tx_env, signed))?;
        let (mut with_state, tx_type, blob_gas_used) = result.into_parts();
        let mut logs = self.logs.take().map_err(fail)?;

        let gas_used = U256::from(with_state.result.tx_gas_used());
        let price = if london {
            signed.effective_gas_price(Some(base_fee as u64))
        } else {
            signed.gas_price().unwrap_or_default()
        };
        let tip = U256::from(price.saturating_sub(base_fee)) * gas_used;
        logs.extend(fee_log(sender, recipient, tip, sender_before, recipient_before));
        with_state.result.logs = logs;
        let burnt = if london { U256::from(base_fee) * gas_used } else { U256::ZERO };
        let inner = EthTransactionResultWithState::new(with_state, tx_type, blob_gas_used);
        Ok(PolygonTxResult::Executed { inner, burnt })
    }

    fn commit_transaction(&mut self, output: PolygonTxResult) -> Result<GasOutput, BlockExecutionError> {
        let (inner, burnt) = match output {
            PolygonTxResult::Executed { inner, burnt } => (inner, burnt),
            PolygonTxResult::StateSync { hash, .. } => {
                if self.state_sync_tx.replace(hash).is_some() {
                    return Err(fail(format!("block {} has two state-sync transactions", self.number())));
                }
                return Ok(GasOutput::new_with_regular(0, 0, 0));
            }
        };
        let gas = self.inner.commit_transaction(inner)?;
        if !burnt.is_zero() {
            let contract = self
                .chain
                .burnt_contract
                .at(self.number())
                .ok_or_else(|| fail(format!("block {} has no burnt contract", self.number())))?;
            self.credit(contract, burnt)?;
        }
        Ok(gas)
    }

    fn receipts(&self) -> &[PolygonReceipt] {
        &self.inner.receipts
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<PolygonReceipt>, Option<BlockAccessList>), BlockExecutionError> {
        let number = self.number();
        let mut syncs = StateSyncs {
            block: number,
            parent_hash: self.ctx.parent_hash,
            sprint_start: self.chain.is_sprint_start(number),
            ..Default::default()
        };
        if self.chain.is_sprint_start(number) {
            self.set_beneficiary(self.ctx.header_beneficiary);
            if !self.chain.is_active(BorFork::Rio, number) {
                self.check_and_commit_span()?;
            }
            if let Some(heimdall) = self.heimdall {
                (syncs.records, syncs.logs) = self.commit_states(heimdall)?;
            }
            self.set_beneficiary(self.fee_recipient);
        }
        self.change_code()?;

        // From Madhugiri the block carries its state syncs as its last transaction: the one their
        // records make (Bor checks its hash), with their logs as its receipt.
        let mut receipts = std::mem::take(&mut self.inner.receipts);
        match self.state_sync_tx {
            Some(hash) => {
                let expected = TxStateSync {
                    state_sync_data: syncs
                        .records
                        .iter()
                        .map(|r| StateSyncData {
                            id: r.id,
                            contract: r.contract,
                            data: r.data.clone(),
                            tx_hash: r.tx_hash,
                        })
                        .collect(),
                };
                if self.after_state_sync_tx {
                    return Err(fail(format!("block {number}'s state-sync transaction isn't its last")));
                }
                if syncs.records.is_empty() || expected.tx_hash() != hash {
                    return Err(fail(format!(
                        "block {number}'s state-sync transaction {hash} isn't Heimdall's {} records ({})",
                        syncs.records.len(),
                        expected.tx_hash()
                    )));
                }
                let _ = Sealed::new_unchecked(expected, hash);
                receipts.push(PolygonReceipt {
                    tx_type: PolygonTxType::StateSync,
                    success: true,
                    cumulative_gas_used: self.inner.cumulative_gas_used,
                    logs: syncs.logs.clone(),
                });
            }
            None if self.chain.is_active(BorFork::Madhugiri, number) && !syncs.records.is_empty() => {
                return Err(fail(format!(
                    "block {number} lacks the state-sync transaction for Heimdall's {} records",
                    syncs.records.len()
                )));
            }
            None => {}
        }
        if let Some(sink) = self.sink {
            (sink.0)(syncs);
        }
        let inner = self.inner;
        let result = BlockExecutionResult {
            receipts,
            requests: Requests::default(),
            gas_used: inner.cumulative_gas_used,
            blob_gas_used: 0,
        };
        let output = Evm2Output::new(result, inner.block_state.into_bundle());
        Ok((output.into(), None))
    }
}

/// Creates [`PolygonBlockExecutor`]s and Polygon EVMs.
#[derive(Clone)]
pub struct PolygonBlockExecutorFactory {
    chain: Arc<PolygonChain>,
    evm_factory: PolygonEvmFactory,
    heimdall: Option<Arc<dyn Heimdall>>,
    block_times: Option<Arc<dyn BlockTimes>>,
    sink: Option<StateSyncSink>,
}

impl std::fmt::Debug for PolygonBlockExecutorFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolygonBlockExecutorFactory").field("chain", &self.chain.chain_id).finish_non_exhaustive()
    }
}

impl PolygonBlockExecutorFactory {
    pub fn new(chain: Arc<PolygonChain>) -> Self {
        Self { chain, evm_factory: PolygonEvmFactory, heimdall: None, block_times: None, sink: None }
    }

    pub fn with_heimdall(mut self, heimdall: Arc<dyn Heimdall>) -> Self {
        self.heimdall = Some(heimdall);
        self
    }

    pub fn with_block_times(mut self, times: Arc<dyn BlockTimes>) -> Self {
        self.block_times = Some(times);
        self
    }

    pub fn with_state_sync_sink(mut self, sink: StateSyncSink) -> Self {
        self.sink = Some(sink);
        self
    }

    pub fn chain(&self) -> &Arc<PolygonChain> {
        &self.chain
    }
}

/// Collects state syncs by block (for tests and replays).
#[derive(Clone, Debug, Default)]
pub struct CollectedStateSyncs(pub Arc<Mutex<BTreeMap<u64, StateSyncs>>>);

impl CollectedStateSyncs {
    pub fn sink(&self) -> StateSyncSink {
        let collected = self.0.clone();
        StateSyncSink::new(move |syncs: StateSyncs| {
            collected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(syncs.block, syncs);
        })
    }

    pub fn get(&self, block: u64) -> Option<StateSyncs> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&block).cloned()
    }
}

impl BlockExecutorFactory for PolygonBlockExecutorFactory {
    type EvmFactory = PolygonEvmFactory;
    type EvmTypes = PolygonEvmTypes;
    type Transaction = PolygonTxEnvelope;
    type Receipt = PolygonReceipt;
    type Evm<'a> = evm2::Evm<'a, PolygonEvmTypes>;
    type EvmEnv = EthEvmEnv<PolygonEvmTypes>;
    type ExecutionCtx<'a>
        = PolygonExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = PolygonBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, mut evm: Self::Evm<'a>, ctx: PolygonExecutionCtx) -> PolygonBlockExecutor<'a>
    where
        Self: 'a,
    {
        // Bor's transfer logs come from an inspector; one already installed (a tracer's) keeps
        // observing alongside it.
        let logs = TransferLogs::default();
        match evm.clear_inspector() {
            Some(existing) => evm.set_inspector((existing, logs.clone())),
            None => evm.set_inspector(logs.clone()),
        }
        evm.set_inspect_system_calls(true);
        let fee_recipient = evm.block().beneficiary;
        let rules = EthBlockRules {
            base_block_reward: None,
            dao_fork_transition: false,
            deposit_contract_address: None,
            max_blob_gas_per_block: None,
        };
        let inner_ctx = evm2_eth::EthBlockExecutionCtx {
            tx_count_hint: ctx.tx_count_hint,
            parent_hash: ctx.parent_hash,
            parent_beacon_block_root: None,
            ommers: std::borrow::Cow::Borrowed(&[]),
            withdrawals: None,
        };
        PolygonBlockExecutor {
            inner: evm2_eth::EthBlockExecutor::new(evm, inner_ctx, rules, PolygonReceiptBuilder),
            chain: &self.chain,
            heimdall: self.heimdall.as_deref(),
            block_times: self.block_times.as_deref(),
            sink: self.sink.as_ref(),
            ctx,
            logs,
            fee_recipient,
            state_sync_tx: None,
            after_state_sync_tx: false,
        }
    }

    fn evm_factory(&self) -> &PolygonEvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<PolygonEvmTypes>) -> evm2::Evm<'a, PolygonEvmTypes>
    where
        DB: DynDatabase + 'a,
    {
        let factory = &self.evm_factory;
        let mut evm = evm2::Evm::new_with_execution_config(
            factory.execution_config(env.spec, env.version),
            env.spec,
            env.block,
            factory.tx_registry(env.spec),
            db,
            factory.precompiles(env.spec),
        );
        factory.configure_evm(&mut evm);
        evm
    }
}
