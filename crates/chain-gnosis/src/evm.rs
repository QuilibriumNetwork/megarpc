//! Executing Gnosis blocks: Ethereum's EVM and system contracts, with
//! Gnosis's rules around them.
//!
//! Per transaction:
//! - from London, the base fee (and, from Prague, the blob fee) is paid to
//!   the fee collector rather than burned;
//! - from London until the merge, zero-gas-price "service" transactions
//!   (validators' randomness reveals) pay nothing and skip the base fee
//!   check.
//!
//! Per block, in Nethermind's order:
//! 1. bytecode rewrites scheduled for the block, then (before the merge)
//!    the validator set's `finalizeChange()` when a change became final;
//! 2. EIP-2935 and EIP-4788 as on Ethereum, then the transactions;
//! 3. the block reward contract is asked whom to credit native xDAI
//!    (validator rewards, and DAI bridged from Ethereum), which is minted;
//! 4. withdrawals credit nothing natively: they go to the deposit contract,
//!    which pays them in GNO;
//! 5. EIP-7685 requests as on Ethereum.
//!
//! Ethereum's own block rewards and DAO fork never apply. Before Shanghai
//! there is no contract size limit, and from block 1,604,400 to 2,508,799
//! SSTORE is metered by EIP-1283.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::{BlockHeader, Header, Transaction, TxType};
use alloy_eips::Decodable2718;
use alloy_eips::eip4895::Withdrawal;
use alloy_eips::eip7840::BlobParams;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, Bytes, U256, keccak256};
use alloy_rpc_types_engine::ExecutionData;
use alloy_sol_types::{SolCall, sol};
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::{self as evm2_eth, EthBlockRules, EthTransactionResultWithState};
use evm2::bytecode::Bytecode;
use evm2::env::BlockEnvExt;
use evm2::evm::{AccountInfo, Bal, DynDatabase, PendingState, SystemTx};
use evm2::interpreter::op;
use evm2::registry::TxRegistry;
use evm2::{
    EvmConfig, EvmConfigSelector, EvmFeatures, EvmTypes, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId, TxResult,
};
use reth_chainspec::{EthChainSpec, EthereumHardfork, EthereumHardforks};
use reth_ethereum_primitives::{Receipt, TransactionSigned};
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutionError, BlockExecutionOutput, BlockExecutor,
    BlockExecutorFactory, ConfigureEngineEvm, ConfigureEvm, EvmEnvFor, ExecutableTxIterator, ExecutionCtxFor,
    ExecutorTx, GasOutput, InternalBlockExecutionError, NextBlockEnvAttributes, ReceiptBuilder, ReceiptBuilderCtx,
    RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::{
    EthBlockAssembler, EthBlockExecutionCtx, EthEvmEnv, EvmFactory, ExecutableRecoveredTx, RethReceiptBuilder,
    spec_id_by_timestamp_and_block_number,
};
use reth_primitives_traits::{SealedBlock, SealedHeader, SignedTransaction};
use reth_storage_errors::any::AnyError;

use crate::chainspec::BytecodeRewrite;
use crate::{GnosisBlock, GnosisChainSpec, GnosisHeader, GnosisPrimitives};

/// The caller of AuRa's system calls (EIP-96's "super user"), the same
/// address Ethereum's system calls use.
pub(crate) const SYSTEM_ADDRESS: Address = evm2::evm::SYSTEM_ADDRESS;

/// Failed withdrawals the deposit contract retries per block. The current
/// contract ignores the argument; clients still pass 4.
pub const MAX_FAILED_WITHDRAWALS_TO_PROCESS: u64 = 4;

sol! {
    /// The block reward contract: given the block's author, returns whom
    /// to credit and how much.
    function reward(address[] benefactors, uint16[] kind) returns (address[] receivers, uint256[] rewards);

    /// The deposit contract's withdrawal entry point.
    function executeSystemWithdrawals(uint256 maxFailedWithdrawalsToProcess, uint64[] amounts, address[] addresses);

    /// AuRa validator set contracts: apply the pending validator set.
    function finalizeChange();
}

pub(crate) fn fail(message: String) -> BlockExecutionError {
    BlockExecutionError::Internal(InternalBlockExecutionError::Other(message.into()))
}

fn db_error(error: impl std::fmt::Display) -> BlockExecutionError {
    fail(format!("state: {error}"))
}

/// Gnosis's EVM types: Ethereum's, with the block environment saying
/// whether SSTORE is metered by EIP-1283.
#[derive(Clone, Copy, Debug)]
pub struct GnosisEvmTypes(());

impl EvmTypesHost for GnosisEvmTypes {
    type ConfigSelector = GnosisConfigSelector;
    type SpecId = SpecId;
    type Tx = evm2::ethereum::TxEnvelope;
    type EvmExt = ();
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = ();
    type BlockEnvExt = GnosisBlockEnv;
    type Host<'a> = evm2::Evm<'a, Self>;
}

/// What Gnosis's block environment adds to Ethereum's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnosisBlockEnv {
    /// The block ran Constantinople without Petersburg, metering SSTORE by
    /// EIP-1283 (blocks 1,604,400 to 2,508,799 on mainnet).
    pub eip1283: bool,
}

/// Ethereum's instruction tables, except that Petersburg's SSTORE (which
/// those blocks run under; see [`GnosisEvmConfig::spec_at`]) meters by
/// EIP-1283 in the blocks that ran it.
#[derive(Clone, Copy, Debug)]
pub struct GnosisConfig<const SPEC: u32>(());

impl<const SPEC: u32> EvmConfig<GnosisEvmTypes> for GnosisConfig<SPEC> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
    const OPCODE_CONFIG: &'static OpcodeConfig<GnosisEvmTypes> = &opcode_config::<SPEC>();
}

const fn opcode_config<const SPEC: u32>() -> OpcodeConfig<GnosisEvmTypes> {
    let mut config = OpcodeConfig::<GnosisEvmTypes>::base::<GnosisConfig<SPEC>>();
    if SPEC == SpecId::PETERSBURG as u32 {
        config.set_instruction::<sstore>(op::SSTORE, config.static_gas(op::SSTORE));
    }
    config
}

/// Selects [`GnosisConfig`] for each spec.
#[derive(Clone, Copy, Debug)]
pub struct GnosisConfigSelector(());

macro_rules! gnosis_execution_config {
    ([$spec_id:ident] $($spec:ident $name:ident,)*) => {
        match $spec_id {
            $(SpecId::$spec => ExecutionConfig::for_config::<GnosisConfig<{ SpecId::$spec as u32 }>>(),)*
            spec => unreachable!("evm2 lists every spec in `for_each_spec`, not {spec:?}"),
        }
    };
}

impl EvmConfigSelector<GnosisEvmTypes> for GnosisConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = GnosisConfig<BASE_SPEC_ID>;

    fn execution_config(spec_id: SpecId) -> ExecutionConfig<GnosisEvmTypes> {
        evm2::for_each_spec!([spec_id] gnosis_execution_config)
    }
}

/// evm2's `#[instruction]` macro, its way to define an instruction, expands
/// to `unsafe` code (splitting the gas counter from the interpreter state);
/// the instruction below only uses each through its own reference.
#[allow(unsafe_code)]
mod eip1283 {
    use evm2::interpreter::{Host, InstrStop};
    use evm2_macros::instruction;

    use super::GnosisEvmTypes;

    /// SSTORE as EIP-1283 meters it, in the blocks that ran it (otherwise
    /// Petersburg's): Gnosis ran Constantinople with EIP-1283, which Ethereum
    /// never activated. The net-metering rules are EIP-2200's with a 200 gas
    /// SLOAD and without EIP-2200's stipend check (as OpenEthereum's
    /// `gasometer.rs` meters them).
    #[instruction(EvmTypes = GnosisEvmTypes, dynamic_gas)]
    pub(super) fn sstore(cx: _, [key, value]: [Word]) -> Result {
        const SLOAD: u64 = 200;
        const SET: u64 = 20_000;
        const RESET: u64 = 5_000;
        const CLEAR_REFUND: i64 = 15_000;

        if !cx.state.host().block_env().ext.eip1283 {
            return evm2::interpreter::instructions::sstore_with(cx.gas, cx.state, key, value, |_, _, _, _| Ok(()));
        }
        if cx.state.message().caller_is_static {
            return Err(InstrStop::StateChangeDuringStaticCall);
        }
        let destination = &cx.state.message().destination;
        let slot = cx.state.host().sstore(destination, key, value, false).map_err(|error| cx.state.fail(error))?;

        let cost = if slot.is_noop() {
            SLOAD
        } else if slot.is_clean() {
            if slot.original_is_zero() { SET } else { RESET }
        } else {
            SLOAD
        };
        cx.gas.spend(cost)?;

        let mut refund = 0i64;
        if !slot.is_noop() {
            if slot.is_clean() {
                // A clean slot being cleared.
                if !slot.original_is_zero() && slot.new_is_zero() {
                    refund += CLEAR_REFUND;
                }
            } else {
                // A dirty slot.
                if !slot.original_is_zero() {
                    if slot.present_is_zero() {
                        refund -= CLEAR_REFUND;
                    } else if slot.new_is_zero() {
                        refund += CLEAR_REFUND;
                    }
                }
                if slot.resets_original() {
                    refund += if slot.original_is_zero() { (SET - SLOAD) as i64 } else { (RESET - SLOAD) as i64 };
                }
            }
        }
        cx.gas.record_refund(refund);
    }
}

use eip1283::sstore;

/// Builds Gnosis EVMs: Ethereum's transaction types and precompiles over
/// [`GnosisEvmTypes`].
#[derive(Clone, Copy, Debug, Default)]
pub struct GnosisEvmFactory;

impl EvmFactory for GnosisEvmFactory {
    type Types = GnosisEvmTypes;
    type SpecId = SpecId;

    fn spec_id(&self, spec: SpecId) -> SpecId {
        spec
    }

    fn tx_registry(&self, spec: SpecId) -> TxRegistry<GnosisEvmTypes, TxResult<GnosisEvmTypes>> {
        evm2::ethereum::ethereum_tx_registry(spec)
    }
}

/// Native credits the block reward contract asks for, given the block's
/// author, and the call's state changes (not committed). The contract
/// failing makes the block invalid.
pub fn block_rewards(
    evm: &mut evm2::Evm<'_, GnosisEvmTypes>,
    contract: Address,
    author: Address,
) -> Result<(Vec<(Address, u128)>, PendingState), BlockExecutionError> {
    let input = rewardCall { benefactors: vec![author], kind: vec![0] }.abi_encode();
    let executed = evm
        .system_call(SystemTx::new(contract, input.into()))
        .map_err(|e| fail(format!("block reward contract {contract}: {e}")))?;
    if !executed.result().is_success() {
        let stop = executed.result().stop;
        let _ = executed.discard();
        return Err(fail(format!("block reward contract {contract} failed: {stop:?}")));
    }
    let executed = executed.detach();
    let output = &executed.result.output;
    let decoded = rewardCall::abi_decode_returns(output)
        .map_err(|e| fail(format!("block reward contract {contract} returned {output}: {e}")))?;
    if decoded.receivers.len() != decoded.rewards.len() {
        return Err(fail(format!("block reward contract {contract} returned mismatched receivers and rewards")));
    }
    let credits = decoded
        .receivers
        .into_iter()
        .zip(decoded.rewards)
        .map(|(receiver, amount)| {
            u128::try_from(amount)
                .map(|amount| (receiver, amount))
                .map_err(|_| fail(format!("block reward contract {contract} minted {amount} to {receiver}")))
        })
        .collect::<Result<_, _>>()?;
    Ok((credits, executed.pending_state))
}

/// Whether a transaction offers no gas price at all, which Gnosis's AuRa
/// validators accepted as a service transaction.
fn is_zero_gas_price(tx: &TransactionSigned) -> bool {
    tx.max_fee_per_gas() == 0
}

/// Builds reth receipts from evm2's execution results.
#[derive(Clone, Copy, Debug)]
pub struct Receipts<'a>(&'a RethReceiptBuilder);

impl evm2::block::ReceiptBuilder for Receipts<'_> {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;

    fn build_receipt<T: EvmTypes>(&self, ctx: ReceiptBuilderCtx<TxType, TxResult<T>>) -> Receipt {
        self.0.build_receipt::<T>(ctx)
    }
}

/// A transaction's execution and what it owes the fee collector.
#[derive(Debug)]
pub struct GnosisTxResult {
    inner: EthTransactionResultWithState<GnosisEvmTypes, TxType>,
    /// Paid to the fee collector per unit of gas used.
    collected_per_gas: u128,
    /// Blob fees paid to the fee collector.
    collected_blob_fee: u128,
}

impl evm2::block::BlockTransactionResult<GnosisEvmTypes> for GnosisTxResult {
    fn result(&self) -> &evm2::TxResultWithState<GnosisEvmTypes> {
        self.inner.result()
    }

    fn into_result(self) -> evm2::TxResultWithState<GnosisEvmTypes> {
        self.inner.into_result()
    }
}

/// The Gnosis block executor: evm2's Ethereum executor with Gnosis's
/// rules, without Ethereum's block rewards, DAO fork or native withdrawals.
pub struct GnosisBlockExecutor<'a> {
    inner: evm2_eth::EthBlockExecutor<'a, GnosisEvmTypes, Receipts<'a>>,
    spec: &'a GnosisChainSpec,
    /// Withdrawals the deposit contract pays; withheld from `inner`, which
    /// would credit them natively.
    withdrawals: Option<Cow<'a, [Withdrawal]>>,
}

impl std::fmt::Debug for GnosisBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GnosisBlockExecutor").field("withdrawals", &self.withdrawals).finish_non_exhaustive()
    }
}

impl GnosisBlockExecutor<'_> {
    fn number(&self) -> u64 {
        self.inner.evm.block().number.saturating_to()
    }

    fn timestamp(&self) -> u64 {
        self.inner.evm.block().timestamp.saturating_to()
    }

    /// Commits account changes made outside any transaction, given as each
    /// account's state before and after.
    fn commit_accounts(&mut self, accounts: impl IntoIterator<Item = (Address, Option<AccountInfo>, AccountInfo)>) {
        let mut state = PendingState::default();
        for (address, before, after) in accounts {
            state.insert_account(address, before, Some(after));
        }
        if !state.is_empty() {
            self.inner.commit_pending_state(&state);
        }
    }

    /// Credits native balances, skipping zero amounts: AuRa clients don't
    /// touch (or create) an account to add nothing.
    fn credit(&mut self, credits: impl IntoIterator<Item = (Address, u128)>) -> Result<(), BlockExecutionError> {
        let mut totals = BTreeMap::<Address, u128>::new();
        for (address, amount) in credits.into_iter().filter(|(_, amount)| *amount > 0) {
            let total = totals.entry(address).or_default();
            *total = total.saturating_add(amount);
        }
        let mut accounts = Vec::with_capacity(totals.len());
        for (address, amount) in totals {
            let before = self.inner.evm.read_account_info(&address).map_err(db_error)?;
            let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
            after.balance = after.balance.saturating_add(U256::from(amount));
            accounts.push((address, before, after));
        }
        self.commit_accounts(accounts);
        Ok(())
    }

    /// Replaces a contract's code, as AuRa's `rewriteBytecode` transitions
    /// do at the start of their block. Balance, nonce and storage are kept;
    /// the account is created if missing.
    fn rewrite_code(&mut self, rewrite: &BytecodeRewrite) -> Result<(), BlockExecutionError> {
        let before = self.inner.evm.read_account_info(&rewrite.address).map_err(db_error)?;
        let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
        after.code_hash = keccak256(&rewrite.code);
        after.code = Some(Bytecode::new_raw(rewrite.code.clone()));
        self.commit_accounts([(rewrite.address, before, after)]);
        Ok(())
    }

    /// Creates the system account if it doesn't exist. AuRa clients create
    /// it (empty) for their system calls and never delete it, so it is in
    /// Gnosis's state from the first system call on; evm2's system calls
    /// leave it alone.
    fn ensure_system_account(&mut self) -> Result<(), BlockExecutionError> {
        if self.inner.evm.read_account_info(&SYSTEM_ADDRESS).map_err(db_error)?.is_none() {
            self.commit_accounts([(SYSTEM_ADDRESS, None, AccountInfo::empty())]);
        }
        Ok(())
    }

    /// Calls `contract` as AuRa does, from the system account (creating it
    /// if needed), committing the call's changes. Returns whether it
    /// succeeded.
    fn system_call(&mut self, contract: Address, input: Vec<u8>) -> Result<bool, BlockExecutionError> {
        self.ensure_system_account()?;
        let executed = self
            .inner
            .evm
            .system_call(SystemTx::new(contract, input.into()))
            .map_err(|e| fail(format!("system call to {contract}: {e}")))?;
        if !executed.result().is_success() {
            let _ = executed.discard();
            return Ok(false);
        }
        let executed = executed.detach();
        self.inner.commit_pending_state(&executed.pending_state);
        Ok(true)
    }

    /// Applies the pending validator set, in the block after its change
    /// became final. Failure is ignored, as AuRa clients do.
    fn apply_finalize_change(&mut self) -> Result<(), BlockExecutionError> {
        let number = self.number();
        if self.spec.gnosis.finalize_change_blocks.binary_search(&number).is_err() {
            return Ok(());
        }
        let Some(contract) = self.spec.validator_contract(number) else { return Ok(()) };
        if !self.system_call(contract, finalizeChangeCall {}.abi_encode())? {
            tracing::debug!(block = number, %contract, "finalizeChange failed");
        }
        Ok(())
    }

    /// Mints what the block reward contract asks for.
    fn apply_block_rewards(&mut self) -> Result<(), BlockExecutionError> {
        let Some(contract) = self.spec.block_reward_contract(self.number()) else { return Ok(()) };
        let author = self.inner.evm.block().beneficiary;
        self.ensure_system_account()?;
        let (credits, state) = block_rewards(&mut self.inner.evm, contract, author)?;
        self.inner.commit_pending_state(&state);
        self.credit(credits)
    }

    /// Hands the block's withdrawals to the deposit contract: every block
    /// that has a withdrawals list, even an empty one.
    fn apply_withdrawals(&mut self) -> Result<(), BlockExecutionError> {
        let (Some(withdrawals), Some(contract)) = (self.withdrawals.take(), self.spec.gnosis.withdrawal_contract)
        else {
            return Ok(());
        };
        let deployed = self
            .inner
            .evm
            .read_account_info(&contract)
            .map_err(|e| fail(format!("withdrawal contract {contract}: {e}")))?
            .is_some_and(|account| !account.is_empty_code_hash());
        if !deployed {
            return Ok(());
        }
        let input = executeSystemWithdrawalsCall {
            maxFailedWithdrawalsToProcess: U256::from(MAX_FAILED_WITHDRAWALS_TO_PROCESS),
            amounts: withdrawals.iter().map(|w| w.amount).collect(),
            addresses: withdrawals.iter().map(|w| w.address).collect(),
        }
        .abi_encode();
        if !self.system_call(contract, input)? {
            return Err(fail(format!("withdrawal contract {contract} failed")));
        }
        Ok(())
    }

    /// Turns the base fee check on or off for the next transaction.
    fn set_base_fee_check(&mut self, on: bool) {
        let evm = &mut self.inner.evm;
        let mut version = *evm.version();
        version.features.set(EvmFeatures::BASE_FEE_CHECK, on);
        let block = *evm.block();
        evm.set_block_and_execution_config_within_spec(
            block,
            ExecutionConfig::for_spec_and_version(evm.spec_id(), version),
        );
    }
}

impl<'a> BlockExecutor for GnosisBlockExecutor<'a> {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm = evm2::Evm<'a, GnosisEvmTypes>;
    type TransactionResultWithState = GnosisTxResult;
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

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        let number = self.number();
        let spec = self.spec;
        for rewrite in spec.gnosis.bytecode_rewrites.iter().filter(|r| r.block == number) {
            self.rewrite_code(rewrite)?;
        }
        self.apply_finalize_change()?;
        self.inner.apply_pre_execution_changes()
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
    ) -> Result<GnosisTxResult, BlockExecutionError> {
        let (tx_env, tx) = transaction.into_parts();
        let signed: &TransactionSigned = tx.tx();
        let number = self.number();
        let base_fee: u64 = self.inner.evm.block().basefee.saturating_to();
        let free = self.spec.gnosis.free_service_txs.as_ref().is_some_and(|r| r.contains(&number))
            && is_zero_gas_price(signed);
        let effective_price = signed.effective_gas_price(Some(base_fee));
        let collected_per_gas = match self.spec.fee_collector(number) {
            Some(_) => u128::from(base_fee).min(effective_price),
            None => 0,
        };
        let blob_price: u128 = self.inner.evm.block().blob_basefee.saturating_to();
        let collected_blob_fee = match self.spec.fee_collector(number) {
            Some(_) if self.spec.blob_fees_collected(self.timestamp()) => {
                blob_price * u128::from(signed.blob_gas_used().unwrap_or_default())
            }
            _ => 0,
        };

        if free {
            self.set_base_fee_check(false);
        }
        let result = self.inner.execute_transaction_without_commit((tx_env, signed));
        if free {
            self.set_base_fee_check(true);
        }
        Ok(GnosisTxResult { inner: result?, collected_per_gas, collected_blob_fee })
    }

    fn commit_transaction(&mut self, output: GnosisTxResult) -> Result<GasOutput, BlockExecutionError> {
        let GnosisTxResult { inner, collected_per_gas, collected_blob_fee } = output;
        let before = self.inner.cumulative_gas_used;
        let gas = self.inner.commit_transaction(inner)?;
        let gas_used = self.inner.cumulative_gas_used - before;
        let fee = collected_per_gas * u128::from(gas_used) + collected_blob_fee;
        if fee > 0
            && let Some(collector) = self.spec.fee_collector(self.number())
        {
            self.credit([(collector, fee)])?;
        }
        Ok(gas)
    }

    fn receipts(&self) -> &[Receipt] {
        &self.inner.receipts
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<Receipt>, Option<BlockAccessList>), BlockExecutionError> {
        self.apply_block_rewards()?;
        self.apply_withdrawals()?;
        // With no Ethereum block reward and no native withdrawals, what is
        // left is EIP-7685's requests.
        let (output, bal) = self.inner.finish_with_block_access_list()?;
        Ok((output.into(), bal.map(Into::into)))
    }
}

/// Creates [`GnosisBlockExecutor`]s and Gnosis EVMs.
#[derive(Clone, Debug)]
pub struct GnosisBlockExecutorFactory {
    spec: Arc<GnosisChainSpec>,
    evm_factory: GnosisEvmFactory,
    receipt_builder: RethReceiptBuilder,
}

impl BlockExecutorFactory for GnosisBlockExecutorFactory {
    type EvmFactory = GnosisEvmFactory;
    type EvmTypes = GnosisEvmTypes;
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm<'a> = evm2::Evm<'a, GnosisEvmTypes>;
    type EvmEnv = EthEvmEnv<GnosisEvmTypes>;
    type ExecutionCtx<'a>
        = EthBlockExecutionCtx<'a>
    where
        Self: 'a;
    type Executor<'a>
        = GnosisBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: Self::Evm<'a>, ctx: EthBlockExecutionCtx<'a>) -> GnosisBlockExecutor<'a>
    where
        Self: 'a,
    {
        let rules = EthBlockRules {
            base_block_reward: None,
            dao_fork_transition: false,
            deposit_contract_address: self.spec.deposit_contract().map(|c| c.address),
            max_blob_gas_per_block: None,
        };
        let inner_ctx = evm2_eth::EthBlockExecutionCtx {
            tx_count_hint: ctx.tx_count_hint,
            parent_hash: ctx.parent_hash,
            parent_beacon_block_root: ctx.parent_beacon_block_root,
            // AuRa produced no uncles.
            ommers: Cow::Borrowed(&[]),
            withdrawals: None,
        };
        GnosisBlockExecutor {
            inner: evm2_eth::EthBlockExecutor::new(evm, inner_ctx, rules, Receipts(&self.receipt_builder)),
            spec: &self.spec,
            withdrawals: ctx.withdrawals,
        }
    }

    fn evm_factory(&self) -> &GnosisEvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<GnosisEvmTypes>) -> evm2::Evm<'a, GnosisEvmTypes>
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

/// Builds Gnosis blocks the way Ethereum's are built (for development
/// chains; megarpc doesn't build blocks for real ones).
#[derive(Clone, Debug)]
pub struct GnosisBlockAssembler {
    inner: EthBlockAssembler<GnosisChainSpec>,
}

impl BlockAssembler<GnosisBlockExecutorFactory> for GnosisBlockAssembler {
    type Block = GnosisBlock;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, GnosisBlockExecutorFactory, GnosisHeader>,
    ) -> Result<GnosisBlock, BlockExecutionError> {
        let parent = SealedHeader::new(input.parent.header().inner.clone(), input.parent.hash());
        let input = BlockAssemblerInput::<GnosisBlockExecutorFactory, Header>::new(
            input.evm_env,
            input.execution_ctx,
            &parent,
            input.transactions,
            input.output,
            input.execution_state,
            input.state_provider,
            input.state_root,
            input.block_access_list_hash,
        );
        Ok(crate::engine::from_ethereum(self.inner.assemble_block(input, None, None, None)?))
    }
}

/// Gnosis's EVM configuration.
#[derive(Clone, Debug)]
pub struct GnosisEvmConfig {
    executor_factory: GnosisBlockExecutorFactory,
    assembler: GnosisBlockAssembler,
}

impl GnosisEvmConfig {
    pub fn new(spec: Arc<GnosisChainSpec>) -> Self {
        Self {
            assembler: GnosisBlockAssembler { inner: EthBlockAssembler::new(spec.clone()) },
            executor_factory: GnosisBlockExecutorFactory {
                spec,
                evm_factory: GnosisEvmFactory,
                receipt_builder: RethReceiptBuilder::default(),
            },
        }
    }

    pub fn chain_spec(&self) -> &Arc<GnosisChainSpec> {
        &self.executor_factory.spec
    }

    /// Ethereum's spec for the block, except that Constantinople without
    /// Petersburg (blocks 1,604,400 to 2,508,799) runs as Petersburg
    /// (Constantinople's opcodes and gas schedule) with EIP-1283's SSTORE:
    /// evm2 has no such fork, and reth would run those blocks as Byzantium.
    fn spec_at(&self, number: u64, timestamp: u64) -> SpecId {
        let spec = &*self.executor_factory.spec;
        if spec.ethereum_fork_activation(EthereumHardfork::Constantinople).active_at_block(number)
            && !spec.is_petersburg_active_at_block(number)
        {
            return SpecId::PETERSBURG;
        }
        spec_id_by_timestamp_and_block_number(spec, timestamp, number)
    }

    fn blob_params(&self, timestamp: u64) -> Option<BlobParams> {
        self.executor_factory.spec.blob_params_at_timestamp(timestamp)
    }

    /// The EVM environment for a block, from its Ethereum block environment.
    /// Gnosis's differences: EIP-1283 in its window, and no contract size
    /// limit before Shanghai.
    fn evm_env_for(&self, block: evm2::env::BlockEnv) -> EthEvmEnv<GnosisEvmTypes> {
        let number: u64 = block.number.saturating_to();
        let timestamp: u64 = block.timestamp.saturating_to();
        let spec = self.spec_at(number, timestamp);
        let gnosis = &self.executor_factory.spec.gnosis;
        let factory = &self.executor_factory.evm_factory;
        let mut version = factory.version(spec, self.executor_factory.spec.chain_id());
        if let Some(blob_params) = self.blob_params(timestamp) {
            version.max_blobs_per_tx = blob_params.max_blobs_per_tx as usize;
        }
        if gnosis.max_code_size_from.is_some_and(|from| timestamp < from) {
            version.features.remove(EvmFeatures::CODE_SIZE_CHECK);
        }
        let eip1283 = gnosis.eip1283.as_ref().is_some_and(|window| window.contains(&number));
        EthEvmEnv::new_with_version(spec, block.with_ext(GnosisBlockEnv { eip1283 }), version)
    }
}

/// The blob base fee from a header's excess blob gas.
fn blob_basefee(excess_blob_gas: Option<u64>, blob_params: Option<BlobParams>) -> U256 {
    excess_blob_gas
        .zip(blob_params)
        .map(|(excess, params)| U256::from(params.calc_blob_fee(excess)))
        .unwrap_or_default()
}

/// A header's Ethereum block environment.
fn block_env<H: BlockHeader>(header: &H, blob_params: Option<BlobParams>) -> evm2::env::BlockEnv {
    BlockEnvExt {
        number: U256::from(header.number()),
        beneficiary: header.beneficiary(),
        timestamp: U256::from(header.timestamp()),
        gas_limit: U256::from(header.gas_limit()),
        basefee: U256::from(header.base_fee_per_gas().unwrap_or_default()),
        difficulty: header.difficulty(),
        prevrandao: header.mix_hash().map(|hash| U256::from_be_bytes(hash.0)).unwrap_or_default(),
        blob_basefee: blob_basefee(header.excess_blob_gas(), blob_params),
        slot_num: U256::from(header.slot_number().unwrap_or_default()),
        ..Default::default()
    }
}

impl ConfigureEvm for GnosisEvmConfig {
    type Primitives = GnosisPrimitives;
    type Error = std::convert::Infallible;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = GnosisBlockExecutorFactory;
    type BlockAssembler = GnosisBlockAssembler;

    fn block_executor_factory(&self) -> &GnosisBlockExecutorFactory {
        &self.executor_factory
    }

    fn block_assembler(&self) -> &GnosisBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &GnosisHeader) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(self.evm_env_for(block_env(header, self.blob_params(header.timestamp()))))
    }

    fn next_evm_env(
        &self,
        parent: &GnosisHeader,
        attributes: &NextBlockEnvAttributes,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let spec = &*self.executor_factory.spec;
        let base_fee = spec.next_block_base_fee(parent, attributes.timestamp).unwrap_or_default();
        let blob_params = self.blob_params(attributes.timestamp);
        let header = Header {
            beneficiary: attributes.suggested_fee_recipient,
            timestamp: attributes.timestamp,
            number: parent.number() + 1,
            gas_limit: attributes.gas_limit,
            base_fee_per_gas: Some(base_fee),
            mix_hash: attributes.prev_randao,
            slot_number: attributes.slot_number,
            excess_blob_gas: parent.maybe_next_block_excess_blob_gas(blob_params).or_else(|| blob_params.map(|_| 0)),
            ..Default::default()
        };
        Ok(self.evm_env_for(block_env(&header, blob_params)))
    }

    fn context_for_block<'a>(
        &self,
        block: &'a SealedBlock<GnosisBlock>,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        Ok(EthBlockExecutionCtx {
            tx_count_hint: Some(block.body().transactions.len()),
            parent_hash: block.header().parent_hash(),
            parent_beacon_block_root: block.header().parent_beacon_block_root(),
            // AuRa produced no uncles.
            ommers: &[],
            withdrawals: block.body().withdrawals.as_ref().map(|w| Cow::Borrowed(w.as_slice())),
            extra_data: block.header().extra_data().clone(),
            slot_number: block.header().slot_number(),
        })
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<GnosisHeader>,
        attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        Ok(EthBlockExecutionCtx {
            tx_count_hint: None,
            parent_hash: parent.hash(),
            parent_beacon_block_root: attributes.parent_beacon_block_root,
            ommers: &[],
            withdrawals: attributes.withdrawals.map(|w| Cow::Owned(w.into_inner())),
            extra_data: attributes.extra_data,
            slot_number: attributes.slot_number,
        })
    }
}

impl ConfigureEngineEvm<ExecutionData> for GnosisEvmConfig {
    /// As reth's Ethereum configuration, on Gnosis's chain spec.
    fn evm_env_for_payload(&self, payload: &ExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        let timestamp = payload.payload.timestamp();
        let blob_params = self.blob_params(timestamp);
        let merged = self.executor_factory.spec.is_paris_active_at_block(payload.payload.block_number());
        let randao = U256::from_be_bytes(payload.payload.as_v1().prev_randao.0);
        let block = BlockEnvExt {
            number: U256::from(payload.payload.block_number()),
            beneficiary: payload.payload.fee_recipient(),
            timestamp: U256::from(timestamp),
            gas_limit: U256::from(payload.payload.gas_limit()),
            basefee: U256::from(payload.payload.saturated_base_fee_per_gas()),
            difficulty: if merged { U256::ZERO } else { randao },
            prevrandao: randao,
            blob_basefee: blob_basefee(payload.payload.excess_blob_gas(), blob_params),
            slot_num: U256::from(payload.payload.as_v4().map(|v4| v4.slot_number).unwrap_or_default()),
            ..Default::default()
        };
        Ok(self.evm_env_for(block))
    }

    fn context_for_payload<'a>(&self, payload: &'a ExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        Ok(EthBlockExecutionCtx {
            tx_count_hint: Some(payload.payload.transactions().len()),
            parent_hash: payload.parent_hash(),
            parent_beacon_block_root: payload.sidecar.parent_beacon_block_root(),
            ommers: &[],
            withdrawals: payload.payload.withdrawals().map(|w| Cow::Borrowed(w.as_slice())),
            extra_data: payload.payload.as_v1().extra_data.clone(),
            slot_number: payload.payload.as_v4().map(|v4| v4.slot_number),
        })
    }

    fn tx_iterator_for_payload(&self, payload: &ExecutionData) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let txs = payload.payload.transactions().clone();
        let convert = |tx: Bytes| {
            let tx = TransactionSigned::decode_2718_exact(tx.as_ref()).map_err(AnyError::new)?;
            let signer = tx.try_recover().map_err(AnyError::new)?;
            Ok::<_, AnyError>(ExecutableRecoveredTx::new(tx.with_signer(signer)))
        };
        Ok((txs, convert))
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::transaction::Recovered;
    use alloy_consensus::{Signed, TxLegacy};
    use alloy_primitives::{Address, Signature, TxKind, U256, hex};
    use evm2::evm::InMemoryDB;
    use reth_evm::Evm as _;

    use super::*;

    /// Runs `code` with storage slot 0 holding `original`, in block
    /// `number`, and returns (execution gas spent before refunds, refund
    /// applied).
    fn sstore_gas(code: &str, original: u64, number: u64) -> (u64, u64) {
        let contract = Address::repeat_byte(0xc0);
        let caller = Address::repeat_byte(0xca);
        let mut db = InMemoryDB::default();
        let code = Bytecode::new_raw(hex::decode(code).unwrap().into());
        db.insert_account_info(&contract, AccountInfo::empty().with_code(code));
        db.insert_account_storage(&contract, &U256::ZERO, &U256::from(original));
        db.insert_account_info(&caller, AccountInfo::empty().with_balance(U256::from(10u64).pow(U256::from(18))));

        let config = GnosisEvmConfig::new(crate::chainspec::GNOSIS.clone());
        let mut header = GnosisHeader::default();
        header.inner.number = number;
        header.inner.gas_limit = 10_000_000;
        let env = config.evm_env(&header).unwrap();
        let mut evm = config.evm_with_env(db, env);
        let tx = TxLegacy {
            to: TxKind::Call(contract),
            gas_limit: 1_000_000,
            gas_price: 0,
            chain_id: Some(100),
            ..Default::default()
        };
        let tx = TransactionSigned::Legacy(Signed::new_unhashed(tx, Signature::new(U256::ZERO, U256::ZERO, false)));
        let tx = config.tx_env(Recovered::new_unchecked(tx, caller));
        let result = evm.transact_result(&tx).unwrap();
        assert!(result.is_success(), "{result:?}");
        (result.total_gas_spent - 21_000, result.refunded)
    }

    /// EIP-1283's test cases: code, gas used, refund, original value.
    const EIP1283_CASES: &[(&str, u64, u64, u64)] = &[
        ("60006000556000600055", 412, 0, 0),
        ("60006000556001600055", 20212, 0, 0),
        ("60016000556000600055", 20212, 19800, 0),
        ("60016000556002600055", 20212, 0, 0),
        ("60016000556001600055", 20212, 0, 0),
        ("60006000556000600055", 5212, 15000, 1),
        ("60006000556001600055", 5212, 4800, 1),
        ("60006000556002600055", 5212, 0, 1),
        ("60026000556000600055", 5212, 15000, 1),
        ("60026000556003600055", 5212, 0, 1),
        ("60026000556001600055", 5212, 4800, 1),
        ("60026000556002600055", 5212, 0, 1),
        ("60016000556000600055", 5212, 15000, 1),
        ("60016000556002600055", 5212, 0, 1),
        ("60016000556001600055", 412, 0, 1),
        ("600160005560006000556001600055", 40218, 19800, 0),
        ("600060005560016000556000600055", 10218, 19800, 1),
    ];

    #[test]
    fn sstore_follows_eip1283_in_its_window() {
        for &(code, used, refund, original) in EIP1283_CASES {
            let (spent, refunded) = sstore_gas(code, original, 1_604_400);
            assert_eq!(spent, used, "{code} from {original}: gas");
            // At most half the gas spent is refunded (pre-London).
            assert_eq!(refunded, refund.min((spent + 21_000) / 2), "{code} from {original}: refund");
        }
    }

    #[test]
    fn constantinople_runs_as_petersburg_only_in_the_window() {
        let config = GnosisEvmConfig::new(crate::chainspec::GNOSIS.clone());
        let at = |number| {
            let mut header = GnosisHeader::default();
            header.inner.number = number;
            let env = config.evm_env(&header).unwrap();
            (env.spec, env.block.ext.eip1283)
        };
        assert_eq!(at(1_604_399), (SpecId::BYZANTIUM, false));
        assert_eq!(at(1_604_400), (SpecId::PETERSBURG, true));
        assert_eq!(at(2_508_799), (SpecId::PETERSBURG, true));
        assert_eq!(at(2_508_800), (SpecId::PETERSBURG, false));
        // After the window, Petersburg's SSTORE: 20000 for 0 -> 1, then
        // 5000 for 1 -> 0 with a 15000 refund.
        let (spent, _) = sstore_gas("60016000556000600055", 0, 2_508_800);
        assert_eq!(spent, 12 + 20_000 + 5_000);
    }

    #[test]
    fn no_contract_size_limit_before_shanghai() {
        let config = GnosisEvmConfig::new(crate::chainspec::GNOSIS.clone());
        let mut header = GnosisHeader::default();
        header.inner.number = 29_000_000;
        assert!(!config.evm_env(&header).unwrap().version.feature(EvmFeatures::CODE_SIZE_CHECK));
        header.inner.timestamp = config.chain_spec().gnosis.max_code_size_from.unwrap();
        assert!(config.evm_env(&header).unwrap().version.feature(EvmFeatures::CODE_SIZE_CHECK));
    }
}
