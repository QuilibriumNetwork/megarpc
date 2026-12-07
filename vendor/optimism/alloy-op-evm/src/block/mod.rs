//! Block executor for Optimism.
//!
//! megarpc: [`OpBlockExecutor`] implements reth v2.11's evm2-based [`BlockExecutor`] over
//! [`OpEvm`] (op-revm on evm2), with upstream's OP block rules:
//!
//! - before the transactions: the EIP-2935 parent block hash and EIP-4788 beacon root system calls
//!   (from Isthmus and Ecotone, which activate Prague and Cancun) and the create2 deployer that
//!   Canyon force-deploys;
//! - per transaction: Regolith's exemption of deposits from the block gas check before it, Jovian's
//!   DA footprint limit for non-deposits and the activation blocks that may hold deposits only;
//! - receipts: a deposit's carries its sender's nonce before it (from Regolith) and the deposit
//!   receipt version (from Canyon);
//! - after them: nothing (OP has no block rewards, withdrawals processing or EIP-7685 requests),
//!   and the block's blob gas used is its DA footprint (from Jovian).
//!
//! - Lagoon's post-exec (SDM) refunds: a block's refunds are verified against its post-exec
//!   transaction and settled as upstream settles them; a producing block refunds nothing, as under
//!   upstream's default policy (see [`crate::post_exec`]).

mod canyon;
pub mod receipt_builder;
#[cfg(test)]
mod tests;

use crate::{
    OpEvmEnv, OpEvmFactory,
    error::map_op_transaction_error,
    post_exec::{
        PostExecAdjustment, PostExecExecutorExt, PostExecMode, PostExecState, PreRefundGasUsed,
    },
};
use alloy_consensus::{Eip658Value, Transaction, TransactionEnvelope, transaction::TxHashRef};
use alloy_eips::{
    Encodable2718, Typed2718,
    eip7685::Requests,
    eip7928::{BlockAccessIndex, BlockAccessList},
};
use alloy_op_hardforks::OpHardforks;
use alloy_primitives::{Address, B256, Bytes, U256};
use canyon::create2_deployer_change;
use evm2::{
    TxResultWithState,
    block::ethereum::execution::{commit_detached_transaction, commit_pending_state},
    evm::{
        AccountInfo, BEACON_ROOTS_ADDRESS, Bal, DynDatabase, HISTORY_STORAGE_ADDRESS, PendingState,
        SystemTx,
    },
};
use op_alloy::consensus::{OpDepositReceipt, OpTransaction, POST_EXEC_TX_TYPE_ID, SDMGasEntry};
use op_revm::{
    DEPOSIT_TRANSACTION_TYPE, L1BlockInfo, OpEvm, OpEvmTypes, OpSpecId, OpTxEnvelope,
    constants::{BASE_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT},
    encoded_tx_da_footprint, tx_da_footprint,
};
use receipt_builder::OpReceiptBuilder;
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockExecutorFactory,
    BlockTransactionResult, BlockValidationError, ExecutorTx, FromRecoveredTx, GasOutput,
    InternalBlockExecutionError, ReceiptBuilderCtx, RecoveredTx, StateUpdate,
};
use reth_execution_types::{BlockExecutionResult, BlockState};
use std::sync::Arc;

pub use receipt_builder::OpAlloyReceiptBuilder;

fn validation_error(err: OpBlockExecutionError) -> BlockExecutionError {
    BlockExecutionError::Validation(BlockValidationError::other(err))
}

/// Returns whether `err` shows that the block's transactions are invalid, rather than a failure of
/// the node that executes it.
///
/// A derived block that fails with such an error is replaced with its deposits-only block. The
/// fault proof program and op-reth's payload builder both decide with this function, so that they
/// replace the same blocks. A node-local failure classified as invalid would derive a wrong
/// deposits-only block, so every other error is not.
pub fn is_invalid_payload_error(err: &BlockExecutionError) -> bool {
    // Exhaustive, so a new variant must be classified: one that defaults to node-local would stall
    // derivation on every node.
    match err {
        BlockExecutionError::Validation(validation) => match validation {
            BlockValidationError::InvalidTx { .. }
            | BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas { .. }
            | BlockValidationError::BlockGasExceeded => true,
            // The OP executor boxes only `OpBlockExecutionError` into `Other`. Any other type is
            // unclassified and so node-local.
            BlockValidationError::Other(err) => {
                err.downcast_ref::<OpBlockExecutionError>().is_some_and(|err| match err {
                    OpBlockExecutionError::TransactionDaFootprintAboveGasLimit { .. }
                    | OpBlockExecutionError::UnexpectedNonDepositTxInForkActivationBlock
                    | OpBlockExecutionError::InvalidPostExecPayload(_)
                    | OpBlockExecutionError::PostExecSettlementUnderflow { .. } => true,
                })
            }
            BlockValidationError::EVM { .. }
            | BlockValidationError::IncrementBalanceFailed
            | BlockValidationError::TransactionBlobGasMoreThanAvailableBlockBlobGas { .. }
            | BlockValidationError::MissingParentBeaconBlockRoot
            | BlockValidationError::CancunGenesisParentBeaconBlockRootNotZero { .. }
            | BlockValidationError::BeaconRootContractCall { .. }
            | BlockValidationError::BlockHashContractCall { .. }
            | BlockValidationError::WithdrawalRequestsContractCall { .. }
            | BlockValidationError::ConsolidationRequestsContractCall { .. }
            | BlockValidationError::DepositRequestDecode(_) => false,
        },
        BlockExecutionError::Internal(
            InternalBlockExecutionError::EVM { .. } | InternalBlockExecutionError::Other(_),
        ) => false,
    }
}

/// Custom errors that can occur during OP block execution.
///
/// Each variant is caused by the block's transactions (see [`is_invalid_payload_error`]). A failure
/// of the node, such as a database read, must use [`BlockExecutionError::other`] instead.
#[derive(Debug, thiserror::Error)]
pub enum OpBlockExecutionError {
    /// Transaction DA footprint exceeds available block DA footprint.
    #[error(
        "transaction DA footprint exceeds available block DA footprint. transaction_da_footprint: {transaction_da_footprint}, available_block_da_footprint: {available_block_da_footprint}"
    )]
    TransactionDaFootprintAboveGasLimit {
        /// The DA footprint of the transaction to execute.
        transaction_da_footprint: u64,
        /// The available block DA footprint.
        available_block_da_footprint: u64,
    },

    /// A fork-activation block at or after Jovian, which must contain only deposit transactions,
    /// contained a non-deposit (user) transaction.
    #[error("unexpected non-deposit transactions in fork activation block")]
    UnexpectedNonDepositTxInForkActivationBlock,

    /// The block contained an invalid post-exec payload.
    #[error("invalid post-exec payload: {0}")]
    InvalidPostExecPayload(String),

    /// Canonical post-exec settlement would underflow an account balance.
    #[error("canonical post-exec settlement underflow for {address}: delta {delta}")]
    PostExecSettlementUnderflow {
        /// Account whose balance would underflow.
        address: Address,
        /// Delta that could not be removed from the account.
        delta: U256,
    },
}

/// Context for OP block execution.
#[derive(Debug, Default, Clone)]
pub struct OpBlockExecutionCtx {
    /// Parent block hash.
    pub parent_hash: B256,
    /// Whether this block is the activation block of some fork at or after Jovian, which must
    /// contain only deposit transactions.
    ///
    /// Compute via [`OpHardforks::is_no_user_tx_activation_block`] where the parent timestamp is
    /// available; `false` skips the executor's check.
    pub no_user_tx_activation_block: bool,
    /// Parent beacon block root.
    pub parent_beacon_block_root: Option<B256>,
    /// The block's extra data.
    pub extra_data: Bytes,
    /// Canonical post-exec execution mode for this block.
    pub post_exec_mode: PostExecMode,
}

/// An executed OP transaction whose state changes are not committed yet.
#[derive(Debug)]
pub struct OpTransactionResultWithState<Ty> {
    /// The result, with its gas canonicalized for any post-exec refund.
    result: TxResultWithState<OpEvmTypes>,
    tx_type: Ty,
    is_deposit: bool,
    /// Whether the transaction is a post-exec transaction (never executed by the EVM).
    is_post_exec: bool,
    /// The depositor's nonce before the transaction, for a deposit from Regolith on.
    depositor_nonce: Option<u64>,
    /// The transaction's DA footprint, from Jovian on.
    da_footprint: u64,
    /// Gas used by EVM execution before any post-exec (SDM) refund — the "real compute" performed.
    evm_gas_used: u64,
    /// Canonical post-exec adjustment, if any.
    post_exec: Option<PostExecAdjustment>,
}

impl<Ty> OpTransactionResultWithState<Ty> {
    /// Returns whether the transaction is a deposit.
    pub const fn is_deposit(&self) -> bool {
        self.is_deposit
    }

    /// Returns whether the transaction is a post-exec transaction.
    pub const fn is_post_exec(&self) -> bool {
        self.is_post_exec
    }

    /// Returns the transaction's DA footprint (zero before Jovian and for deposits).
    pub const fn da_footprint(&self) -> u64 {
        self.da_footprint
    }

    /// Returns the canonical post-exec adjustment of the transaction, if any.
    pub const fn post_exec(&self) -> Option<&PostExecAdjustment> {
        self.post_exec.as_ref()
    }
}

impl<Ty> PreRefundGasUsed for OpTransactionResultWithState<Ty> {
    fn evm_gas_used(&self) -> u64 {
        self.evm_gas_used
    }
}

impl<Ty> BlockTransactionResult<OpEvmTypes> for OpTransactionResultWithState<Ty> {
    fn result(&self) -> &TxResultWithState<OpEvmTypes> {
        &self.result
    }

    fn into_result(self) -> TxResultWithState<OpEvmTypes> {
        self.result
    }
}

type StateUpdateHook = Option<Box<dyn FnMut(StateUpdate) + Send>>;

/// Sends `state` to the state update hook, if one is installed.
fn emit_state(hook: &mut StateUpdateHook, state: StateUpdate) {
    if let Some(hook) = hook.as_mut() {
        hook(state);
    }
}

/// Block executor for Optimism.
pub struct OpBlockExecutor<'a, R: OpReceiptBuilder, Spec> {
    /// Spec.
    pub spec: Spec,
    /// Receipt builder.
    pub receipt_builder: R,
    /// Context for block execution.
    pub ctx: OpBlockExecutionCtx,
    /// The EVM used by executor.
    pub evm: OpEvm<'a>,
    /// Receipts of executed transactions.
    pub receipts: Vec<R::Receipt>,
    /// Total gas used by executed transactions.
    pub gas_used: u64,
    /// Total pre-refund EVM gas (real compute) across executed txs, before any post-exec (SDM)
    /// refund. Bounded by the block gas limit; equals [`Self::gas_used`] with SDM off, greater
    /// otherwise.
    pub evm_gas_used: u64,
    /// Da footprint.
    ///
    /// This is only set for blocks post-Jovian activation.
    /// See [DA footprint block limit spec](https://github.com/ethereum-optimism/specs/blob/main/specs/protocol/jovian/exec-engine.md#da-footprint-block-limit)
    pub da_footprint_used: u64,
    /// Whether Regolith hardfork is active.
    pub is_regolith: bool,
    /// Post-exec execution state (mode and producer/verifier working state).
    pub post_exec: PostExecState,
    /// Block index of this executor's first transaction (non-zero after
    /// [`Self::resume_at_tx_index`]).
    first_tx_index: u64,
    /// State changes committed so far in this block.
    block_state: BlockState,
    /// Hook streaming committed state changes, such as to the sparse-trie state-root task.
    state_update_hook: StateUpdateHook,
}

impl<R: OpReceiptBuilder, Spec> core::fmt::Debug for OpBlockExecutor<'_, R, Spec> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpBlockExecutor")
            .field("ctx", &self.ctx)
            .field("gas_used", &self.gas_used)
            .field("da_footprint_used", &self.da_footprint_used)
            .field("is_regolith", &self.is_regolith)
            .finish_non_exhaustive()
    }
}

impl<'a, R, Spec> OpBlockExecutor<'a, R, Spec>
where
    R: OpReceiptBuilder,
    Spec: OpHardforks,
{
    /// Creates a new [`OpBlockExecutor`].
    pub fn new(evm: OpEvm<'a>, ctx: OpBlockExecutionCtx, spec: Spec, receipt_builder: R) -> Self {
        let timestamp = evm.block().timestamp.saturating_to();
        let post_exec = PostExecState::new(ctx.post_exec_mode.clone());
        Self {
            is_regolith: spec.is_regolith_active_at_timestamp(timestamp),
            evm,
            spec,
            receipt_builder,
            receipts: Vec::new(),
            gas_used: 0,
            evm_gas_used: 0,
            da_footprint_used: 0,
            post_exec,
            first_tx_index: 0,
            ctx,
            block_state: BlockState::new(),
            state_update_hook: None,
        }
    }

    /// Returns the state changes committed so far in this block.
    pub const fn block_state(&self) -> &BlockState {
        &self.block_state
    }

    /// megarpc: commits an irregular state change made outside any transaction (a chain's own
    /// fork-activation installs, as Base's BaseTime at Denim), as Canyon's deployer is committed.
    pub fn commit_irregular_state(&mut self, state: &evm2::evm::PendingState) {
        let stream_state = self.state_update_hook.is_some();
        commit_pending_state(
            &mut self.evm,
            &mut self.block_state,
            stream_state,
            &mut |update| emit_state(&mut self.state_update_hook, update),
            state,
        );
    }

    /// Resumes the block at transaction index `first_tx_index`, after a prefix that another
    /// executor ran.
    ///
    /// The caller supplies the prefix's post-state as this executor's prestate and does not call
    /// [`BlockExecutor::apply_pre_execution_changes`], which the prefix already applied. In
    /// `Verify` mode the payload's entries for indexes below `first_tx_index` count as applied, so
    /// the prefix must have run against exactly those entries. Receipts and gas totals, including
    /// the block gas and DA admission budgets, cover only the transactions this executor runs.
    ///
    /// # Errors
    ///
    /// Returns the payload-level errors that
    /// [`BlockExecutor::apply_pre_execution_changes`] would have raised, or an error in `Produce`
    /// mode, whose produced entries can't be rebuilt from a prestate.
    pub fn resume_at_tx_index(&mut self, first_tx_index: u64) -> Result<(), BlockExecutionError> {
        if self.post_exec.is_producing() {
            return Err(BlockExecutionError::msg(
                "cannot resume a post-exec producer mid-block: its entries and refund state are lost",
            ));
        }
        if let Some(reason) = self.post_exec.invalid_reason() {
            return Err(validation_error(OpBlockExecutionError::InvalidPostExecPayload(
                String::from(reason),
            )));
        }
        let block_number = self.evm.block().number.saturating_to::<u64>();
        if let Some(reason) = self.post_exec.verify_block_number(block_number) {
            return Err(validation_error(OpBlockExecutionError::InvalidPostExecPayload(reason)));
        }
        self.first_tx_index = first_tx_index;
        self.post_exec.skip_verifier_entries_before(first_tx_index);
        Ok(())
    }

    /// Set the post-exec execution mode for the executor.
    #[must_use]
    pub fn with_post_exec_mode(mut self, post_exec_mode: PostExecMode) -> Self {
        self.set_post_exec_mode(post_exec_mode);
        self
    }

    /// Set the post-exec execution mode for the executor.
    ///
    /// This is primarily intended for tests and replay tooling that need to override the
    /// block-context default after construction.
    pub fn set_post_exec_mode(&mut self, post_exec_mode: PostExecMode) {
        self.post_exec = PostExecState::new(post_exec_mode);
    }

    /// Returns the accumulated post-exec entries (sequencer mode) without clearing them.
    pub const fn post_exec_entries(&self) -> &[SDMGasEntry] {
        self.post_exec.produced_entries()
    }

    /// Take the accumulated post-exec entries (sequencer mode).
    /// Returns the entries and clears the internal state.
    pub fn take_post_exec_entries(&mut self) -> Vec<SDMGasEntry> {
        self.post_exec.take_entries()
    }

    fn invalid_post_exec_payload(reason: impl Into<String>) -> BlockExecutionError {
        validation_error(OpBlockExecutionError::InvalidPostExecPayload(reason.into()))
    }

    fn verifier_post_exec_refund_for_tx(
        &self,
        tx_index: u64,
        is_deposit: bool,
        is_post_exec: bool,
        evm_gas_used: u64,
    ) -> Result<u64, BlockExecutionError> {
        // Entry-existence first: deposit and post-exec txs are called with this helper
        // unconditionally to validate their tx index against the payload, so we can only
        // raise the deposit/post-exec error when the payload actually targets them.
        let Some(refund) = self.post_exec.verifier_refund(tx_index) else {
            return Ok(0);
        };

        if is_deposit {
            return Err(Self::invalid_post_exec_payload(format!(
                "payload entry targets deposit tx index {tx_index}"
            )));
        }

        if is_post_exec {
            return Err(Self::invalid_post_exec_payload(format!(
                "payload entry targets post-exec tx index {tx_index}"
            )));
        }

        if refund > evm_gas_used {
            return Err(Self::invalid_post_exec_payload(format!(
                "payload refund {refund} exceeds evm_gas_used {evm_gas_used} for tx index {tx_index}"
            )));
        }

        Ok(refund)
    }

    /// The L1 block info of this block, as the transaction handlers loaded it (upstream caches
    /// its own copy in the executor).
    fn l1_block_info(&mut self, spec_id: OpSpecId) -> Result<L1BlockInfo, BlockExecutionError> {
        let number = self.evm.block().number;
        if self.evm.ext().l1_block_info.l2_block == Some(number) {
            return Ok(self.evm.ext().l1_block_info.clone());
        }
        let state = self.evm.state_mut();
        L1BlockInfo::try_fetch(
            &mut |address: Address, slot: U256| state.storage_slot_untracked(&address, &slot),
            number,
            spec_id,
        )
        .map_err(BlockExecutionError::other)
    }

    /// Computes the fee-settlement patch required after canonicalizing post-exec gas.
    ///
    /// The transaction has already charged the sender and paid fee recipients according to
    /// `evm_gas_used`. Lowering only the receipt's `gas_used` would leave those balance changes
    /// in place. This translates the refunded gas back into the exact per-recipient deltas
    /// [`Self::apply_post_exec_refund_to_state`] then applies before state is committed.
    fn post_exec_settlement_deltas(
        &mut self,
        tx: &R::Transaction,
        evm_gas_used: u64,
        post_exec_refund: u64,
        is_deposit: bool,
        is_post_exec: bool,
    ) -> Result<PostExecAdjustment, BlockExecutionError>
    where
        R::Transaction: Transaction + Encodable2718,
    {
        if is_deposit || is_post_exec || post_exec_refund == 0 {
            return Ok(PostExecAdjustment::default());
        }

        let gas_delta_u256 = U256::from(post_exec_refund);
        let basefee_u64: u64 = self.evm.block().basefee.saturating_to();
        let basefee = u128::from(basefee_u64);
        let spec_id = crate::spec_by_timestamp_after_bedrock(&self.spec, self.timestamp());
        let effective_gas_price = tx.effective_gas_price(Some(basefee_u64));
        // SDM/PostExec is only enabled on forks after Karst, which is already post-London.
        // A saturating_sub landing at zero is intentional and consensus-valid: a legacy tx
        // with a gas price equal to the basefee pays zero priority fee, so the beneficiary
        // delta below must be zero as well — we credit back only what the beneficiary
        // actually received for the refunded gas, which is the (effective_price - basefee)
        // component.
        let beneficiary_gas_price = effective_gas_price.saturating_sub(basefee);

        let base_fee_balance_delta = gas_delta_u256.saturating_mul(U256::from(basefee));
        let beneficiary_balance_delta =
            gas_delta_u256.saturating_mul(U256::from(beneficiary_gas_price));

        let canonical_gas_used = evm_gas_used.saturating_sub(post_exec_refund);
        let l1_block_info = self.l1_block_info(spec_id)?;
        let encoded = tx.encoded_2718();
        let raw_fee =
            l1_block_info.operator_fee_charge(encoded.as_ref(), U256::from(evm_gas_used), spec_id);
        let canonical_fee = l1_block_info.operator_fee_charge(
            encoded.as_ref(),
            U256::from(canonical_gas_used),
            spec_id,
        );
        let operator_fee_balance_delta = raw_fee.saturating_sub(canonical_fee);

        let sender_balance_delta = gas_delta_u256
            .saturating_mul(U256::from(effective_gas_price))
            .saturating_add(operator_fee_balance_delta);

        Ok(PostExecAdjustment {
            refund: post_exec_refund,
            sender_balance_delta,
            beneficiary_balance_delta,
            base_fee_balance_delta,
            operator_fee_balance_delta,
            settlement: Vec::new(),
        })
    }

    /// Applies `deltas` to the transaction's detached state: credits the sender, then debits the
    /// beneficiary, the base fee vault and the operator fee vault, as upstream patches revm's
    /// transaction state, so the result already carries the refund (tracers and commit conditions
    /// read it uncommitted). An account the transaction did not load is read from the committed
    /// state.
    ///
    /// megarpc: evm2 cannot keep an account's created and selfdestructed flags through a patch, so
    /// the patch of an account the transaction created or destroyed is returned instead, for the
    /// executor to commit right after the transaction.
    fn apply_post_exec_refund_to_state(
        &mut self,
        pending_state: &mut PendingState,
        sender: Address,
        deltas: &PostExecAdjustment,
    ) -> Result<Vec<(Address, AccountInfo, Option<AccountInfo>)>, BlockExecutionError> {
        let beneficiary = self.evm.block().beneficiary;
        // (address, original at the transaction boundary, after the transaction, patched)
        let mut patched: Vec<(Address, Option<AccountInfo>, AccountInfo, AccountInfo, bool)> =
            Vec::new();
        for (address, delta, credit) in [
            (sender, deltas.sender_balance_delta, true),
            (beneficiary, deltas.beneficiary_balance_delta, false),
            (BASE_FEE_RECIPIENT, deltas.base_fee_balance_delta, false),
            (OPERATOR_FEE_RECIPIENT, deltas.operator_fee_balance_delta, false),
        ] {
            if delta.is_zero() {
                continue;
            }
            let index = match patched.iter().position(|(entry, ..)| *entry == address) {
                Some(index) => index,
                None => {
                    let (original, after_tx, flagged) =
                        match pending_state.account_changes_for(&address) {
                            Some(changes) => (
                                changes.original.cloned(),
                                changes.current.cloned().unwrap_or_default(),
                                changes.created || changes.selfdestructed,
                            ),
                            None => {
                                let info = self
                                    .evm
                                    .state_mut()
                                    .account_info_untracked(&address)
                                    .map_err(BlockExecutionError::other)?;
                                (info.clone(), info.unwrap_or_default(), false)
                            }
                        };
                    patched.push((address, original, after_tx.clone(), after_tx, flagged));
                    patched.len() - 1
                }
            };
            let account = &mut patched[index].3;
            account.balance = if credit {
                account.balance.saturating_add(delta)
            } else {
                account.balance.checked_sub(delta).ok_or_else(|| {
                    validation_error(OpBlockExecutionError::PostExecSettlementUnderflow {
                        address,
                        delta,
                    })
                })?
            };
        }

        let mut deferred = Vec::new();
        for (address, original, after_tx, account, flagged) in patched {
            // Upstream marks each patched account touched, so EIP-161 clears one the patch
            // leaves empty.
            let account = (!account.is_empty()).then_some(account);
            if flagged {
                deferred.push((address, after_tx, account));
            } else {
                pending_state.insert_account(address, original, account);
            }
        }
        Ok(deferred)
    }

    fn timestamp(&self) -> u64 {
        self.evm.block().timestamp.saturating_to()
    }

    fn is_jovian(&self) -> bool {
        self.spec.is_jovian_active_at_timestamp(self.timestamp())
    }

    /// Runs a pre-block system call to `contract` and commits its state changes (upstream:
    /// alloy-evm's `SystemCaller`, which accepts a revert or halt).
    fn apply_system_call(
        &mut self,
        contract: Address,
        data: Bytes,
        error: impl FnOnce(String) -> BlockValidationError,
    ) -> Result<(), BlockExecutionError> {
        let executed = self
            .evm
            .system_call(SystemTx::new(contract, data))
            .map_err(|err| error(err.to_string()))?;
        let output = executed.detach();
        let stream_state = self.state_update_hook.is_some();
        let _ = commit_detached_transaction(
            &mut self.evm,
            &mut self.block_state,
            stream_state,
            &mut |state| emit_state(&mut self.state_update_hook, state),
            output,
        );
        Ok(())
    }

    /// The DA footprint of a transaction, from the L1 block predeploy's DA footprint gas scalar:
    /// over the encoding the transaction environment carries, or else over the transaction
    /// encoded here, as upstream does.
    fn jovian_da_footprint_estimation(
        &mut self,
        tx_env: &OpTxEnvelope,
        tx: &R::Transaction,
    ) -> Result<u64, BlockExecutionError>
    where
        R::Transaction: Encodable2718,
    {
        let state = self.evm.state_mut();
        let scalar: u64 =
            L1BlockInfo::fetch_da_footprint_gas_scalar(&mut |address: Address, slot: U256| {
                state.storage_slot_untracked(&address, &slot)
            })
            .map_err(BlockExecutionError::other)?
            .into();
        Ok(tx_env.enveloped_tx().map_or_else(
            || tx_da_footprint(tx, scalar),
            |encoded| encoded_tx_da_footprint(encoded, scalar),
        ))
    }
}

/// Validates a transaction's gas limit against the block's available gas. Before Regolith,
/// deposits are exempt.
fn validate_block_gas(
    transaction_gas_limit: u64,
    block_available_gas: u64,
    is_regolith: bool,
    is_deposit: bool,
) -> Result<(), BlockExecutionError> {
    // Pre-Regolith deposits are exempt from the available-block-gas check.
    if is_deposit && !is_regolith {
        return Ok(());
    }

    if transaction_gas_limit > block_available_gas {
        return Err(BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
            transaction_gas_limit,
            block_available_gas,
        }
        .into());
    }

    Ok(())
}

impl<'a, R, Spec> BlockExecutor for OpBlockExecutor<'a, R, Spec>
where
    R: OpReceiptBuilder<
        Transaction: Transaction + Typed2718 + Encodable2718 + TxHashRef + OpTransaction,
    >,
    Spec: OpHardforks,
    OpTxEnvelope: FromRecoveredTx<R::Transaction>,
{
    type Transaction = R::Transaction;
    type Receipt = R::Receipt;
    type Evm = OpEvm<'a>;
    type TransactionResultWithState =
        OpTransactionResultWithState<<R::Transaction as TransactionEnvelope>::TxType>;
    type BlockAccessList = Bal;

    fn evm(&self) -> &Self::Evm {
        &self.evm
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        &mut self.evm
    }

    fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.state_update_hook = Some(Box::new(hook));
        true
    }

    fn convert_block_access_list(
        block_access_list: &BlockAccessList,
    ) -> Result<Self::BlockAccessList, BlockExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Self::BlockAccessList>) {
        self.evm.state_mut().set_bal(block_access_list);
    }

    fn set_block_access_index(&mut self, index: BlockAccessIndex) {
        self.evm.state_mut().set_bal_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.evm.state_mut().enable_bal_builder();
        self.evm.state_mut().reset_bal_index();
    }

    fn take_block_access_list(&mut self) -> Option<BlockAccessList> {
        self.evm.state_mut().take_bal_builder().map(Into::into)
    }

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        if let Some(reason) = self.post_exec.invalid_reason() {
            return Err(Self::invalid_post_exec_payload(String::from(reason)));
        }
        let block_number: u64 = self.evm.block().number.saturating_to();
        if let Some(reason) = self.post_exec.verify_block_number(block_number) {
            return Err(Self::invalid_post_exec_payload(reason));
        }
        let timestamp = self.timestamp();

        // EIP-2935: store the parent hash in the history contract, from Prague (Isthmus) on.
        if self.spec.is_prague_active_at_timestamp(timestamp) && block_number != 0 {
            let parent_hash = self.ctx.parent_hash;
            self.apply_system_call(HISTORY_STORAGE_ADDRESS, parent_hash.0.into(), |message| {
                BlockValidationError::BlockHashContractCall { message }
            })?;
        }

        // EIP-4788: store the parent beacon block root, from Cancun (Ecotone) on.
        if self.spec.is_cancun_active_at_timestamp(timestamp) {
            let parent_beacon_block_root = self
                .ctx
                .parent_beacon_block_root
                .ok_or(BlockValidationError::MissingParentBeaconBlockRoot)?;
            if block_number == 0 {
                if !parent_beacon_block_root.is_zero() {
                    return Err(BlockValidationError::CancunGenesisParentBeaconBlockRootNotZero {
                        parent_beacon_block_root,
                    }
                    .into());
                }
            } else {
                self.apply_system_call(
                    BEACON_ROOTS_ADDRESS,
                    parent_beacon_block_root.0.into(),
                    |message| BlockValidationError::BeaconRootContractCall {
                        parent_beacon_block_root: Box::new(parent_beacon_block_root),
                        message,
                    },
                )?;
            }
        }

        // Ensure that the create2deployer is force-deployed at the canyon transition. Optimism
        // blocks will always have at least a single transaction in them (the L1 info transaction),
        // so we can safely assume that this will always be triggered upon the transition and that
        // the above check for empty blocks will never be hit on OP chains.
        if let Some(state) = create2_deployer_change(&self.spec, timestamp, &mut self.evm)
            .map_err(BlockExecutionError::other)?
        {
            let stream_state = self.state_update_hook.is_some();
            commit_pending_state(
                &mut self.evm,
                &mut self.block_state,
                stream_state,
                &mut |state| emit_state(&mut self.state_update_hook, state),
                &state,
            );
        }

        Ok(())
    }

    fn into_state(self) -> reth_evm::BundleState {
        self.block_state.into_bundle()
    }

    fn validate_transaction_gas_limit(
        &mut self,
        transaction_gas_limit: u64,
    ) -> Result<(), BlockExecutionError> {
        let block_available_gas =
            self.evm.block().gas_limit.saturating_to::<u64>().saturating_sub(self.evm_gas_used);
        validate_block_gas(transaction_gas_limit, block_available_gas, true, false)
    }

    fn execute_transaction_without_commit(
        &mut self,
        tx: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        let (tx_env, tx) = tx.into_parts();
        let ty = tx.tx().ty();
        let is_deposit = ty == DEPOSIT_TRANSACTION_TYPE;
        let is_post_exec = ty == POST_EXEC_TX_TYPE_ID;
        let tx_index = self.first_tx_index + self.receipts.len() as u64;

        // Since Jovian, fork-activation blocks must contain only deposit transactions — before,
        // the sequencer skipped user txs there by policy, but it wasn't a consensus rule. The
        // synthetic post-exec SDM tx is not a user tx, so it is allowed.
        if self.ctx.no_user_tx_activation_block && !is_deposit && !is_post_exec {
            return Err(validation_error(
                OpBlockExecutionError::UnexpectedNonDepositTxInForkActivationBlock,
            ));
        }

        let transaction_gas_limit = tx.tx().gas_limit();

        // Bound the block's *pre-refund* `evm_gas_used` (real compute) rather than canonical
        // `gas_used`, so SDM refunds can't admit more compute than the block gas limit allows.
        // Inducting off the declared gas limit (an upper bound on actual `evm_gas_used`) keeps the
        // pre-refund sum within the limit. Since `evm_gas_used >= gas_used`, this subsumes the
        // canonical block-gas-limit check; with SDM off the two are identical.
        let evm_gas_available =
            self.evm.block().gas_limit.saturating_to::<u64>().saturating_sub(self.evm_gas_used);
        validate_block_gas(transaction_gas_limit, evm_gas_available, self.is_regolith, is_deposit)?;

        if is_post_exec {
            let payload =
                tx.tx().as_post_exec().map(|tx| &tx.inner().payload).ok_or_else(|| {
                    Self::invalid_post_exec_payload(format!(
                        "transaction at index {tx_index} has post-exec type but no post-exec payload",
                    ))
                })?;
            if let Err(reason) = self.post_exec.verify_post_exec_tx(tx_index, payload) {
                return Err(Self::invalid_post_exec_payload(reason));
            }
            // Validates that no Verify payload entry targets this tx index; refund is always 0.
            self.verifier_post_exec_refund_for_tx(tx_index, false, true, 0)?;
            // Post-exec transactions are structural no-ops: they consume no gas, emit no logs,
            // and touch no state. The EVM never runs one.
            let mut result = TxResultWithState::<OpEvmTypes>::default();
            result.result.status = true;
            return Ok(OpTransactionResultWithState {
                result,
                tx_type: tx.tx().tx_type(),
                is_deposit: false,
                is_post_exec: true,
                depositor_nonce: None,
                da_footprint: 0,
                evm_gas_used: 0,
                post_exec: None,
            });
        }

        let da_footprint = if self.is_jovian() && !is_deposit {
            let da_footprint_available = self
                .evm
                .block()
                .gas_limit
                .saturating_to::<u64>()
                .saturating_sub(self.da_footprint_used);
            let tx_da_footprint = self.jovian_da_footprint_estimation(tx_env.inner(), tx.tx())?;
            if tx_da_footprint > da_footprint_available {
                return Err(validation_error(
                    OpBlockExecutionError::TransactionDaFootprintAboveGasLimit {
                        transaction_da_footprint: tx_da_footprint,
                        available_block_da_footprint: da_footprint_available,
                    },
                ));
            }
            tx_da_footprint
        } else {
            0
        };

        // The depositor's nonce before the deposit, for its receipt (post-Regolith deposits).
        let depositor_nonce = if self.is_regolith && is_deposit {
            let sender = *tx.signer();
            let account = self
                .evm
                .state_mut()
                .account_info_untracked(&sender)
                .map_err(BlockExecutionError::other)?
                .unwrap_or_default();
            Some(account.nonce)
        } else {
            None
        };

        let hash = *tx.tx().tx_hash();
        let mut result = self
            .evm
            .transact(&tx_env)
            .map(|executed| executed.detach())
            .map_err(|err| map_op_transaction_error(err, hash))?;

        let evm_gas_used = result.result.tx_gas_used();
        // A producing block refunds nothing: upstream's default refund policy
        // (`NullRefundPolicy`) is the only one ported.
        let post_exec_refund = if self.post_exec.is_producing() {
            0
        } else {
            self.verifier_post_exec_refund_for_tx(tx_index, is_deposit, false, evm_gas_used)?
        };
        let post_exec = if post_exec_refund > 0 {
            let sender = *tx.signer();
            let mut deltas = self.post_exec_settlement_deltas(
                tx.tx(),
                evm_gas_used,
                post_exec_refund,
                is_deposit,
                false,
            )?;
            deltas.settlement =
                self.apply_post_exec_refund_to_state(&mut result.pending_state, sender, &deltas)?;
            Some(deltas)
        } else {
            None
        };

        // Applies the post-exec refund to the result gas so `tx_gas_used()` reports canonical
        // gas. The EVM refund counter stays unchanged to avoid subtracting the refund twice.
        // EIP-7623 is part of `evm_gas_used`, so SDM applies after its floor and may reduce
        // canonical gas below that floor. Reducing both `total_gas_spent` and `floor_gas`
        // preserves this ordering.
        if post_exec_refund > 0 {
            result.result.total_gas_spent =
                result.result.total_gas_spent.saturating_sub(post_exec_refund);
            result.result.floor_gas = result.result.floor_gas.saturating_sub(post_exec_refund);
        }

        Ok(OpTransactionResultWithState {
            result,
            tx_type: tx.tx().tx_type(),
            is_deposit,
            is_post_exec: false,
            depositor_nonce,
            da_footprint,
            evm_gas_used,
            post_exec,
        })
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<GasOutput, BlockExecutionError> {
        let tx_index = self.first_tx_index + self.receipts.len() as u64;
        let OpTransactionResultWithState {
            result,
            tx_type,
            is_deposit,
            is_post_exec,
            depositor_nonce,
            da_footprint,
            evm_gas_used,
            post_exec,
        } = output;

        let stream_state = self.state_update_hook.is_some();
        let outcome = commit_detached_transaction(
            &mut self.evm,
            &mut self.block_state,
            stream_state,
            &mut |state| emit_state(&mut self.state_update_hook, state),
            result,
        );

        // The settlement of an account the transaction created or destroyed, after it.
        let post_exec_refund = post_exec.as_ref().map_or(0, |adjustment| adjustment.refund);
        if let Some(adjustment) = post_exec.filter(|adjustment| !adjustment.settlement.is_empty()) {
            let mut settlement = PendingState::default();
            for (address, after_tx, adjusted) in adjustment.settlement {
                settlement.insert_account(address, Some(after_tx), adjusted);
            }
            commit_pending_state(
                &mut self.evm,
                &mut self.block_state,
                stream_state,
                &mut |state| emit_state(&mut self.state_update_hook, state),
                &settlement,
            );
        }
        if !is_deposit && !is_post_exec && post_exec_refund > 0 {
            if let Some(entries) = self.post_exec.produced_entries_mut() {
                entries.push(SDMGasEntry { index: tx_index, gas_refund: post_exec_refund });
            }
        }
        if self.post_exec.is_verifying() && post_exec_refund > 0 {
            self.post_exec.consume_verifier_entry(tx_index);
        }

        let gas_used = outcome.tx_gas_used();
        let gas_output = GasOutput::new_with_regular(
            gas_used,
            outcome.execution_gas_spent(),
            outcome.state_gas_spent(),
        );
        // add canonical gas used
        self.gas_used += gas_used;
        // Accumulate pre-refund EVM gas (real compute); bounded against the block gas limit by the
        // admission check in `execute_transaction_without_commit`.
        self.evm_gas_used += evm_gas_used;

        // Update DA footprint if Jovian is active
        if self.is_jovian() && !is_deposit && !is_post_exec {
            self.da_footprint_used = self.da_footprint_used.saturating_add(da_footprint);
        }

        let is_canyon = self.spec.is_canyon_active_at_timestamp(self.timestamp());
        let receipt = match self.receipt_builder.build_receipt(ReceiptBuilderCtx {
            tx_type,
            result: outcome,
            cumulative_gas_used: self.gas_used,
        }) {
            Ok(receipt) => receipt,
            Err(ctx) => {
                let receipt = alloy_consensus::Receipt {
                    // Success flag was added in `EIP-658: Embedding transaction status code
                    // in receipts`.
                    status: Eip658Value::Eip658(ctx.result.is_success()),
                    cumulative_gas_used: self.gas_used,
                    logs: ctx.result.logs,
                };
                self.receipt_builder.build_deposit_receipt(OpDepositReceipt {
                    inner: receipt,
                    deposit_nonce: depositor_nonce,
                    // The deposit receipt version was introduced in Canyon to indicate an
                    // update to how receipt hashes should be computed when set. The state
                    // transition process ensures this is only set for post-Canyon deposit
                    // transactions.
                    deposit_receipt_version: (is_deposit && is_canyon).then_some(1),
                })
            }
        };
        self.receipts.push(receipt);

        Ok(gas_output)
    }

    fn receipts(&self) -> &[Self::Receipt] {
        &self.receipts
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<R::Receipt>, Option<BlockAccessList>), BlockExecutionError>
    {
        let indexes = self.post_exec.remaining_verifier_indexes();
        if !indexes.is_empty() {
            return Err(Self::invalid_post_exec_payload(format!(
                "{} unconsumed post-exec payload entries for tx indexes {:?}",
                indexes.len(),
                indexes,
            )));
        }

        if self.post_exec.missing_post_exec_tx() {
            return Err(Self::invalid_post_exec_payload(
                "post-exec payload present but block carries no post-exec tx",
            ));
        }

        // OP has no post-block balance increments: no block rewards, ommers or withdrawals to
        // credit (upstream applies alloy-evm's `post_block_balance_increments`, which are empty).
        let block_access_list = self.evm.state_mut().take_bal_builder().map(Into::into);
        Ok((
            BlockExecutionOutput::new(
                BlockExecutionResult {
                    receipts: self.receipts,
                    requests: Requests::default(),
                    gas_used: self.gas_used,
                    blob_gas_used: self.da_footprint_used,
                },
                self.block_state.into_bundle(),
            ),
            block_access_list,
        ))
    }
}

impl<R, Spec> PostExecExecutorExt for OpBlockExecutor<'_, R, Spec>
where
    R: OpReceiptBuilder,
    Spec: OpHardforks,
{
    fn post_exec_entries(&self) -> &[SDMGasEntry] {
        Self::post_exec_entries(self)
    }

    fn take_post_exec_entries(&mut self) -> Vec<SDMGasEntry> {
        Self::take_post_exec_entries(self)
    }

    fn resume_at_tx_index(&mut self, first_tx_index: u64) -> Result<(), BlockExecutionError> {
        Self::resume_at_tx_index(self, first_tx_index)
    }
}

/// Optimism block executor factory.
#[derive(Debug, Clone, Default, Copy)]
pub struct OpBlockExecutorFactory<
    R = OpAlloyReceiptBuilder,
    Spec = alloy_op_hardforks::OpChainHardforks,
> {
    /// Receipt builder.
    receipt_builder: R,
    /// Chain specification.
    spec: Spec,
    /// EVM factory.
    evm_factory: OpEvmFactory,
}

impl<R, Spec> OpBlockExecutorFactory<R, Spec> {
    /// Creates a new [`OpBlockExecutorFactory`] with the given spec, [`OpEvmFactory`], and
    /// [`OpReceiptBuilder`].
    pub const fn new(receipt_builder: R, spec: Spec, evm_factory: OpEvmFactory) -> Self {
        Self { receipt_builder, spec, evm_factory }
    }

    /// Exposes the receipt builder.
    pub const fn receipt_builder(&self) -> &R {
        &self.receipt_builder
    }

    /// Exposes the chain specification.
    pub const fn spec(&self) -> &Spec {
        &self.spec
    }
}

impl<R, Spec> BlockExecutorFactory for OpBlockExecutorFactory<R, Spec>
where
    R: OpReceiptBuilder<
        Transaction: Transaction
                         + Typed2718
                         + Encodable2718
                         + TxHashRef
                         + OpTransaction
                         + core::fmt::Debug
                         + Clone
                         + Send
                         + Sync
                         + 'static,
    >,
    Spec: OpHardforks,
    OpTxEnvelope: FromRecoveredTx<R::Transaction>,
{
    type EvmFactory = OpEvmFactory;
    type EvmTypes = OpEvmTypes;
    type Transaction = R::Transaction;
    type Receipt = R::Receipt;
    type Evm<'a> = OpEvm<'a>;
    type EvmEnv = OpEvmEnv;
    type ExecutionCtx<'a>
        = OpBlockExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = OpBlockExecutor<'a, &'a R, &'a Spec>
    where
        Self: 'a;

    fn create_executor<'a>(
        &'a self,
        evm: Self::Evm<'a>,
        ctx: Self::ExecutionCtx<'a>,
    ) -> Self::Executor<'a>
    where
        Self: 'a,
    {
        OpBlockExecutor::new(evm, ctx, &self.spec, &self.receipt_builder)
    }

    fn evm_factory(&self) -> &Self::EvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, evm_env: Self::EvmEnv) -> Self::Evm<'a>
    where
        DB: DynDatabase + 'a,
    {
        self.evm_factory.create_evm(db, evm_env)
    }
}
