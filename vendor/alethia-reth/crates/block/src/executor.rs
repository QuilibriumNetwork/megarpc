//! Taiko block executor integrating anchor pre-execution and tx filtering.
use std::sync::Arc;

use alloy_consensus::{Transaction, TransactionEnvelope, transaction::TxHashRef};
use alloy_eips::{
    eip7685::Requests,
    eip7928::{BlockAccessIndex, BlockAccessList},
};
use alloy_primitives::{Address, Bytes, U256, Uint};
use evm2::{
    block::ethereum::{
        EthTransactionResultWithState,
        execution::{commit_detached_transaction, map_transaction_error},
    },
    evm::{BEACON_ROOTS_ADDRESS, Bal, HISTORY_STORAGE_ADDRESS, SystemTx},
};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockValidationError, BundleState, CommitChanges,
    ExecutorTx, GasOutput, ReceiptBuilder, ReceiptBuilderCtx, RecoveredTx, StateUpdate,
};
use reth_execution_types::{BlockExecutionResult, BlockState};

use crate::factory::TaikoBlockExecutionCtx;
use alethia_reth_chainspec::spec::TaikoExecutorSpec;
use alethia_reth_evm::{
    alloy::{MAX_SYSTEM_CALL_GAS_LIMIT, TaikoAnchorEvm, TaikoZkGasEvm},
    evm::{TaikoEvm, TaikoEvmTypes},
    zk_gas::{ZK_GAS_LIMIT_ERR, is_zk_gas_limit_error, meter::ZkGasOutcome},
};
use alethia_reth_primitives::decode_shasta_basefee_sharing_pctg;

/// Dedicated block-execution error raised when a block hits the zk gas limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZkGasLimitExceeded;

impl std::fmt::Display for ZkGasLimitExceeded {
    /// Formats the dedicated zk gas limit error message.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(ZK_GAS_LIMIT_ERR)
    }
}

impl std::error::Error for ZkGasLimitExceeded {}

/// Dedicated block-execution error raised when imported `header.difficulty` does not match
/// the recomputed finalized block zk gas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkGasDifficultyMismatch {
    /// Difficulty carried by the imported block header.
    pub expected: U256,
    /// Finalized block zk gas recomputed during execution.
    pub got: U256,
}

impl std::fmt::Display for ZkGasDifficultyMismatch {
    /// Formats the dedicated zk gas difficulty mismatch message.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "zk gas header difficulty mismatch: expected {}, got {}", self.expected, self.got)
    }
}

impl std::error::Error for ZkGasDifficultyMismatch {}

/// Returns `true` when `error` represents the dedicated zk gas truncation condition.
pub fn is_zk_gas_limit_exceeded(error: &BlockExecutionError) -> bool {
    match error {
        BlockExecutionError::Internal(err) => err.is_other::<ZkGasLimitExceeded>(),
        _ => false,
    }
}

/// Returns `true` when `error` represents a zk gas difficulty commitment mismatch.
pub fn is_zk_gas_difficulty_mismatch(error: &BlockExecutionError) -> bool {
    match error {
        BlockExecutionError::Internal(err) => err.is_other::<ZkGasDifficultyMismatch>(),
        _ => false,
    }
}

/// Returns `true` when `error` is the kind of failure that prover-style execution tolerates for a
/// non-anchor transaction by skipping it: zk gas truncation, an invalid transaction, or a gas limit
/// exceeding the block's remaining gas.
///
/// This is the single definition of the recoverable error set. Upstream alethia-reth shares it
/// between the prover executor and the tx-list witness debug RPC, neither of which is part of this
/// port. Callers remain responsible for never applying it to the anchor transaction, which must
/// always be fatal.
pub fn is_recoverable_non_anchor_tx_error(error: &BlockExecutionError) -> bool {
    is_zk_gas_limit_exceeded(error)
        || matches!(
            error,
            BlockExecutionError::Validation(
                BlockValidationError::InvalidTx { .. }
                    | BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas { .. }
            )
        )
}

/// Hook receiving the state changes of committed transactions and system calls.
type StateUpdateHook = Option<Box<dyn FnMut(StateUpdate) + Send>>;

/// Block executor for Taiko network.
pub struct TaikoBlockExecutor<'a, Spec, R: ReceiptBuilder> {
    /// Reference to the specification object.
    spec: Spec,

    /// Context for block execution.
    pub ctx: TaikoBlockExecutionCtx<'a>,
    /// Inner EVM.
    evm: TaikoEvm<'a>,
    /// Receipt builder.
    receipt_builder: R,

    /// Receipts of executed transactions.
    receipts: Vec<R::Receipt>,
    /// Total gas used by transactions in this block.
    gas_used: u64,
    /// State changes committed so far in this block.
    block_state: BlockState,
    /// Hook streaming committed state changes, such as to the sparse-trie state-root task.
    state_update_hook: StateUpdateHook,
    /// Flag indicating that zk gas exhausted the block and later transactions must not run.
    zk_gas_exhausted: bool,
    /// Flag indicating whether the executor has been initialized with the anchor transaction info
    /// in `apply_pre_execution_changes`.
    evm_extra_execution_ctx_initialized: bool,
}

impl<'a, Spec, R> TaikoBlockExecutor<'a, Spec, R>
where
    Spec: Clone,
    R: ReceiptBuilder,
{
    /// Creates a new [`TaikoBlockExecutor`]
    pub fn new(mut evm: TaikoEvm<'a>, ctx: TaikoBlockExecutionCtx<'a>, spec: Spec, receipt_builder: R) -> Self {
        // The executor installs the authoritative anchor context in
        // `apply_pre_execution_changes`; replay-only derivation must stay off so a missing
        // initialization keeps failing loudly.
        evm.set_anchor_ctx_derivation_enabled(false);
        // The executor owns the per-transaction zk gas bracket (reset, intrinsic charge,
        // commit) in `execute_transaction_without_commit`; the per-transaction entry reset in
        // the EVM's handlers must stay off or it would wipe the intrinsic charged before the
        // transaction runs.
        evm.set_per_transact_zk_gas_reset_enabled(false);
        Self {
            evm,
            ctx,
            receipts: Vec::new(),
            gas_used: 0,
            block_state: BlockState::new(),
            state_update_hook: None,
            zk_gas_exhausted: false,
            spec,
            receipt_builder,
            evm_extra_execution_ctx_initialized: false,
        }
    }

    /// Returns the state changes committed so far in this block.
    pub const fn block_state(&self) -> &BlockState {
        &self.block_state
    }

    /// Returns the dedicated truncation error used when zk gas exhausts the block.
    fn zk_gas_limit_error() -> BlockExecutionError {
        BlockExecutionError::other(ZkGasLimitExceeded)
    }

    /// Synchronizes the finalized zk gas total from the EVM meter into the execution
    /// context that the assembler later reads.
    fn sync_finalized_block_zk_gas(&self) {
        if let Some(zk_gas) = self.evm.block_zk_gas_used() {
            self.ctx.set_finalized_block_zk_gas(zk_gas);
        }
    }

    /// Reserves finalized block zk gas without executing or committing a transaction.
    ///
    /// This supports simulations that need to preserve budget for a mandatory transaction they
    /// cannot execute. Pre-Unzen EVMs have no meter, so the reservation is a successful no-op.
    pub fn reserve_block_zk_gas(&mut self, amount: u64) -> Result<(), BlockExecutionError> {
        match self.evm.reserve_block_zk_gas(amount) {
            Ok(Some(zk_gas)) => self.ctx.set_finalized_block_zk_gas(zk_gas),
            Ok(None) => {}
            Err(ZkGasOutcome::LimitExceeded) => return Err(Self::zk_gas_limit_error()),
        }
        Ok(())
    }

    /// Discards any in-flight zk gas for the current transaction while preserving the committed
    /// block total.
    fn reset_current_transaction_zk_gas(&mut self) {
        self.evm.reset_transaction_zk_gas();
        self.sync_finalized_block_zk_gas();
    }

    /// Commits the current transaction's zk gas and publishes the updated block total.
    ///
    /// `execute_transaction_without_commit` pre-checks the budget, so a commit that exceeds it
    /// means the executor was driven with a result that skipped that check.
    fn commit_current_transaction_zk_gas(&mut self) -> Result<(), BlockExecutionError> {
        match self.evm.commit_transaction_zk_gas() {
            Ok(Some(zk_gas)) => self.ctx.set_finalized_block_zk_gas(zk_gas),
            Ok(None) => {}
            Err(ZkGasOutcome::LimitExceeded) => return Err(Self::zk_gas_limit_error()),
        }
        Ok(())
    }

    /// Validates the imported header difficulty, when present, against the finalized block
    /// zk gas recomputed by execution.
    fn validate_expected_zk_gas_difficulty(&self) -> Result<(), BlockExecutionError> {
        let Some(expected) = self.ctx.expected_difficulty() else { return Ok(()) };
        let got = U256::from(self.ctx.finalized_block_zk_gas());
        if got == expected {
            return Ok(());
        }

        Err(BlockExecutionError::other(ZkGasDifficultyMismatch { expected, got }))
    }

    /// Runs a pre-block system call to `contract` and commits its state changes.
    ///
    /// The call gets the Osaka transaction gas cap, as on Taiko since alethia-reth v1.4. A revert
    /// or halt is accepted and committed, as alloy-evm's `SystemCaller` did; an EVM error is
    /// reported through `error`.
    fn apply_system_call(
        &mut self,
        contract: Address,
        data: Bytes,
        error: impl FnOnce(String) -> BlockValidationError,
    ) -> Result<(), BlockExecutionError> {
        let executed = self
            .evm
            .system_call(SystemTx::new(contract, data).with_gas_limit(MAX_SYSTEM_CALL_GAS_LIMIT))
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
}

impl<'a, Spec, R> BlockExecutor for TaikoBlockExecutor<'a, Spec, R>
where
    Spec: TaikoExecutorSpec + Clone,
    R: ReceiptBuilder,
{
    /// Input transaction type.
    type Transaction = R::Transaction;
    /// Receipt type this executor produces.
    type Receipt = R::Receipt;
    /// EVM used by the executor.
    type Evm = TaikoEvm<'a>;
    /// Result of transaction execution.
    type TransactionResultWithState =
        EthTransactionResultWithState<TaikoEvmTypes, <R::Transaction as TransactionEnvelope>::TxType>;
    /// EVM-native block access list.
    type BlockAccessList = Bal;

    /// Exposes immutable reference to EVM.
    fn evm(&self) -> &Self::Evm {
        &self.evm
    }

    /// Exposes mutable reference to EVM.
    fn evm_mut(&mut self) -> &mut Self::Evm {
        &mut self.evm
    }

    /// Installs a hook receiving the state changes the executor commits.
    fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.state_update_hook = Some(Box::new(hook));
        true
    }

    /// Converts a canonical block access list into the EVM-native representation.
    fn convert_block_access_list(
        block_access_list: &BlockAccessList,
    ) -> Result<Self::BlockAccessList, BlockExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other)
    }

    /// Attaches a block access list for indexed state reads.
    fn set_block_access_list(&mut self, block_access_list: Arc<Self::BlockAccessList>) {
        self.evm.state_mut().set_bal(block_access_list);
    }

    /// Sets the block access index used by state reads and BAL construction.
    fn set_block_access_index(&mut self, index: BlockAccessIndex) {
        self.evm.state_mut().set_bal_index(index);
    }

    /// Enables construction of a block access list from committed state changes.
    fn enable_block_access_list_builder(&mut self) {
        self.evm.state_mut().enable_bal_builder();
        self.evm.state_mut().reset_bal_index();
    }

    /// Takes the block access list built from committed state changes.
    fn take_block_access_list(&mut self) -> Option<BlockAccessList> {
        self.evm.state_mut().take_bal_builder().map(Into::into)
    }

    /// Applies any necessary changes before executing the block's transactions.
    /// NOTE: Besides the EIP-2935 and EIP-4788 system calls, this installs the anchor
    /// transaction's sender information and decodes the base fee share percentage from the
    /// block's extra data.
    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        let block_number = self.evm.block().number.to::<u64>();
        let timestamp = self.evm.block().timestamp.to::<u64>();

        // EIP-2935: store the parent hash in the history contract, from Prague (Unzen) on.
        if self.spec.is_prague_active_at_timestamp(timestamp) && block_number != 0 {
            let parent_hash = self.ctx.parent_hash;
            self.apply_system_call(HISTORY_STORAGE_ADDRESS, parent_hash.0.into(), |message| {
                BlockValidationError::BlockHashContractCall { message }
            })?;
        }

        // EIP-4788: store the parent beacon block root, from Cancun (Unzen) on.
        if self.spec.is_cancun_active_at_timestamp(timestamp) {
            let parent_beacon_block_root =
                self.ctx.parent_beacon_block_root.ok_or(BlockValidationError::MissingParentBeaconBlockRoot)?;
            if block_number == 0 {
                if !parent_beacon_block_root.is_zero() {
                    return Err(BlockValidationError::CancunGenesisParentBeaconBlockRootNotZero {
                        parent_beacon_block_root,
                    }
                    .into());
                }
            } else {
                self.apply_system_call(BEACON_ROOTS_ADDRESS, parent_beacon_block_root.0.into(), |message| {
                    BlockValidationError::BeaconRootContractCall {
                        parent_beacon_block_root: Box::new(parent_beacon_block_root),
                        message,
                    }
                })?;
            }
        }

        // Install the anchor transaction context if it is not already set.
        if !self.evm_extra_execution_ctx_initialized {
            // Decode the base fee share percentage from the block's extra data.
            let base_fee_share_pgtg = if self.spec.is_shasta_active(timestamp) {
                decode_shasta_basefee_sharing_pctg(self.ctx.extra_data.as_ref()) as u64
            } else if self.spec.is_ontake_active_at_block(block_number) {
                decode_post_ontake_extra_data(self.ctx.extra_data.clone())
            } else {
                0
            };

            self.evm.apply_anchor_pre_execution(base_fee_share_pgtg).map_err(BlockExecutionError::other)?;

            self.evm_extra_execution_ctx_initialized = true;
        }

        Ok(())
    }

    /// Consumes the executor and returns the state committed so far.
    fn into_state(self) -> BundleState {
        self.block_state.into_bundle()
    }

    /// The sum of the transaction's gas limit, Tg, and the gas utilized in this block prior,
    /// must be no greater than the block's gasLimit.
    fn validate_transaction_gas_limit(&mut self, transaction_gas_limit: u64) -> Result<(), BlockExecutionError> {
        let block_available_gas = self.evm.block().gas_limit.to::<u64>() - self.gas_used;

        if transaction_gas_limit > block_available_gas {
            return Err(BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit,
                block_available_gas,
            }
            .into());
        }
        Ok(())
    }

    /// Executes a transaction and returns the resulting state diff without persisting it; the
    /// caller decides whether to commit.
    fn execute_transaction_with_commit_condition(
        &mut self,
        tx: impl ExecutorTx<Self>,
        f: impl FnOnce(&evm2::TxResult<TaikoEvmTypes>, evm2::TxStateChanges<'_>) -> CommitChanges,
    ) -> Result<Option<GasOutput>, BlockExecutionError> {
        let output = self.execute_transaction_without_commit(tx)?;

        let result = output.result();
        if !f(&result.result, result.pending_state.changes()).should_commit() {
            self.reset_current_transaction_zk_gas();
            return Ok(None);
        }

        self.commit_transaction(output).map(Some)
    }

    /// Executes a transaction and returns the resulting state diff without persisting it; the
    /// caller decides whether to commit.
    fn execute_transaction_without_commit(
        &mut self,
        tx: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        if self.zk_gas_exhausted {
            return Err(Self::zk_gas_limit_error());
        }

        let (tx_env, tx) = tx.into_parts();
        let tx = tx.tx();

        self.validate_transaction_gas_limit(tx.gas_limit())?;

        self.reset_current_transaction_zk_gas();

        // Charge the per-transaction intrinsic zk gas before EVM execution begins, as required
        // by the Unzen zk gas spec (taikoxyz/taiko-mono#21669). The intrinsic sits in the
        // in-flight tx total so it is committed alongside opcode/precompile usage on success
        // and discarded on revert/failure. A schedule with a zero intrinsic makes this a no-op.
        // If the intrinsic alone would exceed the remaining block budget, mirror the
        // mid-tx exhaustion path used by the metered instructions.
        if let Err(ZkGasOutcome::LimitExceeded) = self.evm.charge_tx_intrinsic_zk_gas() {
            self.zk_gas_exhausted = true;
            self.reset_current_transaction_zk_gas();
            return Err(Self::zk_gas_limit_error());
        }

        let result = match self.evm.transact(&tx_env).map(|executed| executed.detach()) {
            Ok(result) => result,
            Err(err) if is_zk_gas_limit_error(&err) => {
                self.zk_gas_exhausted = true;
                self.reset_current_transaction_zk_gas();
                return Err(Self::zk_gas_limit_error());
            }
            Err(err) => {
                self.reset_current_transaction_zk_gas();
                return Err(map_transaction_error(err, *tx.tx_hash()));
            }
        };

        // The block zk gas budget is checked here, where truncation can still be reported
        // before anything commits. The in-flight total is final at this point — nothing meters
        // between execution and commit.
        if self.evm.transaction_zk_gas_commit_would_exceed() {
            self.zk_gas_exhausted = true;
            self.reset_current_transaction_zk_gas();
            return Err(Self::zk_gas_limit_error());
        }

        Ok(EthTransactionResultWithState::new(result, tx.tx_type(), tx.blob_gas_used().unwrap_or_default()))
    }

    /// Commits a previously executed transaction: updates receipts, gas accounting, and writes the
    /// buffered state changes to the EVM and the block state.
    ///
    /// `output` must be a result produced by `execute_transaction_without_commit` on this
    /// executor: that is where the block zk gas budget is pre-checked while the transaction can
    /// still be discarded.
    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<GasOutput, BlockExecutionError> {
        let (result, tx_type, _blob_gas_used) = output.into_parts();

        self.commit_current_transaction_zk_gas()?;

        let stream_state = self.state_update_hook.is_some();
        let outcome = commit_detached_transaction(
            &mut self.evm,
            &mut self.block_state,
            stream_state,
            &mut |state| emit_state(&mut self.state_update_hook, state),
            result,
        );

        let gas_used = outcome.tx_gas_used();
        let gas_output =
            GasOutput::new_with_regular(gas_used, outcome.execution_gas_spent(), outcome.state_gas_spent());

        // append gas used
        self.gas_used += gas_used;

        // Push transaction changeset and calculate header bloom filter for receipt.
        self.receipts.push(self.receipt_builder.build_receipt::<TaikoEvmTypes>(ReceiptBuilderCtx {
            tx_type,
            result: outcome,
            cumulative_gas_used: self.gas_used,
        }));

        Ok(gas_output)
    }

    /// Returns a reference to all recorded receipts.
    fn receipts(&self) -> &[Self::Receipt] {
        &self.receipts
    }

    /// Applies any necessary changes after executing the block's transactions, completes execution
    /// and returns the execution output.
    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<R::Receipt>, Option<BlockAccessList>), BlockExecutionError> {
        self.sync_finalized_block_zk_gas();
        self.validate_expected_zk_gas_difficulty()?;
        let block_access_list = self.evm.state_mut().take_bal_builder().map(Into::into);
        Ok((
            BlockExecutionOutput::new(
                BlockExecutionResult {
                    receipts: self.receipts,
                    requests: Requests::default(),
                    gas_used: self.gas_used,
                    blob_gas_used: 0,
                },
                self.block_state.into_bundle(),
            ),
            block_access_list,
        ))
    }
}

/// Sends `state` to the state update hook, if one is installed.
fn emit_state(hook: &mut StateUpdateHook, state: StateUpdate) {
    if let Some(hook) = hook.as_mut() {
        hook(state);
    }
}

/// Decode post-Ontake `extra_data` into the configured base-fee sharing percentage.
///
/// Ontake+ blocks store the percentage as a `uint256`; only the low 64 bits are consumed here.
fn decode_post_ontake_extra_data(extradata: Bytes) -> u64 {
    let value = Uint::<256, 4>::from_be_slice(&extradata);
    value.as_limbs()[0]
}

#[cfg(test)]
mod test {
    use std::sync::Arc;

    use alloy_consensus::{Signed, TxLegacy};
    use alloy_primitives::{Address, B256, Bytes, ChainId, Signature, TxKind, U64, U256};
    use evm2::evm::{AccountInfo, InMemoryDB};
    use reth_ethereum_primitives::TransactionSigned;
    use reth_evm::{BlockExecutor, ConfigureEvm};
    use reth_evm_ethereum::RethReceiptBuilder;
    use reth_primitives_traits::SignedTransaction;

    use alethia_reth_evm::{
        alloy::TAIKO_GOLDEN_TOUCH_ADDRESS,
        factory::{TaikoEvmEnv, TaikoEvmFactory},
        handler::get_treasury_address,
        spec::TaikoSpecId,
        zk_gas::unzen::TX_INTRINSIC_ZK_GAS,
    };

    use super::*;
    use crate::{
        config::{TaikoEvmConfig, TaikoNextBlockEnvAttributes},
        testutil::{
            BENCH_LIMIT_TARGET, BENCH_SUCCESS_TARGET, db_with_contracts, recovered_tx, unzen_chain_spec, unzen_evm_env,
            unzen_execution_ctx,
        },
    };
    use alethia_reth_chainspec::spec::TaikoChainSpec;
    const BENCH_CALLER: Address = Address::with_last_byte(0x30);

    #[test]
    fn test_decode_post_ontake_extra_data() {
        let base_fee_share_pctg = U64::random().to::<u64>();

        assert_eq!(
            decode_post_ontake_extra_data(Bytes::copy_from_slice(
                &U256::from_limbs([base_fee_share_pctg, 0, 0, 0]).to_be_bytes::<32>(),
            )),
            base_fee_share_pctg
        );
    }

    #[test]
    fn executor_reserves_block_zk_gas_and_synchronizes_execution_context() {
        let chain_spec = Arc::new(unzen_chain_spec());
        let evm = TaikoEvmFactory.create_evm(db_with_contracts(&[]), unzen_evm_env());
        let ctx = unzen_execution_ctx();
        let mut executor = TaikoBlockExecutor::new(evm, ctx.clone(), chain_spec, RethReceiptBuilder::default());

        executor.reserve_block_zk_gas(2_000_000).expect("reserve should fit");

        assert_eq!(ctx.finalized_block_zk_gas(), 2_000_000);
    }

    #[test]
    fn executor_reserves_block_zk_gas_as_noop_without_meter() {
        let chain_spec = Arc::new(unzen_chain_spec());
        let env = TaikoEvmEnv::new(TaikoSpecId::SHASTA, unzen_evm_env().block, 167);
        let evm = TaikoEvmFactory.create_evm(db_with_contracts(&[]), env);
        let ctx = unzen_execution_ctx();
        let mut executor = TaikoBlockExecutor::new(evm, ctx.clone(), chain_spec, RethReceiptBuilder::default());

        executor.reserve_block_zk_gas(2_000_000).expect("pre-Unzen reserve should be a no-op");

        assert_eq!(ctx.finalized_block_zk_gas(), 0);
    }

    #[test]
    fn executor_discards_limit_exceeded_tx_and_stops_after_it() {
        let chain_spec = Arc::new(unzen_chain_spec());
        let evm = TaikoEvmFactory.create_evm(db_with_contracts(&[(BENCH_CALLER, 0)]), unzen_evm_env());
        assert_eq!(evm.block_zk_gas_used(), Some(0));
        let ctx = unzen_execution_ctx();
        let mut executor = TaikoBlockExecutor::new(evm, ctx.clone(), chain_spec.clone(), RethReceiptBuilder::default());

        let gas_used = executor
            .execute_transaction(recovered_tx(BENCH_CALLER, BENCH_SUCCESS_TARGET, 0, 1))
            .expect("first transaction should commit");
        let finalized_after_first = ctx.finalized_block_zk_gas();
        assert!(finalized_after_first > 0);

        let err = executor
            .execute_transaction(recovered_tx(BENCH_CALLER, BENCH_LIMIT_TARGET, 1, 1))
            .expect_err("second transaction should be discarded");
        assert!(is_zk_gas_limit_exceeded(&err));
        assert_eq!(ctx.finalized_block_zk_gas(), finalized_after_first);

        let repeated_err = executor
            .execute_transaction(recovered_tx(BENCH_CALLER, BENCH_SUCCESS_TARGET, 1, 1))
            .expect_err("later transactions should not execute after zk gas exhaustion");
        assert!(is_zk_gas_limit_exceeded(&repeated_err));

        let output = executor.finish().expect("executor should finish after truncation");
        assert_eq!(output.result.receipts.len(), 1);
        assert_eq!(output.result.gas_used, gas_used.tx_gas_used());
    }

    #[test]
    fn executor_includes_tx_intrinsic_in_committed_block_zk_gas() {
        let chain_spec = Arc::new(unzen_chain_spec());
        let evm = TaikoEvmFactory.create_evm(db_with_contracts(&[(BENCH_CALLER, 0)]), unzen_evm_env());
        let ctx = unzen_execution_ctx();
        let mut executor = TaikoBlockExecutor::new(evm, ctx.clone(), chain_spec, RethReceiptBuilder::default());

        executor
            .execute_transaction(recovered_tx(BENCH_CALLER, BENCH_SUCCESS_TARGET, 0, 1))
            .expect("successful tx should commit");

        let finalized = ctx.finalized_block_zk_gas();
        assert!(
            finalized >= TX_INTRINSIC_ZK_GAS,
            "finalized block zk gas ({finalized}) must include the per-tx intrinsic charge ({TX_INTRINSIC_ZK_GAS})"
        );
    }

    #[test]
    fn executor_rejects_imported_unzen_block_when_difficulty_mismatches_finalized_zk_gas() {
        let chain_spec = Arc::new(unzen_chain_spec());
        let evm = TaikoEvmFactory.create_evm(db_with_contracts(&[(BENCH_CALLER, 0)]), unzen_evm_env());
        let mut ctx = unzen_execution_ctx();
        ctx.expected_difficulty = Some(U256::ZERO);
        let mut executor = TaikoBlockExecutor::new(evm, ctx, chain_spec, RethReceiptBuilder::default());

        executor
            .execute_transaction(recovered_tx(BENCH_CALLER, BENCH_SUCCESS_TARGET, 0, 1))
            .expect("transaction should execute successfully");

        let err: BlockExecutionError = match executor.finish() {
            Ok(_) => panic!("imported Unzen blocks must reject difficulty mismatches"),
            Err(err) => err,
        };
        assert!(is_zk_gas_difficulty_mismatch(&err));
        assert!(err.to_string().contains("difficulty"));
    }

    #[test]
    fn is_recoverable_non_anchor_tx_error_classifies_recoverable_set() {
        let gas_err =
            BlockExecutionError::Validation(BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit: 2,
                block_available_gas: 1,
            });
        assert!(is_recoverable_non_anchor_tx_error(&gas_err));

        // A zk gas difficulty mismatch is fatal, not a recoverable per-transaction failure.
        let difficulty_err =
            BlockExecutionError::other(ZkGasDifficultyMismatch { expected: U256::from(1u64), got: U256::from(2u64) });
        assert!(!is_recoverable_non_anchor_tx_error(&difficulty_err));
    }

    #[test]
    fn test_apply_pre_execution_changes_initializes_anchor_context_from_account_nonce() {
        let chain_spec = Arc::new(TaikoChainSpec::default());
        let config = TaikoEvmConfig::new(chain_spec.clone());
        let golden_touch = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
        let treasury = get_treasury_address(chain_spec.inner.chain().id());
        let nonce = 7;

        let make_executor = || {
            let mut db = InMemoryDB::default();
            db.insert_account_info(&golden_touch, AccountInfo::default().with_nonce(nonce));

            let evm_env = config
                .next_evm_env(
                    &alloy_consensus::Header::default(),
                    &TaikoNextBlockEnvAttributes {
                        timestamp: 1,
                        suggested_fee_recipient: Address::ZERO,
                        prev_randao: B256::ZERO,
                        gas_limit: 30_000_000,
                        extra_data: Bytes::new(),
                        base_fee_per_gas: 1,
                        parent_beacon_block_root: None,
                    },
                )
                .expect("next block env should build");
            let evm = config.evm_factory().create_evm(db, evm_env);

            TaikoBlockExecutor::new(
                evm,
                TaikoBlockExecutionCtx {
                    parent_hash: B256::ZERO,
                    parent_beacon_block_root: None,
                    ommers: &[],
                    withdrawals: None,
                    basefee_per_gas: 1,
                    extra_data: Bytes::new(),
                    is_unzen_active: false,
                    expected_difficulty: None,
                    finalized_block_zk_gas: Default::default(),
                },
                chain_spec.clone(),
                RethReceiptBuilder::default(),
            )
        };

        let tx = TxLegacy {
            chain_id: Some(ChainId::from(chain_spec.inner.chain().id())),
            nonce,
            gas_price: 1,
            gas_limit: 21_000,
            to: TxKind::Call(treasury),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        let signature = Signature::new(U256::from(1), U256::from(2), false);
        let signed: TransactionSigned = Signed::new_unchecked(tx, signature, B256::ZERO).into();
        let anchor_tx = signed.with_signer(golden_touch);

        let mut executor_without_init = make_executor();
        assert!(
            executor_without_init.execute_transaction(anchor_tx.clone()).is_err(),
            "without pre-execution initialization, the zero-balance golden-touch tx must not be treated as anchor"
        );

        let mut executor_with_init = make_executor();
        executor_with_init.apply_pre_execution_changes().expect("pre-execution changes should succeed");
        assert!(
            executor_with_init.execute_transaction(anchor_tx).is_ok(),
            "pre-execution initialization should seed anchor detection from the golden-touch account nonce"
        );
    }
}
