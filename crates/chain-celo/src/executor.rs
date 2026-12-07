//! Celo's block executor: OP's (alloy-op-evm's port) over Celo's EVMs and Celo's receipts
//! (alloy-celo-evm's `block/receipt_builder.rs`, celo-kona `main`, MIT).
//!
//! A CIP-64 receipt carries the transaction's base fee in its fee currency, and its logs are the
//! debit's, the transaction's and the credit's, in that order (the handler leaves them in the
//! transaction's log list).
//!
//! The executor also enforces CGTv2's upgrade group (alloy-celo-evm's `block/executor.rs`): Celo's
//! migration to OP's custom gas token arrives as a fixed sequence of upgrade deposits, after the L1
//! info deposit and before any user transaction, each of which must succeed, and the L1Block
//! contract's completion flag must be set at the end. Its L1 bridge is a placeholder on `main`, so
//! no network can trigger it yet.

use std::sync::Arc;

use alloy_primitives::U256;
use celo_alloy_consensus::cgt_v2_group::{CGT_V2_FLAG_SLOT, CGT_V2_L1_BLOCK, CGT_V2_STEPS, CgtV2UpgradeGroup};
use reth_evm::{BlockExecutionError, BlockExecutor, BlockValidationError};

use alloy_consensus::Eip658Value;
use alloy_op_evm::{OpBlockExecutionCtx, OpBlockExecutor, OpBlockExecutorFactory, OpEvmFactory, OpReceiptBuilder};
use alloy_op_hardforks::OpChainHardforks;
use celo_alloy_consensus::{CeloCip64Receipt, CeloReceiptEnvelope, CeloTxEnvelope, CeloTxType};
use op_alloy::consensus::OpDepositReceipt;
use op_revm::{OpEvm, OpEvmTypes, OpTxResult};
use reth_evm::{BlockExecutorFactory, ReceiptBuilderCtx};

use crate::chainspec::CeloChain;

/// Builds Celo's receipts.
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloReceiptBuilder;

impl OpReceiptBuilder for CeloReceiptBuilder {
    type Transaction = CeloTxEnvelope;
    type Receipt = CeloReceiptEnvelope;

    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<CeloTxType, OpTxResult>,
    ) -> Result<Self::Receipt, ReceiptBuilderCtx<CeloTxType, OpTxResult>> {
        let ty = ctx.tx_type;
        if ty == CeloTxType::Deposit {
            return Err(ctx);
        }
        let receipt = alloy_consensus::Receipt {
            status: Eip658Value::Eip658(ctx.result.is_success()),
            cumulative_gas_used: ctx.cumulative_gas_used,
            logs: ctx.result.logs,
        };
        Ok(match ty {
            CeloTxType::Cip64 => CeloReceiptEnvelope::Cip64(
                CeloCip64Receipt { inner: receipt, base_fee: ctx.result.ext.cip64_base_fee }.with_bloom(),
            ),
            CeloTxType::Legacy => CeloReceiptEnvelope::Legacy(receipt.with_bloom()),
            CeloTxType::Eip2930 => CeloReceiptEnvelope::Eip2930(receipt.with_bloom()),
            CeloTxType::Eip1559 => CeloReceiptEnvelope::Eip1559(receipt.with_bloom()),
            CeloTxType::Eip7702 => CeloReceiptEnvelope::Eip7702(receipt.with_bloom()),
            CeloTxType::Deposit => unreachable!("deposits return above"),
        })
    }

    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt {
        CeloReceiptEnvelope::Deposit(inner.with_bloom())
    }

    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt) {
        if let CeloReceiptEnvelope::Deposit(deposit) = receipt {
            deposit.receipt.deposit_nonce = None;
        }
    }
}

/// Builds the node's receipts: [`CeloReceiptBuilder`]'s without their blooms, as the node stores
/// them (celo-reth's `CeloRethReceiptBuilder`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloNodeReceiptBuilder;

impl OpReceiptBuilder for CeloNodeReceiptBuilder {
    type Transaction = CeloTxEnvelope;
    type Receipt = crate::node::CeloReceipt;

    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<CeloTxType, OpTxResult>,
    ) -> Result<Self::Receipt, ReceiptBuilderCtx<CeloTxType, OpTxResult>> {
        use crate::node::CeloReceipt;
        let ty = ctx.tx_type;
        if ty == CeloTxType::Deposit {
            return Err(ctx);
        }
        let receipt = alloy_consensus::Receipt {
            status: Eip658Value::Eip658(ctx.result.is_success()),
            cumulative_gas_used: ctx.cumulative_gas_used,
            logs: ctx.result.logs,
        };
        Ok(match ty {
            CeloTxType::Cip64 => {
                CeloReceipt::Cip64(CeloCip64Receipt { inner: receipt, base_fee: ctx.result.ext.cip64_base_fee })
            }
            CeloTxType::Legacy => CeloReceipt::Legacy(receipt),
            CeloTxType::Eip2930 => CeloReceipt::Eip2930(receipt),
            CeloTxType::Eip1559 => CeloReceipt::Eip1559(receipt),
            CeloTxType::Eip7702 => CeloReceipt::Eip7702(receipt),
            CeloTxType::Deposit => unreachable!("deposits return above"),
        })
    }

    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt {
        crate::node::CeloReceipt::Deposit(inner)
    }

    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt) {
        if let crate::node::CeloReceipt::Deposit(deposit) = receipt {
            deposit.deposit_nonce = None;
        }
    }
}

/// Why a CGTv2 upgrade group failed (alloy-celo-evm's `CgtV2UpgradeFailed`).
#[derive(Debug, thiserror::Error)]
pub enum CgtV2UpgradeFailed {
    #[error("CGTv2 is already active")]
    AlreadyActive,
    #[error("CGTv2 upgrade step {step} failed")]
    StepFailed { step: usize },
    #[error("CGTv2 completion flag is {actual}, not 1")]
    CompletionFlagMismatch { actual: U256 },
}

impl CgtV2UpgradeFailed {
    /// The group's failure in a block execution error, if that is what it is (other validation
    /// and provider errors stay distinct).
    pub fn from_block_error(error: &BlockExecutionError) -> Option<&Self> {
        let BlockValidationError::Other(source) = error.as_validation()? else { return None };
        source.downcast_ref()
    }
}

fn invalid_cgt_signal(message: &'static str) -> BlockExecutionError {
    BlockValidationError::msg(message).into()
}

/// OP's executor with CGTv2's upgrade-group rules.
pub struct CeloBlockExecutor<'a, R: OpReceiptBuilder, Spec> {
    inner: OpBlockExecutor<'a, &'a R, &'a Spec>,
    has_committed_non_deposit_tx: bool,
    cgt_v2_next_step: usize,
    chain_id: u64,
}

type Inner<'a, R, Spec> = OpBlockExecutor<'a, &'a R, &'a Spec>;

/// A Celo transaction's result: OP's, and the CGTv2 step it was.
#[derive(Debug)]
pub struct CeloTxResult<Ty> {
    op: alloy_op_evm::OpTransactionResultWithState<Ty>,
    cgt_v2_step: Option<usize>,
}

impl<Ty> alloy_op_evm::PreRefundGasUsed for CeloTxResult<Ty> {
    fn evm_gas_used(&self) -> u64 {
        self.op.evm_gas_used()
    }
}

impl<Ty: Send> reth_evm::BlockTransactionResult<OpEvmTypes> for CeloTxResult<Ty> {
    fn result(&self) -> &evm2::TxResultWithState<OpEvmTypes> {
        self.op.result()
    }

    fn into_result(self) -> evm2::TxResultWithState<OpEvmTypes> {
        self.op.into_result()
    }
}

impl<'a, R, Spec> CeloBlockExecutor<'a, R, Spec>
where
    R: OpReceiptBuilder,
{
    fn cgt_flag(&mut self) -> Result<U256, BlockExecutionError> {
        self.inner
            .evm
            .state_mut()
            .storage_slot_untracked(&CGT_V2_L1_BLOCK, &U256::from_be_bytes(CGT_V2_FLAG_SLOT.0))
            .map_err(BlockExecutionError::other)
    }
}


impl<'a, R, Spec> BlockExecutor for CeloBlockExecutor<'a, R, Spec>
where
    R: OpReceiptBuilder<
        Transaction: alloy_consensus::Transaction
                         + alloy_eips::Typed2718
                         + alloy_eips::Encodable2718
                         + alloy_consensus::transaction::TxHashRef
                         + op_alloy::consensus::OpTransaction,
    >,
    Spec: alloy_op_hardforks::OpHardforks,
    op_revm::OpTxEnvelope: reth_evm::FromRecoveredTx<R::Transaction>,
{
    type Transaction = R::Transaction;
    type Receipt = R::Receipt;
    type Evm = OpEvm<'a>;
    type TransactionResultWithState =
        CeloTxResult<<R::Transaction as alloy_consensus::TransactionEnvelope>::TxType>;
    type BlockAccessList = <Inner<'a, R, Spec> as BlockExecutor>::BlockAccessList;

    fn evm(&self) -> &Self::Evm {
        self.inner.evm()
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        self.inner.evm_mut()
    }

    fn set_state_hook(&mut self, hook: impl FnMut(reth_evm::StateUpdate) + Send + 'static) -> bool {
        self.inner.set_state_hook(hook)
    }

    fn convert_block_access_list(
        block_access_list: &alloy_eips::eip7928::BlockAccessList,
    ) -> Result<Self::BlockAccessList, BlockExecutionError> {
        <Inner<'a, R, Spec> as BlockExecutor>::convert_block_access_list(block_access_list)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Self::BlockAccessList>) {
        self.inner.set_block_access_list(block_access_list);
    }

    fn set_block_access_index(&mut self, index: alloy_eips::eip7928::BlockAccessIndex) {
        self.inner.set_block_access_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.inner.enable_block_access_list_builder();
    }

    fn take_block_access_list(&mut self) -> Option<alloy_eips::eip7928::BlockAccessList> {
        self.inner.take_block_access_list()
    }

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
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
        tx: impl reth_evm::ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        use op_alloy::consensus::OpTransaction;
        use reth_evm::RecoveredTx;
        let (tx_env, tx) = tx.into_parts();
        let step = tx
            .tx()
            .as_deposit()
            .map(|deposit| CgtV2UpgradeGroup::validate(self.chain_id, deposit.inner()))
            .transpose()
            .map_err(|error| BlockExecutionError::Validation(BlockValidationError::other(error)))?
            .flatten();
        if let Some(step) = step {
            if step != self.cgt_v2_next_step {
                return Err(invalid_cgt_signal("CGTv2 upgrade deposits are missing, repeated or reordered"));
            }
            if self.has_committed_non_deposit_tx {
                return Err(invalid_cgt_signal("unexpected non-deposit transaction in a fork activation block"));
            }
            if step == 0 {
                if self.inner.receipts().is_empty() {
                    return Err(invalid_cgt_signal("CGTv2 activation requires L1-info first"));
                }
                if !self.cgt_flag()?.is_zero() {
                    return Err(BlockValidationError::other(CgtV2UpgradeFailed::AlreadyActive).into());
                }
            }
        } else if self.cgt_v2_next_step > 0 {
            if self.cgt_v2_next_step < CGT_V2_STEPS {
                return Err(invalid_cgt_signal("CGTv2 upgrade group cannot be interrupted"));
            }
            if tx.tx().is_deposit() {
                return Err(invalid_cgt_signal("origin deposits must precede CGTv2 upgrades"));
            }
            return Err(invalid_cgt_signal("unexpected non-deposit transaction in a fork activation block"));
        }
        let op = self.inner.execute_transaction_without_commit((tx_env, tx))?;
        if let Some(step) = step
            && !reth_evm::BlockTransactionResult::result(&op).result.status
        {
            return Err(BlockValidationError::other(CgtV2UpgradeFailed::StepFailed { step }).into());
        }
        Ok(CeloTxResult { op, cgt_v2_step: step })
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<reth_evm::GasOutput, BlockExecutionError> {
        self.has_committed_non_deposit_tx |= !output.op.is_deposit();
        if let Some(step) = output.cgt_v2_step {
            self.cgt_v2_next_step = step + 1;
            self.inner.ctx.no_user_tx_activation_block = true;
        }
        self.inner.commit_transaction(output.op)
    }

    fn receipts(&self) -> &[Self::Receipt] {
        self.inner.receipts()
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(reth_evm::BlockExecutionOutput<Self::Receipt>, Option<alloy_eips::eip7928::BlockAccessList>), BlockExecutionError>
    {
        if self.cgt_v2_next_step > 0 {
            if self.cgt_v2_next_step != CGT_V2_STEPS {
                return Err(invalid_cgt_signal("incomplete CGTv2 upgrade group"));
            }
            let actual = self.cgt_flag()?;
            if actual != U256::from(1) {
                return Err(BlockValidationError::other(CgtV2UpgradeFailed::CompletionFlagMismatch { actual }).into());
            }
        }
        self.inner.finish_with_block_access_list()
    }
}

impl<R, Spec> alloy_op_evm::PostExecExecutorExt for CeloBlockExecutor<'_, R, Spec>
where
    R: OpReceiptBuilder,
    Spec: alloy_op_hardforks::OpHardforks,
{
    fn post_exec_entries(&self) -> &[op_alloy::consensus::SDMGasEntry] {
        alloy_op_evm::PostExecExecutorExt::post_exec_entries(&self.inner)
    }

    fn take_post_exec_entries(&mut self) -> Vec<op_alloy::consensus::SDMGasEntry> {
        alloy_op_evm::PostExecExecutorExt::take_post_exec_entries(&mut self.inner)
    }

    fn resume_at_tx_index(&mut self, first_tx_index: u64) -> Result<(), BlockExecutionError> {
        alloy_op_evm::PostExecExecutorExt::resume_at_tx_index(&mut self.inner, first_tx_index)
    }
}

/// Creates Celo block executors: OP's, over Celo EVMs.
#[derive(Clone, Debug)]
pub struct CeloBlockExecutorFactory<R = CeloReceiptBuilder, Spec = OpChainHardforks> {
    op: OpBlockExecutorFactory<R, Spec>,
    chain: Arc<CeloChain>,
}

impl CeloBlockExecutorFactory {
    pub fn new(chain: Arc<CeloChain>) -> Self {
        let op = OpBlockExecutorFactory::new(CeloReceiptBuilder, chain.op_forks(), OpEvmFactory::default());
        Self { op, chain }
    }
}

impl<R, Spec> CeloBlockExecutorFactory<R, Spec> {
    pub fn with_op(op: OpBlockExecutorFactory<R, Spec>, chain: Arc<CeloChain>) -> Self {
        Self { op, chain }
    }

    pub fn chain(&self) -> &Arc<CeloChain> {
        &self.chain
    }

    pub fn op(&self) -> &OpBlockExecutorFactory<R, Spec> {
        &self.op
    }
}

impl<R, Spec> BlockExecutorFactory for CeloBlockExecutorFactory<R, Spec>
where
    R: OpReceiptBuilder<
        Transaction: alloy_consensus::Transaction
                         + alloy_eips::Typed2718
                         + alloy_eips::Encodable2718
                         + alloy_consensus::transaction::TxHashRef
                         + op_alloy::consensus::OpTransaction
                         + core::fmt::Debug
                         + Clone
                         + Send
                         + Sync
                         + 'static,
    >,
    Spec: alloy_op_hardforks::OpHardforks,
    op_revm::OpTxEnvelope: reth_evm::FromRecoveredTx<R::Transaction>,
{
    type EvmFactory = OpEvmFactory;
    type EvmTypes = OpEvmTypes;
    type Transaction = R::Transaction;
    type Receipt = R::Receipt;
    type Evm<'a> = OpEvm<'a>;
    type EvmEnv = alloy_op_evm::OpEvmEnv;
    type ExecutionCtx<'a>
        = OpBlockExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = CeloBlockExecutor<'a, R, Spec>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: OpEvm<'a>, ctx: OpBlockExecutionCtx) -> Self::Executor<'a>
    where
        Self: 'a,
    {
        CeloBlockExecutor {
            inner: self.op.create_executor(evm, ctx),
            has_committed_non_deposit_tx: false,
            cgt_v2_next_step: 0,
            chain_id: self.chain.chain_id,
        }
    }

    fn evm_factory(&self) -> &OpEvmFactory {
        self.op.evm_factory()
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: alloy_op_evm::OpEvmEnv) -> OpEvm<'a>
    where
        DB: evm2::evm::DynDatabase + 'a,
    {
        crate::evm::celo_evm(&self.chain, env.spec, env.version, env.block, db)
    }
}
