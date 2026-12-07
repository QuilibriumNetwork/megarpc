//! Executing Fraxtal blocks: OP's executor (alloy-op-evm and op-revm, ported to evm2) with
//! Fraxtal's migrations ([`crate::migrations`]) at its forks' activation blocks, before the block's
//! system calls and transactions (where fraxtal-op-geth's state processor runs them, after
//! Canyon's deployer, which Fraxtal had at genesis).

use std::sync::Arc;

use alloy_consensus::{Transaction, TxReceipt, transaction::TxHashRef};
use alloy_eips::{Encodable2718, Typed2718};
use alloy_op_evm::{OpBlockExecutionCtx, OpBlockExecutor, OpBlockExecutorFactory, OpEvmFactory, OpReceiptBuilder};
use alloy_op_hardforks::OpHardforks;
use op_alloy::consensus::OpTransaction;
use op_revm::{OpEvm, OpEvmTypes, OpTxEnvelope};
use reth_evm::{BlockExecutionError, BlockExecutor, BlockExecutorFactory, FromRecoveredTx};

use crate::migrations::{MigrationTimes, migrations};

/// Creates Fraxtal block executors: OP's, with Fraxtal's migrations.
#[derive(Clone, Debug)]
pub struct FraxtalBlockExecutorFactory<R, Spec> {
    op: OpBlockExecutorFactory<R, Spec>,
    chain_id: u64,
    times: MigrationTimes,
}

impl<R, Spec> FraxtalBlockExecutorFactory<R, Spec> {
    /// Fraxtal's executors over `op`, whose fork schedule gives `times`.
    pub fn with_op(op: OpBlockExecutorFactory<R, Spec>, chain_id: u64, times: MigrationTimes) -> Self {
        Self { op, chain_id, times }
    }

    pub fn op(&self) -> &OpBlockExecutorFactory<R, Spec> {
        &self.op
    }
}

/// OP's executor, with Fraxtal's migrations before the block's system calls.
pub struct FraxtalBlockExecutor<'a, R: OpReceiptBuilder, Spec> {
    inner: OpBlockExecutor<'a, &'a R, &'a Spec>,
    chain_id: u64,
    times: MigrationTimes,
}

type Inner<'a, R, Spec> = OpBlockExecutor<'a, &'a R, &'a Spec>;

impl<'a, R, Spec> BlockExecutor for FraxtalBlockExecutor<'a, R, Spec>
where
    R: OpReceiptBuilder<Transaction: Transaction + Typed2718 + Encodable2718 + TxHashRef + OpTransaction>,
    Spec: OpHardforks,
    OpTxEnvelope: FromRecoveredTx<R::Transaction>,
{
    type Transaction = <Inner<'a, R, Spec> as BlockExecutor>::Transaction;
    type Receipt = <Inner<'a, R, Spec> as BlockExecutor>::Receipt;
    type Evm = OpEvm<'a>;
    type TransactionResultWithState = <Inner<'a, R, Spec> as BlockExecutor>::TransactionResultWithState;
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
        let timestamp: u64 = self.inner.evm.block().timestamp.saturating_to();
        let state = self.inner.evm.state_mut();
        if let Some(pending) =
            migrations(state, self.chain_id, self.times, timestamp).map_err(BlockExecutionError::other)?
        {
            tracing::info!(timestamp, "Fraxtal state migration");
            self.inner.commit_irregular_state(&pending);
        }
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
        let (tx_env, tx) = tx.into_parts();
        self.inner.execute_transaction_without_commit((tx_env, tx))
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<reth_evm::GasOutput, BlockExecutionError> {
        self.inner.commit_transaction(output)
    }

    fn receipts(&self) -> &[Self::Receipt] {
        self.inner.receipts()
    }

    fn finish_with_block_access_list(
        self,
    ) -> Result<(reth_evm::BlockExecutionOutput<Self::Receipt>, Option<alloy_eips::eip7928::BlockAccessList>), BlockExecutionError>
    {
        self.inner.finish_with_block_access_list()
    }
}

/// OP's post-exec (SDM) hooks, which op-reth's payload builder drives; Fraxtal schedules no SDM.
impl<R, Spec> alloy_op_evm::PostExecExecutorExt for FraxtalBlockExecutor<'_, R, Spec>
where
    R: OpReceiptBuilder,
    Spec: OpHardforks,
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

impl<R, Spec> BlockExecutorFactory for FraxtalBlockExecutorFactory<R, Spec>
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
        Receipt: TxReceipt,
    >,
    Spec: OpHardforks,
    OpTxEnvelope: FromRecoveredTx<R::Transaction>,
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
        = FraxtalBlockExecutor<'a, R, Spec>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: OpEvm<'a>, ctx: OpBlockExecutionCtx) -> FraxtalBlockExecutor<'a, R, Spec>
    where
        Self: 'a,
    {
        FraxtalBlockExecutor { inner: self.op.create_executor(evm, ctx), chain_id: self.chain_id, times: self.times }
    }

    fn evm_factory(&self) -> &OpEvmFactory {
        self.op.evm_factory()
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: alloy_op_evm::OpEvmEnv) -> OpEvm<'a>
    where
        DB: evm2::evm::DynDatabase + 'a,
    {
        self.op.evm_with_env(db, env)
    }
}
