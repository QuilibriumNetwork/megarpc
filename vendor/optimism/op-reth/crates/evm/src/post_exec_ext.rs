//! Post-exec (SDM) aware executors and builders.
//!
//! megarpc: on reth v2.11, whose block executors take the database by value; upstream's take
//! revm's `State`. The executor and the builder are the configured ones, with the post-exec mode
//! given explicitly.

use alloc::sync::Arc;
use alloy_consensus::Header;
use alloy_op_evm::{OpEvmEnv, OpEvmTypes, OpReceiptBuilder, PostExecExecutorExt, PreRefundGasUsed};
use op_alloy_consensus::OpTransaction as OpConsensusTransaction;
use reth_chainspec::EthChainSpec;
use reth_evm::{
    BlockBuilder, BlockExecutor, BlockExecutorFactory, ConfigureEvm, Database, FromTxWithEncoded,
    TransactionEnvMut, execute::BasicBlockBuilder,
};
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::DepositReceipt;
use reth_primitives_traits::{NodePrimitives, SealedBlock, SealedHeader, SignedTransaction};

use crate::{OpBlockExecutionCtx, OpBlockExecutorFactory, OpEvmConfig, OpTxEnvelope, PostExecMode};

/// Optimism-specific EVM helpers that expose post-exec-aware executors and builders.
#[allow(clippy::type_complexity)]
pub trait ConfigurePostExecEvm: ConfigureEvm {
    /// Returns a block executor for the given block with explicit post-exec entry access.
    ///
    /// # Errors
    ///
    /// Returns an error if creating the block EVM fails.
    fn post_exec_executor_for_block<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        block: &'a SealedBlock<<Self::Primitives as NodePrimitives>::Block>,
        post_exec_mode: PostExecMode,
    ) -> Result<
        impl BlockExecutor<
            Transaction = <Self::Primitives as NodePrimitives>::SignedTx,
            Receipt = <Self::Primitives as NodePrimitives>::Receipt,
            Evm: reth_evm::Evm<
                Transaction: FromTxWithEncoded<<Self::Primitives as NodePrimitives>::SignedTx>,
            >,
        > + PostExecExecutorExt
        + 'a,
        Self::Error,
    >;

    /// Returns a block builder for the next block with explicit post-exec entry access.
    ///
    /// # Errors
    ///
    /// Returns an error if deriving the next-block EVM environment fails.
    fn post_exec_builder_for_next_block<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        parent: &'a SealedHeader<<Self::Primitives as NodePrimitives>::BlockHeader>,
        attributes: Self::NextBlockEnvCtx,
        post_exec_mode: PostExecMode,
    ) -> Result<
        impl BlockBuilder<
            Primitives = Self::Primitives,
            Executor: PostExecExecutorExt
                          + BlockExecutor<TransactionResultWithState: PreRefundGasUsed>,
        > + 'a,
        Self::Error,
    >;
}

impl<ChainSpec, N, R> ConfigurePostExecEvm for OpEvmConfig<ChainSpec, N, R>
where
    ChainSpec: EthChainSpec<Header = Header> + OpHardforks,
    N: NodePrimitives<
            Receipt = R::Receipt,
            SignedTx = R::Transaction,
            BlockHeader = Header,
            BlockBody = alloy_consensus::BlockBody<R::Transaction>,
            Block = alloy_consensus::Block<R::Transaction>,
        >,
    OpTxEnvelope: FromTxWithEncoded<N::SignedTx> + TransactionEnvMut,
    N::SignedTx: OpConsensusTransaction,
    R: OpReceiptBuilder<
            Receipt: DepositReceipt,
            Transaction: SignedTransaction + OpConsensusTransaction,
        >,
    OpBlockExecutorFactory<R, Arc<ChainSpec>>: for<'a> BlockExecutorFactory<
            EvmTypes = OpEvmTypes,
            EvmEnv = OpEvmEnv,
            ExecutionCtx<'a> = OpBlockExecutionCtx,
            Transaction = R::Transaction,
            Receipt = R::Receipt,
            Executor<'a> = alloy_op_evm::OpBlockExecutor<'a, &'a R, &'a Arc<ChainSpec>>,
        >,
    Self: Send + Sync + Unpin + Clone + 'static,
{
    fn post_exec_executor_for_block<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        block: &'a SealedBlock<<Self::Primitives as NodePrimitives>::Block>,
        post_exec_mode: PostExecMode,
    ) -> Result<
        impl BlockExecutor<
            Transaction = <Self::Primitives as NodePrimitives>::SignedTx,
            Receipt = <Self::Primitives as NodePrimitives>::Receipt,
            Evm: reth_evm::Evm<
                Transaction: FromTxWithEncoded<<Self::Primitives as NodePrimitives>::SignedTx>,
            >,
        > + PostExecExecutorExt
        + 'a,
        Self::Error,
    > {
        let evm = self.evm_for_block(db, block.header())?;
        let ctx = self.context_for_block_with_post_exec_mode(block, Some(post_exec_mode));
        Ok(self.block_executor_factory().create_executor(evm, ctx))
    }

    fn post_exec_builder_for_next_block<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        parent: &'a SealedHeader<<Self::Primitives as NodePrimitives>::BlockHeader>,
        attributes: Self::NextBlockEnvCtx,
        post_exec_mode: PostExecMode,
    ) -> Result<
        impl BlockBuilder<
            Primitives = Self::Primitives,
            Executor: PostExecExecutorExt
                          + BlockExecutor<TransactionResultWithState: PreRefundGasUsed>,
        > + 'a,
        Self::Error,
    > {
        let evm_env = self.next_evm_env(parent, &attributes)?;
        let evm = self.evm_with_env(db, evm_env.clone());
        let ctx =
            self.context_for_next_block_with_post_exec_mode(parent, attributes, post_exec_mode);
        // A concrete builder, as upstream builds one: returning `create_block_builder`'s opaque
        // builder from this opaque type crashes rustc 1.100's code generation.
        Ok(BasicBlockBuilder::<'a, OpBlockExecutorFactory<R, Arc<ChainSpec>>, _, _, N>::new(
            &self.executor_factory,
            &self.block_assembler,
            evm,
            evm_env,
            parent,
            ctx,
        ))
    }
}
