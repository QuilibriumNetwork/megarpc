//! Base's EVM configuration for the embedded op-reth node: op-reth's (`OpEvmConfig`) with Base's
//! executors ([`crate::evm::BaseBlockExecutorFactory`]).
//!
//! base/base's (`crates/execution/evm`, MIT) differs from OP's only there: its block environments,
//! execution contexts and block assembly are OP's. One rule op-reth applies when building a block
//! isn't Base's: OP's forks from Jovian activate in blocks without user transactions, and op-reth's
//! schedule for Base holds Karst (at Azul), but Base allows them (base/base's executor has no such
//! check), so the flag is cleared.

use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::Decodable2718;
use alloy_primitives::Bytes;
use op_alloy::consensus::{EIP1559ParamError, validate_post_exec_entry_count};
use op_alloy_rpc_types_engine::OpExecutionData;
use reth_evm::execute::BasicBlockBuilder;
use reth_evm::{
    BlockBuilder, BlockExecutor, BlockExecutorFactory, ConfigureEngineEvm, ConfigureEvm, Database, EvmEnvFor,
    ExecutableTxIterator, ExecutionCtxFor, FromTxWithEncoded,
};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_evm::{
    ConfigurePostExecEvm, OpBlockAssembler, OpBlockExecutionCtx, OpEvmConfig, OpNextBlockEnvAttributes, OpRethReceiptBuilder,
    PostExecExecutorExt, PostExecMode, PreRefundGasUsed,
};
use reth_optimism_primitives::OpPrimitives;
use reth_primitives_traits::{NodePrimitives, SealedBlock, SealedHeader, SignedTransaction, TxTy, WithEncoded};
use reth_storage_errors::any::AnyError;

use crate::chainspec::BaseChain;
use crate::evm::BaseBlockExecutorFactory;

/// The node's executor factory.
pub type NodeExecutorFactory = BaseBlockExecutorFactory<OpRethReceiptBuilder, Arc<OpChainSpec>>;

/// Base's EVM configuration.
#[derive(Clone, Debug)]
pub struct BaseEvmConfig {
    op: OpEvmConfig,
    factory: NodeExecutorFactory,
}

impl BaseEvmConfig {
    /// `spec` is [`crate::spec::chain_spec`]'s for `chain`.
    pub fn new(spec: Arc<OpChainSpec>, chain: Arc<BaseChain>) -> Self {
        let op = OpEvmConfig::optimism(spec);
        let factory = BaseBlockExecutorFactory::with_op(op.executor_factory.clone(), chain);
        Self { op, factory }
    }

    pub fn chain_spec(&self) -> &Arc<OpChainSpec> {
        self.op.chain_spec()
    }

    pub fn chain(&self) -> &Arc<BaseChain> {
        self.factory.chain()
    }
}

impl ConfigureEvm for BaseEvmConfig {
    type Primitives = OpPrimitives;
    type Error = EIP1559ParamError;
    type NextBlockEnvCtx = OpNextBlockEnvAttributes;
    type BlockExecutorFactory = NodeExecutorFactory;
    type BlockAssembler = OpBlockAssembler<OpChainSpec>;

    fn block_executor_factory(&self) -> &Self::BlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &Self::BlockAssembler {
        self.op.block_assembler()
    }

    fn evm_env(&self, header: &Header) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.op.evm_env(header)
    }

    fn next_evm_env(&self, parent: &Header, attributes: &Self::NextBlockEnvCtx) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.op.next_evm_env(parent, attributes)
    }

    fn context_for_block<'a>(
        &self,
        block: &'a SealedBlock<reth_optimism_primitives::OpBlock>,
    ) -> Result<OpBlockExecutionCtx, Self::Error>
    where
        Self: 'a,
    {
        self.op.context_for_block(block)
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        attributes: Self::NextBlockEnvCtx,
    ) -> Result<OpBlockExecutionCtx, Self::Error> {
        let mut ctx = self.op.context_for_next_block(parent, attributes)?;
        ctx.no_user_tx_activation_block = false;
        Ok(ctx)
    }
}

impl ConfigureEngineEvm<OpExecutionData> for BaseEvmConfig {
    fn evm_env_for_payload(&self, payload: &OpExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.op.evm_env_for_payload(payload)
    }

    fn context_for_payload<'a>(&self, payload: &'a OpExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.op.context_for_payload(payload)
    }

    /// op-reth's.
    fn tx_iterator_for_payload(
        &self,
        payload: &OpExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let preflight = validate_post_exec_entry_count(payload.payload.transactions());
        let transactions = payload.payload.transactions().clone();
        let convert = move |encoded: Bytes| {
            preflight.map_err(AnyError::new)?;
            let tx = TxTy::<OpPrimitives>::decode_2718_exact(encoded.as_ref()).map_err(AnyError::new)?;
            let signer = tx.try_recover().map_err(AnyError::new)?;
            Ok::<_, AnyError>(WithEncoded::new(encoded, tx.with_signer(signer)))
        };
        Ok((transactions, convert))
    }
}

/// op-reth's, over Base's executors (which drive the payload builder, so Base's derived blocks are
/// built by Base's rules).
impl ConfigurePostExecEvm for BaseEvmConfig {
    fn post_exec_executor_for_block<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        block: &'a SealedBlock<<Self::Primitives as NodePrimitives>::Block>,
        post_exec_mode: PostExecMode,
    ) -> Result<
        impl BlockExecutor<
            Transaction = <Self::Primitives as NodePrimitives>::SignedTx,
            Receipt = <Self::Primitives as NodePrimitives>::Receipt,
            Evm: reth_evm::Evm<Transaction: FromTxWithEncoded<<Self::Primitives as NodePrimitives>::SignedTx>>,
        > + PostExecExecutorExt
        + 'a,
        Self::Error,
    > {
        let evm = self.evm_for_block(db, block.header())?;
        let ctx = self.op.context_for_block_with_post_exec_mode(block, Some(post_exec_mode));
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
            Executor: PostExecExecutorExt + BlockExecutor<TransactionResultWithState: PreRefundGasUsed>,
        > + 'a,
        Self::Error,
    > {
        let evm_env = self.next_evm_env(parent, &attributes)?;
        let evm = self.evm_with_env(db, evm_env.clone());
        let mut ctx = self.op.context_for_next_block_with_post_exec_mode(parent, attributes, post_exec_mode);
        // (Base's forks allow user transactions in their activation blocks)
        ctx.no_user_tx_activation_block = false;
        Ok(BasicBlockBuilder::<'a, NodeExecutorFactory, _, _, OpPrimitives>::new(
            &self.factory,
            self.op.block_assembler(),
            evm,
            evm_env,
            parent,
            ctx,
        ))
    }
}

/// The engine's payloads (op-reth's `OpExecData`, around [`OpExecutionData`]).
impl ConfigureEngineEvm<reth_optimism_payload_builder::OpExecData> for BaseEvmConfig {
    fn evm_env_for_payload(
        &self,
        payload: &reth_optimism_payload_builder::OpExecData,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        ConfigureEngineEvm::<OpExecutionData>::evm_env_for_payload(self, &payload.0)
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a reth_optimism_payload_builder::OpExecData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        ConfigureEngineEvm::<OpExecutionData>::context_for_payload(self, &payload.0)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &reth_optimism_payload_builder::OpExecData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        ConfigureEngineEvm::<OpExecutionData>::tx_iterator_for_payload(self, &payload.0)
    }
}
