//! Fraxtal's EVM configuration for the embedded op-reth node: op-reth's (`OpEvmConfig`) with
//! Fraxtal's executors ([`crate::executor::FraxtalBlockExecutorFactory`]): block environments,
//! execution contexts and block assembly are OP's.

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

use crate::executor::FraxtalBlockExecutorFactory;

/// The node's executor factory.
pub type NodeExecutorFactory = FraxtalBlockExecutorFactory<OpRethReceiptBuilder, Arc<OpChainSpec>>;

/// Fraxtal's EVM configuration.
#[derive(Clone, Debug)]
pub struct FraxtalEvmConfig {
    op: OpEvmConfig,
    factory: NodeExecutorFactory,
}

impl FraxtalEvmConfig {
    /// `spec` is [`crate::spec::chain_spec`]'s.
    pub fn new(spec: Arc<OpChainSpec>) -> Self {
        let times = crate::spec::migration_times(&spec);
        let chain_id = reth_chainspec::EthChainSpec::chain(&*spec).id();
        let op = OpEvmConfig::optimism(spec);
        let factory = FraxtalBlockExecutorFactory::with_op(op.executor_factory.clone(), chain_id, times);
        Self { op, factory }
    }

    pub fn chain_spec(&self) -> &Arc<OpChainSpec> {
        self.op.chain_spec()
    }
}

impl ConfigureEvm for FraxtalEvmConfig {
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
        self.op.context_for_next_block(parent, attributes)
    }
}

impl ConfigureEngineEvm<OpExecutionData> for FraxtalEvmConfig {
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

/// op-reth's, over Fraxtal's executors (which drive the payload builder, so derived blocks are built
/// by Fraxtal's rules).
impl ConfigurePostExecEvm for FraxtalEvmConfig {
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
        let ctx = self.op.context_for_next_block_with_post_exec_mode(parent, attributes, post_exec_mode);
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
impl ConfigureEngineEvm<reth_optimism_payload_builder::OpExecData> for FraxtalEvmConfig {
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
