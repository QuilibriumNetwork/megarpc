//! Mantle's EVM configuration for the node: op-reth's, over Mantle's primitives and executors
//! ([`crate::executor::MantleBlockExecutorFactory`], on [`crate::executor::MantleHardforks`]
//! whatever the chain spec says), with Mantle's base fee for the blocks it builds: before Arsia
//! the parent's (mantle-reth's `next_block_base_fee`; derivation's system-config updates set
//! others), from Arsia OP's.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, Header};
use alloy_eips::Decodable2718;
use alloy_op_evm::OpEvmFactory;
use alloy_primitives::{Bytes, U256};
use op_alloy::consensus::{EIP1559ParamError, validate_post_exec_entry_count};
use op_alloy_rpc_types_engine::OpExecutionData;
use reth_chainspec::EthChainSpec;
use reth_evm::execute::BasicBlockBuilder;
use reth_evm::{
    BlockBuilder, BlockExecutor, BlockExecutorFactory, ConfigureEngineEvm, ConfigureEvm, Database, EvmEnvFor,
    ExecutableTxIterator, ExecutionCtxFor, FromTxWithEncoded,
};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_evm::{
    ConfigurePostExecEvm, OpBlockAssembler, OpBlockExecutionCtx, OpEvmConfig, OpNextBlockEnvAttributes,
    PostExecExecutorExt, PostExecMode, PreRefundGasUsed,
};
use reth_optimism_forks::OpHardforks;
use reth_primitives_traits::{NodePrimitives, SealedBlock, SealedHeader, SignedTransaction, TxTy, WithEncoded};
use reth_storage_errors::any::AnyError;

use super::primitives::{MantleBlock, MantlePrimitives};
use crate::executor::{MantleBlockExecutorFactory, MantleHardforks, MantleNodeReceiptBuilder};

/// The next block's base fee: its parent's before Arsia, OP's from it.
pub fn next_block_base_fee(spec: &OpChainSpec, parent: &Header, timestamp: u64) -> Option<u64> {
    if !spec.is_holocene_active_at_timestamp(parent.timestamp()) {
        return parent.base_fee_per_gas();
    }
    spec.next_block_base_fee(parent, timestamp)
}

/// The node's executor factory.
pub type NodeExecutorFactory = MantleBlockExecutorFactory<MantleNodeReceiptBuilder, MantleHardforks>;

type OpConfig = OpEvmConfig<OpChainSpec, MantlePrimitives, MantleNodeReceiptBuilder>;

/// Mantle's EVM configuration.
#[derive(Clone)]
pub struct MantleEvmConfig {
    op: OpConfig,
    factory: NodeExecutorFactory,
}

impl core::fmt::Debug for MantleEvmConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MantleEvmConfig").field("chain", &self.op.chain_spec().chain().id()).finish_non_exhaustive()
    }
}

impl MantleEvmConfig {
    /// `spec` is [`super::spec::mainnet_spec`]'s.
    pub fn new(spec: Arc<OpChainSpec>) -> Self {
        let chain_id = spec.chain().id();
        let op = OpConfig::new(spec, MantleNodeReceiptBuilder);
        let executors = alloy_op_evm::OpBlockExecutorFactory::new(
            MantleNodeReceiptBuilder,
            MantleHardforks::of(chain_id),
            OpEvmFactory::default(),
        );
        Self { op, factory: MantleBlockExecutorFactory::with_op(executors, chain_id) }
    }

    pub fn chain_spec(&self) -> &Arc<OpChainSpec> {
        self.op.chain_spec()
    }

    fn block_context(&self, block: &SealedBlock<MantleBlock>, post_exec_mode: Option<PostExecMode>) -> OpBlockExecutionCtx {
        self.op.context_for_block_with_post_exec_mode(block, post_exec_mode)
    }

    /// The next block's environment: OP's, with Mantle's base fee.
    fn next_env(&self, parent: &Header, attributes: &OpNextBlockEnvAttributes) -> Result<EvmEnvFor<Self>, EIP1559ParamError> {
        let mut env = self.op.next_evm_env(parent, attributes)?;
        let fee = next_block_base_fee(self.chain_spec(), parent, attributes.timestamp).unwrap_or_default();
        env.block.basefee = U256::from(fee);
        Ok(env)
    }
}

impl ConfigureEvm for MantleEvmConfig {
    type Primitives = MantlePrimitives;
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
        self.next_env(parent, attributes)
    }

    fn context_for_block<'a>(&self, block: &'a SealedBlock<MantleBlock>) -> Result<OpBlockExecutionCtx, Self::Error>
    where
        Self: 'a,
    {
        let op = self.op.context_for_block(block)?;
        Ok(self.block_context(block, Some(op.post_exec_mode)))
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        attributes: Self::NextBlockEnvCtx,
    ) -> Result<OpBlockExecutionCtx, Self::Error> {
        self.op.context_for_next_block(parent, attributes)
    }
}

impl ConfigureEngineEvm<OpExecutionData> for MantleEvmConfig {
    fn evm_env_for_payload(&self, payload: &OpExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.op.evm_env_for_payload(payload)
    }

    fn context_for_payload<'a>(&self, payload: &'a OpExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.op.context_for_payload(payload)
    }

    /// op-reth's, decoding Mantle's transactions.
    fn tx_iterator_for_payload(
        &self,
        payload: &OpExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let preflight = validate_post_exec_entry_count(payload.payload.transactions());
        let transactions = payload.payload.transactions().clone();
        let convert = move |encoded: Bytes| {
            preflight.map_err(AnyError::new)?;
            let tx = TxTy::<MantlePrimitives>::decode_2718_exact(encoded.as_ref()).map_err(AnyError::new)?;
            let signer = tx.try_recover().map_err(AnyError::new)?;
            Ok::<_, AnyError>(WithEncoded::new(encoded, tx.with_signer(signer)))
        };
        Ok((transactions, convert))
    }
}

/// The engine's payloads (op-reth's `OpExecData`, around [`OpExecutionData`]).
impl ConfigureEngineEvm<reth_optimism_payload_builder::OpExecData> for MantleEvmConfig {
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

/// op-reth's, over Mantle's executors (which drive the payload builder, so derived blocks are built
/// by Mantle's rules).
impl ConfigurePostExecEvm for MantleEvmConfig {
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
        let ctx = self.block_context(block, Some(post_exec_mode));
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
        let evm_env = self.next_env(parent, &attributes)?;
        let evm = self.evm_with_env(db, evm_env.clone());
        let ctx = self.op.context_for_next_block_with_post_exec_mode(parent, attributes, post_exec_mode);
        Ok(BasicBlockBuilder::<'a, NodeExecutorFactory, _, _, MantlePrimitives>::new(
            &self.factory,
            self.op.block_assembler(),
            evm,
            evm_env,
            parent,
            ctx,
        ))
    }
}
