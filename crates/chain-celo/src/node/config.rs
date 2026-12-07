//! Celo's EVM configuration for the node (celo-reth's `CeloEvmConfig`): op-reth's, over Celo's
//! primitives and executors ([`crate::executor::CeloBlockExecutorFactory`]), with two of Celo's
//! rules:
//!
//! - before Jovian, a block's base fee is at least 25 gwei (`CELO_EIP_1559_BASE_FEE_FLOOR`), so
//!   the next block's environment takes the floor;
//! - a block holding CGTv2's upgrade group allows no user transactions; OP's no-user-transaction
//!   rule for fork activation blocks applies only to blocks the node builds.

use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::Decodable2718;
use alloy_primitives::{Bytes, U256};
use celo_alloy_consensus::cgt_v2_group::CgtV2UpgradeGroup;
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

use super::primitives::{CeloBlock, CeloPrimitives};
use crate::chainspec::CeloChain;
use crate::executor::{CeloBlockExecutorFactory, CeloNodeReceiptBuilder};

/// celo-revm's `CELO_EIP_1559_BASE_FEE_FLOOR`: the least base fee before Jovian.
pub const BASE_FEE_FLOOR: u64 = 25_000_000_000;

/// The next block's base fee (celo-reth's `celo_next_block_base_fee`): OP's, at least
/// [`BASE_FEE_FLOOR`] before Jovian.
pub fn next_block_base_fee(spec: &OpChainSpec, parent: &Header, timestamp: u64) -> Option<u64> {
    let fee = spec.next_block_base_fee(parent, timestamp)?;
    Some(if spec.is_jovian_active_at_timestamp(timestamp) { fee } else { fee.max(BASE_FEE_FLOOR) })
}

/// The node's executor factory.
pub type NodeExecutorFactory = CeloBlockExecutorFactory<CeloNodeReceiptBuilder, Arc<OpChainSpec>>;

type OpConfig = OpEvmConfig<OpChainSpec, CeloPrimitives, CeloNodeReceiptBuilder>;

/// Celo's EVM configuration.
#[derive(Clone)]
pub struct CeloEvmConfig {
    op: OpConfig,
    factory: NodeExecutorFactory,
}

impl core::fmt::Debug for CeloEvmConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CeloEvmConfig").field("chain", &self.factory.chain().chain_id).finish_non_exhaustive()
    }
}

impl CeloEvmConfig {
    /// `spec` is [`super::spec::chain_spec`]'s for `chain`.
    pub fn new(spec: Arc<OpChainSpec>, chain: Arc<CeloChain>) -> Self {
        let op = OpConfig::new(spec, CeloNodeReceiptBuilder);
        let factory = CeloBlockExecutorFactory::with_op(op.executor_factory.clone(), chain);
        Self { op, factory }
    }

    pub fn chain_spec(&self) -> &Arc<OpChainSpec> {
        self.op.chain_spec()
    }

    pub fn chain(&self) -> &Arc<CeloChain> {
        self.factory.chain()
    }

    /// A block's context: OP's, with CGTv2's rule for user transactions.
    fn block_context(&self, block: &SealedBlock<CeloBlock>, post_exec_mode: Option<PostExecMode>) -> OpBlockExecutionCtx {
        let mut ctx = self.op.context_for_block_with_post_exec_mode(block, post_exec_mode);
        ctx.no_user_tx_activation_block =
            block.body().transactions.iter().any(CgtV2UpgradeGroup::is_activation_transaction);
        ctx
    }

    /// The next block's environment: OP's, with Celo's base fee.
    fn next_env(&self, parent: &Header, attributes: &OpNextBlockEnvAttributes) -> Result<EvmEnvFor<Self>, EIP1559ParamError> {
        let mut env = self.op.next_evm_env(parent, attributes)?;
        let fee = next_block_base_fee(self.chain_spec(), parent, attributes.timestamp).unwrap_or_default();
        env.block.basefee = U256::from(fee);
        Ok(env)
    }
}

impl ConfigureEvm for CeloEvmConfig {
    type Primitives = CeloPrimitives;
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

    fn context_for_block<'a>(&self, block: &'a SealedBlock<CeloBlock>) -> Result<OpBlockExecutionCtx, Self::Error>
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

impl ConfigureEngineEvm<OpExecutionData> for CeloEvmConfig {
    fn evm_env_for_payload(&self, payload: &OpExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.op.evm_env_for_payload(payload)
    }

    fn context_for_payload<'a>(&self, payload: &'a OpExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        let mut ctx = self.op.context_for_payload(payload)?;
        ctx.no_user_tx_activation_block =
            payload.payload.transactions().iter().any(|encoded| CgtV2UpgradeGroup::is_activation_encoded(encoded));
        Ok(ctx)
    }

    /// op-reth's, decoding Celo's transactions.
    fn tx_iterator_for_payload(
        &self,
        payload: &OpExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let preflight = validate_post_exec_entry_count(payload.payload.transactions());
        let transactions = payload.payload.transactions().clone();
        let convert = move |encoded: Bytes| {
            preflight.map_err(AnyError::new)?;
            let tx = TxTy::<CeloPrimitives>::decode_2718_exact(encoded.as_ref()).map_err(AnyError::new)?;
            let signer = tx.try_recover().map_err(AnyError::new)?;
            Ok::<_, AnyError>(WithEncoded::new(encoded, tx.with_signer(signer)))
        };
        Ok((transactions, convert))
    }
}

/// The engine's payloads (op-reth's `OpExecData`, around [`OpExecutionData`]).
impl ConfigureEngineEvm<reth_optimism_payload_builder::OpExecData> for CeloEvmConfig {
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

/// op-reth's, over Celo's executors (which drive the payload builder, so derived blocks are built
/// by Celo's rules).
impl ConfigurePostExecEvm for CeloEvmConfig {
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
        Ok(BasicBlockBuilder::<'a, NodeExecutorFactory, _, _, CeloPrimitives>::new(
            &self.factory,
            self.op.block_assembler(),
            evm,
            evm_env,
            parent,
            ctx,
        ))
    }
}
