//! Arbitrum's EVM configuration for reth: blocks execute on [`ArbBlockExecutorFactory`]. reth
//! never builds Arbitrum's blocks — the producer does, from messages (`produce.rs`) — so the
//! assembler only shapes what reth asks of it.

use std::sync::Arc;

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header, TxReceipt};
use alloy_primitives::{Bloom, U256};
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutionError, ConfigureEngineEvm, ConfigureEvm, EvmEnvFor,
    ExecutableTxIterator, ExecutionCtxFor, NextBlockEnvAttributes,
};
use reth_evm_ethereum::EthEvmEnv;
use reth_primitives_traits::{SealedBlock, SealedHeader};

use crate::engine::ArbExecutionData;
use crate::evm::{ArbEvmTypes, ArbSpecId, version_of};
use crate::executor::{ArbBlockExecutorFactory, ArbExecutionCtx, arbos_version_of, block_env, evm_env};
use crate::primitives::{ArbBlock, ArbBlockBody, ArbPrimitives};
use crate::tx::ArbTxEnvelope;

#[derive(Clone, Debug, Default)]
pub struct ArbBlockAssembler;

impl BlockAssembler<ArbBlockExecutorFactory> for ArbBlockAssembler {
    type Block = ArbBlock;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, ArbBlockExecutorFactory, Header>,
    ) -> Result<ArbBlock, BlockExecutionError> {
        let BlockAssemblerInput { evm_env, parent, transactions, output, state_root, .. } = input;
        let receipts_with_bloom: Vec<_> = output.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
        let logs_bloom = receipts_with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom_ref());
        let header = Header {
            parent_hash: parent.hash(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: evm_env.block.beneficiary,
            state_root,
            transactions_root: calculate_transaction_root(&transactions),
            receipts_root: calculate_receipt_root(&receipts_with_bloom),
            logs_bloom,
            difficulty: U256::from(1),
            number: evm_env.block.number.saturating_to(),
            gas_limit: evm_env.block.gas_limit.saturating_to(),
            gas_used: output.gas_used,
            timestamp: evm_env.block.timestamp.saturating_to(),
            base_fee_per_gas: Some(evm_env.block.basefee.saturating_to()),
            mix_hash: parent.mix_hash,
            extra_data: parent.extra_data.clone(),
            ..Default::default()
        };
        Ok(ArbBlock { header, body: ArbBlockBody { transactions, ommers: Vec::new(), withdrawals: None } })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ArbEvmError(String);

#[derive(Clone, Debug)]
pub struct ArbEvmConfig {
    factory: ArbBlockExecutorFactory,
    assembler: ArbBlockAssembler,
}

impl ArbEvmConfig {
    pub fn new(factory: ArbBlockExecutorFactory) -> Self {
        Self { factory, assembler: ArbBlockAssembler }
    }

    pub fn chain_id(&self) -> u64 {
        self.factory.chain_id()
    }
}

impl ConfigureEvm for ArbEvmConfig {
    type Primitives = ArbPrimitives;
    type Error = ArbEvmError;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = ArbBlockExecutorFactory;
    type BlockAssembler = ArbBlockAssembler;

    fn block_executor_factory(&self) -> &ArbBlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &ArbBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &Header) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(evm_env(self.chain_id(), header))
    }

    /// The next block's environment as far as the parent shows it: its base fee is ArbOS's,
    /// read by the producer, so the parent's stands in.
    fn next_evm_env(
        &self,
        parent: &Header,
        attributes: &NextBlockEnvAttributes,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let arbos = arbos_version_of(parent);
        let spec = ArbSpecId::of(arbos);
        let mut header = parent.clone();
        header.number = parent.number() + 1;
        header.timestamp = attributes.timestamp;
        header.beneficiary = attributes.suggested_fee_recipient;
        Ok(EthEvmEnv::<ArbEvmTypes>::new_with_version(
            spec,
            block_env(&header, arbos),
            version_of(self.chain_id(), spec),
        ))
    }

    fn context_for_block<'a>(&self, block: &'a SealedBlock<ArbBlock>) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        Ok(ArbExecutionCtx::for_block(block.header(), Some(block.hash()), block.body().transactions.len()))
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        _attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        Ok(ArbExecutionCtx {
            parent_hash: parent.hash(),
            number: parent.number() + 1,
            block_hash: None,
            tx_count_hint: None,
        })
    }
}

fn recover(tx: ArbTxEnvelope) -> Result<Recovered<ArbTxEnvelope>, alloy_consensus::crypto::RecoveryError> {
    let signer = tx.recover_signer()?;
    Ok(Recovered::new_unchecked(tx, signer))
}

impl ConfigureEngineEvm<ArbExecutionData> for ArbEvmConfig {
    fn evm_env_for_payload(&self, payload: &ArbExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(&self, payload: &'a ArbExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &ArbExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let txs: Vec<ArbTxEnvelope> = payload.block.body().transactions.clone();
        Ok((txs, recover as fn(_) -> _))
    }
}

/// The config as an `Arc`, for the node's builders.
pub type SharedEvmConfig = Arc<ArbEvmConfig>;
