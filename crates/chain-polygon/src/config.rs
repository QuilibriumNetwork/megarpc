//! Polygon's EVM configuration for reth: [`crate::executor`]'s factory, environments from
//! headers by Bor's forks, and blocks assembled from execution output (reth needs an assembler;
//! megarpc doesn't produce Polygon blocks).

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

use crate::bor::SealError;
use crate::engine::PolygonExecutionData;
use crate::evm::{PolygonEvmTypes, PolygonSpecId, version_at};
use crate::executor::{PolygonBlockExecutorFactory, PolygonExecutionCtx, evm_env};
use crate::primitives::{PolygonBlock, PolygonBlockBody, PolygonPrimitives, PolygonTxEnvelope};

/// Assembles Polygon blocks (for development; Bor's producers seal real ones).
#[derive(Clone, Debug, Default)]
pub struct PolygonBlockAssembler;

impl BlockAssembler<PolygonBlockExecutorFactory> for PolygonBlockAssembler {
    type Block = PolygonBlock;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, PolygonBlockExecutorFactory, Header>,
    ) -> Result<PolygonBlock, BlockExecutionError> {
        let BlockAssemblerInput { evm_env, parent, transactions, output, state_root, .. } = input;
        let receipts_with_bloom: Vec<_> = output.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
        let logs_bloom = receipts_with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom_ref());
        let header = Header {
            parent_hash: parent.hash(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: alloy_primitives::Address::ZERO,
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
            extra_data: vec![0; crate::bor::EXTRA_VANITY + crate::bor::EXTRA_SEAL].into(),
            ..Default::default()
        };
        Ok(PolygonBlock { header, body: PolygonBlockBody { transactions, ommers: Vec::new(), withdrawals: None } })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolygonEvmError {
    #[error(transparent)]
    Seal(#[from] SealError),
}

/// Polygon's EVM configuration.
#[derive(Clone, Debug)]
pub struct PolygonEvmConfig {
    factory: PolygonBlockExecutorFactory,
    assembler: PolygonBlockAssembler,
}

impl PolygonEvmConfig {
    pub fn new(factory: PolygonBlockExecutorFactory) -> Self {
        Self { factory, assembler: PolygonBlockAssembler }
    }

    pub fn chain(&self) -> &Arc<crate::chainspec::PolygonChain> {
        self.factory.chain()
    }
}

impl ConfigureEvm for PolygonEvmConfig {
    type Primitives = PolygonPrimitives;
    type Error = PolygonEvmError;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = PolygonBlockExecutorFactory;
    type BlockAssembler = PolygonBlockAssembler;

    fn block_executor_factory(&self) -> &PolygonBlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &PolygonBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &Header) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(evm_env(self.chain(), header)?)
    }

    /// The next block's environment, for simulations: its fee recipient as given.
    fn next_evm_env(
        &self,
        parent: &Header,
        attributes: &NextBlockEnvAttributes,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let chain = self.chain();
        let number = parent.number() + 1;
        let block = evm2::env::BlockEnvExt {
            number: U256::from(number),
            beneficiary: attributes.suggested_fee_recipient,
            timestamp: U256::from(attributes.timestamp),
            gas_limit: U256::from(attributes.gas_limit),
            basefee: U256::from(crate::consensus::calc_base_fee(chain, parent)),
            difficulty: U256::from(1),
            prevrandao: U256::from(1),
            ..Default::default()
        };
        Ok(EthEvmEnv::<PolygonEvmTypes>::new_with_version(
            PolygonSpecId::at(chain, number),
            block,
            version_at(chain, number),
        ))
    }

    fn context_for_block<'a>(
        &self,
        block: &'a SealedBlock<PolygonBlock>,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        Ok(PolygonExecutionCtx::for_header(block.header(), block.body().transactions.len()))
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        Ok(PolygonExecutionCtx {
            parent_hash: parent.hash(),
            number: parent.number() + 1,
            timestamp: attributes.timestamp,
            header_beneficiary: alloy_primitives::Address::ZERO,
            tx_count_hint: None,
        })
    }
}

/// Recovers a block's transaction's sender (the state-sync transaction's is zero).
fn recover(tx: PolygonTxEnvelope) -> Result<Recovered<PolygonTxEnvelope>, alloy_consensus::crypto::RecoveryError> {
    let signer = tx.recover_signer()?;
    Ok(Recovered::new_unchecked(tx, signer))
}

impl ConfigureEngineEvm<PolygonExecutionData> for PolygonEvmConfig {
    fn evm_env_for_payload(&self, payload: &PolygonExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a PolygonExecutionData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &PolygonExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let txs: Vec<PolygonTxEnvelope> = payload.block.body().transactions.clone();
        Ok((txs, recover as fn(_) -> _))
    }
}
