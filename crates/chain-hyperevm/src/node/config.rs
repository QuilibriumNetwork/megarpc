//! HyperEVM's EVM configuration for reth: [`crate::executor`]'s factory, Cancun's environments
//! from headers (reth's Ethereum configuration computes them), each block's inputs from the
//! node's store ([`super::data`]), and blocks assembled from execution output (reth needs an
//! assembler; megarpc doesn't produce HyperEVM blocks).

use std::sync::Arc;

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header, TxReceipt};
use alloy_primitives::{B256, Bloom};
use alloy_trie::EMPTY_ROOT_HASH;
use reth_chainspec::ChainSpec;
use reth_ethereum_primitives::{Block, BlockBody, EthPrimitives, TransactionSigned};
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutionError, ConfigureEvm, EvmEnvFor, ExecutionCtxFor,
    NextBlockEnvAttributes,
};
use reth_evm_ethereum::EthEvmConfig;
use reth_primitives_traits::{SealedBlock, SealedHeader};

use super::data::BlockData;
use super::engine::HyperExecutionData;
use crate::executor::{HyperBlockExecutorFactory, HyperBlockInput, HyperExecutionCtx};
use crate::spec::Network;

/// Why the configuration couldn't set a block up.
#[derive(Debug, thiserror::Error)]
pub enum HyperConfigError {
    #[error("block {0}'s inputs: {1}")]
    Inputs(u64, String),
    #[error(transparent)]
    Recovery(#[from] alloy_consensus::crypto::RecoveryError),
}

/// Assembles HyperEVM blocks (for simulations; hl-node forms real ones).
#[derive(Clone, Debug, Default)]
pub struct HyperBlockAssembler;

impl BlockAssembler<HyperBlockExecutorFactory> for HyperBlockAssembler {
    type Block = Block;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, HyperBlockExecutorFactory, Header>,
    ) -> Result<Block, BlockExecutionError> {
        let BlockAssemblerInput { evm_env, parent, transactions, output, .. } = input;
        let receipts_with_bloom: Vec<_> = output.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
        let logs_bloom = receipts_with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom_ref());
        let header = Header {
            parent_hash: parent.hash(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            state_root: B256::ZERO,
            transactions_root: calculate_transaction_root(&transactions),
            receipts_root: calculate_receipt_root(&receipts_with_bloom),
            logs_bloom,
            number: evm_env.block.number.saturating_to(),
            gas_limit: evm_env.block.gas_limit.saturating_to(),
            gas_used: output.gas_used,
            timestamp: evm_env.block.timestamp.saturating_to(),
            base_fee_per_gas: Some(evm_env.block.basefee.saturating_to()),
            withdrawals_root: Some(EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        };
        Ok(Block { header, body: BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(Default::default()) } })
    }
}

/// HyperEVM's EVM configuration.
#[derive(Clone, Debug)]
pub struct HyperEvmConfig {
    factory: HyperBlockExecutorFactory,
    assembler: HyperBlockAssembler,
    eth: EthEvmConfig,
    data: BlockData,
}

impl HyperEvmConfig {
    pub fn new(network: Network, spec: Arc<ChainSpec>, data: BlockData) -> Self {
        Self {
            factory: HyperBlockExecutorFactory::new(network).with_outcomes(data.sink()),
            assembler: HyperBlockAssembler,
            eth: EthEvmConfig::new(spec),
            data,
        }
    }

    pub fn data(&self) -> &BlockData {
        &self.data
    }
}

impl ConfigureEvm for HyperEvmConfig {
    type Primitives = EthPrimitives;
    type Error = HyperConfigError;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = HyperBlockExecutorFactory;
    type BlockAssembler = HyperBlockAssembler;

    fn block_executor_factory(&self) -> &HyperBlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &HyperBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &Header) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(self.eth.evm_env(header).unwrap_or_else(|never| match never {}))
    }

    fn next_evm_env(&self, parent: &Header, attributes: &NextBlockEnvAttributes) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(self.eth.next_evm_env(parent, attributes).unwrap_or_else(|never| match never {}))
    }

    fn context_for_block<'a>(&self, block: &'a SealedBlock<Block>) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        let header = block.header();
        let input = self.data.input(header.number, block.hash()).map_err(|e| HyperConfigError::Inputs(header.number, e))?;
        Ok(HyperExecutionCtx { hash: block.hash(), parent_hash: header.parent_hash, number: header.number, input })
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        _attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        let number = parent.number() + 1;
        let input = self.data.input(number, B256::ZERO).unwrap_or_else(|_| Arc::new(HyperBlockInput::default()));
        Ok(HyperExecutionCtx { hash: B256::ZERO, parent_hash: parent.hash(), number, input })
    }
}

/// Recovers a block's transaction's sender.
fn recover(
    tx: TransactionSigned,
) -> Result<alloy_consensus::transaction::Recovered<TransactionSigned>, alloy_consensus::crypto::RecoveryError> {
    use alloy_consensus::transaction::SignerRecoverable as _;
    let signer = tx.recover_signer()?;
    Ok(alloy_consensus::transaction::Recovered::new_unchecked(tx, signer))
}

impl reth_evm::ConfigureEngineEvm<HyperExecutionData> for HyperEvmConfig {
    fn evm_env_for_payload(&self, payload: &HyperExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(&self, payload: &'a HyperExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &HyperExecutionData,
    ) -> Result<impl reth_evm::ExecutableTxIterator<Self>, Self::Error> {
        let txs: Vec<TransactionSigned> = payload.block.body().transactions.clone();
        Ok((txs, recover as fn(_) -> _))
    }
}
