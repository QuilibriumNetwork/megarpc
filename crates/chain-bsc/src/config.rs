//! BSC's EVM configuration for reth: [`crate::executor`]'s factory, environments from headers by
//! BSC's forks, each block's context from Parlia's state ([`crate::snapshots`], which checks its
//! seal), and blocks assembled from execution output (reth needs an assembler; megarpc doesn't
//! produce BSC blocks).

use std::sync::Arc;

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header, TxReceipt};
use alloy_primitives::Bloom;
use reth_ethereum_primitives::{BlockBody, TransactionSigned};
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutionError, ConfigureEngineEvm, ConfigureEvm, EvmEnvFor,
    ExecutableTxIterator, ExecutionCtxFor, NextBlockEnvAttributes,
};
use reth_primitives_traits::{SealedBlock, SealedHeader};

use crate::engine::BscExecutionData;
use crate::executor::{BscBlockExecutorFactory, BscExecutionCtx, evm_env};
use crate::parlia::{DIFF_INTURN, EXTRA_SEAL_LEN, EXTRA_VANITY_LEN};
use crate::primitives::{BscBlock, BscBlockBody, BscPrimitives};
use crate::snapshots::Snapshots;

/// Assembles BSC blocks (for development; Parlia's validators seal real ones).
#[derive(Clone, Debug, Default)]
pub struct BscBlockAssembler;

impl BlockAssembler<BscBlockExecutorFactory> for BscBlockAssembler {
    type Block = BscBlock;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, BscBlockExecutorFactory, Header>,
    ) -> Result<BscBlock, BlockExecutionError> {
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
            difficulty: DIFF_INTURN,
            number: evm_env.block.number.saturating_to(),
            gas_limit: evm_env.block.gas_limit.saturating_to(),
            gas_used: output.gas_used,
            timestamp: evm_env.block.timestamp.saturating_to(),
            base_fee_per_gas: Some(0),
            extra_data: vec![0; EXTRA_VANITY_LEN + EXTRA_SEAL_LEN].into(),
            ..Default::default()
        };
        let body = BscBlockBody { inner: BlockBody { transactions, ommers: Vec::new(), withdrawals: None }, sidecars: None };
        Ok(BscBlock { header, body })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct BscEvmError(pub String);

/// BSC's EVM configuration.
#[derive(Clone, Debug)]
pub struct BscEvmConfig {
    factory: BscBlockExecutorFactory,
    assembler: BscBlockAssembler,
    snapshots: Arc<Snapshots>,
}

impl BscEvmConfig {
    pub fn new(factory: BscBlockExecutorFactory, snapshots: Arc<Snapshots>) -> Self {
        Self { factory, assembler: BscBlockAssembler, snapshots }
    }

    pub fn chain(&self) -> &Arc<crate::chainspec::BscChain> {
        self.factory.chain()
    }

    pub fn snapshots(&self) -> &Arc<Snapshots> {
        &self.snapshots
    }
}

impl ConfigureEvm for BscEvmConfig {
    type Primitives = BscPrimitives;
    type Error = BscEvmError;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = BscBlockExecutorFactory;
    type BlockAssembler = BscBlockAssembler;

    fn block_executor_factory(&self) -> &BscBlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &BscBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &Header) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(evm_env(self.chain(), header))
    }

    /// The next block's environment, for simulations: its fee recipient as given.
    fn next_evm_env(&self, parent: &Header, attributes: &NextBlockEnvAttributes) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(evm_env(self.chain(), &next_header(parent, attributes)))
    }

    fn context_for_block<'a>(&self, block: &'a SealedBlock<BscBlock>) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        self.snapshots.context(block.header(), block.body().inner.transactions.len()).map_err(BscEvmError)
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        let header = next_header(parent.header(), &attributes);
        let snapshot = self.snapshots.after(parent.hash()).map_err(BscEvmError)?;
        Ok(BscExecutionCtx { header, parent: parent.header().clone(), snapshot, finality_reward: None, tx_count_hint: None })
    }
}

/// A next block's header for simulations: in turn, the given fee recipient, time and gas limit.
fn next_header(parent: &Header, attributes: &NextBlockEnvAttributes) -> Header {
    Header {
        parent_hash: parent.hash_slow(),
        beneficiary: attributes.suggested_fee_recipient,
        number: parent.number() + 1,
        timestamp: attributes.timestamp,
        gas_limit: attributes.gas_limit,
        difficulty: DIFF_INTURN,
        base_fee_per_gas: parent.base_fee_per_gas.map(|_| 0),
        excess_blob_gas: parent.excess_blob_gas,
        mix_hash: attributes.prev_randao,
        ..Default::default()
    }
}

fn recover(tx: TransactionSigned) -> Result<Recovered<TransactionSigned>, alloy_consensus::crypto::RecoveryError> {
    let signer = tx.recover_signer()?;
    Ok(Recovered::new_unchecked(tx, signer))
}

impl ConfigureEngineEvm<BscExecutionData> for BscEvmConfig {
    fn evm_env_for_payload(&self, payload: &BscExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(&self, payload: &'a BscExecutionData) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(&self, payload: &BscExecutionData) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let txs: Vec<TransactionSigned> = payload.block.body().inner.transactions.clone();
        Ok((txs, recover as fn(_) -> _))
    }
}
