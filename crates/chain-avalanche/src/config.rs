//! The C-Chain's EVM configuration for reth: [`crate::executor`]'s factory, environments from
//! headers (from Helicon, at the base fee of the parent's recorded gas time, [`crate::clocks`]),
//! and blocks assembled from execution output (reth needs an assembler; megarpc doesn't produce
//! C-Chain blocks).

use std::sync::Arc;

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header, TxReceipt};
use alloy_primitives::{Bloom, Bytes, U256};
use reth_ethereum_primitives::TransactionSigned;
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutionError, ConfigureEngineEvm, ConfigureEvm, EvmEnvFor,
    ExecutableTxIterator, ExecutionCtxFor, NextBlockEnvAttributes,
};
use reth_primitives_traits::{SealedBlock, SealedHeader};

use crate::chainspec::AvalancheChain;
use crate::clocks::Executed;
use crate::engine::AvalancheExecutionData;
use crate::executor::{AvalancheBlockExecutorFactory, AvalancheExecutionCtx, base_fee, evm_env};
use crate::gastime;
use crate::header::{AvalancheHeader, HeaderExt};
use crate::primitives::{AvalancheBlock, AvalancheBlockBody, AvalanchePrimitives};

/// Assembles C-Chain blocks (for development; the network's validators build real ones).
#[derive(Clone, Debug, Default)]
pub struct AvalancheBlockAssembler;

impl BlockAssembler<AvalancheBlockExecutorFactory> for AvalancheBlockAssembler {
    type Block = AvalancheBlock;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, AvalancheBlockExecutorFactory, AvalancheHeader>,
    ) -> Result<AvalancheBlock, BlockExecutionError> {
        let BlockAssemblerInput { evm_env, parent, transactions, output, state_root, .. } = input;
        let receipts_with_bloom: Vec<_> = output.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
        let logs_bloom = receipts_with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom_ref());
        let header = AvalancheHeader {
            inner: Header {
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
                ..Default::default()
            },
            ext: HeaderExt {
                ext_data_hash: alloy_primitives::keccak256(alloy_rlp::encode(Bytes::new())),
                ..Default::default()
            },
            ..Default::default()
        };
        Ok(AvalancheBlock { header, body: AvalancheBlockBody { transactions, ommers: Vec::new(), withdrawals: None } })
    }
}

/// A block the EVM configuration can't set up.
#[derive(Debug, thiserror::Error)]
pub enum AvalancheEvmError {
    #[error(transparent)]
    Execution(#[from] BlockExecutionError),
    #[error("ext data: {0}")]
    ExtData(#[from] crate::codec::CodecError),
}

/// The C-Chain's EVM configuration.
#[derive(Clone, Debug)]
pub struct AvalancheEvmConfig {
    factory: AvalancheBlockExecutorFactory,
    assembler: AvalancheBlockAssembler,
}

impl AvalancheEvmConfig {
    pub fn new(factory: AvalancheBlockExecutorFactory) -> Self {
        Self { factory, assembler: AvalancheBlockAssembler }
    }

    pub fn chain(&self) -> &Arc<AvalancheChain> {
        self.factory.chain()
    }

    /// The record of `header`'s parent: the executor's, or genesis's own (it settled itself at
    /// its time).
    pub fn parent_record(&self, header: &AvalancheHeader) -> Option<Executed> {
        let number = header.inner.number.checked_sub(1)?;
        if let Some(record) = self.factory.clocks().and_then(|c| c.get(number)) {
            return (record.hash == header.inner.parent_hash).then_some(record);
        }
        let chain = self.chain();
        if number == 0 && header.inner.parent_hash == chain.genesis_hash {
            let genesis = crate::spec::genesis_header(chain);
            let gas_time = gastime::synchronous(&genesis, false).ok()?;
            return Some(Executed { hash: chain.genesis_hash, timestamp: genesis.inner.timestamp, gas_time });
        }
        None
    }
}

impl ConfigureEvm for AvalancheEvmConfig {
    type Primitives = AvalanchePrimitives;
    type Error = AvalancheEvmError;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = AvalancheBlockExecutorFactory;
    type BlockAssembler = AvalancheBlockAssembler;

    fn block_executor_factory(&self) -> &AvalancheBlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &AvalancheBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &AvalancheHeader) -> Result<EvmEnvFor<Self>, Self::Error> {
        let fee = base_fee(self.chain(), header, self.parent_record(header).as_ref())?;
        Ok(evm_env(self.chain(), header, fee))
    }

    /// The next block's environment, for simulations: at the parent's base fee.
    fn next_evm_env(
        &self,
        parent: &AvalancheHeader,
        attributes: &NextBlockEnvAttributes,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let chain = self.chain();
        let mut header = parent.clone();
        header.inner.number = parent.number() + 1;
        header.inner.timestamp = attributes.timestamp;
        header.inner.beneficiary = attributes.suggested_fee_recipient;
        header.inner.gas_limit = attributes.gas_limit;
        header.inner.parent_hash = alloy_primitives::B256::ZERO;
        let fee = parent.base_fee_per_gas().unwrap_or_default();
        Ok(evm_env(chain, &header, fee))
    }

    fn context_for_block<'a>(
        &self,
        block: &'a SealedBlock<AvalancheBlock>,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        let header = block.header().clone();
        let parent = self.parent_record(&header);
        let mut ctx = AvalancheExecutionCtx::new(self.chain(), header, block.hash(), parent)?;
        ctx.tx_count_hint = Some(block.body().transactions.len());
        Ok(ctx)
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<AvalancheHeader>,
        attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        let mut header = parent.header().clone();
        header.inner.parent_hash = parent.hash();
        header.inner.number = parent.number() + 1;
        header.inner.timestamp = attributes.timestamp;
        header.ext_data = Bytes::new();
        let record = self.factory.clocks().and_then(|c| c.get(parent.number()));
        Ok(AvalancheExecutionCtx::new(self.chain(), header, alloy_primitives::B256::ZERO, record)?)
    }
}

/// Recovers a block's transaction's sender.
fn recover(tx: TransactionSigned) -> Result<Recovered<TransactionSigned>, alloy_consensus::crypto::RecoveryError> {
    let signer = tx.recover_signer()?;
    Ok(Recovered::new_unchecked(tx, signer))
}

impl ConfigureEngineEvm<AvalancheExecutionData> for AvalancheEvmConfig {
    fn evm_env_for_payload(&self, payload: &AvalancheExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a AvalancheExecutionData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &AvalancheExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let txs: Vec<TransactionSigned> = payload.block.body().transactions.clone();
        Ok((txs, recover as fn(_) -> _))
    }
}
