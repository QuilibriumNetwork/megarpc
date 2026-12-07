//! Monad's block checks: Ethereum's structure (no ommers, no withdrawals, no blobs, no requests,
//! a zero difficulty and nonce), the parent link, and after execution the block's gas, receipts
//! root and logs bloom. MonadBFT sets the base fee (not EIP-1559's formula) and agrees on the
//! blocks, so neither is checked here; timestamps may repeat (0.4s blocks, second resolution).
//! From Prague the header's `requestsHash` is zero, not the empty requests' hash.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header};
use alloy_primitives::{B256, U256};
use alloy_trie::EMPTY_ROOT_HASH;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_ethereum_primitives::{Block, BlockBody, EthPrimitives, Receipt};
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use crate::spec::MonadChainSpec;

#[derive(Debug)]
pub struct MonadConsensus {
    spec: Arc<MonadChainSpec>,
}

impl MonadConsensus {
    pub fn new(spec: Arc<MonadChainSpec>) -> Self {
        Self { spec }
    }
}

/// A Monad rule a block broke.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct MonadRule(String);

fn invalid(reason: impl std::fmt::Display) -> ConsensusError {
    ConsensusError::other(MonadRule(reason.to_string()))
}

impl HeaderValidator<Header> for MonadConsensus {
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        let h = header.header();
        if h.ommers_hash != EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if h.difficulty != U256::ZERO {
            return Err(ConsensusError::TheMergeDifficultyIsNotZero);
        }
        if h.nonce != alloy_primitives::B64::ZERO {
            return Err(ConsensusError::TheMergeNonceIsNotZero);
        }
        if h.gas_used > h.gas_limit {
            return Err(ConsensusError::HeaderGasUsedExceedsGasLimit { gas_used: h.gas_used, gas_limit: h.gas_limit });
        }
        if h.withdrawals_root != Some(EMPTY_ROOT_HASH) {
            return Err(invalid(format!("block {} has withdrawals", h.number)));
        }
        if h.blob_gas_used.unwrap_or_default() != 0 || h.excess_blob_gas.unwrap_or_default() != 0 {
            return Err(invalid(format!("block {} has blob gas", h.number)));
        }
        let prague = reth_chainspec::EthereumHardforks::is_prague_active_at_timestamp(&*self.spec, h.timestamp);
        let expected_requests = prague.then_some(B256::ZERO);
        if h.requests_hash != expected_requests {
            return Err(invalid(format!(
                "block {}'s requests hash {:?} isn't {expected_requests:?}",
                h.number, h.requests_hash
            )));
        }
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<Header>,
        parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        if header.parent_hash() != parent.hash() {
            return Err(ConsensusError::ParentHashMismatch(
                GotExpected { got: header.parent_hash(), expected: parent.hash() }.into(),
            ));
        }
        if header.number() != parent.number() + 1 {
            return Err(ConsensusError::ParentBlockNumberMismatch {
                parent_block_number: parent.number(),
                block_number: header.number(),
            });
        }
        if header.timestamp() < parent.timestamp() {
            return Err(ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp(),
                timestamp: header.timestamp(),
            });
        }
        Ok(())
    }
}

impl Consensus<Block> for MonadConsensus {
    fn validate_body_against_header(
        &self,
        body: &BlockBody,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        if !body.ommers.is_empty() {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if body.withdrawals.as_ref().is_some_and(|w| !w.is_empty()) {
            return Err(invalid(format!("block {} has withdrawals", header.number())));
        }
        let got = reth_primitives_traits::BlockBody::calculate_tx_root(body);
        let expected = header.transactions_root();
        if got != expected {
            return Err(ConsensusError::BodyTransactionRootDiff(GotExpected { got, expected }.into()));
        }
        Ok(())
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<Block>) -> Result<(), ConsensusError> {
        self.validate_block_pre_execution_with_tx_root(block, None)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<Block>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        if !block.body().ommers.is_empty() {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if block.body().withdrawals.as_ref().is_some_and(|w| !w.is_empty()) {
            return Err(invalid(format!("block {} has withdrawals", block.number())));
        }
        let expected = block.header().transactions_root();
        let got =
            transaction_root.unwrap_or_else(|| reth_primitives_traits::BlockBody::calculate_tx_root(block.body()));
        if got != expected {
            return Err(ConsensusError::BodyTransactionRootDiff(GotExpected { got, expected }.into()));
        }
        Ok(())
    }
}

impl FullConsensus<EthPrimitives> for MonadConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<Block>,
        result: &BlockExecutionResult<Receipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        _block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        let header = block.header();
        if header.gas_used() != result.gas_used {
            return Err(ConsensusError::BlockGasUsed {
                gas: GotExpected { got: result.gas_used, expected: header.gas_used() },
                gas_spent_by_tx: reth_primitives_traits::receipt::gas_spent_by_transactions(&result.receipts),
            });
        }
        match receipt_root_bloom {
            Some((root, bloom)) => {
                if root != header.receipts_root() {
                    return Err(ConsensusError::BodyReceiptRootDiff(
                        GotExpected { got: root, expected: header.receipts_root() }.into(),
                    ));
                }
                if bloom != header.logs_bloom() {
                    return Err(ConsensusError::BodyBloomLogDiff(
                        GotExpected { got: bloom, expected: header.logs_bloom() }.into(),
                    ));
                }
                Ok(())
            }
            None => {
                reth_ethereum_consensus::verify_receipts(header.receipts_root(), header.logs_bloom(), &result.receipts)
            }
        }
    }
}
