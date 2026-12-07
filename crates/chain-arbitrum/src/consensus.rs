//! Arbitrum's block rules for reth. ArbOS, not the header, decides a block's base fee and what
//! its header carries, so execution checks those; the header must still be Nitro's shape:
//! difficulty 1, geth's 2^50 gas limit, ArbOS's send root as its 32-byte extra data, a base fee,
//! no ommers, withdrawals, blobs or beacon root, and a time no earlier than its parent's.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header};
use alloy_primitives::{B256, U256};
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use crate::arbos::pricing::GETH_BLOCK_GAS_LIMIT;
use crate::primitives::{ArbBlock, ArbBlockBody, ArbPrimitives, ArbReceipt};
use crate::spec::ArbChainSpec;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct ArbRule(String);

fn invalid(message: String) -> ConsensusError {
    ConsensusError::other(ArbRule(message))
}

#[derive(Debug, Clone)]
pub struct ArbConsensus {
    #[allow(dead_code)]
    spec: Arc<ArbChainSpec>,
}

impl ArbConsensus {
    pub fn new(spec: Arc<ArbChainSpec>) -> Self {
        Self { spec }
    }
}

impl HeaderValidator<Header> for ArbConsensus {
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        let header = header.header();
        let number = header.number;
        if header.difficulty != U256::from(1) {
            return Err(invalid(format!("block {number} has difficulty {}", header.difficulty)));
        }
        if header.gas_limit != GETH_BLOCK_GAS_LIMIT {
            return Err(invalid(format!("block {number}'s gas limit {} isn't 2^50", header.gas_limit)));
        }
        if header.extra_data.len() != 32 {
            return Err(invalid(format!("block {number}'s extra data isn't a send root")));
        }
        if header.base_fee_per_gas.is_none() {
            return Err(ConsensusError::BaseFeeMissing);
        }
        if header.ommers_hash != EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if header.withdrawals_root.is_some() {
            return Err(ConsensusError::WithdrawalsRootUnexpected);
        }
        if header.requests_hash.is_some() {
            return Err(ConsensusError::RequestsHashUnexpected);
        }
        if header.blob_gas_used.is_some() || header.excess_blob_gas.is_some() {
            return Err(ConsensusError::BlobGasUsedUnexpected);
        }
        if header.parent_beacon_block_root.is_some() {
            return Err(ConsensusError::ParentBeaconBlockRootUnexpected);
        }
        if header.gas_used > header.gas_limit {
            return Err(ConsensusError::HeaderGasUsedExceedsGasLimit {
                gas_used: header.gas_used,
                gas_limit: header.gas_limit,
            });
        }
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<Header>,
        parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        let (header, parent_hash, parent) = (header.header(), parent.hash(), parent.header());
        if header.number != parent.number + 1 {
            return Err(ConsensusError::ParentBlockNumberMismatch {
                parent_block_number: parent.number,
                block_number: header.number,
            });
        }
        if header.parent_hash != parent_hash {
            return Err(ConsensusError::ParentHashMismatch(
                GotExpected { got: header.parent_hash, expected: parent_hash }.into(),
            ));
        }
        if header.timestamp < parent.timestamp {
            return Err(ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp,
                timestamp: header.timestamp,
            });
        }
        Ok(())
    }
}

impl Consensus<ArbBlock> for ArbConsensus {
    fn validate_body_against_header(
        &self,
        body: &ArbBlockBody,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        reth_consensus_common::validation::validate_body_against_header(body, header.header())
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<ArbBlock>) -> Result<(), ConsensusError> {
        self.validate_block_pre_execution_with_tx_root(block, None)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<ArbBlock>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        if block.body().withdrawals.is_some() {
            return Err(ConsensusError::WithdrawalsRootUnexpected);
        }
        if !block.body().ommers.is_empty() {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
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

impl FullConsensus<ArbPrimitives> for ArbConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<ArbBlock>,
        result: &BlockExecutionResult<ArbReceipt>,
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
