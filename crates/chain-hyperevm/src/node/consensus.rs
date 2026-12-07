//! HyperEVM's block checks: Ethereum's structure with every header field HyperEVM leaves zero zero
//! (state root, miner, mix hash, nonce, difficulty, beacon root, blob gas), the parent link, and
//! after execution the block's gas, receipts root and logs bloom over its user transactions. A big
//! block may share its predecessor's timestamp, and its gas limit isn't its neighbours', so neither
//! of Ethereum's rules on those applies. The base fee follows a rule per block kind
//! ([`next_base_fee`]), which the driver checks, warning rather than refusing a block that breaks
//! it.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header};
use alloy_primitives::{Address, B64, B256, U256};
use alloy_trie::EMPTY_ROOT_HASH;
use reth_chainspec::ChainSpec;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_ethereum_primitives::{Block, BlockBody, EthPrimitives, Receipt};
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

/// The lowest base fee (0.1 gwei), and the first block of each kind's.
pub const MIN_BASE_FEE: u64 = 100_000_000;
/// A big block's gas limit.
pub const BIG_BLOCK_GAS_LIMIT: u64 = 30_000_000;

/// Whether a header is a big block's.
pub fn is_big(header: &Header) -> bool {
    header.gas_limit == BIG_BLOCK_GAS_LIMIT
}

/// The base fee of a block whose latest earlier block of the same kind is `parent`: EIP-1559's rule
/// on that block's gas, with denominator 8 and a floor of 0.1 gwei.
pub fn next_base_fee(parent: Option<&Header>) -> u64 {
    let Some(parent) = parent else { return MIN_BASE_FEE };
    let b = u128::from(parent.base_fee_per_gas.unwrap_or(MIN_BASE_FEE));
    let (u, t) = (u128::from(parent.gas_used), u128::from(parent.gas_limit / 2));
    let next = if t == 0 || u == t {
        b
    } else if u > t {
        b + (b * (u - t) / t / 8).max(1)
    } else {
        b - b * (t - u) / t / 8
    };
    u64::try_from(next).unwrap_or(u64::MAX).max(MIN_BASE_FEE)
}

#[derive(Debug)]
pub struct HyperConsensus {
    #[allow(dead_code)]
    spec: Arc<ChainSpec>,
}

impl HyperConsensus {
    pub fn new(spec: Arc<ChainSpec>) -> Self {
        Self { spec }
    }
}

/// A HyperEVM rule a block broke.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct HyperRule(String);

fn invalid(reason: impl std::fmt::Display) -> ConsensusError {
    ConsensusError::other(HyperRule(reason.to_string()))
}

impl HeaderValidator<Header> for HyperConsensus {
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        let h = header.header();
        if h.ommers_hash != EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if h.difficulty != U256::ZERO {
            return Err(ConsensusError::TheMergeDifficultyIsNotZero);
        }
        if h.nonce != B64::ZERO {
            return Err(ConsensusError::TheMergeNonceIsNotZero);
        }
        if h.gas_used > h.gas_limit {
            return Err(ConsensusError::HeaderGasUsedExceedsGasLimit { gas_used: h.gas_used, gas_limit: h.gas_limit });
        }
        let zero = |what: &str, value: B256| {
            if value.is_zero() { Ok(()) } else { Err(invalid(format!("block {}'s {what} isn't zero", h.number))) }
        };
        zero("state root", h.state_root)?;
        zero("mix hash", h.mix_hash)?;
        zero("parent beacon block root", h.parent_beacon_block_root.unwrap_or_default())?;
        if h.beneficiary != Address::ZERO {
            return Err(invalid(format!("block {}'s miner isn't the zero address", h.number)));
        }
        if h.withdrawals_root != Some(EMPTY_ROOT_HASH) {
            return Err(invalid(format!("block {} has withdrawals", h.number)));
        }
        if h.blob_gas_used.unwrap_or_default() != 0 || h.excess_blob_gas.unwrap_or_default() != 0 {
            return Err(invalid(format!("block {} has blob gas", h.number)));
        }
        if h.requests_hash.is_some() {
            return Err(invalid(format!("block {} has a requests hash (Prague isn't active)", h.number)));
        }
        if h.base_fee_per_gas.is_none_or(|fee| fee < MIN_BASE_FEE) {
            return Err(invalid(format!("block {}'s base fee is below 0.1 gwei", h.number)));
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

impl Consensus<Block> for HyperConsensus {
    fn validate_body_against_header(&self, body: &BlockBody, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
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

impl FullConsensus<EthPrimitives> for HyperConsensus {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn header(gas_limit: u64, gas_used: u64, base_fee: u64) -> Header {
        Header { gas_limit, gas_used, base_fee_per_gas: Some(base_fee), ..Default::default() }
    }

    #[test]
    fn base_fees_follow_the_rule() {
        // small blocks 18,024,705 → 706 (across the gas-limit change: the parent's own limit) →
        // (708, after the big block 707) → 709
        let b705 = header(2_000_000, 1_586_173, 394_784_193);
        assert_eq!(next_base_fee(Some(&b705)), 423_710_672);
        let b706 = header(3_000_000, 873_090, 423_710_672);
        assert_eq!(next_base_fee(Some(&b706)), 401_574_968);
        let b708 = header(3_000_000, 0, 401_574_968);
        assert_eq!(next_base_fee(Some(&b708)), 351_378_097);
        // the floor, and the first block of a kind
        assert_eq!(next_base_fee(Some(&header(30_000_000, 0, 100_000_000))), MIN_BASE_FEE);
        assert_eq!(next_base_fee(None), MIN_BASE_FEE);
        assert!(is_big(&header(30_000_000, 0, 0)) && !is_big(&b706));
    }
}
