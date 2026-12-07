//! BSC's header and block checks (reth-bsc v0.1.4-hotfix's `node/consensus.rs` and
//! `consensus/parlia/validation.rs`, MIT, which follow bsc's `parlia.verifyHeader` and
//! `verifyCascadingFields`).
//!
//! Checked here: the extra data's room for vanity and seal, the mix digest (zero, or from Lorentz
//! the block's milliseconds), no ommers, a difficulty of 1 or 2, a zero base fee from London, the
//! optional fields each fork brings (from Bohr a zero parent beacon root, requests from Prague,
//! never a block access list or slot number, which the seal doesn't cover), blob gas (from Mendel
//! only every fifth block carries blobs, BEP-657), gas limits and use, and the time since the
//! parent (in milliseconds from Lorentz). Every header goes to [`Snapshots`], where its block's
//! execution checks its seal against the validators ([`Snapshots::context`]).

use std::sync::Arc;

use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header, Transaction};
use alloy_eips::eip4844::{DATA_GAS_PER_BLOB, MAX_DATA_GAS_PER_BLOCK_DENCUN};
use alloy_primitives::B256;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_ethereum_primitives::Receipt;
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use crate::chainspec::{BscChain, BscFork};
use crate::parlia::{DIFF_INTURN, DIFF_NOTURN, EXTRA_SEAL_LEN, EXTRA_VANITY_LEN};
use crate::primitives::{BscBlock, BscBlockBody, BscPrimitives};
use crate::snapshots::Snapshots;

const MAX_GAS_LIMIT: u64 = 0x7fff_ffff_ffff_ffff;
const GAS_LIMIT_BOUND_DIVISOR: u64 = 1_024;
const GAS_LIMIT_BOUND_DIVISOR_BEFORE_LORENTZ: u64 = 256;
const MINIMUM_GAS_LIMIT: u64 = 5_000;
/// From Mendel, only blocks numbered `1 mod 5` may carry blobs.
pub const BLOB_ELIGIBLE_BLOCK_INTERVAL: u64 = 5;
/// How far a block's time may run ahead of the clock (bsc allows none; a follower's clock may lag).
const MAX_FUTURE_SECONDS: u64 = 15;

fn invalid(why: impl Into<String>) -> ConsensusError {
    ConsensusError::msg(why.into())
}

/// A block's time in milliseconds: from Lorentz the mix digest's last 8 bytes carry them.
pub fn millisecond_timestamp(header: &Header) -> u64 {
    let millis =
        if header.mix_hash == B256::ZERO { 0 } else { u64::from_be_bytes(header.mix_hash[24..32].try_into().expect("8")) };
    header.timestamp.wrapping_mul(1000).wrapping_add(millis)
}

/// Whether a block may carry blobs (BEP-657).
pub fn blob_eligible(chain: &BscChain, number: u64, timestamp: u64) -> bool {
    !chain.is_active(BscFork::Mendel, number, timestamp) || number % BLOB_ELIGIBLE_BLOCK_INTERVAL == 1
}

/// BSC's consensus checks.
#[derive(Debug, Clone)]
pub struct BscConsensus {
    snapshots: Arc<Snapshots>,
}

impl BscConsensus {
    pub fn new(snapshots: Arc<Snapshots>) -> Self {
        Self { snapshots }
    }

    fn chain(&self) -> &BscChain {
        &self.snapshots.parlia().chain
    }
}

impl HeaderValidator<Header> for BscConsensus {
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        let chain = self.chain();
        let header = header.header();
        let (number, time) = (header.number, header.timestamp);
        let at = |fork| chain.is_active(fork, number, time);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        if time > now + MAX_FUTURE_SECONDS {
            return Err(ConsensusError::TimestampIsInFuture { timestamp: time, present_timestamp: now });
        }
        if number > 0 && header.extra_data.len() < EXTRA_VANITY_LEN + EXTRA_SEAL_LEN {
            return Err(invalid(format!("block {number}'s extra data has no room for its seal")));
        }
        if at(BscFork::Lorentz) {
            if millisecond_timestamp(header) / 1000 != time {
                return Err(invalid(format!("block {number}'s mix digest isn't its milliseconds")));
            }
        } else if header.mix_hash != B256::ZERO {
            return Err(invalid(format!("block {number} has a mix digest")));
        }
        if header.ommers_hash != EMPTY_OMMER_ROOT_HASH {
            return Err(invalid(format!("block {number} has ommers")));
        }
        if number > 0 && header.difficulty != DIFF_INTURN && header.difficulty != DIFF_NOTURN {
            return Err(invalid(format!("block {number}'s difficulty is {}", header.difficulty)));
        }
        match (at(BscFork::London), header.base_fee_per_gas) {
            (false, None) | (true, Some(0)) => {}
            (true, None) => return Err(ConsensusError::BaseFeeMissing),
            (_, Some(got)) => return Err(ConsensusError::BaseFeeDiff(GotExpected { got, expected: 0 })),
        }
        if at(BscFork::Bohr) {
            if header.parent_beacon_block_root != Some(B256::ZERO) {
                return Err(ConsensusError::ParentBeaconBlockRootUnexpected);
            }
        } else if header.parent_beacon_block_root.is_some() {
            return Err(ConsensusError::ParentBeaconBlockRootUnexpected);
        }
        match (at(BscFork::Prague), header.requests_hash.is_some()) {
            (true, false) => return Err(ConsensusError::RequestsHashMissing),
            (false, true) => return Err(ConsensusError::RequestsHashUnexpected),
            _ => {}
        }
        if header.block_access_list_hash.is_some() || header.slot_number.is_some() {
            return Err(invalid(format!("block {number} carries fields its seal doesn't cover")));
        }
        match (at(BscFork::Shanghai), header.withdrawals_root.is_some()) {
            (true, false) => return Err(ConsensusError::WithdrawalsRootMissing),
            (false, true) => return Err(ConsensusError::WithdrawalsRootUnexpected),
            _ => {}
        }
        if at(BscFork::Cancun) {
            let used = header.blob_gas_used.ok_or(ConsensusError::BlobGasUsedMissing)?;
            let excess = header.excess_blob_gas.ok_or(ConsensusError::ExcessBlobGasMissing)?;
            if !blob_eligible(chain, number, time) && used != 0 {
                return Err(invalid(format!("block {number} may not carry blobs")));
            }
            if used > MAX_DATA_GAS_PER_BLOCK_DENCUN {
                return Err(ConsensusError::BlobGasUsedExceedsMaxBlobGasPerBlock {
                    blob_gas_used: used,
                    max_blob_gas_per_block: MAX_DATA_GAS_PER_BLOCK_DENCUN,
                });
            }
            if !used.is_multiple_of(DATA_GAS_PER_BLOB) || !excess.is_multiple_of(DATA_GAS_PER_BLOB) {
                return Err(ConsensusError::BlobGasUsedNotMultipleOfBlobGasPerBlob {
                    blob_gas_used: used,
                    blob_gas_per_blob: DATA_GAS_PER_BLOB,
                });
            }
        } else if header.blob_gas_used.is_some() || header.excess_blob_gas.is_some() {
            return Err(ConsensusError::BlobGasUsedUnexpected);
        }
        if header.gas_limit > MAX_GAS_LIMIT {
            return Err(invalid(format!("block {number}'s gas limit {} is too high", header.gas_limit)));
        }
        if header.gas_used > header.gas_limit {
            return Err(ConsensusError::HeaderGasUsedExceedsGasLimit {
                gas_used: header.gas_used,
                gas_limit: header.gas_limit,
            });
        }
        if number > 0 && self.snapshots.parlia().signer(header).is_none() {
            return Err(invalid(format!("block {number}'s seal doesn't recover")));
        }
        self.snapshots.insert_header(header);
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
        let (now, before) = (millisecond_timestamp(header), millisecond_timestamp(parent));
        if now <= before {
            return Err(ConsensusError::TimestampIsInPast { parent_timestamp: before, timestamp: now });
        }
        let divisor = if self.chain().is_active(BscFork::Lorentz, header.number, header.timestamp) {
            GAS_LIMIT_BOUND_DIVISOR
        } else {
            GAS_LIMIT_BOUND_DIVISOR_BEFORE_LORENTZ
        };
        let diff = parent.gas_limit.abs_diff(header.gas_limit);
        if diff >= parent.gas_limit / divisor || header.gas_limit < MINIMUM_GAS_LIMIT {
            return Err(invalid(format!(
                "block {}'s gas limit {} strays from {} by {diff}",
                header.number, header.gas_limit, parent.gas_limit
            )));
        }
        Ok(())
    }
}

impl Consensus<BscBlock> for BscConsensus {
    fn validate_body_against_header(
        &self,
        body: &BscBlockBody,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        reth_consensus_common::validation::validate_body_against_header(body, header.header())
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<BscBlock>) -> Result<(), ConsensusError> {
        self.validate_block_pre_execution_with_tx_root(block, None)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<BscBlock>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        let header = block.header();
        if !block.body().inner.ommers.is_empty() {
            return Err(invalid(format!("block {} has ommers", header.number)));
        }
        let expected = header.transactions_root();
        let got =
            transaction_root.unwrap_or_else(|| reth_primitives_traits::BlockBody::calculate_tx_root(&block.body().inner));
        if got != expected {
            return Err(ConsensusError::BodyTransactionRootDiff(GotExpected { got, expected }.into()));
        }
        if let Some(used) = header.blob_gas_used {
            let total: u64 = block.body().inner.transactions.iter().filter_map(|tx| tx.blob_gas_used()).sum();
            if total != used {
                return Err(ConsensusError::BlobGasUsedDiff(GotExpected { got: total, expected: used }));
            }
        }
        Ok(())
    }
}

impl FullConsensus<BscPrimitives> for BscConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<BscBlock>,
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

    #[test]
    fn milliseconds_ride_in_the_mix_digest() {
        let mut header = Header { timestamp: 1_745_903_200, ..Default::default() };
        assert_eq!(millisecond_timestamp(&header), 1_745_903_200_000);
        let mut mix = [0u8; 32];
        mix[24..].copy_from_slice(&750u64.to_be_bytes());
        header.mix_hash = B256::from(mix);
        assert_eq!(millisecond_timestamp(&header), 1_745_903_200_750);
    }

    #[test]
    fn from_mendel_blobs_ride_every_fifth_block() {
        let chain = BscChain::mainnet();
        let mendel = 1_777_343_400;
        assert!(blob_eligible(&chain, 12, mendel - 1));
        assert!(!blob_eligible(&chain, 12, mendel));
        assert!(blob_eligible(&chain, 11, mendel));
    }
}
