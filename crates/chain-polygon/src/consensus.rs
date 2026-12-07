//! Bor's header and block checks (`consensus/bor/bor.go`'s `verifyHeader` and
//! `verifyCascadingFields`, `consensus/misc/eip1559`), for a node that follows Heimdall's
//! milestones: every block it executes is an ancestor of a milestone Heimdall finalized, and its
//! state, receipts and gas are checked by executing it.
//!
//! Ported: the extra data's shape (vanity, validator bytes only at a sprint's end, the base fee
//! parameters from Giugliano), the empty mix digest and ommers, no withdrawals or requests, gas
//! limits and use, base fees (Bor's calculation until Lisovo, within 5% of the parent's after), and
//! the period between blocks. The seal is recovered (it names the fee recipient before Rio).
//!
//! Not ported: Bor's validator snapshot (Tendermint's proposer rotation), which fixes the expected
//! difficulty of a block and its validator bytes; Bor trusts Heimdall's milestones over them for
//! finality, as this node does.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header};
use alloy_primitives::B256;
use alloy_rlp::{Decodable, RlpDecodable};
use reth_chainspec::EthereumHardfork;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use crate::bor::{EXTRA_SEAL, EXTRA_VANITY};
use crate::chainspec::{BorFork, PolygonChain};
use crate::primitives::{PolygonBlock, PolygonBlockBody, PolygonPrimitives, PolygonReceipt};
use crate::spec::PolygonChainSpec;

/// A validator's entry in a sprint end's extra data: address and voting power.
pub const VALIDATOR_BYTES: usize = 20 + 20;
/// How far ahead of the clock a block may be, from Giugliano.
pub const MAX_FUTURE_SECONDS: u64 = 30;
const INITIAL_BASE_FEE: u64 = 1_000_000_000;
const MAX_BASE_FEE_CHANGE_PERCENT: u128 = 5;
const TARGET_GAS_PERCENTAGE_DANDELI: u64 = 65;

/// A Bor rule's failure.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct BorRule(pub String);

fn invalid(why: impl Into<String>) -> ConsensusError {
    ConsensusError::other(BorRule(why.into()))
}

/// The extra data between the vanity and the seal, as Bor lays it out: raw validator bytes before
/// Cancun, then RLP (`BlockExtraData`, without the transaction dependencies from Austin).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtraFields {
    pub validator_bytes: Vec<u8>,
    pub gas_target: Option<u64>,
    pub base_fee_change_denominator: Option<u64>,
}

#[derive(RlpDecodable)]
#[rlp(trailing)]
struct PreAustinExtra {
    validator_bytes: alloy_primitives::Bytes,
    _tx_dependency: Vec<Vec<u64>>,
    gas_target: Option<u64>,
    base_fee_change_denominator: Option<u64>,
}

#[derive(RlpDecodable)]
#[rlp(trailing)]
struct PostAustinExtra {
    validator_bytes: alloy_primitives::Bytes,
    gas_target: Option<u64>,
    base_fee_change_denominator: Option<u64>,
}

/// Reads a header's extra fields (Bor's `GetValidatorBytesAndBaseFeeParams`).
pub fn extra_fields(chain: &PolygonChain, header: &Header) -> Result<ExtraFields, ConsensusError> {
    let extra = &header.extra_data;
    if extra.len() < EXTRA_VANITY {
        return Err(invalid(format!("block {}'s extra data has no vanity", header.number)));
    }
    if extra.len() < EXTRA_VANITY + EXTRA_SEAL {
        return Err(invalid(format!("block {}'s extra data has no seal", header.number)));
    }
    let raw = &extra[EXTRA_VANITY..extra.len() - EXTRA_SEAL];
    if !chain.is_eth_active(EthereumHardfork::Cancun, header.number) {
        return Ok(ExtraFields { validator_bytes: raw.to_vec(), ..Default::default() });
    }
    let malformed = |e: alloy_rlp::Error| invalid(format!("block {}'s extra data: {e}", header.number));
    let mut buf = raw;
    Ok(if chain.is_active(BorFork::Austin, header.number) {
        let e = PostAustinExtra::decode(&mut buf).map_err(malformed)?;
        ExtraFields {
            validator_bytes: e.validator_bytes.to_vec(),
            gas_target: e.gas_target,
            base_fee_change_denominator: e.base_fee_change_denominator,
        }
    } else {
        let e = PreAustinExtra::decode(&mut buf).map_err(malformed)?;
        ExtraFields {
            validator_bytes: e.validator_bytes.to_vec(),
            gas_target: e.gas_target,
            base_fee_change_denominator: e.base_fee_change_denominator,
        }
    })
}

/// A block's base fee from its parent's, as Bor computes it before Lisovo (`CalcBaseFee`).
pub fn calc_base_fee(chain: &PolygonChain, parent: &Header) -> u64 {
    let n = parent.number;
    let Some(parent_base_fee) = parent.base_fee_per_gas.filter(|_| chain.is_eth_active(EthereumHardfork::London, n))
    else {
        return INITIAL_BASE_FEE;
    };
    let target = if chain.is_active(BorFork::Dandeli, n) {
        parent.gas_limit * TARGET_GAS_PERCENTAGE_DANDELI / 100
    } else {
        parent.gas_limit / 2
    };
    if parent.gas_used == target {
        return parent_base_fee;
    }
    let denominator: u128 = if chain.is_active(BorFork::Bhilai, n) {
        64
    } else if chain.is_active(BorFork::Delhi, n) {
        16
    } else {
        8
    };
    // From Lisovo a parent's change is capped at 5% (Bor's producers apply it; validators check
    // the bound alone).
    let cap = chain
        .is_active(BorFork::Lisovo, n)
        .then(|| (u128::from(parent_base_fee) * MAX_BASE_FEE_CHANGE_PERCENT / 100).max(1));
    let base = u128::from(parent_base_fee);
    let (target, used) = (u128::from(target), u128::from(parent.gas_used));
    if used > target {
        let mut delta = (used - target) * base / target / denominator;
        if let Some(cap) = cap {
            delta = delta.min(cap);
        }
        (base + delta.max(1)) as u64
    } else {
        let mut delta = (target - used) * base / target / denominator;
        if let Some(cap) = cap {
            delta = delta.min(cap);
        }
        base.saturating_sub(delta) as u64
    }
}

/// Bor's gas limit bound (`misc.VerifyGaslimit`).
fn verify_gas_limit(parent_gas_limit: u64, gas_limit: u64) -> Result<(), ConsensusError> {
    let diff = parent_gas_limit.abs_diff(gas_limit);
    let limit = parent_gas_limit / 1024;
    if diff >= limit {
        return Err(invalid(format!("gas limit {gas_limit} strays from {parent_gas_limit} by {diff}")));
    }
    if gas_limit < 5_000 {
        return Err(invalid(format!("gas limit {gas_limit} under 5000")));
    }
    Ok(())
}

/// Polygon's consensus checks.
#[derive(Debug, Clone)]
pub struct PolygonConsensus {
    spec: Arc<PolygonChainSpec>,
}

impl PolygonConsensus {
    pub fn new(spec: Arc<PolygonChainSpec>) -> Self {
        Self { spec }
    }

    fn chain(&self) -> &PolygonChain {
        &self.spec.bor
    }
}

impl HeaderValidator<Header> for PolygonConsensus {
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        let chain = self.chain();
        let header = header.header();
        let number = header.number;
        if chain.is_active(BorFork::Giugliano, number) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default();
            if header.timestamp > now + MAX_FUTURE_SECONDS {
                return Err(ConsensusError::TimestampIsInFuture {
                    timestamp: header.timestamp,
                    present_timestamp: now,
                });
            }
        }
        let fields = extra_fields(chain, header)?;
        let sprint_end = chain.sprint.at(number).is_some_and(|sprint| (number + 1).is_multiple_of(sprint));
        if !sprint_end && !fields.validator_bytes.is_empty() {
            return Err(invalid(format!("block {number} carries validators outside a sprint's end")));
        }
        if sprint_end && !fields.validator_bytes.len().is_multiple_of(VALIDATOR_BYTES) {
            return Err(invalid(format!("block {number}'s validator bytes aren't whole validators")));
        }
        if chain.is_active(BorFork::Giugliano, number)
            && (fields.gas_target.is_none() || fields.base_fee_change_denominator.is_none())
        {
            return Err(invalid(format!("block {number} lacks Giugliano's base fee parameters")));
        }
        if header.mix_hash != B256::ZERO {
            return Err(invalid(format!("block {number} has a mix digest")));
        }
        if header.ommers_hash != EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if header.gas_limit > i64::MAX as u64 {
            return Err(invalid(format!("block {number}'s gas limit {} is too high", header.gas_limit)));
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
        crate::bor::author(header, chain).map_err(|e| invalid(e.to_string()))?;
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<Header>,
        parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        let chain = self.chain();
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
        let number = header.number;
        if !chain.is_eth_active(EthereumHardfork::London, number) {
            if header.base_fee_per_gas.is_some() {
                return Err(invalid(format!("block {number} has a base fee before London")));
            }
            verify_gas_limit(parent.gas_limit, header.gas_limit)?;
        } else {
            let parent_gas_limit = if chain.is_eth_active(EthereumHardfork::London, parent.number) {
                parent.gas_limit
            } else {
                parent.gas_limit * 2
            };
            verify_gas_limit(parent_gas_limit, header.gas_limit)?;
            let base_fee = header.base_fee_per_gas.ok_or(ConsensusError::BaseFeeMissing)?;
            if chain.is_eth_active(EthereumHardfork::London, parent.number) && parent.base_fee_per_gas.is_none() {
                return Err(invalid(format!("block {}'s parent lacks a base fee", number)));
            }
            if chain.is_active(BorFork::Lisovo, number) {
                let parent_base_fee = u128::from(parent.base_fee_per_gas.unwrap_or_default());
                let bound = (parent_base_fee * MAX_BASE_FEE_CHANGE_PERCENT / 100).max(1);
                let change = u128::from(base_fee).abs_diff(parent_base_fee);
                if change > bound {
                    return Err(invalid(format!(
                        "block {number}'s base fee {base_fee} moves more than 5% from {parent_base_fee}"
                    )));
                }
            } else {
                let expected = calc_base_fee(chain, parent);
                if base_fee != expected {
                    return Err(ConsensusError::BaseFeeDiff(GotExpected { got: base_fee, expected }));
                }
            }
        }
        let period = chain.period.at(number).unwrap_or_default();
        if parent.timestamp + period > header.timestamp {
            return Err(ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp,
                timestamp: header.timestamp,
            });
        }
        Ok(())
    }
}

impl Consensus<PolygonBlock> for PolygonConsensus {
    fn validate_body_against_header(
        &self,
        body: &PolygonBlockBody,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        reth_consensus_common::validation::validate_body_against_header(body, header.header())
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<PolygonBlock>) -> Result<(), ConsensusError> {
        self.validate_block_pre_execution_with_tx_root(block, None)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<PolygonBlock>,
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

impl FullConsensus<PolygonPrimitives> for PolygonConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<PolygonBlock>,
        result: &BlockExecutionResult<PolygonReceipt>,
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
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Fixture {
        pairs: Vec<u64>,
        headers: BTreeMap<String, alloy_rpc_types_eth::Header>,
    }

    /// Real mainnet blocks at each base fee rule (London, Delhi, Bhilai, Dandeli, Lisovo) and
    /// extra data layout (Cancun, Giugliano, Austin), with sprint ends among them, pass Bor's
    /// header rules against their parents; and a wrong base fee doesn't.
    #[test]
    fn real_headers_pass_bors_rules() {
        let spec = Arc::new(PolygonChainSpec::mainnet().unwrap());
        let consensus = PolygonConsensus::new(spec);
        let fixture: Fixture = serde_json::from_str(include_str!("../testdata/header-pairs.json")).unwrap();
        let sealed = |n: u64| {
            let header = fixture.headers[&n.to_string()].clone();
            SealedHeader::new(header.inner, header.hash)
        };
        for n in fixture.pairs {
            let (header, parent) = (sealed(n), sealed(n - 1));
            consensus.validate_header(&header).unwrap_or_else(|e| panic!("block {n}: {e}"));
            consensus.validate_header_against_parent(&header, &parent).unwrap_or_else(|e| panic!("block {n}: {e}"));
        }
        let (header, parent) = (sealed(38_189_057), sealed(38_189_056));
        let mut wrong = header.header().clone();
        wrong.base_fee_per_gas = wrong.base_fee_per_gas.map(|f| f + 1);
        let wrong = SealedHeader::seal_slow(wrong);
        assert!(consensus.validate_header_against_parent(&wrong, &parent).is_err());
        // A sprint's end carries the next validators.
        let end = extra_fields(&consensus.spec.bor, sealed(54_876_063).header()).unwrap();
        assert!(!end.validator_bytes.is_empty() && end.validator_bytes.len().is_multiple_of(VALIDATOR_BYTES));
    }
}
