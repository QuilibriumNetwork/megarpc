//! Base's execution-layer consensus: op-reth's (`OpBeaconConsensus`, megarpc's port) with what
//! base/base v1.5.6's `BaseBeaconConsensus` (`crates/execution/consensus`, MIT) adds:
//!
//! - Denim's timestamp schedule: after Denim a block's time is a function of its number (200 ms
//!   blocks), its header carries the whole seconds and its BaseTime metadata deposit (the block's
//!   second transaction) the milliseconds; both must be the schedule's.
//! - From Denim, a block may share its parent's second.
//! - From Isthmus, a header's `requests_hash` is the empty requests' hash (before it, absent), on
//!   the import paths too.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, Header};
use alloy_eips::eip7685::EMPTY_REQUESTS_HASH;
use alloy_primitives::B256;
use base_common_consensus::{BaseTimeUpdateTx, TxDeposit};
use base_common_genesis::DenimTimestampSchedule;
use op_alloy::consensus::OpTxEnvelope;
use reth_chainspec::EthChainSpec;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_consensus_common::validation::{validate_against_parent_eip1559_base_fee, validate_against_parent_hash_number};
use reth_execution_types::BlockExecutionResult;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_consensus::OpBeaconConsensus;
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::{OpBlock, OpPrimitives};
use reth_primitives_traits::{Block, GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use crate::chainspec::{BaseChain, BaseFork};

/// Base's consensus over op-reth's.
#[derive(Debug, Clone)]
pub struct BaseConsensus {
    op: OpBeaconConsensus<OpChainSpec>,
    spec: Arc<OpChainSpec>,
    chain: Arc<BaseChain>,
    schedule: Option<DenimTimestampSchedule>,
}

impl BaseConsensus {
    /// `spec` is [`crate::spec::chain_spec`]'s for `chain`.
    pub fn new(spec: Arc<OpChainSpec>, chain: Arc<BaseChain>, block_time: u64) -> Self {
        let genesis = spec.genesis_header();
        let schedule = chain.activation(BaseFork::Denim).and_then(|denim| {
            Some(DenimTimestampSchedule {
                genesis_block_number: genesis.number(),
                genesis_timestamp: genesis.timestamp(),
                legacy_block_interval: std::num::NonZeroU64::new(block_time)?,
                denim_activation_timestamp: denim,
            })
        });
        Self { op: OpBeaconConsensus::new(spec.clone()), spec, chain, schedule }
    }

    pub fn schedule(&self) -> Option<&DenimTimestampSchedule> {
        self.schedule.as_ref()
    }

    /// base/base's `validate_base_time_metadata`.
    pub fn validate_base_time_metadata(
        &self,
        timestamp: u64,
        number: u64,
        transactions: &[OpTxEnvelope],
    ) -> Result<(), ConsensusError> {
        let Some(schedule) = &self.schedule else { return Ok(()) };
        // (genesis is the chain's anchor, not a produced block: it has no metadata deposit)
        if number == schedule.genesis_block_number || !schedule.is_denim_active_at_block(number) {
            return Ok(());
        }
        let (expected, expected_millis) = schedule.block_timestamp_parts(number);
        if timestamp != expected {
            return Err(ConsensusError::other(base_common_consensus::BaseTimeScheduleError::InvalidTimestamp {
                expected,
                actual: timestamp,
            }));
        }
        let millis = base_time_update(transactions, number)?.timestamp_millis_part();
        if millis != expected_millis {
            return Err(ConsensusError::other(base_common_consensus::BaseTimeScheduleError::InvalidTimestampMillisPart {
                expected: expected_millis,
                actual: millis,
            }));
        }
        Ok(())
    }
}

/// A block's BaseTime metadata: its second transaction, a deposit Base's
/// `BaseTimeUpdateTx::validate_deposit` accepts.
pub fn base_time_update(transactions: &[OpTxEnvelope], number: u64) -> Result<BaseTimeUpdateTx, ConsensusError> {
    let transaction = transactions
        .get(1)
        .ok_or_else(|| ConsensusError::other(base_common_consensus::BaseTimeMetadataError::Missing))?;
    metadata_deposit(transaction, number)
}

/// `transaction` as block `number`'s BaseTime metadata deposit.
pub fn metadata_deposit(transaction: &OpTxEnvelope, number: u64) -> Result<BaseTimeUpdateTx, ConsensusError> {
    let OpTxEnvelope::Deposit(deposit) = transaction else {
        return Err(ConsensusError::other(base_common_consensus::BaseTimeMetadataError::NotDeposit));
    };
    let ours = TxDeposit {
        source_hash: deposit.source_hash,
        from: deposit.from,
        to: deposit.to,
        // Base's deposit holds a u128 mint; a larger one saturates, still nonzero, so the
        // metadata check rejects it as it rejects any mint
        mint: deposit.mint.saturating_to(),
        value: deposit.value,
        gas_limit: deposit.gas_limit,
        is_system_transaction: deposit.is_system_transaction,
        input: deposit.input.clone(),
    };
    BaseTimeUpdateTx::validate_deposit(&ours, number).map_err(ConsensusError::other)
}

impl FullConsensus<OpPrimitives> for BaseConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<OpBlock>,
        result: &BlockExecutionResult<reth_optimism_primitives::OpReceipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        // (staged execution calls this without the pre-execution checks)
        self.validate_base_time_metadata(block.timestamp(), block.number(), &block.body().transactions)?;
        <OpBeaconConsensus<OpChainSpec> as FullConsensus<OpPrimitives>>::validate_block_post_execution(
            &self.op,
            block,
            result,
            receipt_root_bloom,
            block_access_list_hash,
        )
    }
}

impl Consensus<OpBlock> for BaseConsensus {
    fn validate_body_against_header(
        &self,
        body: &<OpBlock as Block>::Body,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as Consensus<OpBlock>>::validate_body_against_header(&self.op, body, header)?;
        self.validate_base_time_metadata(header.timestamp(), header.number(), &body.transactions)
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<OpBlock>) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as Consensus<OpBlock>>::validate_block_pre_execution(&self.op, block)?;
        self.validate_base_time_metadata(block.timestamp(), block.number(), &block.body().transactions)
    }
}

impl HeaderValidator<Header> for BaseConsensus {
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        self.op.validate_header(header)?;
        let header = header.header();
        if let Some(schedule) = &self.schedule
            && header.number() != schedule.genesis_block_number
            && schedule.is_denim_active_at_block(header.number())
        {
            let (expected, _) = schedule.block_timestamp_parts(header.number());
            if header.timestamp() != expected {
                return Err(ConsensusError::other(base_common_consensus::BaseTimeScheduleError::InvalidTimestamp {
                    expected,
                    actual: header.timestamp(),
                }));
            }
        }
        if self.spec.is_isthmus_active_at_timestamp(header.timestamp()) {
            match header.requests_hash() {
                None => return Err(ConsensusError::RequestsHashMissing),
                Some(hash) if hash != EMPTY_REQUESTS_HASH => {
                    return Err(ConsensusError::BodyRequestsHashDiff(
                        GotExpected { got: hash, expected: EMPTY_REQUESTS_HASH }.into(),
                    ));
                }
                Some(_) => {}
            }
        } else if header.requests_hash().is_some() {
            return Err(ConsensusError::RequestsHashUnexpected);
        }
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<Header>,
        parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        validate_against_parent_hash_number(header.header(), parent)?;
        let denim = |timestamp| self.chain.is_active(BaseFork::Denim, timestamp);
        let same_second_allowed = denim(header.timestamp()) && denim(parent.timestamp());
        let in_past = header.timestamp() < parent.timestamp()
            || (header.timestamp() == parent.timestamp() && !same_second_allowed);
        if self.spec.is_bedrock_active_at_block(header.number()) && in_past {
            return Err(ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp(),
                timestamp: header.timestamp(),
            });
        }
        validate_against_parent_eip1559_base_fee(header.header(), parent.header(), &*self.spec)?;
        // (op-reth's blob gas rules after Ecotone, unchanged on Base)
        if self.spec.is_ecotone_active_at_timestamp(header.timestamp()) {
            let blob_gas_used = header.blob_gas_used().ok_or(ConsensusError::BlobGasUsedMissing)?;
            if !self.spec.is_jovian_active_at_timestamp(header.timestamp()) && blob_gas_used != 0 {
                return Err(ConsensusError::BlobGasUsedDiff(GotExpected { got: blob_gas_used, expected: 0 }));
            }
            let excess_blob_gas = header.excess_blob_gas().ok_or(ConsensusError::ExcessBlobGasMissing)?;
            if excess_blob_gas != 0 {
                return Err(ConsensusError::ExcessBlobGasDiff {
                    diff: GotExpected { got: excess_blob_gas, expected: 0 },
                    parent_excess_blob_gas: parent.excess_blob_gas().unwrap_or(0),
                    parent_blob_gas_used: parent.blob_gas_used().unwrap_or(0),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consensus() -> BaseConsensus {
        let chain = Arc::new(BaseChain::mainnet());
        BaseConsensus::new(crate::spec::chain_spec(8453).unwrap(), chain, 2)
    }

    /// Denim's first block on mainnet is 53,556,127 (its replay matched), the first whose legacy
    /// 2 s time (1,793,901,601) reaches Denim's (1,793,901,600); 200 ms blocks follow. The times are
    /// the chain's headers': 53,556,128 shares 53,556,127's second, 53,556,132 is the next.
    #[test]
    fn denim_schedule_on_mainnet() {
        let c = consensus();
        let schedule = c.schedule().unwrap();
        assert!(!schedule.is_denim_active_at_block(53_556_126));
        assert!(schedule.is_denim_active_at_block(53_556_127));
        assert_eq!(schedule.block_timestamp_parts(53_556_127), (1_793_901_601, 0));
        assert_eq!(schedule.block_timestamp_parts(53_556_128), (1_793_901_601, 200));
        assert_eq!(schedule.block_timestamp_parts(53_556_132), (1_793_901_602, 0));
    }

    /// Mainnet's metadata deposits (blocks 53,556,127, 128 and 131's second transactions) are the
    /// schedule's milliseconds, and each is tied to its own block.
    #[test]
    fn mainnet_metadata_deposits() {
        use alloy_eips::Decodable2718;
        let c = consensus();
        let fixtures = include_str!("../tests/fixtures/denim-metadata-deposits.txt");
        for line in fixtures.lines() {
            let (number, raw) = line.split_once(' ').unwrap();
            let number: u64 = number.parse().unwrap();
            let raw = alloy_primitives::hex::decode(raw).unwrap();
            let tx = OpTxEnvelope::decode_2718_exact(&raw).unwrap();
            let (_, millis) = c.schedule().unwrap().block_timestamp_parts(number);
            assert_eq!(metadata_deposit(&tx, number).unwrap().timestamp_millis_part(), millis, "{number}");
            assert!(metadata_deposit(&tx, number + 1).is_err(), "{number}'s deposit names its block");
        }
    }

    #[test]
    fn same_second_only_between_denim_blocks() {
        let c = consensus();
        let header = |number, timestamp| {
            SealedHeader::seal_slow(Header { number, timestamp, ..Default::default() })
        };
        let parent = header(53_556_127, 1_793_901_601);
        let mut child = Header { number: 53_556_128, timestamp: 1_793_901_601, parent_hash: parent.hash(), ..Default::default() };
        // the base fee check fails on these bare headers; the timestamp check comes first
        let err = c.validate_header_against_parent(&SealedHeader::seal_slow(child.clone()), &parent);
        assert!(!matches!(err, Err(ConsensusError::TimestampIsInPast { .. })));
        let legacy_parent = header(53_556_125, 1_793_901_597);
        child.number = 53_556_126;
        child.timestamp = 1_793_901_597;
        child.parent_hash = legacy_parent.hash();
        let err = c.validate_header_against_parent(&SealedHeader::seal_slow(child), &legacy_parent);
        assert!(matches!(err, Err(ConsensusError::TimestampIsInPast { .. })));
    }
}
