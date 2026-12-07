//! Celo's block rules (celo-reth's `CeloConsensus`): OP's (op-reth's `OpBeaconConsensus`), except
//! that a header's base fee is checked against Celo's rule ([`super::config::next_block_base_fee`]:
//! at least 25 gwei before Jovian).

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_primitives::B256;
use reth_chainspec::{EthereumHardfork, EthereumHardforks};
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_consensus_common::validation::{validate_against_parent_hash_number, validate_against_parent_timestamp};
use reth_execution_types::BlockExecutionResult;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_consensus::OpBeaconConsensus;
use reth_optimism_forks::OpHardforks;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use super::primitives::{CeloBlock, CeloPrimitives};

/// EIP-1559's initial base fee, for a chain's London block.
const INITIAL_BASE_FEE: u64 = 1_000_000_000;

#[derive(Clone, Debug)]
pub struct CeloConsensus {
    op: OpBeaconConsensus<OpChainSpec>,
    spec: Arc<OpChainSpec>,
}

impl CeloConsensus {
    pub fn new(spec: Arc<OpChainSpec>) -> Self {
        Self { op: OpBeaconConsensus::new(spec.clone()), spec }
    }
}

impl FullConsensus<CeloPrimitives> for CeloConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<CeloBlock>,
        result: &BlockExecutionResult<super::CeloReceipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as FullConsensus<CeloPrimitives>>::validate_block_post_execution(
            &self.op,
            block,
            result,
            receipt_root_bloom,
            block_access_list_hash,
        )
    }
}

impl Consensus<CeloBlock> for CeloConsensus {
    fn validate_body_against_header(
        &self,
        body: &<CeloBlock as reth_primitives_traits::Block>::Body,
        header: &SealedHeader<alloy_consensus::Header>,
    ) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as Consensus<CeloBlock>>::validate_body_against_header(&self.op, body, header)
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<CeloBlock>) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as Consensus<CeloBlock>>::validate_block_pre_execution(&self.op, block)
    }
}

impl HeaderValidator<alloy_consensus::Header> for CeloConsensus {
    fn validate_header(&self, header: &SealedHeader<alloy_consensus::Header>) -> Result<(), ConsensusError> {
        self.op.validate_header(header)
    }

    /// op-reth's, with Celo's base fee.
    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<alloy_consensus::Header>,
        parent: &SealedHeader<alloy_consensus::Header>,
    ) -> Result<(), ConsensusError> {
        validate_against_parent_hash_number(header.header(), parent)?;
        if self.spec.is_bedrock_active_at_block(header.number()) {
            validate_against_parent_timestamp(header.header(), parent.header())?;
        }
        if self.spec.is_london_active_at_block(header.number()) {
            let got = header.base_fee_per_gas().ok_or(ConsensusError::BaseFeeMissing)?;
            let expected = if self.spec.ethereum_fork_activation(EthereumHardfork::London).transitions_at_block(header.number())
            {
                Some(INITIAL_BASE_FEE)
            } else {
                super::config::next_block_base_fee(&self.spec, parent.header(), header.timestamp())
            }
            .ok_or(ConsensusError::BaseFeeMissing)?;
            if got != expected {
                return Err(ConsensusError::BaseFeeDiff(GotExpected { got, expected }));
            }
        }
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
    use alloy_consensus::Header;
    use reth_chainspec::EthChainSpec;

    use super::*;
    use crate::chainspec::CELO_MAINNET;

    fn parent(timestamp: u64, base_fee: u64) -> SealedHeader<Header> {
        SealedHeader::seal_slow(Header {
            number: 40_000_000,
            timestamp,
            gas_limit: 30_000_000,
            gas_used: 0,
            base_fee_per_gas: Some(base_fee),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            extra_data: Default::default(),
            ..Default::default()
        })
    }

    /// An empty block's child lowers OP's base fee; before Jovian, Celo's floor holds it at 25
    /// gwei.
    #[test]
    fn the_floor_holds_before_jovian() {
        let spec = super::super::spec::chain_spec(CELO_MAINNET).unwrap();
        let at = 1_745_000_000; // (Granite, before Holocene)
        let parent = parent(at, super::super::config::BASE_FEE_FLOOR);
        let op = spec.next_block_base_fee(parent.header(), at + 1).unwrap();
        assert!(op < super::super::config::BASE_FEE_FLOOR);
        assert_eq!(
            super::super::config::next_block_base_fee(&spec, parent.header(), at + 1),
            Some(super::super::config::BASE_FEE_FLOOR)
        );
        let consensus = CeloConsensus::new(spec);
        let child = |base_fee| {
            SealedHeader::seal_slow(Header {
                number: parent.number + 1,
                parent_hash: parent.hash(),
                timestamp: at + 1,
                base_fee_per_gas: Some(base_fee),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                ..Default::default()
            })
        };
        assert!(consensus.validate_header_against_parent(&child(super::super::config::BASE_FEE_FLOOR), &parent).is_ok());
        assert!(consensus.validate_header_against_parent(&child(op), &parent).is_err());
    }
}
