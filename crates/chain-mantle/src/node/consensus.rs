//! Mantle's block rules (mantle-xyz/reth's changes to op-reth's `OpBeaconConsensus`, MIT OR
//! Apache-2.0): OP's, except that
//!
//! - before Arsia a header's base fee isn't checked against its parent's (Mantle's base fee then is
//!   its parent's unless the system config sets another, which only derivation knows);
//! - from Arsia a header's EIP-1559 parameters may both be zero, or the elasticity alone (OP
//!   requires both non-zero);
//! - from Limb a block's RLP is at most EIP-7934's limit (OP leaves the rule off; Mantle's op-geth
//!   enforces it with Osaka);
//! - the receipts root is always recomputed: deposit receipts leave it without their nonce, which
//!   the engine's streaming root keeps (see [`super::spec`] for why Canyon never strips it).

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_consensus::EMPTY_OMMER_ROOT_HASH;
use alloy_primitives::{B64, B256};
use reth_chainspec::EthereumHardforks;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_consensus_common::validation::{
    validate_against_parent_hash_number, validate_against_parent_timestamp, validate_header_base_fee,
    validate_header_extra_data, validate_header_gas,
};
use reth_execution_types::BlockExecutionResult;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_consensus::OpBeaconConsensus;
use reth_optimism_forks::OpHardforks;
use reth_primitives_traits::{Block, GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use super::primitives::{MantleBlock, MantlePrimitives, OpReceipt};

/// EIP-7934's limit on a block's RLP: 10 MiB less a 2 MiB margin for the beacon block.
pub const MAX_RLP_BLOCK_SIZE: usize = 8_388_608;

/// The most extra data a header may carry (Ethereum's).
const MAX_EXTRA_DATA_SIZE: usize = 32;

#[derive(Clone, Debug)]
pub struct MantleConsensus {
    op: OpBeaconConsensus<OpChainSpec>,
    spec: Arc<OpChainSpec>,
}

impl MantleConsensus {
    pub fn new(spec: Arc<OpChainSpec>) -> Self {
        Self { op: OpBeaconConsensus::new(spec.clone()), spec }
    }

    fn arsia_at(&self, timestamp: u64) -> bool {
        self.spec.is_holocene_active_at_timestamp(timestamp)
    }
}

/// A header's EIP-1559 parameters as Mantle checks them (mantle-reth's
/// `validate_eip1559_extra_data`): from Arsia, Jovian's 17-byte encoding (version 1), whose
/// denominator may be zero only with a zero elasticity; before Arsia, no extra data (the anchor
/// excepted: it's the node's genesis and never validated).
pub fn validate_mantle_extra_data(header: &impl BlockHeader, arsia: bool) -> Result<(), ConsensusError> {
    let extra = header.extra_data();
    if !arsia {
        return if extra.is_empty() { Ok(()) } else { Err(ConsensusError::msg("extraData must be empty before Arsia")) };
    }
    if extra.len() != 17 {
        return Err(ConsensusError::msg("Arsia's extraData must be 17 bytes"));
    }
    if extra[0] != 1 {
        return Err(ConsensusError::msg(format!("Arsia's extraData has version {}, not 1", extra[0])));
    }
    let denominator = u32::from_be_bytes(extra[1..5].try_into().expect("17 bytes"));
    let elasticity = u32::from_be_bytes(extra[5..9].try_into().expect("17 bytes"));
    if elasticity != 0 && denominator == 0 {
        return Err(ConsensusError::msg("EIP-1559 parameters can't have a zero denominator unless the elasticity is zero"));
    }
    Ok(())
}

impl FullConsensus<MantlePrimitives> for MantleConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<MantleBlock>,
        result: &BlockExecutionResult<OpReceipt>,
        _receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as FullConsensus<MantlePrimitives>>::validate_block_post_execution(
            &self.op,
            block,
            result,
            None,
            block_access_list_hash,
        )
    }
}

impl Consensus<MantleBlock> for MantleConsensus {
    fn validate_body_against_header(
        &self,
        body: &<MantleBlock as Block>::Body,
        header: &SealedHeader<alloy_consensus::Header>,
    ) -> Result<(), ConsensusError> {
        <OpBeaconConsensus<OpChainSpec> as Consensus<MantleBlock>>::validate_body_against_header(&self.op, body, header)
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<MantleBlock>) -> Result<(), ConsensusError> {
        if self.spec.is_osaka_active_at_timestamp(block.timestamp()) {
            let rlp_length = block.rlp_length();
            if rlp_length > MAX_RLP_BLOCK_SIZE {
                return Err(ConsensusError::BlockTooLarge { rlp_length, max_rlp_length: MAX_RLP_BLOCK_SIZE });
            }
        }
        <OpBeaconConsensus<OpChainSpec> as Consensus<MantleBlock>>::validate_block_pre_execution(&self.op, block)
    }
}

impl HeaderValidator<alloy_consensus::Header> for MantleConsensus {
    /// op-reth's, with Mantle's extra data.
    fn validate_header(&self, header: &SealedHeader<alloy_consensus::Header>) -> Result<(), ConsensusError> {
        let header = header.header();
        if header.nonce() != Some(B64::ZERO) {
            return Err(ConsensusError::TheMergeNonceIsNotZero);
        }
        if header.ommers_hash() != EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        validate_header_extra_data(header, MAX_EXTRA_DATA_SIZE)?;
        validate_mantle_extra_data(header, self.arsia_at(header.timestamp()))?;
        validate_header_gas(header)?;
        validate_header_base_fee(header, &*self.spec)
    }

    /// op-reth's, without the base fee check before Arsia.
    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<alloy_consensus::Header>,
        parent: &SealedHeader<alloy_consensus::Header>,
    ) -> Result<(), ConsensusError> {
        if self.arsia_at(parent.timestamp()) {
            return self.op.validate_header_against_parent(header, parent);
        }
        validate_against_parent_hash_number(header.header(), parent)?;
        validate_against_parent_timestamp(header.header(), parent.header())?;
        if self.spec.is_ecotone_active_at_timestamp(header.timestamp()) {
            let blob_gas_used = header.blob_gas_used().ok_or(ConsensusError::BlobGasUsedMissing)?;
            if blob_gas_used != 0 {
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
    use alloy_primitives::{Bytes, hex};

    use super::*;

    fn header(extra: &[u8]) -> Header {
        Header { extra_data: Bytes::copy_from_slice(extra), ..Default::default() }
    }

    /// Mainnet's Arsia headers: 8 and 2 at first, then 50 and 4 with a 50 gwei least base fee.
    #[test]
    fn mantles_extra_data() {
        let first = hex!("0100000008000000020000000000000000");
        let later = hex!("0100000032000000040000000ba43b7400");
        assert!(validate_mantle_extra_data(&header(&first), true).is_ok());
        assert!(validate_mantle_extra_data(&header(&later), true).is_ok());
        // both zero, or a zero elasticity, is Mantle's; a zero denominator alone isn't
        assert!(validate_mantle_extra_data(&header(&hex!("0100000000000000000000000000000000")), true).is_ok());
        assert!(validate_mantle_extra_data(&header(&hex!("0100000008000000000000000000000000")), true).is_ok());
        assert!(validate_mantle_extra_data(&header(&hex!("0100000000000000020000000000000000")), true).is_err());
        assert!(validate_mantle_extra_data(&header(&first[..9]), true).is_err());
        assert!(validate_mantle_extra_data(&header(&[]), false).is_ok());
        assert!(validate_mantle_extra_data(&header(&first), false).is_err());
    }
}
