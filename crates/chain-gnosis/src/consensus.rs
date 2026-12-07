//! Gnosis consensus checks: Ethereum's beacon-chain rules after the merge.
//! Before it, headers are trusted through the hash chain from a verified
//! head; AuRa's seals aren't re-verified, and its validators set gas
//! limits outside Ethereum's ramp.

use std::sync::Arc;

use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_ethereum_consensus::EthBeaconConsensus;
use reth_ethereum_primitives::Receipt;
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader};

use crate::{GnosisBlock, GnosisChainSpec, GnosisHeader, GnosisPrimitives};

#[derive(Debug)]
pub struct GnosisConsensus {
    /// Ethereum's rules.
    beacon: EthBeaconConsensus<GnosisChainSpec>,
    /// Ethereum's rules without the gas limit ramp, for AuRa blocks.
    aura: EthBeaconConsensus<GnosisChainSpec>,
}

impl GnosisConsensus {
    pub fn new(spec: Arc<GnosisChainSpec>) -> Self {
        Self {
            beacon: EthBeaconConsensus::new(spec.clone()),
            aura: EthBeaconConsensus::new(spec).with_skip_gas_limit_ramp_check(true),
        }
    }

    fn rules(&self, header: &GnosisHeader) -> &EthBeaconConsensus<GnosisChainSpec> {
        if header.aura.is_some() { &self.aura } else { &self.beacon }
    }
}

impl HeaderValidator<GnosisHeader> for GnosisConsensus {
    fn validate_header(&self, header: &SealedHeader<GnosisHeader>) -> Result<(), ConsensusError> {
        self.rules(header.header()).validate_header(header)
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<GnosisHeader>,
        parent: &SealedHeader<GnosisHeader>,
    ) -> Result<(), ConsensusError> {
        self.rules(header.header()).validate_header_against_parent(header, parent)
    }
}

impl Consensus<GnosisBlock> for GnosisConsensus {
    fn validate_body_against_header(
        &self,
        body: &crate::primitives::GnosisBlockBody,
        header: &SealedHeader<GnosisHeader>,
    ) -> Result<(), ConsensusError> {
        Consensus::<GnosisBlock>::validate_body_against_header(&self.beacon, body, header)
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<GnosisBlock>) -> Result<(), ConsensusError> {
        Consensus::<GnosisBlock>::validate_block_pre_execution(&self.beacon, block)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<GnosisBlock>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        Consensus::<GnosisBlock>::validate_block_pre_execution_with_tx_root(&self.beacon, block, transaction_root)
    }
}

impl FullConsensus<GnosisPrimitives> for GnosisConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<GnosisBlock>,
        result: &BlockExecutionResult<Receipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<alloy_primitives::B256>,
    ) -> Result<(), ConsensusError> {
        FullConsensus::<GnosisPrimitives>::validate_block_post_execution(
            &self.beacon,
            block,
            result,
            receipt_root_bloom,
            block_access_list_hash,
        )
    }
}
