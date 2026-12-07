//! The engine's types for HyperEVM: a payload is a whole block, from hl-node's block archive
//! (HyperEVM's consensus, HyperBFT, hands the engine nothing).

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{B256, Bytes, U256};
use reth_engine_primitives::EngineTypes;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_payload_primitives::{BuiltPayload, ExecutionPayload, PayloadTypes};
use reth_primitives_traits::{NodePrimitives, SealedBlock};
use serde::{Deserialize, Serialize};

use reth_ethereum_primitives::{Block, EthPrimitives};

/// A block as the engine takes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HyperExecutionData {
    pub block: Arc<SealedBlock<Block>>,
}

impl HyperExecutionData {
    pub fn new(block: SealedBlock<Block>) -> Self {
        Self { block: Arc::new(block) }
    }
}

impl ExecutionPayload for HyperExecutionData {
    fn parent_hash(&self) -> B256 {
        self.block.header().parent_hash()
    }

    fn block_hash(&self) -> B256 {
        self.block.hash()
    }

    fn block_number(&self) -> u64 {
        self.block.header().number()
    }

    fn withdrawals(&self) -> Option<&Vec<Withdrawal>> {
        None
    }

    fn block_access_list(&self) -> Option<&Bytes> {
        None
    }

    fn parent_beacon_block_root(&self) -> Option<B256> {
        None
    }

    fn timestamp(&self) -> u64 {
        self.block.header().timestamp()
    }

    fn gas_used(&self) -> u64 {
        self.block.header().gas_used()
    }

    fn gas_limit(&self) -> u64 {
        self.block.header().gas_limit()
    }

    fn transaction_count(&self) -> usize {
        self.block.body().transactions.len()
    }

    fn slot_number(&self) -> Option<u64> {
        None
    }
}

/// A block built by the node. megarpc never builds HyperEVM blocks, but the engine's types need
/// one.
#[derive(Clone, Debug)]
pub struct HyperBuiltPayload {
    pub block: Arc<SealedBlock<Block>>,
    pub fees: U256,
}

impl BuiltPayload for HyperBuiltPayload {
    type Primitives = EthPrimitives;

    fn block(&self) -> &SealedBlock<<EthPrimitives as NodePrimitives>::Block> {
        &self.block
    }

    fn fees(&self) -> U256 {
        self.fees
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        None
    }
}

impl From<HyperBuiltPayload> for HyperExecutionData {
    fn from(payload: HyperBuiltPayload) -> Self {
        Self { block: payload.block }
    }
}

/// The engine API's payload envelopes, every version: the block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HyperPayloadEnvelope(pub HyperExecutionData);

impl From<HyperBuiltPayload> for HyperPayloadEnvelope {
    fn from(payload: HyperBuiltPayload) -> Self {
        Self(payload.into())
    }
}

/// HyperEVM's engine types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HyperEngineTypes;

impl PayloadTypes for HyperEngineTypes {
    type ExecutionData = HyperExecutionData;
    type BuiltPayload = HyperBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<Block>, _bal: Option<Bytes>) -> HyperExecutionData {
        HyperExecutionData::new(block)
    }
}

impl EngineTypes for HyperEngineTypes {
    type ExecutionPayloadEnvelopeV1 = HyperPayloadEnvelope;
    type ExecutionPayloadEnvelopeV2 = HyperPayloadEnvelope;
    type ExecutionPayloadEnvelopeV3 = HyperPayloadEnvelope;
    type ExecutionPayloadEnvelopeV4 = HyperPayloadEnvelope;
    type ExecutionPayloadEnvelopeV5 = HyperPayloadEnvelope;
    type ExecutionPayloadEnvelopeV6 = HyperPayloadEnvelope;
}
