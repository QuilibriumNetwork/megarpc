//! The engine's types for Polygon: a payload is a whole block. Bor's headers don't fit Ethereum's
//! execution payloads (they carry a difficulty and a sealed extra data), and Polygon's consensus
//! layer, Heimdall, hands the engine no payloads: megarpc's node gives it blocks it fetched, or
//! a milestone's hash to sync to from peers.

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{B256, Bytes, U256};
use reth_engine_primitives::EngineTypes;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_payload_primitives::{BuiltPayload, ExecutionPayload, PayloadTypes};
use reth_primitives_traits::{NodePrimitives, SealedBlock};
use serde::{Deserialize, Serialize};

use crate::primitives::{PolygonBlock, PolygonPrimitives};

/// A block as the engine takes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolygonExecutionData {
    pub block: Arc<SealedBlock<PolygonBlock>>,
}

impl PolygonExecutionData {
    pub fn new(block: SealedBlock<PolygonBlock>) -> Self {
        Self { block: Arc::new(block) }
    }
}

impl ExecutionPayload for PolygonExecutionData {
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

/// A block built by the node. megarpc never builds Polygon blocks, but the engine's types need
/// one.
#[derive(Clone, Debug)]
pub struct PolygonBuiltPayload {
    pub block: Arc<SealedBlock<PolygonBlock>>,
    pub fees: U256,
}

impl BuiltPayload for PolygonBuiltPayload {
    type Primitives = PolygonPrimitives;

    fn block(&self) -> &SealedBlock<<PolygonPrimitives as NodePrimitives>::Block> {
        &self.block
    }

    fn fees(&self) -> U256 {
        self.fees
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        None
    }
}

impl From<PolygonBuiltPayload> for PolygonExecutionData {
    fn from(payload: PolygonBuiltPayload) -> Self {
        Self { block: payload.block }
    }
}

/// The engine API's payload envelopes, every version: the block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolygonPayloadEnvelope(pub PolygonExecutionData);

impl From<PolygonBuiltPayload> for PolygonPayloadEnvelope {
    fn from(payload: PolygonBuiltPayload) -> Self {
        Self(payload.into())
    }
}

/// Polygon's engine types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolygonEngineTypes;

impl PayloadTypes for PolygonEngineTypes {
    type ExecutionData = PolygonExecutionData;
    type BuiltPayload = PolygonBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<PolygonBlock>, _bal: Option<Bytes>) -> PolygonExecutionData {
        PolygonExecutionData::new(block)
    }
}

impl EngineTypes for PolygonEngineTypes {
    type ExecutionPayloadEnvelopeV1 = PolygonPayloadEnvelope;
    type ExecutionPayloadEnvelopeV2 = PolygonPayloadEnvelope;
    type ExecutionPayloadEnvelopeV3 = PolygonPayloadEnvelope;
    type ExecutionPayloadEnvelopeV4 = PolygonPayloadEnvelope;
    type ExecutionPayloadEnvelopeV5 = PolygonPayloadEnvelope;
    type ExecutionPayloadEnvelopeV6 = PolygonPayloadEnvelope;
}
