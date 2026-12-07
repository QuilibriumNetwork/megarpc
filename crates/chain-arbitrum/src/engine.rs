//! Arbitrum's engine types: reth's engine takes whole sealed blocks (the producer's, or a
//! follower's), as Polygon's does.

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{B256, Bytes, U256};
use reth_engine_primitives::EngineTypes;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_payload_primitives::{BuiltPayload, ExecutionPayload, PayloadTypes};
use reth_primitives_traits::{NodePrimitives, SealedBlock};
use serde::{Deserialize, Serialize};

use crate::primitives::{ArbBlock, ArbPrimitives};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArbExecutionData {
    pub block: Arc<SealedBlock<ArbBlock>>,
}

impl ArbExecutionData {
    pub fn new(block: SealedBlock<ArbBlock>) -> Self {
        Self { block: Arc::new(block) }
    }
}

impl ExecutionPayload for ArbExecutionData {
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

#[derive(Clone, Debug)]
pub struct ArbBuiltPayload {
    pub block: Arc<SealedBlock<ArbBlock>>,
    pub fees: U256,
}

impl BuiltPayload for ArbBuiltPayload {
    type Primitives = ArbPrimitives;

    fn block(&self) -> &SealedBlock<<ArbPrimitives as NodePrimitives>::Block> {
        &self.block
    }

    fn fees(&self) -> U256 {
        self.fees
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        None
    }
}

impl From<ArbBuiltPayload> for ArbExecutionData {
    fn from(payload: ArbBuiltPayload) -> Self {
        Self { block: payload.block }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArbPayloadEnvelope(pub ArbExecutionData);

impl From<ArbBuiltPayload> for ArbPayloadEnvelope {
    fn from(payload: ArbBuiltPayload) -> Self {
        Self(payload.into())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArbEngineTypes;

impl PayloadTypes for ArbEngineTypes {
    type ExecutionData = ArbExecutionData;
    type BuiltPayload = ArbBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<ArbBlock>, _bal: Option<Bytes>) -> ArbExecutionData {
        ArbExecutionData::new(block)
    }
}

impl EngineTypes for ArbEngineTypes {
    type ExecutionPayloadEnvelopeV1 = ArbPayloadEnvelope;
    type ExecutionPayloadEnvelopeV2 = ArbPayloadEnvelope;
    type ExecutionPayloadEnvelopeV3 = ArbPayloadEnvelope;
    type ExecutionPayloadEnvelopeV4 = ArbPayloadEnvelope;
    type ExecutionPayloadEnvelopeV5 = ArbPayloadEnvelope;
    type ExecutionPayloadEnvelopeV6 = ArbPayloadEnvelope;
}
