//! The engine's types for BSC: a payload is a whole block. Parlia's headers don't fit Ethereum's
//! execution payloads (they carry a difficulty and a sealed extra data), and BSC has no consensus
//! layer handing the engine payloads: megarpc's node gives it the blocks peers announce, or a
//! head's hash to sync to from them.

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{B256, Bytes, U256};
use reth_engine_primitives::EngineTypes;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_payload_primitives::{BuiltPayload, ExecutionPayload, PayloadTypes};
use reth_primitives_traits::{NodePrimitives, SealedBlock};
use serde::{Deserialize, Serialize};

use crate::primitives::{BscBlock, BscPrimitives};

/// A block as the engine takes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BscExecutionData {
    pub block: Arc<SealedBlock<BscBlock>>,
}

impl BscExecutionData {
    pub fn new(block: SealedBlock<BscBlock>) -> Self {
        Self { block: Arc::new(block) }
    }
}

impl ExecutionPayload for BscExecutionData {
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
        self.block.body().inner.transactions.len()
    }

    fn slot_number(&self) -> Option<u64> {
        None
    }
}

/// A block built by the node. megarpc never builds BSC blocks, but the engine's types need
/// one.
#[derive(Clone, Debug)]
pub struct BscBuiltPayload {
    pub block: Arc<SealedBlock<BscBlock>>,
    pub fees: U256,
}

impl BuiltPayload for BscBuiltPayload {
    type Primitives = BscPrimitives;

    fn block(&self) -> &SealedBlock<<BscPrimitives as NodePrimitives>::Block> {
        &self.block
    }

    fn fees(&self) -> U256 {
        self.fees
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        None
    }
}

impl From<BscBuiltPayload> for BscExecutionData {
    fn from(payload: BscBuiltPayload) -> Self {
        Self { block: payload.block }
    }
}

/// The engine API's payload envelopes, every version: the block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BscPayloadEnvelope(pub BscExecutionData);

impl From<BscBuiltPayload> for BscPayloadEnvelope {
    fn from(payload: BscBuiltPayload) -> Self {
        Self(payload.into())
    }
}

/// BSC's engine types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BscEngineTypes;

impl PayloadTypes for BscEngineTypes {
    type ExecutionData = BscExecutionData;
    type BuiltPayload = BscBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<BscBlock>, _bal: Option<Bytes>) -> BscExecutionData {
        BscExecutionData::new(block)
    }
}

impl EngineTypes for BscEngineTypes {
    type ExecutionPayloadEnvelopeV1 = BscPayloadEnvelope;
    type ExecutionPayloadEnvelopeV2 = BscPayloadEnvelope;
    type ExecutionPayloadEnvelopeV3 = BscPayloadEnvelope;
    type ExecutionPayloadEnvelopeV4 = BscPayloadEnvelope;
    type ExecutionPayloadEnvelopeV5 = BscPayloadEnvelope;
    type ExecutionPayloadEnvelopeV6 = BscPayloadEnvelope;
}
