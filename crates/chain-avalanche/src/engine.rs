//! The engine's types for the C-Chain: a payload is a whole block. C-Chain headers don't fit
//! Ethereum's execution payloads (they carry the ext data hash and SAE's fields, and the block its
//! atomic transactions), and Snowman hands the engine no payloads: megarpc's driver gives it the
//! accepted blocks it fetched.

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{B256, Bytes, U256};
use reth_engine_primitives::EngineTypes;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_payload_primitives::{BuiltPayload, ExecutionPayload, PayloadTypes};
use reth_primitives_traits::{NodePrimitives, SealedBlock};
use serde::{Deserialize, Serialize};

use crate::primitives::{AvalancheBlock, AvalanchePrimitives};

/// A block as the engine takes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AvalancheExecutionData {
    pub block: Arc<SealedBlock<AvalancheBlock>>,
}

impl AvalancheExecutionData {
    pub fn new(block: SealedBlock<AvalancheBlock>) -> Self {
        Self { block: Arc::new(block) }
    }
}

impl ExecutionPayload for AvalancheExecutionData {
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

/// A block built by the node. megarpc never builds C-Chain blocks, but the engine's types need
/// one.
#[derive(Clone, Debug)]
pub struct AvalancheBuiltPayload {
    pub block: Arc<SealedBlock<AvalancheBlock>>,
    pub fees: U256,
}

impl BuiltPayload for AvalancheBuiltPayload {
    type Primitives = AvalanchePrimitives;

    fn block(&self) -> &SealedBlock<<AvalanchePrimitives as NodePrimitives>::Block> {
        &self.block
    }

    fn fees(&self) -> U256 {
        self.fees
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        None
    }
}

impl From<AvalancheBuiltPayload> for AvalancheExecutionData {
    fn from(payload: AvalancheBuiltPayload) -> Self {
        Self { block: payload.block }
    }
}

/// The engine API's payload envelopes, every version: the block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AvalanchePayloadEnvelope(pub AvalancheExecutionData);

impl From<AvalancheBuiltPayload> for AvalanchePayloadEnvelope {
    fn from(payload: AvalancheBuiltPayload) -> Self {
        Self(payload.into())
    }
}

/// Avalanche's engine types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvalancheEngineTypes;

impl PayloadTypes for AvalancheEngineTypes {
    type ExecutionData = AvalancheExecutionData;
    type BuiltPayload = AvalancheBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<AvalancheBlock>, _bal: Option<Bytes>) -> AvalancheExecutionData {
        AvalancheExecutionData::new(block)
    }
}

impl EngineTypes for AvalancheEngineTypes {
    type ExecutionPayloadEnvelopeV1 = AvalanchePayloadEnvelope;
    type ExecutionPayloadEnvelopeV2 = AvalanchePayloadEnvelope;
    type ExecutionPayloadEnvelopeV3 = AvalanchePayloadEnvelope;
    type ExecutionPayloadEnvelopeV4 = AvalanchePayloadEnvelope;
    type ExecutionPayloadEnvelopeV5 = AvalanchePayloadEnvelope;
    type ExecutionPayloadEnvelopeV6 = AvalanchePayloadEnvelope;
}
