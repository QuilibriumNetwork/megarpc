//! The engine's types for Monad: a payload is a whole block. Monad's consensus (MonadBFT) hands
//! the engine no execution payloads: megarpc's node gives it the accepted blocks it fetched.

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
pub struct MonadExecutionData {
    pub block: Arc<SealedBlock<Block>>,
}

impl MonadExecutionData {
    pub fn new(block: SealedBlock<Block>) -> Self {
        Self { block: Arc::new(block) }
    }
}

impl ExecutionPayload for MonadExecutionData {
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

/// A block built by the node. megarpc never builds Monad blocks, but the engine's types need
/// one.
#[derive(Clone, Debug)]
pub struct MonadBuiltPayload {
    pub block: Arc<SealedBlock<Block>>,
    pub fees: U256,
}

impl BuiltPayload for MonadBuiltPayload {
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

impl From<MonadBuiltPayload> for MonadExecutionData {
    fn from(payload: MonadBuiltPayload) -> Self {
        Self { block: payload.block }
    }
}

/// The engine API's payload envelopes, every version: the block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonadPayloadEnvelope(pub MonadExecutionData);

impl From<MonadBuiltPayload> for MonadPayloadEnvelope {
    fn from(payload: MonadBuiltPayload) -> Self {
        Self(payload.into())
    }
}

/// Monad's engine types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonadEngineTypes;

impl PayloadTypes for MonadEngineTypes {
    type ExecutionData = MonadExecutionData;
    type BuiltPayload = MonadBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<Block>, _bal: Option<Bytes>) -> MonadExecutionData {
        MonadExecutionData::new(block)
    }
}

impl EngineTypes for MonadEngineTypes {
    type ExecutionPayloadEnvelopeV1 = MonadPayloadEnvelope;
    type ExecutionPayloadEnvelopeV2 = MonadPayloadEnvelope;
    type ExecutionPayloadEnvelopeV3 = MonadPayloadEnvelope;
    type ExecutionPayloadEnvelopeV4 = MonadPayloadEnvelope;
    type ExecutionPayloadEnvelopeV5 = MonadPayloadEnvelope;
    type ExecutionPayloadEnvelopeV6 = MonadPayloadEnvelope;
}
