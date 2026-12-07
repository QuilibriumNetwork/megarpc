//! Gnosis's engine API types. Since the merge, Gnosis blocks travel as
//! Ethereum execution payloads; a payload's block is an Ethereum block,
//! wrapped in [`GnosisHeader`] without an AuRa seal.

use std::sync::Arc;

use alloy_primitives::{Bytes, U256};
use alloy_rpc_types_engine::{
    ExecutionData, ExecutionPayloadEnvelopeV2, ExecutionPayloadEnvelopeV3, ExecutionPayloadEnvelopeV4,
    ExecutionPayloadEnvelopeV5, ExecutionPayloadEnvelopeV6, ExecutionPayloadV1,
};
use reth_engine_primitives::EngineTypes;
use reth_ethereum_engine_primitives::{BuiltPayloadConversionError, EthBuiltPayload, EthPayloadAttributes};
use reth_payload_primitives::{BuiltPayload, PayloadTypes};
use reth_primitives_traits::{NodePrimitives, RecoveredBlock, SealedBlock};
use serde::{Deserialize, Serialize};

use crate::{GnosisBlock, GnosisHeader, GnosisPrimitives};

/// A Gnosis block as an Ethereum block: post-merge headers are Ethereum's.
pub fn to_ethereum(block: GnosisBlock) -> reth_ethereum_primitives::Block {
    block.map_header(|header| header.inner)
}

/// An Ethereum block as a Gnosis block.
pub fn from_ethereum(block: reth_ethereum_primitives::Block) -> GnosisBlock {
    block.map_header(GnosisHeader::from)
}

/// A sealed Ethereum block as a sealed Gnosis block; the hash is the same.
pub fn sealed_from_ethereum(block: SealedBlock<reth_ethereum_primitives::Block>) -> SealedBlock<GnosisBlock> {
    let (block, hash) = block.split();
    SealedBlock::new_unchecked(from_ethereum(block), hash)
}

/// A block built by the node. megarpc never builds Gnosis blocks, but the
/// engine's types need one.
#[derive(Clone, Debug)]
pub struct GnosisBuiltPayload(pub EthBuiltPayload<GnosisPrimitives>);

impl GnosisBuiltPayload {
    fn into_ethereum(self) -> EthBuiltPayload {
        let payload = self.0;
        let (fees, requests, bal) = (payload.fees(), payload.requests(), payload.block_access_list().cloned());
        let block = Arc::unwrap_or_clone(payload.into_block_arc());
        let hash = block.hash();
        let (block, senders) = block.split_sealed();
        let block = SealedBlock::new_unchecked(to_ethereum(block.into_block()), hash);
        EthBuiltPayload::new(Arc::new(RecoveredBlock::new_sealed(block, senders)), fees, requests, bal)
    }
}

impl BuiltPayload for GnosisBuiltPayload {
    type Primitives = GnosisPrimitives;

    fn block(&self) -> &SealedBlock<<GnosisPrimitives as NodePrimitives>::Block> {
        self.0.block()
    }

    fn fees(&self) -> U256 {
        self.0.fees()
    }

    fn block_access_list(&self) -> Option<&Bytes> {
        self.0.block_access_list()
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        self.0.requests()
    }
}

impl From<GnosisBuiltPayload> for ExecutionData {
    fn from(payload: GnosisBuiltPayload) -> Self {
        payload.into_ethereum().into()
    }
}

impl From<GnosisBuiltPayload> for ExecutionPayloadV1 {
    fn from(payload: GnosisBuiltPayload) -> Self {
        payload.into_ethereum().into()
    }
}

impl From<GnosisBuiltPayload> for ExecutionPayloadEnvelopeV2 {
    fn from(payload: GnosisBuiltPayload) -> Self {
        payload.into_ethereum().into()
    }
}

impl TryFrom<GnosisBuiltPayload> for ExecutionPayloadEnvelopeV3 {
    type Error = BuiltPayloadConversionError;
    fn try_from(payload: GnosisBuiltPayload) -> Result<Self, Self::Error> {
        payload.into_ethereum().try_into()
    }
}

impl TryFrom<GnosisBuiltPayload> for ExecutionPayloadEnvelopeV4 {
    type Error = BuiltPayloadConversionError;
    fn try_from(payload: GnosisBuiltPayload) -> Result<Self, Self::Error> {
        payload.into_ethereum().try_into()
    }
}

impl TryFrom<GnosisBuiltPayload> for ExecutionPayloadEnvelopeV5 {
    type Error = BuiltPayloadConversionError;
    fn try_from(payload: GnosisBuiltPayload) -> Result<Self, Self::Error> {
        payload.into_ethereum().try_into()
    }
}

impl TryFrom<GnosisBuiltPayload> for ExecutionPayloadEnvelopeV6 {
    type Error = BuiltPayloadConversionError;
    fn try_from(payload: GnosisBuiltPayload) -> Result<Self, Self::Error> {
        payload.into_ethereum().try_into()
    }
}

/// Gnosis's payload and engine API types: Ethereum's, over Gnosis blocks.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GnosisEngineTypes;

impl PayloadTypes for GnosisEngineTypes {
    type ExecutionData = ExecutionData;
    type BuiltPayload = GnosisBuiltPayload;
    type PayloadAttributes = EthPayloadAttributes;

    fn block_to_payload(block: SealedBlock<GnosisBlock>, bal: Option<Bytes>) -> ExecutionData {
        let hash = block.hash();
        let block = to_ethereum(block.into_block());
        let (payload, sidecar) =
            alloy_rpc_types_engine::ExecutionPayload::from_block_unchecked_with_extras(hash, &block, bal);
        ExecutionData { payload, sidecar }
    }
}

impl EngineTypes for GnosisEngineTypes {
    type ExecutionPayloadEnvelopeV1 = ExecutionPayloadV1;
    type ExecutionPayloadEnvelopeV2 = ExecutionPayloadEnvelopeV2;
    type ExecutionPayloadEnvelopeV3 = ExecutionPayloadEnvelopeV3;
    type ExecutionPayloadEnvelopeV4 = ExecutionPayloadEnvelopeV4;
    type ExecutionPayloadEnvelopeV5 = ExecutionPayloadEnvelopeV5;
    type ExecutionPayloadEnvelopeV6 = ExecutionPayloadEnvelopeV6;
}
