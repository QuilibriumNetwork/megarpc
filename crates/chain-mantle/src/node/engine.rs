//! Mantle's engine types (as celo-reth's `CeloEngineTypes`): op-reth's, for Mantle's blocks
//! (op-reth's [`reth_optimism_node::OpEngineTypes`] serves only OP's).

use alloy_rpc_types_engine::{ExecutionPayloadEnvelopeV2, ExecutionPayloadV1};
use op_alloy_rpc_types_engine::{
    OpExecutionData, OpExecutionPayloadEnvelope, OpExecutionPayloadEnvelopeV3, OpExecutionPayloadEnvelopeV4,
};
use reth_node_api::{BuiltPayload, EngineTypes, NodePrimitives, PayloadTypes};
use reth_optimism_payload_builder::{OpExecData, OpPayloadTypes};
use reth_primitives_traits::{Block, SealedBlock};

use super::primitives::{MantleBlock, MantlePrimitives};

/// The engine types of a Mantle node.
#[derive(Debug, Default, Clone, serde::Deserialize, serde::Serialize)]
pub struct MantleEngineTypes<T: PayloadTypes = OpPayloadTypes<MantlePrimitives>> {
    _marker: core::marker::PhantomData<T>,
}

impl<T: PayloadTypes<ExecutionData = OpExecData>> PayloadTypes for MantleEngineTypes<T>
where
    OpExecData: From<<T as PayloadTypes>::BuiltPayload>,
{
    type ExecutionData = T::ExecutionData;
    type BuiltPayload = T::BuiltPayload;
    type PayloadAttributes = T::PayloadAttributes;

    fn block_to_payload(
        block: SealedBlock<<<Self::BuiltPayload as BuiltPayload>::Primitives as NodePrimitives>::Block>,
        _bal: Option<alloy_primitives::Bytes>,
    ) -> <T as PayloadTypes>::ExecutionData {
        OpExecData(OpExecutionData::from(
            OpExecutionPayloadEnvelope::from_block_unchecked(block.hash(), &block.into_block().into_ethereum_block())
                .expect("built Mantle blocks must normalize"),
        ))
    }
}

impl<T: PayloadTypes<ExecutionData = OpExecData>> EngineTypes for MantleEngineTypes<T>
where
    OpExecData: From<<T as PayloadTypes>::BuiltPayload>,
    T::BuiltPayload: BuiltPayload<Primitives: NodePrimitives<Block = MantleBlock>>
        + TryInto<ExecutionPayloadV1>
        + TryInto<ExecutionPayloadEnvelopeV2>
        + TryInto<OpExecutionPayloadEnvelopeV3>
        + TryInto<OpExecutionPayloadEnvelopeV4>,
{
    type ExecutionPayloadEnvelopeV1 = ExecutionPayloadV1;
    type ExecutionPayloadEnvelopeV2 = ExecutionPayloadEnvelopeV2;
    type ExecutionPayloadEnvelopeV3 = OpExecutionPayloadEnvelopeV3;
    type ExecutionPayloadEnvelopeV4 = OpExecutionPayloadEnvelopeV4;
    type ExecutionPayloadEnvelopeV5 = OpExecutionPayloadEnvelopeV4;
    type ExecutionPayloadEnvelopeV6 = OpExecutionPayloadEnvelopeV4;
}
