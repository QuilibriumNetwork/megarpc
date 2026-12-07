//! Base's engine API validation: op-reth's (`OpEngineValidator`) with what base/base v1.5.6's
//! `BaseEngineValidator` (`crates/execution/node/src/engine.rs`, MIT) adds for Denim:
//!
//! - after a block executes, its milliseconds (its BaseTime metadata deposit's) must advance its
//!   parent's (in the parent's BaseTime storage) by exactly 200 ms; Denim's first block, whose
//!   parent has no milliseconds, must claim zero;
//! - payload attributes from Denim must carry the metadata deposit second and may share their
//!   parent's second.

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_primitives::{B256, keccak256};
use op_alloy::consensus::OpTxEnvelope;
use reth_consensus::ConsensusError;
use reth_node_api::{
    BuiltPayload, EngineApiValidator, InsertBlockErrorKind, NodePrimitives, PayloadValidator,
    payload::{EngineApiMessageVersion, EngineObjectValidationError, NewPayloadError, PayloadOrAttributes, PayloadTypes},
};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_consensus::isthmus;
use reth_optimism_forks::OpHardforks;
use reth_optimism_node::engine::{OpEngineValidator, ensure_well_formed_payload_attributes, validate_op_version_specific_fields};
use reth_optimism_payload_builder::{OpExecData, OpPayloadAttrs};
use reth_optimism_primitives::{L2_TO_L1_MESSAGE_PASSER_ADDRESS, OpBlock, OpTransactionSigned};
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader};
use reth_provider::{ProviderResult, StateProviderBox, StateProviderFactory};
use reth_trie_common::HashedPostState;

use crate::base_time::{BASE_TIME, TIMESTAMP_MILLIS_PART_SLOT, decode_timestamp_millis_part};
use crate::chainspec::{BaseChain, BaseFork};
use crate::consensus::{base_time_update, metadata_deposit};

/// Denim's block interval.
pub const BLOCK_INTERVAL_MILLIS: u128 = 200;

/// Base's engine validator over op-reth's.
#[derive(Debug, Clone)]
pub struct BaseEngineValidator<P> {
    op: OpEngineValidator<P, OpTransactionSigned, OpChainSpec>,
    spec: Arc<OpChainSpec>,
    chain: Arc<BaseChain>,
    hashed_message_passer: B256,
}

impl<P> BaseEngineValidator<P> {
    pub fn new(spec: Arc<OpChainSpec>, chain: Arc<BaseChain>, provider: P) -> Self {
        Self {
            op: OpEngineValidator::new::<reth_trie_common::KeccakKeyHasher>(spec.clone(), provider),
            spec,
            chain,
            hashed_message_passer: keccak256(L2_TO_L1_MESSAGE_PASSER_ADDRESS),
        }
    }

    fn denim(&self, timestamp: u64) -> bool {
        self.chain.is_active(BaseFork::Denim, timestamp)
    }
}

/// The block's milliseconds after Denim, checked against its parent's (base/base's
/// `validate_block_post_execution_with_hashed_state`'s Denim half).
pub fn check_millis_progression(
    chain: &BaseChain,
    block: &RecoveredBlock<OpBlock>,
    parent: &SealedHeader<alloy_consensus::Header>,
    parent_millis: impl FnOnce() -> ProviderResult<u16>,
) -> Result<(), InsertBlockErrorKind> {
    let timestamp = block.timestamp();
    if !chain.is_active(BaseFork::Denim, timestamp) {
        return Ok(());
    }
    let transactions: &[OpTxEnvelope] = &block.body().transactions;
    let child_millis = base_time_update(transactions, block.number())?.timestamp_millis_part();
    if !chain.is_active(BaseFork::Denim, parent.timestamp()) {
        if child_millis != 0 {
            return Err(ConsensusError::msg(format!(
                "Denim's first block claims {child_millis} ms past its second; it must claim 0"
            ))
            .into());
        }
        return Ok(());
    }
    let parent_ms = u128::from(parent.timestamp()) * 1_000 + u128::from(parent_millis()?);
    let child_ms = u128::from(timestamp) * 1_000 + u128::from(child_millis);
    if child_ms != parent_ms + BLOCK_INTERVAL_MILLIS {
        return Err(ConsensusError::msg(format!(
            "BaseTime progression: parent at {parent_ms} ms, block at {child_ms} ms (must be 200 ms later)"
        ))
        .into());
    }
    Ok(())
}

impl<P, Types> PayloadValidator<Types> for BaseEngineValidator<P>
where
    P: StateProviderFactory + Unpin + 'static,
    Types: PayloadTypes<ExecutionData = OpExecData, PayloadAttributes = OpPayloadAttrs>,
{
    type Block = OpBlock;

    fn validate_block_post_execution_with_hashed_state<'a>(
        &self,
        state_updates: impl FnOnce() -> &'a HashedPostState,
        block: &RecoveredBlock<Self::Block>,
        parent_header: &SealedHeader<alloy_consensus::Header>,
        parent_state: impl FnOnce() -> ProviderResult<StateProviderBox>,
    ) -> Result<(), InsertBlockErrorKind> {
        let timestamp = block.timestamp();
        if !self.spec.is_isthmus_active_at_timestamp(timestamp) {
            return Ok(());
        }
        // op-reth's Isthmus check (the withdrawals root is the message passer's storage root), with
        // the parent's state kept for Denim's
        let state = parent_state()?;
        let updates = state_updates().storages.get(&self.hashed_message_passer).cloned().unwrap_or_default();
        isthmus::verify_withdrawals_root_prehashed(updates, &state, block.header())
            .map_err(|err| ConsensusError::msg(format!("failed to verify block post-execution: {err}")))?;
        check_millis_progression(&self.chain, block, parent_header, || {
            Ok(decode_timestamp_millis_part(
                state.storage(BASE_TIME, TIMESTAMP_MILLIS_PART_SLOT.into())?.unwrap_or_default(),
            ))
        })
    }

    fn convert_payload_to_block(&self, payload: OpExecData) -> Result<SealedBlock<Self::Block>, NewPayloadError> {
        <OpEngineValidator<P, OpTransactionSigned, OpChainSpec> as PayloadValidator<Types>>::convert_payload_to_block(
            &self.op, payload,
        )
    }

    fn validate_payload_attributes_against_header(
        &self,
        attributes: &OpPayloadAttrs,
        header: &alloy_consensus::Header,
    ) -> Result<(), reth_node_api::InvalidPayloadAttributesError> {
        use alloy_eips::Decodable2718;
        use reth_node_api::InvalidPayloadAttributesError as E;
        let timestamp = attributes.payload_attributes.timestamp;
        if !self.denim(timestamp) {
            return (timestamp > header.timestamp()).then_some(()).ok_or(E::InvalidTimestamp);
        }
        // the sequencer's second transaction is the next block's BaseTime metadata deposit
        let invalid = |e: ConsensusError| E::InvalidParams(Box::new(e));
        let second = attributes
            .transactions
            .as_ref()
            .and_then(|txs| txs.get(1))
            .ok_or_else(|| invalid(ConsensusError::msg("BaseTime metadata deposit missing")))?;
        let tx = OpTxEnvelope::decode_2718_exact(second.as_ref())
            .map_err(|e| invalid(ConsensusError::msg(format!("BaseTime metadata deposit: {e}"))))?;
        metadata_deposit(&tx, header.number() + 1).map_err(invalid)?;
        // (the parent header has no milliseconds: only whole seconds order here)
        (timestamp >= header.timestamp()).then_some(()).ok_or(E::InvalidTimestamp)
    }
}

impl<P, Types> EngineApiValidator<Types> for BaseEngineValidator<P>
where
    Types: PayloadTypes<
            PayloadAttributes = OpPayloadAttrs,
            ExecutionData = OpExecData,
            BuiltPayload: BuiltPayload<Primitives: NodePrimitives<SignedTx = OpTransactionSigned>>,
        >,
    P: StateProviderFactory + Unpin + 'static,
{
    fn validate_version_specific_fields(
        &self,
        version: EngineApiMessageVersion,
        payload_or_attrs: PayloadOrAttributes<'_, Types::ExecutionData, Types::PayloadAttributes>,
    ) -> Result<(), EngineObjectValidationError> {
        validate_op_version_specific_fields(&*self.spec, version, payload_or_attrs)
    }

    fn ensure_well_formed_attributes(
        &self,
        version: EngineApiMessageVersion,
        attributes: &Types::PayloadAttributes,
    ) -> Result<(), EngineObjectValidationError> {
        ensure_well_formed_payload_attributes(&*self.spec, version, attributes)
    }
}
