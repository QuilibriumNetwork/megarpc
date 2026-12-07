//! CGTv2's payload building (celo-reth's `cgt_v2.rs`, celo-org/celo-kona `main`, MIT): a block
//! that carries the CGTv2 upgrade group takes no pool transactions, and if the group fails (CGTv2
//! already active, a step reverting, or the completion flag not set) the block is built again from
//! the same parent without it: its other deposits, and the gas limit less the group's allowance.

use alloy_eips::Decodable2718;
use celo_alloy_consensus::cgt_v2_group::{CGT_V2_STEPS, CgtV2GroupError, CgtV2UpgradeGroup};
use op_alloy::consensus::OpTxEnvelope;
use reth_basic_payload_builder::{
    BuildArguments, BuildOutcome, HeaderForPayload, MissingPayloadBehaviour, PayloadBuilder, PayloadConfig,
};
use reth_evm::BlockExecutionError;
use reth_node_api::{FullNodeTypes, PayloadBuilderError};
use reth_node_builder::BuilderContext;
use reth_node_builder::components::PayloadBuilderBuilder;
use reth_optimism_payload_builder::OpPayloadAttrs;
use reth_transaction_pool::TransactionPool;

use crate::executor::CgtV2UpgradeFailed;

/// Keeps pool transactions out of CGTv2 builds and falls back when the group fails.
#[derive(Debug, Clone)]
pub struct CgtV2PayloadBuilder<B> {
    inner: B,
    chain_id: u64,
}

impl<B> CgtV2PayloadBuilder<B> {
    /// Wraps a chain's payload builder.
    pub const fn new(inner: B, chain_id: u64) -> Self {
        Self { inner, chain_id }
    }
}

/// For attributes that carry the group: marks them deposits-only and returns the fallback (the
/// transactions before the group, the gas limit less its allowance). A group that isn't complete,
/// in order and after at least the L1-info deposit is an error, as is any non-deposit transaction.
fn prepare_activation_payload(
    attrs: &mut OpPayloadAttrs,
    chain_id: u64,
) -> Result<Option<OpPayloadAttrs>, PayloadBuilderError> {
    let Some(transactions) = attrs.transactions.as_ref() else { return Ok(None) };
    let Some(start) = transactions.iter().position(|tx| CgtV2UpgradeGroup::is_activation_encoded(tx)) else {
        return Ok(None);
    };
    if transactions.iter().any(|tx| tx.first() != Some(&op_alloy::consensus::DEPOSIT_TX_TYPE_ID)) {
        return Err(PayloadBuilderError::other(
            alloy_op_evm::block::OpBlockExecutionError::UnexpectedNonDepositTxInForkActivationBlock,
        ));
    }
    let invalid = || PayloadBuilderError::other(CgtV2GroupError::Invalid);
    let (prefix, group) = transactions.split_at(start);
    if prefix.is_empty() || group.len() != CGT_V2_STEPS {
        return Err(invalid());
    }
    // only a well-formed group may be left out when the parent already has CGTv2
    for (step, encoded) in group.iter().enumerate() {
        let envelope = OpTxEnvelope::decode_2718_exact(encoded).map_err(|_| invalid())?;
        let deposit = envelope.as_deposit().ok_or_else(invalid)?;
        if CgtV2UpgradeGroup::validate(chain_id, deposit).map_err(PayloadBuilderError::other)? != Some(step) {
            return Err(invalid());
        }
    }
    let allowance = CgtV2UpgradeGroup::gas_limit(chain_id).map_err(PayloadBuilderError::other)?;
    let gas_limit = attrs.gas_limit.and_then(|gas| gas.checked_sub(allowance)).ok_or_else(invalid)?;
    let fallback = OpPayloadAttrs(op_alloy::rpc_types_engine::OpPayloadAttributes {
        transactions: Some(prefix.to_vec()),
        gas_limit: Some(gas_limit),
        no_tx_pool: Some(true),
        ..attrs.0.clone()
    });
    attrs.0.no_tx_pool = Some(true);
    Ok(Some(fallback))
}

/// The group's failure, if that is what a build failed of.
fn upgrade_failed(error: &PayloadBuilderError) -> Option<&CgtV2UpgradeFailed> {
    let PayloadBuilderError::EvmExecutionError(source) = error else { return None };
    CgtV2UpgradeFailed::from_block_error(source.downcast_ref::<BlockExecutionError>()?)
}

impl<B> PayloadBuilder for CgtV2PayloadBuilder<B>
where
    B: PayloadBuilder<Attributes = OpPayloadAttrs>,
{
    type Attributes = B::Attributes;
    type BuiltPayload = B::BuiltPayload;

    fn try_build(
        &self,
        mut args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> Result<BuildOutcome<Self::BuiltPayload>, PayloadBuilderError> {
        let Some(fallback) = prepare_activation_payload(&mut args.config.attributes, self.chain_id)? else {
            return self.inner.try_build(args);
        };
        let mut fallback_config = args.config.clone();
        fallback_config.attributes = fallback;
        // a candidate that may be discarded streams no writes into the engine's shared trie
        args.state_root_handle = None;
        match self.inner.try_build(args) {
            Err(error) if upgrade_failed(&error).is_some() => {
                tracing::warn!(%error, parent = %fallback_config.parent_header.hash(), "building the CGTv2 fallback payload");
                // the same parent with fresh state, keeping the job's payload id
                self.inner.try_build(BuildArguments {
                    config: fallback_config,
                    cached_reads: Default::default(),
                    execution_cache: None,
                    state_root_handle: None,
                    // the failed build dropped its cancellation token
                    cancel: Default::default(),
                    best_payload: None,
                })
            }
            result => result,
        }
    }

    fn on_missing_payload(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> MissingPayloadBehaviour<Self::BuiltPayload> {
        self.inner.on_missing_payload(args)
    }

    fn build_empty_payload(
        &self,
        config: PayloadConfig<Self::Attributes, HeaderForPayload<Self::BuiltPayload>>,
    ) -> Result<Self::BuiltPayload, PayloadBuilderError> {
        self.inner.build_empty_payload(config)
    }
}

/// op-reth's payload builder component with CGTv2's wrapper.
#[derive(Debug, Clone)]
pub struct CeloPayloadBuilder(pub reth_optimism_node::node::OpPayloadBuilder);

impl<Node, Pool, Evm> PayloadBuilderBuilder<Node, Pool, Evm> for CeloPayloadBuilder
where
    Node: FullNodeTypes,
    Pool: TransactionPool,
    Node::Provider: reth_chainspec::ChainSpecProvider<ChainSpec: reth_chainspec::EthChainSpec>,
    reth_optimism_node::node::OpPayloadBuilder: PayloadBuilderBuilder<Node, Pool, Evm>,
    <reth_optimism_node::node::OpPayloadBuilder as PayloadBuilderBuilder<Node, Pool, Evm>>::PayloadBuilder:
        PayloadBuilder<Attributes = OpPayloadAttrs>,
    CgtV2PayloadBuilder<<reth_optimism_node::node::OpPayloadBuilder as PayloadBuilderBuilder<Node, Pool, Evm>>::PayloadBuilder>:
        reth_node_api::PayloadBuilderFor<Node::Types>,
    Evm: Send,
{
    type PayloadBuilder =
        CgtV2PayloadBuilder<<reth_optimism_node::node::OpPayloadBuilder as PayloadBuilderBuilder<Node, Pool, Evm>>::PayloadBuilder>;

    async fn build_payload_builder(
        self,
        ctx: &BuilderContext<Node>,
        pool: Pool,
        evm_config: Evm,
    ) -> eyre::Result<Self::PayloadBuilder> {
        use reth_chainspec::EthChainSpec;
        let chain_id = ctx.chain_spec().chain().id();
        Ok(CgtV2PayloadBuilder::new(self.0.build_payload_builder(ctx, pool, evm_config).await?, chain_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_without_the_group_pass_through() {
        let mut attrs = OpPayloadAttrs(op_alloy::rpc_types_engine::OpPayloadAttributes {
            transactions: Some(vec![alloy_primitives::Bytes::from_static(&[0x7e, 0xc0])]),
            gas_limit: Some(30_000_000),
            ..Default::default()
        });
        assert!(prepare_activation_payload(&mut attrs, crate::chainspec::CELO_MAINNET).unwrap().is_none());
        assert_eq!(attrs.no_tx_pool, None);
    }
}
