//! The Gnosis node: reth's Ethereum node components over Gnosis's
//! primitives, chain spec, executor and consensus.

use std::sync::Arc;

use alloy_rpc_types_engine::ExecutionData;
use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_ethereum_primitives::TransactionSigned;
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::components::{BasicPayloadServiceBuilder, ComponentsBuilder, ConsensusBuilder, ExecutorBuilder};
use reth_node_builder::rpc::{BasicEngineApiBuilder, BasicEngineValidatorBuilder, PayloadValidatorBuilder, RpcAddOns};
use reth_node_builder::{AddOnsContext, BuilderContext, DebugNode, Node, NodeAdapter};
use reth_node_ethereum::EthereumEngineValidator;
use reth_node_ethereum::node::{EthereumEthApiBuilder, EthereumNetworkBuilder, EthereumPoolBuilder};
use reth_payload_primitives::{
    EngineApiMessageVersion, EngineObjectValidationError, NewPayloadError, PayloadOrAttributes,
};
use reth_primitives_traits::SealedBlock;
use reth_storage_api::EthStorage;

use crate::consensus::GnosisConsensus;
use crate::engine::{GnosisEngineTypes, sealed_from_ethereum};
use crate::evm::GnosisEvmConfig;
use crate::payload::GnosisPayloadBuilderBuilder;
use crate::{GnosisBlock, GnosisChainSpec, GnosisHeader, GnosisPrimitives};

/// Gnosis's node types.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct GnosisNode;

impl NodeTypes for GnosisNode {
    type Primitives = GnosisPrimitives;
    type ChainSpec = GnosisChainSpec;
    type Storage = EthStorage<TransactionSigned, GnosisHeader>;
    type Payload = GnosisEngineTypes;
}

/// RPC and engine API add-ons over Gnosis's types.
pub type GnosisAddOns<N> = RpcAddOns<
    N,
    EthereumEthApiBuilder,
    GnosisEngineValidatorBuilder,
    BasicEngineApiBuilder<GnosisEngineValidatorBuilder>,
    BasicEngineValidatorBuilder<GnosisEngineValidatorBuilder>,
>;

impl<N> Node<N> for GnosisNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        EthereumPoolBuilder,
        BasicPayloadServiceBuilder<GnosisPayloadBuilderBuilder>,
        EthereumNetworkBuilder,
        GnosisExecutorBuilder,
        GnosisConsensusBuilder,
    >;
    type AddOns = GnosisAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .pool(EthereumPoolBuilder::default())
            .executor(GnosisExecutorBuilder)
            .payload(BasicPayloadServiceBuilder::default())
            .network(EthereumNetworkBuilder::default())
            .consensus(GnosisConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            EthereumEthApiBuilder::default(),
            GnosisEngineValidatorBuilder,
            BasicEngineApiBuilder::default(),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Default::default(),
        )
    }
}

impl<N: FullNodeComponents<Types = Self>> DebugNode<N> for GnosisNode {
    type RpcBlock = alloy_rpc_types_eth::Block;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> GnosisBlock {
        crate::engine::from_ethereum(rpc_block.into_consensus().convert_transactions())
    }

    fn local_payload_attributes_builder(
        chain_spec: &GnosisChainSpec,
    ) -> impl reth_payload_primitives::PayloadAttributesBuilder<EthPayloadAttributes, GnosisHeader> {
        reth_engine_local::LocalPayloadAttributesBuilder::new(Arc::new(chain_spec.clone()))
    }
}

/// Builds [`GnosisEvmConfig`].
#[derive(Clone, Copy, Debug, Default)]
pub struct GnosisExecutorBuilder;

impl<N> ExecutorBuilder<N> for GnosisExecutorBuilder
where
    N: FullNodeTypes<Types = GnosisNode>,
{
    type EVM = GnosisEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<GnosisEvmConfig> {
        Ok(GnosisEvmConfig::new(ctx.chain_spec()))
    }
}

/// Builds [`GnosisConsensus`].
#[derive(Clone, Copy, Debug, Default)]
pub struct GnosisConsensusBuilder;

impl<N> ConsensusBuilder<N> for GnosisConsensusBuilder
where
    N: FullNodeTypes<Types = GnosisNode>,
{
    type Consensus = Arc<GnosisConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(GnosisConsensus::new(ctx.chain_spec())))
    }
}

/// Validates engine API payloads as Ethereum's, then wraps their blocks.
#[derive(Clone, Debug)]
pub struct GnosisEngineValidator {
    inner: EthereumEngineValidator<GnosisChainSpec>,
}

impl PayloadValidator<GnosisEngineTypes> for GnosisEngineValidator {
    type Block = GnosisBlock;

    fn convert_payload_to_block(&self, payload: ExecutionData) -> Result<SealedBlock<GnosisBlock>, NewPayloadError> {
        let block = <EthereumEngineValidator<GnosisChainSpec> as PayloadValidator<GnosisEngineTypes>>::convert_payload_to_block(
            &self.inner,
            payload,
        )?;
        Ok(sealed_from_ethereum(block))
    }
}

impl EngineApiValidator<GnosisEngineTypes> for GnosisEngineValidator {
    fn validate_version_specific_fields(
        &self,
        version: EngineApiMessageVersion,
        payload_or_attrs: PayloadOrAttributes<'_, ExecutionData, EthPayloadAttributes>,
    ) -> Result<(), EngineObjectValidationError> {
        <EthereumEngineValidator<GnosisChainSpec> as EngineApiValidator<GnosisEngineTypes>>::validate_version_specific_fields(
            &self.inner,
            version,
            payload_or_attrs,
        )
    }

    fn ensure_well_formed_attributes(
        &self,
        version: EngineApiMessageVersion,
        attributes: &EthPayloadAttributes,
    ) -> Result<(), EngineObjectValidationError> {
        <EthereumEngineValidator<GnosisChainSpec> as EngineApiValidator<GnosisEngineTypes>>::ensure_well_formed_attributes(
            &self.inner,
            version,
            attributes,
        )
    }
}

/// Builds [`GnosisEngineValidator`].
#[derive(Clone, Copy, Debug, Default)]
pub struct GnosisEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for GnosisEngineValidatorBuilder
where
    N: FullNodeComponents<Types = GnosisNode>,
{
    type Validator = GnosisEngineValidator;

    async fn build(self, ctx: &AddOnsContext<'_, N>) -> eyre::Result<GnosisEngineValidator> {
        Ok(GnosisEngineValidator { inner: EthereumEngineValidator::new(ctx.config.chain.clone()) })
    }
}
