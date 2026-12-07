//! The embedded Fraxtal node: op-reth's (megarpc's port on reth v2.11) with Fraxtal's executors
//! ([`crate::config::FraxtalEvmConfig`]). Its pool, payload service, network, consensus and engine
//! validation are op-reth's; its chain spec is [`crate::spec::chain_spec`]'s.

use std::sync::Arc;

use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes, PayloadAttributesBuilder, PayloadTypes};
use reth_node_builder::components::{ComponentsBuilder, ExecutorBuilder, NodeComponentsBuilder};
use reth_node_builder::rpc::BasicEngineValidatorBuilder;
use reth_node_builder::{BuilderContext, DebugNode, Node, NodeAdapter};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::args::RollupArgs;
use reth_optimism_node::node::{OpAddOns, OpConsensusBuilder, OpEngineValidatorBuilder, OpNetworkBuilder, OpPoolBuilder};
use reth_optimism_node::{OpEngineApiBuilder, OpEngineTypes, OpNode, OpPayloadServiceBuilder, OpStorage};
use reth_optimism_primitives::OpPrimitives;
use reth_optimism_rpc::OpEthApiBuilder;

use crate::config::FraxtalEvmConfig;

/// Builds [`FraxtalEvmConfig`].
#[derive(Debug, Default, Clone, Copy)]
pub struct FraxtalExecutorBuilder;

impl<N> ExecutorBuilder<N> for FraxtalExecutorBuilder
where
    N: FullNodeTypes<Types: NodeTypes<ChainSpec = OpChainSpec, Primitives = OpPrimitives>>,
{
    type EVM = FraxtalEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::EVM> {
        Ok(FraxtalEvmConfig::new(ctx.chain_spec()))
    }
}

/// The components: op-reth's, with Fraxtal's executors.
pub type FraxtalComponentsBuilder<N> = ComponentsBuilder<
    N,
    OpPoolBuilder,
    reth_optimism_node::DerivedPayloadServiceBuilder<OpPayloadServiceBuilder>,
    OpNetworkBuilder,
    FraxtalExecutorBuilder,
    OpConsensusBuilder,
>;

/// The embedded Fraxtal node.
#[derive(Debug, Clone, Default)]
pub struct FraxtalNode {
    op: OpNode,
}

impl FraxtalNode {
    pub fn new(args: RollupArgs) -> Self {
        Self { op: OpNode::new(args) }
    }
}

impl NodeTypes for FraxtalNode {
    type Primitives = OpPrimitives;
    type ChainSpec = OpChainSpec;
    type Storage = OpStorage;
    type Payload = OpEngineTypes;
}

impl<N> Node<N> for FraxtalNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = FraxtalComponentsBuilder<N>;

    type AddOns = OpAddOns<
        NodeAdapter<N, <Self::ComponentsBuilder as NodeComponentsBuilder<N>>::Components>,
        OpEthApiBuilder,
        OpEngineValidatorBuilder,
        OpEngineApiBuilder<OpEngineValidatorBuilder>,
        BasicEngineValidatorBuilder<OpEngineValidatorBuilder>,
    >;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        let RollupArgs { disable_txpool_gossip, discovery_v4, .. } = self.op.args;
        ComponentsBuilder::default()
            .node_types::<N>()
            .executor(FraxtalExecutorBuilder)
            .pool(self.op.standard_pool_builder())
            .payload(reth_optimism_node::DerivedPayloadServiceBuilder::new(OpPayloadServiceBuilder::new(
                self.op.payload_builder(),
            )))
            .network(OpNetworkBuilder::new(disable_txpool_gossip, !discovery_v4))
            .consensus(OpConsensusBuilder::default())
    }

    fn add_ons(&self) -> Self::AddOns {
        self.op.add_ons_builder().build()
    }
}

impl<N> DebugNode<N> for FraxtalNode
where
    N: FullNodeComponents<Types = Self>,
{
    type RpcBlock = alloy_rpc_types_eth::Block<op_alloy::consensus::OpTxEnvelope>;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> reth_node_api::BlockTy<Self> {
        rpc_block.into_consensus()
    }

    fn local_payload_attributes_builder(
        chain_spec: &Self::ChainSpec,
    ) -> impl PayloadAttributesBuilder<<Self::Payload as PayloadTypes>::PayloadAttributes> {
        reth_optimism_node::OpLocalPayloadAttributesBuilder { chain_spec: Arc::new(chain_spec.clone()) }
    }
}
