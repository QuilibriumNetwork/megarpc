//! The embedded Base node: op-reth's (megarpc's port on reth v2.11) with Base's executors
//! ([`crate::config::BaseEvmConfig`]), consensus ([`crate::consensus::BaseConsensus`]) and engine
//! validation ([`crate::engine::BaseEngineValidator`]). Its pool, payload service and network are
//! op-reth's; its chain spec is [`crate::spec::chain_spec`]'s.

use std::sync::Arc;

use reth_chainspec::EthChainSpec;
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes, PayloadAttributesBuilder, PayloadTypes};
use reth_node_builder::components::{ComponentsBuilder, ConsensusBuilder, ExecutorBuilder, NodeComponentsBuilder};
use reth_node_builder::rpc::{BasicEngineValidatorBuilder, PayloadValidatorBuilder};
use reth_node_builder::{AddOnsContext, BuilderContext, DebugNode, Node, NodeAdapter};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::args::RollupArgs;
use reth_optimism_node::node::{OpAddOns, OpNetworkBuilder, OpPoolBuilder};
use reth_optimism_node::{OpEngineApiBuilder, OpPayloadServiceBuilder};
use reth_optimism_rpc::OpFlashblocksEthApiBuilder;
use reth_optimism_node::{OpEngineTypes, OpNode, OpStorage};
use reth_optimism_primitives::OpPrimitives;

use crate::chainspec::BaseChain;
use crate::config::BaseEvmConfig;
use crate::consensus::BaseConsensus;
use crate::engine::BaseEngineValidator;

/// The chain a node builder context runs (its spec's chain id names it).
fn base_chain(spec: &OpChainSpec) -> eyre::Result<Arc<BaseChain>> {
    let id = spec.chain().id();
    BaseChain::for_chain(id).map(Arc::new).ok_or_else(|| eyre::eyre!("chain {id} isn't a Base chain"))
}

/// Base's block time before Denim, which anchors Denim's schedule.
fn block_time(chain_id: u64) -> u64 {
    base_common_chains::ChainConfig::by_chain_id(chain_id).map_or(2, |config| config.block_time)
}

/// Builds [`BaseEvmConfig`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BaseExecutorBuilder;

impl<N> ExecutorBuilder<N> for BaseExecutorBuilder
where
    N: FullNodeTypes<Types: NodeTypes<ChainSpec = OpChainSpec, Primitives = OpPrimitives>>,
{
    type EVM = BaseEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::EVM> {
        let spec = ctx.chain_spec();
        Ok(BaseEvmConfig::new(spec.clone(), base_chain(&spec)?))
    }
}

/// Builds [`BaseConsensus`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BaseConsensusBuilder;

impl<N> ConsensusBuilder<N> for BaseConsensusBuilder
where
    N: FullNodeTypes<Types: NodeTypes<ChainSpec = OpChainSpec, Primitives = OpPrimitives>>,
{
    type Consensus = Arc<BaseConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        let spec = ctx.chain_spec();
        let chain = base_chain(&spec)?;
        let block_time = block_time(chain.chain_id);
        Ok(Arc::new(BaseConsensus::new(spec, chain, block_time)))
    }
}

/// Builds [`BaseEngineValidator`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BaseEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for BaseEngineValidatorBuilder
where
    N: FullNodeComponents<Types: NodeTypes<ChainSpec = OpChainSpec, Payload = OpEngineTypes, Primitives = OpPrimitives>>,
{
    type Validator = BaseEngineValidator<N::Provider>;

    async fn build(self, ctx: &AddOnsContext<'_, N>) -> eyre::Result<Self::Validator> {
        let spec = ctx.config.chain.clone();
        let chain = base_chain(&spec)?;
        Ok(BaseEngineValidator::new(spec, chain, ctx.node.provider().clone()))
    }
}

/// The components: op-reth's, with Base's executors and consensus.
pub type BaseComponentsBuilder<N> = ComponentsBuilder<
    N,
    OpPoolBuilder,
    reth_optimism_node::DerivedPayloadServiceBuilder<OpPayloadServiceBuilder>,
    OpNetworkBuilder,
    BaseExecutorBuilder,
    BaseConsensusBuilder,
>;

/// The embedded Base node.
#[derive(Debug, Clone, Default)]
pub struct BaseNode {
    op: OpNode,
}

impl BaseNode {
    pub fn new(args: RollupArgs) -> Self {
        Self { op: OpNode::new(args) }
    }

    pub fn components<N>(&self) -> BaseComponentsBuilder<N>
    where
        N: FullNodeTypes<Types = Self>,
    {
        let RollupArgs { disable_txpool_gossip, discovery_v4, .. } = self.op.args;
        ComponentsBuilder::default()
            .node_types::<N>()
            .executor(BaseExecutorBuilder)
            .pool(self.op.standard_pool_builder())
            .payload(reth_optimism_node::DerivedPayloadServiceBuilder::new(OpPayloadServiceBuilder::new(
                self.op.payload_builder(),
            )))
            .network(OpNetworkBuilder::new(disable_txpool_gossip, !discovery_v4))
            .consensus(BaseConsensusBuilder)
    }
}

impl NodeTypes for BaseNode {
    type Primitives = OpPrimitives;
    type ChainSpec = OpChainSpec;
    type Storage = OpStorage;
    type Payload = OpEngineTypes;
}

impl<N> Node<N> for BaseNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = BaseComponentsBuilder<N>;

    type AddOns = OpAddOns<
        NodeAdapter<N, <Self::ComponentsBuilder as NodeComponentsBuilder<N>>::Components>,
        OpFlashblocksEthApiBuilder,
        BaseEngineValidatorBuilder,
        OpEngineApiBuilder<BaseEngineValidatorBuilder>,
        BasicEngineValidatorBuilder<BaseEngineValidatorBuilder>,
    >;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        self.components()
    }

    fn add_ons(&self) -> Self::AddOns {
        self.op.add_ons_builder().build_with_flashblocks()
    }
}

impl<N> DebugNode<N> for BaseNode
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
