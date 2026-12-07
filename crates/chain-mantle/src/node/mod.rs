//! The embedded Mantle node: op-reth's (megarpc's port on reth v2.11) over Mantle's primitives,
//! after mantle-xyz/reth (MIT OR Apache-2.0): Mantle's transactions with op-reth's receipts
//! ([`primitives`]), Mantle's executors ([`config::MantleEvmConfig`]), its block rules
//! ([`consensus::MantleConsensus`]), its chain spec ([`spec`]) and engine types ([`engine`]), and
//! op-reth's eth API over Mantle's RPC types ([`rpc`]).
//!
//! megarpc keeps no mempool: the pool is reth's no-op one, and the network runs without a
//! transactions manager. It builds the blocks kona derives from L1 (`native`) with op-reth's payload
//! builder over Mantle's executors.

pub mod anchor;
pub mod config;
pub mod consensus;
pub mod engine;
pub mod primitives;
pub mod rpc;
pub mod spec;

use std::sync::Arc;

use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::components::{ComponentsBuilder, ConsensusBuilder, ExecutorBuilder};
use reth_node_builder::rpc::{BasicEngineValidatorBuilder, RpcAddOns};
use reth_node_builder::{BuilderContext, DebugNode, Node, NodeAdapter};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::OpEngineApiBuilder;
use reth_optimism_node::node::OpEngineValidatorBuilder;
use reth_optimism_storage::OpStorage;

pub use primitives::{MantleBlock, MantlePrimitives, OpReceipt};

use crate::tx::MantleTxEnvelope;
use config::MantleEvmConfig;
use consensus::MantleConsensus;
use engine::MantleEngineTypes;
use rpc::MantleEthApiBuilder;

/// A transaction as the node's pool and network hold it: op-reth's pooled transaction over
/// Mantle's kinds (OP's pooled ones: deposits are never pooled). megarpc runs the node with reth's
/// no-op pool, so nothing is ever pooled.
pub type MantlePoolTransaction =
    reth_optimism_txpool::OpPooledTransaction<MantleTxEnvelope, op_alloy::consensus::OpPooledTransaction>;

/// The embedded Mantle node.
#[derive(Clone, Debug, Default)]
pub struct MantleNode {
    /// Where the eth API forwards submitted transactions: Mantle's sequencer.
    pub sequencer: Option<String>,
}

impl NodeTypes for MantleNode {
    type Primitives = MantlePrimitives;
    type ChainSpec = OpChainSpec;
    type Storage = OpStorage<MantleTxEnvelope>;
    type Payload = MantleEngineTypes;
}

/// The payload service: op-reth's payload builder over Mantle's executors, building the blocks kona
/// derives.
pub type MantlePayloadService = reth_optimism_node::DerivedPayloadServiceBuilder<
    reth_node_builder::components::BasicPayloadServiceBuilder<reth_optimism_node::node::OpPayloadBuilder>,
>;

/// The add-ons: op-reth's engine validation, engine API and eth API.
pub type MantleAddOns<N> = RpcAddOns<
    N,
    MantleEthApiBuilder,
    OpEngineValidatorBuilder,
    OpEngineApiBuilder<OpEngineValidatorBuilder>,
    BasicEngineValidatorBuilder<OpEngineValidatorBuilder>,
>;

impl<N> Node<N> for MantleNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        reth_node_builder::components::NoopTransactionPoolBuilder<MantlePoolTransaction>,
        MantlePayloadService,
        MantleNetworkBuilder,
        MantleExecutorBuilder,
        MantleConsensusBuilder,
    >;
    type AddOns = MantleAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<MantlePoolTransaction>()
            .executor(MantleExecutorBuilder)
            .payload(reth_optimism_node::DerivedPayloadServiceBuilder::new(
                reth_node_builder::components::BasicPayloadServiceBuilder::new(
                    reth_optimism_node::node::OpPayloadBuilder::new(false),
                ),
            ))
            .network(MantleNetworkBuilder)
            .consensus(MantleConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            MantleEthApiBuilder::default().with_sequencer(self.sequencer.clone()),
            OpEngineValidatorBuilder::default(),
            OpEngineApiBuilder::default(),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Default::default(),
        )
    }
}

impl<N> DebugNode<N> for MantleNode
where
    N: FullNodeComponents<Types = Self>,
{
    type RpcBlock = alloy_rpc_types_eth::Block<op_alloy_rpc_types::Transaction<MantleTxEnvelope>>;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> reth_node_api::BlockTy<Self> {
        rpc_block.map_transactions(|tx| tx.inner.inner.into_inner()).into_consensus()
    }

    fn local_payload_attributes_builder(
        chain_spec: &Self::ChainSpec,
    ) -> impl reth_node_api::PayloadAttributesBuilder<
        <Self::Payload as reth_node_api::PayloadTypes>::PayloadAttributes,
    > {
        reth_optimism_node::OpLocalPayloadAttributesBuilder { chain_spec: Arc::new(chain_spec.clone()) }
    }
}

/// reth's network with Mantle's primitives and no transactions manager (the node keeps no pool;
/// see node-core's `network`).
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleNetworkBuilder;

impl<N, Pool> reth_node_builder::components::NetworkBuilder<N, Pool> for MantleNetworkBuilder
where
    N: FullNodeTypes<Types = MantleNode>,
    Pool: reth_transaction_pool::TransactionPool<
            Transaction: reth_transaction_pool::PoolTransaction<
                Consensus = MantleTxEnvelope,
                Pooled = op_alloy::consensus::OpPooledTransaction,
            >,
        > + Unpin
        + 'static,
{
    type Network = reth_network::NetworkHandle<
        reth_network::primitives::BasicNetworkPrimitives<MantlePrimitives, op_alloy::consensus::OpPooledTransaction>,
    >;

    async fn build_network(self, ctx: &BuilderContext<N>, _pool: Pool) -> eyre::Result<Self::Network> {
        let network = reth_network::NetworkManager::builder(ctx.network_config()?).await?;
        Ok(megarpc_node_core::network::start_without_transactions(ctx, network))
    }
}

/// Builds [`MantleEvmConfig`].
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleExecutorBuilder;

impl<N> ExecutorBuilder<N> for MantleExecutorBuilder
where
    N: FullNodeTypes<Types = MantleNode>,
{
    type EVM = MantleEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<MantleEvmConfig> {
        Ok(MantleEvmConfig::new(ctx.chain_spec()))
    }
}

/// Builds [`MantleConsensus`].
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleConsensusBuilder;

impl<N> ConsensusBuilder<N> for MantleConsensusBuilder
where
    N: FullNodeTypes<Types = MantleNode>,
{
    type Consensus = Arc<MantleConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(MantleConsensus::new(ctx.chain_spec())))
    }
}
