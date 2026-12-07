//! The embedded Celo node: op-reth's (megarpc's port on reth v2.11) over Celo's primitives, after
//! celo-reth (celo-kona `main`, MIT): celo-alloy's transactions and celo-reth's bloomless receipts
//! ([`primitives`], [`receipt`]), Celo's executors ([`config::CeloEvmConfig`]), its block rules
//! ([`consensus::CeloConsensus`]), its chain specs ([`spec`]) and engine types ([`engine`]), and an
//! eth API over celo-alloy's RPC types ([`rpc`]).
//!
//! megarpc keeps no mempool: the pool is reth's no-op one, and the network runs without a
//! transactions manager (it syncs blocks from Celo's op-geth and op-reth peers). It builds the
//! blocks kona derives from L1 (`native`) with op-reth's payload builder over Celo's executors.

pub mod cel2;
pub mod cgt_v2;
pub mod config;
pub mod consensus;
pub mod engine;
pub mod primitives;
pub mod receipt;
pub mod rpc;
pub mod spec;

use std::sync::Arc;

use reth_chainspec::EthChainSpec;
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::components::{ComponentsBuilder, ConsensusBuilder, ExecutorBuilder};
use reth_node_builder::rpc::{BasicEngineValidatorBuilder, RpcAddOns};
use reth_node_builder::{BuilderContext, DebugNode, Node, NodeAdapter};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::OpEngineApiBuilder;
use reth_optimism_node::node::OpEngineValidatorBuilder;
use reth_optimism_storage::OpStorage;

pub use primitives::{CeloBlock, CeloPoolTransaction, CeloPrimitives, CeloReceipt};

use crate::chainspec::CeloChain;
use config::CeloEvmConfig;
use consensus::CeloConsensus;
use engine::CeloEngineTypes;
use rpc::CeloEthApiBuilder;

/// The Celo chain a node's spec runs (its chain id names it).
fn celo_chain(spec: &OpChainSpec) -> eyre::Result<Arc<CeloChain>> {
    let id = spec.chain().id();
    CeloChain::for_chain(id).map(Arc::new).ok_or_else(|| eyre::eyre!("chain {id} isn't a Celo chain"))
}

/// The embedded Celo node.
#[derive(Clone, Debug, Default)]
pub struct CeloNode {
    /// Where the eth API forwards submitted transactions: Celo's sequencer.
    pub sequencer: Option<String>,
}

impl NodeTypes for CeloNode {
    type Primitives = CeloPrimitives;
    type ChainSpec = OpChainSpec;
    type Storage = OpStorage<celo_alloy_consensus::CeloTxEnvelope>;
    type Payload = CeloEngineTypes;
}

/// The payload service: op-reth's payload builder over Celo's executors, building the blocks kona
/// derives (op-reth's `OpPayloadServiceBuilder` is the same over OP's node types only).
pub type CeloPayloadService = reth_optimism_node::DerivedPayloadServiceBuilder<
    reth_node_builder::components::BasicPayloadServiceBuilder<cgt_v2::CeloPayloadBuilder>,
>;

/// The add-ons: op-reth's engine validation and engine API, and Celo's eth API.
pub type CeloAddOns<N> = RpcAddOns<
    N,
    CeloEthApiBuilder,
    OpEngineValidatorBuilder,
    OpEngineApiBuilder<OpEngineValidatorBuilder>,
    BasicEngineValidatorBuilder<OpEngineValidatorBuilder>,
>;

impl<N> Node<N> for CeloNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        reth_node_builder::components::NoopTransactionPoolBuilder<CeloPoolTransaction>,
        CeloPayloadService,
        CeloNetworkBuilder,
        CeloExecutorBuilder,
        CeloConsensusBuilder,
    >;
    type AddOns = CeloAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<CeloPoolTransaction>()
            .executor(CeloExecutorBuilder)
            .payload(reth_optimism_node::DerivedPayloadServiceBuilder::new(
                reth_node_builder::components::BasicPayloadServiceBuilder::new(cgt_v2::CeloPayloadBuilder(
                    reth_optimism_node::node::OpPayloadBuilder::new(false),
                )),
            ))
            .network(CeloNetworkBuilder)
            .consensus(CeloConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            CeloEthApiBuilder { sequencer: self.sequencer.clone() },
            OpEngineValidatorBuilder::default(),
            OpEngineApiBuilder::default(),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Default::default(),
        )
    }
}

impl<N> DebugNode<N> for CeloNode
where
    N: FullNodeComponents<Types = Self>,
{
    type RpcBlock = alloy_rpc_types_eth::Block<celo_alloy_consensus::CeloTxEnvelope>;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> reth_node_api::BlockTy<Self> {
        rpc_block.into_consensus()
    }

    fn local_payload_attributes_builder(
        chain_spec: &Self::ChainSpec,
    ) -> impl reth_node_api::PayloadAttributesBuilder<
        <Self::Payload as reth_node_api::PayloadTypes>::PayloadAttributes,
    > {
        reth_optimism_node::OpLocalPayloadAttributesBuilder { chain_spec: Arc::new(chain_spec.clone()) }
    }
}

/// reth's network with Celo's primitives and no transactions manager (the node keeps no pool; see
/// node-core's `network`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloNetworkBuilder;

impl<N, Pool> reth_node_builder::components::NetworkBuilder<N, Pool> for CeloNetworkBuilder
where
    N: FullNodeTypes<Types = CeloNode>,
    Pool: reth_transaction_pool::TransactionPool<
            Transaction: reth_transaction_pool::PoolTransaction<
                Consensus = celo_alloy_consensus::CeloTxEnvelope,
                Pooled = celo_alloy_consensus::CeloPooledTransaction,
            >,
        > + Unpin
        + 'static,
{
    type Network = reth_network::NetworkHandle<
        reth_network::primitives::BasicNetworkPrimitives<CeloPrimitives, celo_alloy_consensus::CeloPooledTransaction>,
    >;

    async fn build_network(self, ctx: &BuilderContext<N>, _pool: Pool) -> eyre::Result<Self::Network> {
        let network = reth_network::NetworkManager::builder(ctx.network_config()?).await?;
        Ok(megarpc_node_core::network::start_without_transactions(ctx, network))
    }
}

/// Builds [`CeloEvmConfig`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloExecutorBuilder;

impl<N> ExecutorBuilder<N> for CeloExecutorBuilder
where
    N: FullNodeTypes<Types = CeloNode>,
{
    type EVM = CeloEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<CeloEvmConfig> {
        let spec = ctx.chain_spec();
        Ok(CeloEvmConfig::new(spec.clone(), celo_chain(&spec)?))
    }
}

/// Builds [`CeloConsensus`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloConsensusBuilder;

impl<N> ConsensusBuilder<N> for CeloConsensusBuilder
where
    N: FullNodeTypes<Types = CeloNode>,
{
    type Consensus = Arc<CeloConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(CeloConsensus::new(ctx.chain_spec())))
    }
}

