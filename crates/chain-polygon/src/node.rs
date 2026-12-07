//! The Polygon node: reth's components over Polygon's primitives, chain spec, executor and
//! consensus, with no transaction pool or block building (megarpc follows the chain; it doesn't
//! produce it).

use std::sync::Arc;

use alloy_consensus::Header;
use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::components::{ComponentsBuilder, ConsensusBuilder, ExecutorBuilder, NoopTransactionPoolBuilder};
use reth_node_builder::rpc::{BasicEngineValidatorBuilder, NoopEngineApiBuilder, PayloadValidatorBuilder, RpcAddOns};
use reth_node_builder::{AddOnsContext, BuilderContext, Node, NodeAdapter};
use reth_payload_primitives::{
    EngineApiMessageVersion, EngineObjectValidationError, NewPayloadError, PayloadOrAttributes,
};
use reth_primitives_traits::SealedBlock;
use reth_storage_api::{EthStorage, HeaderProvider};

use crate::config::PolygonEvmConfig;
use crate::consensus::PolygonConsensus;
use crate::engine::{PolygonEngineTypes, PolygonExecutionData};
use crate::executor::{BlockTimes, PolygonBlockExecutorFactory, StateSyncSink};
use crate::heimdall::Heimdall;
use crate::pool::PolygonPooledTransaction;
use crate::primitives::{PolygonBlock, PolygonPrimitives, PolygonTxEnvelope};
use crate::rpc::PolygonEthApiBuilder;
use crate::spec::PolygonChainSpec;

/// Polygon's node types, with where its blocks' Heimdall inputs come from and where their state
/// syncs go.
#[derive(Clone, Debug)]
pub struct PolygonNode {
    pub heimdall: Arc<dyn Heimdall>,
    pub state_syncs: Option<StateSyncSink>,
}

impl NodeTypes for PolygonNode {
    type Primitives = PolygonPrimitives;
    type ChainSpec = PolygonChainSpec;
    type Storage = EthStorage<PolygonTxEnvelope, Header>;
    type Payload = PolygonEngineTypes;
}

/// The engine API and (unused) RPC add-ons over Polygon's types.
pub type PolygonAddOns<N> = RpcAddOns<
    N,
    PolygonEthApiBuilder,
    PolygonEngineValidatorBuilder,
    NoopEngineApiBuilder,
    BasicEngineValidatorBuilder<PolygonEngineValidatorBuilder>,
>;

impl<N> Node<N> for PolygonNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        NoopTransactionPoolBuilder<PolygonPooledTransaction>,
        crate::payload::PolygonPayloadService,
        PolygonNetworkBuilder,
        PolygonExecutorBuilder,
        PolygonConsensusBuilder,
    >;
    type AddOns = PolygonAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<PolygonPooledTransaction>()
            .executor(PolygonExecutorBuilder { heimdall: self.heimdall.clone(), state_syncs: self.state_syncs.clone() })
            .payload(crate::payload::PolygonPayloadService)
            .network(PolygonNetworkBuilder)
            .consensus(PolygonConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            PolygonEthApiBuilder,
            PolygonEngineValidatorBuilder,
            NoopEngineApiBuilder::default(),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Default::default(),
        )
    }
}

/// Bor's devp2p network, with the chain's DNS discovery tree alongside its bootnodes (reth only
/// knows Ethereum's trees).
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonNetworkBuilder;

impl<N, Pool> reth_node_builder::components::NetworkBuilder<N, Pool> for PolygonNetworkBuilder
where
    N: FullNodeTypes<Types = PolygonNode>,
    Pool: reth_transaction_pool::TransactionPool<
            Transaction: reth_transaction_pool::PoolTransaction<
                Consensus = PolygonTxEnvelope,
                Pooled = alloy_consensus::transaction::PooledTransaction,
            >,
        > + Unpin
        + 'static,
{
    type Network = reth_network::NetworkHandle<
        reth_network::primitives::BasicNetworkPrimitives<
            PolygonPrimitives,
            alloy_consensus::transaction::PooledTransaction,
        >,
    >;

    async fn build_network(self, ctx: &BuilderContext<N>, _pool: Pool) -> eyre::Result<Self::Network> {
        let mut config = ctx.network_config()?;
        // Bor's producers gossip blocks (`NewBlock`, `NewBlockHashes`): in reth's proof-of-stake
        // mode a session refuses those and drops the peer. The announcements go to reth's no-op
        // importer; milestones say which blocks to sync.
        config.network_mode = reth_network::config::NetworkMode::Work;
        if let (Some(dns), Some(tree)) = (config.dns_discovery_config.as_mut(), ctx.chain_spec().dns) {
            dns.bootstrap_dns_networks.get_or_insert_default().insert(tree.parse()?);
        }
        let network = reth_network::NetworkManager::builder(config).await?;
        // No transactions manager: the node keeps no pool (see megarpc-node-core's `network`).
        let handle = megarpc_node_core::network::start_without_transactions(ctx, network);
        tracing::info!(enode = %reth_network::PeersInfo::local_node_record(&handle), "P2P networking initialized");
        Ok(handle)
    }
}

/// Block timestamps from the node's own headers.
#[derive(Debug)]
struct ProviderTimes<P>(P);

impl<P> BlockTimes for ProviderTimes<P>
where
    P: HeaderProvider<Header = Header> + Send + Sync + std::fmt::Debug,
{
    fn timestamp(&self, number: u64) -> Result<u64, String> {
        self.0
            .header_by_number(number)
            .map_err(|e| e.to_string())?
            .map(|h| h.timestamp)
            .ok_or_else(|| format!("no header {number}"))
    }
}

/// Builds [`PolygonEvmConfig`].
#[derive(Clone, Debug)]
pub struct PolygonExecutorBuilder {
    heimdall: Arc<dyn Heimdall>,
    state_syncs: Option<StateSyncSink>,
}

impl<N> ExecutorBuilder<N> for PolygonExecutorBuilder
where
    N: FullNodeTypes<Types = PolygonNode>,
{
    type EVM = PolygonEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<PolygonEvmConfig> {
        let mut factory = PolygonBlockExecutorFactory::new(ctx.chain_spec().bor.clone())
            .with_heimdall(self.heimdall)
            .with_block_times(Arc::new(ProviderTimes(ctx.provider().clone())));
        if let Some(sink) = self.state_syncs {
            factory = factory.with_state_sync_sink(sink);
        }
        Ok(PolygonEvmConfig::new(factory))
    }
}

/// Builds [`PolygonConsensus`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonConsensusBuilder;

impl<N> ConsensusBuilder<N> for PolygonConsensusBuilder
where
    N: FullNodeTypes<Types = PolygonNode>,
{
    type Consensus = Arc<PolygonConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(PolygonConsensus::new(ctx.chain_spec())))
    }
}

/// Takes the engine's payloads as the blocks they are.
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonEngineValidator;

impl PayloadValidator<PolygonEngineTypes> for PolygonEngineValidator {
    type Block = PolygonBlock;

    fn convert_payload_to_block(
        &self,
        payload: PolygonExecutionData,
    ) -> Result<SealedBlock<PolygonBlock>, NewPayloadError> {
        Ok(Arc::unwrap_or_clone(payload.block))
    }
}

impl EngineApiValidator<PolygonEngineTypes> for PolygonEngineValidator {
    fn validate_version_specific_fields(
        &self,
        _version: EngineApiMessageVersion,
        _payload_or_attrs: PayloadOrAttributes<'_, PolygonExecutionData, EthPayloadAttributes>,
    ) -> Result<(), EngineObjectValidationError> {
        Ok(())
    }

    fn ensure_well_formed_attributes(
        &self,
        _version: EngineApiMessageVersion,
        _attributes: &EthPayloadAttributes,
    ) -> Result<(), EngineObjectValidationError> {
        Ok(())
    }
}

/// Builds [`PolygonEngineValidator`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for PolygonEngineValidatorBuilder
where
    N: FullNodeComponents<Types = PolygonNode>,
{
    type Validator = PolygonEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, N>) -> eyre::Result<PolygonEngineValidator> {
        Ok(PolygonEngineValidator)
    }
}
