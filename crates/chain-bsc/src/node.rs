//! The BSC node: reth's components over BSC's primitives, chain spec, executor and consensus,
//! with no transaction pool or block building (megarpc follows the chain; it doesn't produce it).

use std::sync::{Arc, OnceLock};

use alloy_consensus::Header;
use alloy_primitives::B256;
use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::components::{ComponentsBuilder, ConsensusBuilder, ExecutorBuilder, NoopTransactionPoolBuilder};
use reth_node_builder::rpc::{BasicEngineValidatorBuilder, NoopEngineApiBuilder, PayloadValidatorBuilder, RpcAddOns};
use reth_node_builder::{AddOnsContext, BuilderContext, Node, NodeAdapter};
use reth_node_ethereum::node::EthereumEthApiBuilder;
use reth_payload_primitives::{EngineApiMessageVersion, EngineObjectValidationError, NewPayloadError, PayloadOrAttributes};
use reth_primitives_traits::SealedBlock;
use reth_storage_api::HeaderProvider;
use reth_transaction_pool::{EthPooledTransaction, PoolPooledTx, PoolTransaction, TransactionPool};

use crate::config::BscEvmConfig;
use crate::consensus::BscConsensus;
use crate::engine::{BscEngineTypes, BscExecutionData};
use crate::executor::BscBlockExecutorFactory;
use crate::network::{AnnouncementSink, Announcements, BscHandshake, BscNewBlock};
use crate::parlia::Parlia;
use crate::primitives::{BscBlock, BscPrimitives, BscStorage};
use crate::snapshots::{HeaderStore, Snapshots};
use crate::spec::BscChainSpec;

/// BSC's node types, with where peers' block announcements go and the Parlia state its
/// components share (made with the first of them, over the node's database).
#[derive(Clone, Debug, Default)]
pub struct BscNode {
    pub announcements: AnnouncementSink,
    pub snapshots: Arc<OnceLock<Arc<Snapshots>>>,
}

impl BscNode {
    fn snapshots<N: FullNodeTypes<Types = Self>>(&self, ctx: &BuilderContext<N>) -> Arc<Snapshots> {
        self.snapshots
            .get_or_init(|| {
                let parlia = Parlia::new((*ctx.chain_spec().bsc).clone());
                Arc::new(Snapshots::new(parlia, Arc::new(ProviderHeaders(ctx.provider().clone()))))
            })
            .clone()
    }
}

impl NodeTypes for BscNode {
    type Primitives = BscPrimitives;
    type ChainSpec = BscChainSpec;
    type Storage = BscStorage;
    type Payload = BscEngineTypes;
}

/// The engine API and (unused) RPC add-ons over BSC's types.
pub type BscAddOns<N> = RpcAddOns<
    N,
    EthereumEthApiBuilder,
    BscEngineValidatorBuilder,
    NoopEngineApiBuilder,
    BasicEngineValidatorBuilder<BscEngineValidatorBuilder>,
>;

impl<N> Node<N> for BscNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        NoopTransactionPoolBuilder<EthPooledTransaction>,
        crate::payload::BscPayloadService,
        BscNetworkBuilder,
        BscExecutorBuilder,
        BscConsensusBuilder,
    >;
    type AddOns = BscAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<EthPooledTransaction>()
            .executor(BscExecutorBuilder { node: self.clone() })
            .payload(crate::payload::BscPayloadService)
            .network(BscNetworkBuilder { announcements: self.announcements.clone() })
            .consensus(BscConsensusBuilder { node: self.clone() })
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            EthereumEthApiBuilder::default(),
            BscEngineValidatorBuilder,
            NoopEngineApiBuilder::default(),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Default::default(),
        )
    }
}

/// Headers from the node's database.
#[derive(Debug)]
pub struct ProviderHeaders<P>(pub P);

impl<P> HeaderStore for ProviderHeaders<P>
where
    P: HeaderProvider<Header = Header> + Send + Sync + std::fmt::Debug,
{
    fn by_hash(&self, hash: B256) -> Option<Header> {
        self.0.header(hash).ok().flatten()
    }

    fn by_number(&self, number: u64) -> Option<Header> {
        self.0.header_by_number(number).ok().flatten()
    }
}

/// BSC's devp2p network ([`crate::network`]): bsc's handshake, its `NewBlock`, announcements kept
/// and passed to the head source.
#[derive(Clone, Debug, Default)]
pub struct BscNetworkBuilder {
    announcements: AnnouncementSink,
}

impl<N, Pool> reth_node_builder::components::NetworkBuilder<N, Pool> for BscNetworkBuilder
where
    N: FullNodeTypes<Types = BscNode>,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = reth_ethereum_primitives::TransactionSigned>>
        + Unpin
        + 'static,
{
    type Network = reth_network::NetworkHandle<
        reth_network::primitives::BasicNetworkPrimitives<BscPrimitives, PoolPooledTx<Pool>, BscNewBlock>,
    >;

    async fn build_network(self, ctx: &BuilderContext<N>, _pool: Pool) -> eyre::Result<Self::Network> {
        let mut builder = ctx.network_config_builder()?.eth_rlpx_handshake(Arc::new(BscHandshake));
        if let Some(to_head) = self.announcements.lock().expect("unpoisoned").take() {
            builder = builder.block_import(Box::new(Announcements::new(to_head)));
        }
        let mut config = ctx.build_network_config(builder);
        // Parlia's validators gossip blocks: reth's proof-of-stake mode would drop them and their
        // peers.
        config.network_mode = reth_network::config::NetworkMode::Work;
        let network = reth_network::NetworkManager::builder(config).await?;
        let handle = megarpc_node_core::network::start_without_transactions(ctx, network);
        tracing::info!(enode = %reth_network::PeersInfo::local_node_record(&handle), "P2P networking initialized");
        Ok(handle)
    }
}

/// Builds [`BscEvmConfig`].
#[derive(Clone, Debug)]
pub struct BscExecutorBuilder {
    node: BscNode,
}

impl<N> ExecutorBuilder<N> for BscExecutorBuilder
where
    N: FullNodeTypes<Types = BscNode>,
{
    type EVM = BscEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<BscEvmConfig> {
        let factory = BscBlockExecutorFactory::new(ctx.chain_spec().bsc.clone());
        Ok(BscEvmConfig::new(factory, self.node.snapshots(ctx)))
    }
}

/// Builds [`BscConsensus`].
#[derive(Clone, Debug)]
pub struct BscConsensusBuilder {
    node: BscNode,
}

impl<N> ConsensusBuilder<N> for BscConsensusBuilder
where
    N: FullNodeTypes<Types = BscNode>,
{
    type Consensus = Arc<BscConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(BscConsensus::new(self.node.snapshots(ctx))))
    }
}

/// Takes the engine's payloads as the blocks they are.
#[derive(Clone, Copy, Debug, Default)]
pub struct BscEngineValidator;

impl PayloadValidator<BscEngineTypes> for BscEngineValidator {
    type Block = BscBlock;

    fn convert_payload_to_block(&self, payload: BscExecutionData) -> Result<SealedBlock<BscBlock>, NewPayloadError> {
        Ok(Arc::unwrap_or_clone(payload.block))
    }
}

impl EngineApiValidator<BscEngineTypes> for BscEngineValidator {
    fn validate_version_specific_fields(
        &self,
        _version: EngineApiMessageVersion,
        _payload_or_attrs: PayloadOrAttributes<'_, BscExecutionData, EthPayloadAttributes>,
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

/// Builds [`BscEngineValidator`].
#[derive(Clone, Copy, Debug, Default)]
pub struct BscEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for BscEngineValidatorBuilder
where
    N: FullNodeComponents<Types = BscNode>,
{
    type Validator = BscEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, N>) -> eyre::Result<BscEngineValidator> {
        Ok(BscEngineValidator)
    }
}
