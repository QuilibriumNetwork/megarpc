//! HyperEVM as a reth node type: Ethereum's primitives and storage, HyperEVM's EVM configuration
//! and block checks, no transaction pool or devp2p peers (blocks come from [`super::driver`]), an
//! engine that takes whole blocks, and a zero state root ([`super::root`]).

use std::sync::Arc;

use megarpc_node_core::network::NoGossipNetworkBuilder;
use reth_chainspec::ChainSpec;
use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_engine_tree::tree::TreeConfig;
use reth_engine_tree::tree::payload_validator::BasicEngineValidator;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_ethereum_primitives::{Block, EthPrimitives, TransactionSigned};
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::components::{ComponentsBuilder, ConsensusBuilder, ExecutorBuilder, NoopTransactionPoolBuilder};
use reth_node_builder::rpc::{
    BasicEngineValidatorBuilder, EngineValidatorBuilder, NoopEngineApiBuilder, PayloadValidatorBuilder, RpcAddOns,
};
use reth_node_builder::{AddOnsContext, BuilderContext, Node, NodeAdapter};
use reth_node_ethereum::node::EthereumEthApiBuilder;
use reth_payload_primitives::{EngineApiMessageVersion, EngineObjectValidationError, NewPayloadError, PayloadOrAttributes};
use reth_primitives_traits::SealedBlock;
use reth_storage_api::EthStorage;
use reth_storage_overlay::OverlayManager;
use reth_transaction_pool::EthPooledTransaction;

use super::config::HyperEvmConfig;
use super::consensus::HyperConsensus;
use super::data::BlockData;
use super::engine::{HyperEngineTypes, HyperExecutionData};
use super::root::ZeroStateRoot;
use crate::spec::Network;

/// The node type, with the store its blocks' inputs and outcomes live in.
#[derive(Clone, Debug)]
pub struct HyperNode {
    pub network: Network,
    pub data: BlockData,
}

impl NodeTypes for HyperNode {
    type Primitives = EthPrimitives;
    type ChainSpec = ChainSpec;
    type Storage = EthStorage<TransactionSigned, alloy_consensus::Header>;
    type Payload = HyperEngineTypes;
}

pub type HyperAddOns<N> =
    RpcAddOns<N, EthereumEthApiBuilder, HyperEngineValidatorBuilder, NoopEngineApiBuilder, HyperEngineValidatorBuilder>;

impl<N> Node<N> for HyperNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        NoopTransactionPoolBuilder<EthPooledTransaction>,
        super::payload::HyperPayloadService,
        NoGossipNetworkBuilder,
        HyperExecutorBuilder,
        HyperConsensusBuilder,
    >;
    type AddOns = HyperAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<EthPooledTransaction>()
            .executor(HyperExecutorBuilder { network: self.network, data: self.data.clone() })
            .payload(super::payload::HyperPayloadService)
            .network(NoGossipNetworkBuilder)
            .consensus(HyperConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            EthereumEthApiBuilder::default(),
            HyperEngineValidatorBuilder,
            NoopEngineApiBuilder::default(),
            HyperEngineValidatorBuilder,
            Default::default(),
            Default::default(),
        )
    }
}

#[derive(Clone, Debug)]
pub struct HyperExecutorBuilder {
    network: Network,
    data: BlockData,
}

impl<N> ExecutorBuilder<N> for HyperExecutorBuilder
where
    N: FullNodeTypes<Types = HyperNode>,
{
    type EVM = HyperEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<HyperEvmConfig> {
        Ok(HyperEvmConfig::new(self.network, ctx.chain_spec(), self.data))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HyperConsensusBuilder;

impl<N> ConsensusBuilder<N> for HyperConsensusBuilder
where
    N: FullNodeTypes<Types = HyperNode>,
{
    type Consensus = Arc<HyperConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(HyperConsensus::new(ctx.chain_spec())))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HyperEngineValidator;

impl PayloadValidator<HyperEngineTypes> for HyperEngineValidator {
    type Block = Block;

    fn convert_payload_to_block(&self, payload: HyperExecutionData) -> Result<SealedBlock<Block>, NewPayloadError> {
        Ok(Arc::unwrap_or_clone(payload.block))
    }
}

impl EngineApiValidator<HyperEngineTypes> for HyperEngineValidator {
    fn validate_version_specific_fields(
        &self,
        _version: EngineApiMessageVersion,
        _payload_or_attrs: PayloadOrAttributes<'_, HyperExecutionData, EthPayloadAttributes>,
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

/// Builds [`HyperEngineValidator`], and the engine tree's validator with [`ZeroStateRoot`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HyperEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for HyperEngineValidatorBuilder
where
    N: FullNodeComponents<Types = HyperNode>,
{
    type Validator = HyperEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, N>) -> eyre::Result<HyperEngineValidator> {
        Ok(HyperEngineValidator)
    }
}

impl<N> EngineValidatorBuilder<N> for HyperEngineValidatorBuilder
where
    N: FullNodeComponents<Types = HyperNode, Evm = HyperEvmConfig>,
{
    type EngineValidator = BasicEngineValidator<N::Provider, N::Evm, HyperEngineValidator>;

    async fn build_tree_validator(
        self,
        ctx: &AddOnsContext<'_, N>,
        tree_config: TreeConfig,
        overlay_manager: OverlayManager<EthPrimitives>,
    ) -> eyre::Result<Self::EngineValidator> {
        let validator =
            BasicEngineValidatorBuilder::new(self).build_tree_validator(ctx, tree_config, overlay_manager).await?;
        Ok(validator.with_state_root_strategy(Arc::new(ZeroStateRoot)))
    }
}
