//! Monad as a reth node type: Ethereum's primitives and storage, Monad's EVM configuration and
//! block checks, no transaction pool or devp2p peers (blocks come from [`crate::driver`]), an
//! engine that takes whole blocks, and MIP-8's paged state root from TEN
//! ([`crate::root::MonadStateRootStrategy`]).

use std::sync::Arc;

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
use megarpc_node_core::network::NoGossipNetworkBuilder;
use reth_node_ethereum::node::EthereumEthApiBuilder;
use reth_payload_primitives::{
    EngineApiMessageVersion, EngineObjectValidationError, NewPayloadError, PayloadOrAttributes,
};
use reth_primitives_traits::SealedBlock;
use reth_storage_api::EthStorage;
use reth_storage_overlay::OverlayManager;
use reth_transaction_pool::EthPooledTransaction;

use crate::chainspec::Revision;
use crate::config::MonadEvmConfig;
use crate::consensus::MonadConsensus;
use crate::engine::{MonadEngineTypes, MonadExecutionData};
use crate::root::MonadStateRootStrategy;
use crate::spec::MonadChainSpec;

#[derive(Clone, Copy, Debug, Default)]
pub struct MonadNode;

impl NodeTypes for MonadNode {
    type Primitives = EthPrimitives;
    type ChainSpec = MonadChainSpec;
    type Storage = EthStorage<TransactionSigned, alloy_consensus::Header>;
    type Payload = MonadEngineTypes;
}

pub type MonadAddOns<N> =
    RpcAddOns<N, EthereumEthApiBuilder, MonadEngineValidatorBuilder, NoopEngineApiBuilder, MonadEngineValidatorBuilder>;

impl<N> Node<N> for MonadNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        NoopTransactionPoolBuilder<EthPooledTransaction>,
        crate::payload::MonadPayloadService,
        NoGossipNetworkBuilder,
        MonadExecutorBuilder,
        MonadConsensusBuilder,
    >;
    type AddOns = MonadAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<EthPooledTransaction>()
            .executor(MonadExecutorBuilder)
            .payload(crate::payload::MonadPayloadService)
            .network(NoGossipNetworkBuilder)
            .consensus(MonadConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            EthereumEthApiBuilder::default(),
            MonadEngineValidatorBuilder,
            NoopEngineApiBuilder::default(),
            MonadEngineValidatorBuilder,
            Default::default(),
            Default::default(),
        )
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MonadExecutorBuilder;

impl<N> ExecutorBuilder<N> for MonadExecutorBuilder
where
    N: FullNodeTypes<Types = MonadNode>,
{
    type EVM = MonadEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<MonadEvmConfig> {
        Ok(MonadEvmConfig::new(ctx.chain_spec().monad.clone()))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MonadConsensusBuilder;

impl<N> ConsensusBuilder<N> for MonadConsensusBuilder
where
    N: FullNodeTypes<Types = MonadNode>,
{
    type Consensus = Arc<MonadConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(MonadConsensus::new(ctx.chain_spec())))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MonadEngineValidator;

impl PayloadValidator<MonadEngineTypes> for MonadEngineValidator {
    type Block = Block;

    fn convert_payload_to_block(&self, payload: MonadExecutionData) -> Result<SealedBlock<Block>, NewPayloadError> {
        Ok(Arc::unwrap_or_clone(payload.block))
    }
}

impl EngineApiValidator<MonadEngineTypes> for MonadEngineValidator {
    fn validate_version_specific_fields(
        &self,
        _version: EngineApiMessageVersion,
        _payload_or_attrs: PayloadOrAttributes<'_, MonadExecutionData, EthPayloadAttributes>,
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

/// Builds [`MonadEngineValidator`], and the engine tree's validator with
/// [`MonadStateRootStrategy`].
#[derive(Clone, Copy, Debug, Default)]
pub struct MonadEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for MonadEngineValidatorBuilder
where
    N: FullNodeComponents<Types = MonadNode>,
{
    type Validator = MonadEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, N>) -> eyre::Result<MonadEngineValidator> {
        Ok(MonadEngineValidator)
    }
}

impl<N> EngineValidatorBuilder<N> for MonadEngineValidatorBuilder
where
    N: FullNodeComponents<Types = MonadNode, Evm = MonadEvmConfig>,
{
    type EngineValidator = BasicEngineValidator<N::Provider, N::Evm, MonadEngineValidator>;

    async fn build_tree_validator(
        self,
        ctx: &AddOnsContext<'_, N>,
        tree_config: TreeConfig,
        overlay_manager: OverlayManager<EthPrimitives>,
    ) -> eyre::Result<Self::EngineValidator> {
        let ten = ctx.config.chain.monad.first_block(Revision::Ten);
        let strategy = Arc::new(MonadStateRootStrategy::new(ten, ctx.node.provider().clone(), overlay_manager.clone()));
        let validator =
            BasicEngineValidatorBuilder::new(self).build_tree_validator(ctx, tree_config, overlay_manager).await?;
        Ok(validator.with_state_root_strategy(strategy))
    }
}
