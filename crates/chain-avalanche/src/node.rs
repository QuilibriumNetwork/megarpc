//! The C-Chain node: reth's components over the C-Chain's primitives, chain spec, executor and
//! consensus, with no transaction pool or block building (megarpc follows the chain; it doesn't
//! produce it) and no devp2p peers (the C-Chain's blocks travel over Avalanche's network;
//! [`crate::driver`] hands them to the engine). Engine validation runs [`crate::root`]'s
//! state-root strategy.

use std::sync::Arc;

use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_engine_tree::tree::TreeConfig;
use reth_engine_tree::tree::payload_validator::BasicEngineValidator;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_ethereum_primitives::TransactionSigned;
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

use crate::clocks::GasClocks;
use crate::config::AvalancheEvmConfig;
use crate::consensus::AvalancheConsensus;
use crate::engine::{AvalancheEngineTypes, AvalancheExecutionData};
use crate::executor::AvalancheBlockExecutorFactory;
use crate::header::AvalancheHeader;
use crate::primitives::{AvalancheBlock, AvalanchePrimitives};
use crate::root::AvalancheStateRootStrategy;
use crate::spec::AvalancheChainSpec;

/// The C-Chain's node types, with where executed blocks' gas times are kept.
#[derive(Clone, Debug)]
pub struct AvalancheNode {
    pub clocks: Arc<dyn GasClocks>,
}

impl NodeTypes for AvalancheNode {
    type Primitives = AvalanchePrimitives;
    type ChainSpec = AvalancheChainSpec;
    type Storage = EthStorage<TransactionSigned, AvalancheHeader>;
    type Payload = AvalancheEngineTypes;
}

/// The (unused) RPC and engine validation add-ons over the C-Chain's types.
pub type AvalancheAddOns<N> = RpcAddOns<
    N,
    EthereumEthApiBuilder,
    AvalancheEngineValidatorBuilder,
    NoopEngineApiBuilder,
    AvalancheEngineValidatorBuilder,
>;

impl<N> Node<N> for AvalancheNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        NoopTransactionPoolBuilder<EthPooledTransaction>,
        crate::payload::AvalanchePayloadService,
        NoGossipNetworkBuilder,
        AvalancheExecutorBuilder,
        AvalancheConsensusBuilder,
    >;
    type AddOns = AvalancheAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<EthPooledTransaction>()
            .executor(AvalancheExecutorBuilder { clocks: self.clocks.clone() })
            .payload(crate::payload::AvalanchePayloadService)
            .network(NoGossipNetworkBuilder)
            .consensus(AvalancheConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            EthereumEthApiBuilder::default(),
            AvalancheEngineValidatorBuilder,
            NoopEngineApiBuilder::default(),
            AvalancheEngineValidatorBuilder,
            Default::default(),
            Default::default(),
        )
    }
}

/// Builds [`AvalancheEvmConfig`], recording executed blocks' gas times.
#[derive(Clone, Debug)]
pub struct AvalancheExecutorBuilder {
    clocks: Arc<dyn GasClocks>,
}

impl<N> ExecutorBuilder<N> for AvalancheExecutorBuilder
where
    N: FullNodeTypes<Types = AvalancheNode>,
{
    type EVM = AvalancheEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<AvalancheEvmConfig> {
        let factory = AvalancheBlockExecutorFactory::new(ctx.chain_spec().avalanche.clone()).with_clocks(self.clocks);
        Ok(AvalancheEvmConfig::new(factory))
    }
}

/// Builds [`AvalancheConsensus`].
#[derive(Clone, Copy, Debug, Default)]
pub struct AvalancheConsensusBuilder;

impl<N> ConsensusBuilder<N> for AvalancheConsensusBuilder
where
    N: FullNodeTypes<Types = AvalancheNode>,
{
    type Consensus = Arc<AvalancheConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(AvalancheConsensus::new(ctx.chain_spec())))
    }
}

/// Takes the engine's payloads as the blocks they are.
#[derive(Clone, Copy, Debug, Default)]
pub struct AvalancheEngineValidator;

impl PayloadValidator<AvalancheEngineTypes> for AvalancheEngineValidator {
    type Block = AvalancheBlock;

    fn convert_payload_to_block(
        &self,
        payload: AvalancheExecutionData,
    ) -> Result<SealedBlock<AvalancheBlock>, NewPayloadError> {
        Ok(Arc::unwrap_or_clone(payload.block))
    }
}

impl EngineApiValidator<AvalancheEngineTypes> for AvalancheEngineValidator {
    fn validate_version_specific_fields(
        &self,
        _version: EngineApiMessageVersion,
        _payload_or_attrs: PayloadOrAttributes<'_, AvalancheExecutionData, EthPayloadAttributes>,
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

/// Builds [`AvalancheEngineValidator`], and the engine tree's validator with
/// [`AvalancheStateRootStrategy`].
#[derive(Clone, Copy, Debug, Default)]
pub struct AvalancheEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for AvalancheEngineValidatorBuilder
where
    N: FullNodeComponents<Types = AvalancheNode>,
{
    type Validator = AvalancheEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, N>) -> eyre::Result<AvalancheEngineValidator> {
        Ok(AvalancheEngineValidator)
    }
}

impl<N> EngineValidatorBuilder<N> for AvalancheEngineValidatorBuilder
where
    N: FullNodeComponents<Types = AvalancheNode, Evm = AvalancheEvmConfig>,
{
    type EngineValidator = BasicEngineValidator<N::Provider, N::Evm, AvalancheEngineValidator>;

    async fn build_tree_validator(
        self,
        ctx: &AddOnsContext<'_, N>,
        tree_config: TreeConfig,
        overlay_manager: OverlayManager<AvalanchePrimitives>,
    ) -> eyre::Result<Self::EngineValidator> {
        let strategy = Arc::new(AvalancheStateRootStrategy::new(
            ctx.config.chain.avalanche.clone(),
            ctx.node.provider().clone(),
            overlay_manager.clone(),
        ));
        let validator =
            BasicEngineValidatorBuilder::new(self).build_tree_validator(ctx, tree_config, overlay_manager).await?;
        Ok(validator.with_state_root_strategy(strategy))
    }
}
