//! Arbitrum's reth node type: its primitives, chain spec and engine types, an executor on
//! ArbOS's rules, its block rules, reth's no-op pool, and no peers (Arbitrum's nodes don't gossip
//! blocks; the driver feeds the engine).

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
use reth_storage_api::EthStorage;

use crate::config::ArbEvmConfig;
use crate::consensus::ArbConsensus;
use crate::engine::{ArbEngineTypes, ArbExecutionData};
use crate::eth_api::ArbEthApiBuilder;
use crate::executor::{ArbBlockExecutorFactory, LedgerSink};
use crate::pool::ArbPooledTransaction;
use crate::primitives::{ArbBlock, ArbPrimitives};
use crate::spec::ArbChainSpec;
use crate::tx::ArbTxEnvelope;

#[derive(Clone, Debug, Default)]
pub struct ArbNode {
    /// Where executed blocks' ArbOS movements go, for the indexer.
    pub ledger: Option<LedgerSink>,
}

impl NodeTypes for ArbNode {
    type Primitives = ArbPrimitives;
    type ChainSpec = ArbChainSpec;
    type Storage = EthStorage<ArbTxEnvelope, Header>;
    type Payload = ArbEngineTypes;
}

pub type ArbAddOns<N> = RpcAddOns<
    N,
    ArbEthApiBuilder,
    ArbEngineValidatorBuilder,
    NoopEngineApiBuilder,
    BasicEngineValidatorBuilder<ArbEngineValidatorBuilder>,
>;

impl<N> Node<N> for ArbNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        NoopTransactionPoolBuilder<ArbPooledTransaction>,
        crate::payload::ArbPayloadService,
        ArbNetworkBuilder,
        ArbExecutorBuilder,
        ArbConsensusBuilder,
    >;
    type AddOns = ArbAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .noop_pool::<ArbPooledTransaction>()
            .executor(ArbExecutorBuilder { ledger: self.ledger.clone() })
            .payload(crate::payload::ArbPayloadService)
            .network(ArbNetworkBuilder)
            .consensus(ArbConsensusBuilder)
    }

    fn add_ons(&self) -> Self::AddOns {
        RpcAddOns::new(
            ArbEthApiBuilder,
            ArbEngineValidatorBuilder,
            NoopEngineApiBuilder::default(),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Default::default(),
        )
    }
}

/// reth's network with Arbitrum's primitives, for its components; the launch turns discovery off.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArbNetworkBuilder;

impl<N, Pool> reth_node_builder::components::NetworkBuilder<N, Pool> for ArbNetworkBuilder
where
    N: FullNodeTypes<Types = ArbNode>,
    Pool: reth_transaction_pool::TransactionPool<
            Transaction: reth_transaction_pool::PoolTransaction<
                Consensus = ArbTxEnvelope,
                Pooled = alloy_consensus::transaction::PooledTransaction,
            >,
        > + Unpin
        + 'static,
{
    type Network = reth_network::NetworkHandle<
        reth_network::primitives::BasicNetworkPrimitives<
            ArbPrimitives,
            alloy_consensus::transaction::PooledTransaction,
        >,
    >;

    async fn build_network(self, ctx: &BuilderContext<N>, _pool: Pool) -> eyre::Result<Self::Network> {
        let network = reth_network::NetworkManager::builder(ctx.network_config()?).await?;
        // No transactions manager: the node keeps no pool (see megarpc-node-core's `network`).
        Ok(megarpc_node_core::network::start_without_transactions(ctx, network))
    }
}

#[derive(Clone, Debug, Default)]
pub struct ArbExecutorBuilder {
    ledger: Option<LedgerSink>,
}

impl<N> ExecutorBuilder<N> for ArbExecutorBuilder
where
    N: FullNodeTypes<Types = ArbNode>,
{
    type EVM = ArbEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<N>) -> eyre::Result<ArbEvmConfig> {
        let mut factory = ArbBlockExecutorFactory::new(ctx.chain_spec().chain_id);
        if let Some(ledger) = self.ledger {
            factory = factory.with_ledger(ledger);
        }
        Ok(ArbEvmConfig::new(factory))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ArbConsensusBuilder;

impl<N> ConsensusBuilder<N> for ArbConsensusBuilder
where
    N: FullNodeTypes<Types = ArbNode>,
{
    type Consensus = Arc<ArbConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(ArbConsensus::new(ctx.chain_spec())))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ArbEngineValidator;

impl PayloadValidator<ArbEngineTypes> for ArbEngineValidator {
    type Block = ArbBlock;

    fn convert_payload_to_block(&self, payload: ArbExecutionData) -> Result<SealedBlock<ArbBlock>, NewPayloadError> {
        Ok(Arc::unwrap_or_clone(payload.block))
    }
}

impl EngineApiValidator<ArbEngineTypes> for ArbEngineValidator {
    fn validate_version_specific_fields(
        &self,
        _version: EngineApiMessageVersion,
        _payload_or_attrs: PayloadOrAttributes<'_, ArbExecutionData, EthPayloadAttributes>,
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

#[derive(Clone, Copy, Debug, Default)]
pub struct ArbEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for ArbEngineValidatorBuilder
where
    N: FullNodeComponents<Types = ArbNode>,
{
    type Validator = ArbEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, N>) -> eyre::Result<ArbEngineValidator> {
        Ok(ArbEngineValidator)
    }
}
