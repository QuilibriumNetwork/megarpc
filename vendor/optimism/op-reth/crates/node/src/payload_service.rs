//! OP payload-service configuration.
//!
//! Launches delegate to [`BasicPayloadServiceBuilder`] with the stock EVM configuration.
//!
//! megarpc: upstream can instead select a hidden, default-off SDM fixed-refund test policy; refund
//! policies run on revm inspectors and are not ported, so only the stock configuration remains.

use crate::node::{OpNodeTypes, OpPayloadBuilder};
use reth_node_api::{NodeTypes, node::FullNodeTypes};
use reth_node_builder::{
    BuilderContext,
    components::{BasicPayloadServiceBuilder, PayloadBuilderBuilder, PayloadServiceBuilder},
};
use reth_payload_builder::PayloadBuilderHandle;
use reth_transaction_pool::TransactionPool;

/// Builds the payload service for an OP node.
///
/// This delegates to the stock [`BasicPayloadServiceBuilder`] and EVM configuration.
///
/// The service must be wrapped in [`DerivedPayloadServiceBuilder`], as [`OpNode`] does.
///
/// [`DerivedPayloadServiceBuilder`]: crate::DerivedPayloadServiceBuilder
/// [`OpNode`]: crate::OpNode
#[derive(Debug, Clone)]
pub struct OpPayloadServiceBuilder {
    payload_builder: OpPayloadBuilder,
}

impl OpPayloadServiceBuilder {
    /// Creates an OP payload-service builder.
    pub const fn new(payload_builder: OpPayloadBuilder) -> Self {
        Self { payload_builder }
    }
}

impl<Node, Pool, EvmConfig> PayloadServiceBuilder<Node, Pool, EvmConfig> for OpPayloadServiceBuilder
where
    Node: FullNodeTypes<Types: OpNodeTypes>,
    Pool: TransactionPool + Clone + Send + Sync + Unpin + 'static,
    EvmConfig: Send,
    OpPayloadBuilder: PayloadBuilderBuilder<Node, Pool, EvmConfig>,
{
    async fn spawn_payload_builder_service(
        self,
        ctx: &BuilderContext<Node>,
        pool: Pool,
        evm_config: EvmConfig,
    ) -> eyre::Result<PayloadBuilderHandle<<Node::Types as NodeTypes>::Payload>> {
        BasicPayloadServiceBuilder::new(self.payload_builder)
            .spawn_payload_builder_service(ctx, pool, evm_config)
            .await
    }
}
