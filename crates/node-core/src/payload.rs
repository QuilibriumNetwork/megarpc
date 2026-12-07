//! A payload service for nodes that never build blocks through reth (Arbitrum's, whose blocks the
//! driver produces; Celo's, until its derivation builds them): reth's engine subscribes to the
//! service's events at launch. This one answers every request (no payloads) and keeps its
//! subscriptions open with no events. (reth's no-op service drops subscriptions, which fails
//! the launch.)

use futures::StreamExt;
use reth_node_api::{FullNodeTypes, NodeTypes, PrimitivesTy};
use reth_node_builder::BuilderContext;
use reth_node_builder::components::PayloadServiceBuilder;
use reth_payload_builder::{PayloadBuilderHandle, PayloadServiceCommand};
use reth_payload_builder_primitives::Events;
use reth_payload_primitives::PayloadTypes;
use reth_transaction_pool::TransactionPool;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::UnboundedReceiverStream;

/// Serves the payload handle's commands, building nothing.
async fn serve<T: PayloadTypes>(mut commands: UnboundedReceiverStream<PayloadServiceCommand<T>>) {
    // Subscribers hold receivers of this channel; nothing is ever sent.
    let (events, _) = broadcast::channel::<Events<T>>(1);
    while let Some(command) = commands.next().await {
        match command {
            PayloadServiceCommand::BuildNewPayload(input, _, tx) => {
                let _ = tx.send(Ok(input.payload_id()));
            }
            PayloadServiceCommand::BestPayload(_, tx) => {
                let _ = tx.send(None);
            }
            PayloadServiceCommand::PayloadTimestamp(_, tx) => {
                let _ = tx.send(None);
            }
            PayloadServiceCommand::Resolve(_, _, tx) => {
                let _ = tx.send(None);
            }
            PayloadServiceCommand::Subscribe(tx) => {
                let _ = tx.send(events.subscribe());
            }
        }
    }
}

/// Spawns [`serve`].
#[derive(Clone, Copy, Debug, Default)]
pub struct IdlePayloadService;

impl<N, Pool, Evm> PayloadServiceBuilder<N, Pool, Evm> for IdlePayloadService
where
    N: FullNodeTypes,
    Pool: TransactionPool,
    Evm: reth_evm::ConfigureEvm<Primitives = PrimitivesTy<N::Types>> + 'static,
{
    async fn spawn_payload_builder_service(
        self,
        ctx: &BuilderContext<N>,
        _pool: Pool,
        _evm_config: Evm,
    ) -> eyre::Result<PayloadBuilderHandle<<N::Types as NodeTypes>::Payload>> {
        let (tx, rx) = mpsc::unbounded_channel();
        ctx.task_executor().spawn_critical_task("idle payload service", serve(UnboundedReceiverStream::new(rx)));
        Ok(PayloadBuilderHandle::new(tx))
    }
}
