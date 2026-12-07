//! reth's devp2p network for megarpc's nodes, which keep no transaction pool (reth's no-op pool)
//! and gossip no transactions: started without its transactions manager. With a no-op pool,
//! reth's manager polls the pool's closed pending-transactions channel, finds it ready (closed)
//! every time and wakes itself again, so it never rests and holds a core. Without it the network
//! still serves and requests blocks (a peer asks for pooled transactions only after we announce
//! some, and we announce none).

use reth_network::primitives::BasicNetworkPrimitives;
use reth_network::{NetworkHandle, NetworkPrimitives};
use reth_node_api::{FullNodeTypes, NodeTypes, PrimitivesTy, TxTy};
use reth_node_builder::{BlockReaderFor, BuilderContext};
use reth_transaction_pool::{PoolPooledTx, PoolTransaction, TransactionPool};

/// Starts the network `builder` makes with its request handler and no transactions manager.
pub fn start_without_transactions<Node, N>(
    ctx: &BuilderContext<Node>,
    builder: reth_network::NetworkBuilder<(), (), N>,
) -> NetworkHandle<N>
where
    Node: FullNodeTypes,
    N: NetworkPrimitives,
    Node::Provider: BlockReaderFor<N>,
{
    let (handle, network, (), eth) = builder.request_handler(ctx.provider().clone()).split_with_handle();
    ctx.task_executor().spawn_critical_blocking_task("p2p eth request handler", eth);
    ctx.task_executor().spawn_critical_with_graceful_shutdown_signal("p2p network task", |shutdown| {
        network.run_until_graceful_shutdown(shutdown, |_| {})
    });
    handle
}

/// reth's Ethereum network builder, less the transactions manager ([`start_without_transactions`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoGossipNetworkBuilder;

impl<Node, Pool> reth_node_builder::components::NetworkBuilder<Node, Pool> for NoGossipNetworkBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec: reth_chainspec::Hardforks>>,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TxTy<Node::Types>>> + Unpin + 'static,
{
    type Network = NetworkHandle<BasicNetworkPrimitives<PrimitivesTy<Node::Types>, PoolPooledTx<Pool>>>;

    async fn build_network(self, ctx: &BuilderContext<Node>, _pool: Pool) -> eyre::Result<Self::Network> {
        let builder = ctx.network_builder().await?;
        Ok(start_without_transactions(ctx, builder))
    }
}
