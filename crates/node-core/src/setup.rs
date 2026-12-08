//! Installing megarpc's indexer into a reth node.

use std::future::Future;
use std::sync::Arc;

use megarpc_index::{HandleReport, IndexPipeline, PipelineConfig};
use megarpc_store::ChainStore;
use reth_evm::{FromRecoveredTx, TxEnvFor};
use reth_exex::ExExContext;
use reth_node_api::{FullNodeComponents, NodeTypes};
use tokio::sync::mpsc;

use crate::backend::CallTx;
use crate::{ChainStatus, Family, Indexer, RethBackend, TraceWorker};

/// Everything a chain's indexer needs except the node, which it gets from
/// the execution extension's context when the node launches.
pub struct IndexerSetup<F: Family> {
    pub family: Arc<F>,
    pub store: Arc<ChainStore>,
    pub pipeline: PipelineConfig,
    pub status: Arc<ChainStatus>,
    /// Re-execute indexed blocks to record internal native transfers and
    /// reconcile native balances.
    pub trace: bool,
    /// Receives what each indexed segment contained (for metadata).
    pub reports: Option<mpsc::UnboundedSender<HandleReport>>,
}

/// How often a windowed store drops the history that aged out of its window.
const HISTORY_PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3_600);

impl<F: Family> IndexerSetup<F> {
    /// Builds the pipeline over the node's state, starts the trace worker
    /// if enabled, and returns the extension's future. Pass this to
    /// `install_exex`.
    pub async fn start<Node>(self, ctx: ExExContext<Node>) -> eyre::Result<impl Future<Output = eyre::Result<()>>>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = F::Primitives>>,
        TxEnvFor<Node::Evm>: FromRecoveredTx<CallTx>,
    {
        let (indexer, _) = self.prepare(&ctx)?;
        Ok(indexer.run(ctx))
    }

    /// [`Self::start`] for a node started from a snapshot: before indexing, the extension runs
    /// `plan`'s seed (see [`crate::seed`]), which resumes where it stopped and does nothing once
    /// the store is indexing.
    pub async fn start_seeded<Node, R>(
        self,
        ctx: ExExContext<Node>,
        plan: Option<crate::seed::SeedPlan>,
    ) -> eyre::Result<impl Future<Output = eyre::Result<()>>>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = F::Primitives>>,
        Node::Provider: reth_storage_api::HeaderProvider<Header = alloy_consensus::Header>
            + reth_storage_api::ReceiptProvider<Receipt = R>
            + reth_storage_api::BlockHashReader
            + reth_storage_api::BlockNumReader
            + reth_storage_api::PruneCheckpointReader,
        R: alloy_consensus::TxReceipt<Log = alloy_primitives::Log> + Clone + Send + Sync + 'static,
        alloy_consensus::ReceiptWithBloom<R>: alloy_eips::eip2718::Encodable2718,
        TxEnvFor<Node::Evm>: FromRecoveredTx<CallTx>,
    {
        let (chain_id, status) = (self.family.chain_id(), self.status.clone());
        let (indexer, pipeline) = self.prepare(&ctx)?;
        let provider = ctx.provider().clone();
        Ok(async move {
            if let Some(plan) = plan {
                crate::seed::run(provider, &pipeline, chain_id, plan, &status).await?;
            }
            indexer.run(ctx).await
        })
    }

    /// The pipeline and indexer over the node's state, with the trace worker and history pruning
    /// started as configured.
    fn prepare<Node>(self, ctx: &ExExContext<Node>) -> eyre::Result<(Indexer<F>, Arc<IndexPipeline>)>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = F::Primitives>>,
        TxEnvFor<Node::Evm>: FromRecoveredTx<CallTx>,
    {
        let Self { family, store, pipeline, status, trace, reports } = self;
        family.attach_state(Arc::new(crate::ProviderState(ctx.provider().clone())));
        let finality_depth = pipeline.finality_depth;
        let caller = Arc::new(RethBackend::for_indexing(
            ctx.provider().clone(),
            ctx.evm_config().clone(),
            store.clone(),
            status.clone(),
        ));
        if store.history_window().is_some() {
            let pruned = store.clone();
            ctx.task_executor().spawn_task(Box::pin(async move {
                loop {
                    let store = pruned.clone();
                    match tokio::task::spawn_blocking(move || store.prune_history()).await {
                        Ok(Ok(0)) => {}
                        Ok(Ok(n)) => tracing::info!(transfers = n, "dropped history older than the window"),
                        Ok(Err(e)) => tracing::warn!(error = %e, "dropping history older than the window"),
                        Err(_) => return,
                    }
                    tokio::time::sleep(HISTORY_PRUNE_INTERVAL).await;
                }
            }));
        }
        let pipeline = Arc::new(IndexPipeline::new(pipeline, store, Some(caller), family.attribution()));
        status.set_indexed(pipeline.head()?.last_block);
        if trace {
            let worker = TraceWorker::new(
                family.clone(),
                ctx.provider().clone(),
                ctx.evm_config().clone(),
                pipeline.clone(),
                status.subscribe(),
            );
            ctx.task_executor().spawn_task(worker.run());
        }
        Ok((Indexer::new(family, pipeline.clone(), status, reports, finality_depth), pipeline))
    }
}
