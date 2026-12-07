//! The execution extension that feeds a chain's executed blocks to its
//! [`IndexPipeline`].

use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::BlockNumHash;
use alloy_primitives::B256;
use futures::{FutureExt, TryStreamExt};
use megarpc_index::{HandleReport, IndexPipeline};
use megarpc_types::{ChainEvent, SyncState};
use reth_execution_types::Chain;
use reth_exex::{BackfillJobFactory, ExExContext, ExExHead};
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_stages_types::ExecutionStageThresholds;
use reth_storage_api::{BlockHashReader, BlockIdReader, BlockNumReader};
use tokio::sync::mpsc;

use crate::convert::executed_block_chunks;
use crate::family::Family;
use crate::history::{Frontiers, StateAt};
use crate::status::ChainStatus;

/// Blocks converted and handed to the pipeline at a time.
const CHUNK_BLOCKS: usize = 1000;

/// How often, while blocks are missed, the indexer checks whether it can
/// re-execute them.
const RECHECK: std::time::Duration = std::time::Duration::from_secs(5);

/// One chain's indexer, run as a reth execution extension.
pub struct Indexer<F: Family> {
    family: Arc<F>,
    pipeline: Arc<IndexPipeline>,
    status: Arc<ChainStatus>,
    reports: Option<mpsc::UnboundedSender<HandleReport>>,
    /// Depth at which a block counts as safe when the node has no safe
    /// block of its own.
    finality_depth: u64,
}

impl<F: Family> Indexer<F> {
    /// `reports` receives what each event indexed (new tokens, for metadata
    /// resolution).
    pub fn new(
        family: Arc<F>,
        pipeline: Arc<IndexPipeline>,
        status: Arc<ChainStatus>,
        reports: Option<mpsc::UnboundedSender<HandleReport>>,
        finality_depth: u64,
    ) -> Self {
        Self { family, pipeline, status, reports, finality_depth }
    }

    /// Indexes notifications until the node shuts down. The store's sync
    /// state is the extension's head: the node backfills anything after it.
    /// Blocks we indexed that the node lost in a crash are reverted first,
    /// and blocks the node executed without us are re-executed.
    pub async fn run<Node>(self, ctx: ExExContext<Node>) -> eyre::Result<()>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = F::Primitives>>,
    {
        let shutdown = ctx.task_executor().on_shutdown_signal().clone();
        let result = self.index(ctx).await;
        if let Err(e) = &result {
            // Reads fail once the runtime winds down (its blocking tasks are
            // cancelled); that is the node stopping, not the indexer.
            if shutdown.now_or_never().is_some() {
                tracing::debug!(chain = %self.family.chain_id(), error = %format!("{e:#}"), "indexer stopped by shutdown");
                return shutting_down().await;
            }
            tracing::error!(chain = %self.family.chain_id(), error = %format!("{e:#}"), "indexer stopped");
            self.status.fail(format!("{e:#}"));
        }
        result
    }

    async fn index<Node>(&self, mut ctx: ExExContext<Node>) -> eyre::Result<()>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = F::Primitives>>,
    {
        let head = self.unwind_to_node(ctx.provider()).await?;
        let resume = resume_point(ctx.provider(), &head)?;
        let earliest = ctx.provider().earliest_block_number()?;
        if resume.number + 1 < earliest {
            eyre::bail!(
                "the index needs the node's blocks from #{}, but the node keeps them only from #{earliest}: a pruned \
                 node is indexed from the snapshot it was installed from (execution.snapshot), not from genesis",
                resume.number + 1
            );
        }
        tracing::info!(chain = %self.family.chain_id(), block = resume.number, hash = %resume.hash,
            "indexer resuming");
        ctx.set_notifications_with_head(ExExHead::new(resume));

        // The last block of a segment we had to skip because blocks before
        // it were missed and can't be re-executed yet.
        let mut missed: Option<u64> = None;
        loop {
            let next = match missed {
                None => ctx.notifications.try_next().await?,
                Some(tip) => tokio::select! {
                    next = ctx.notifications.try_next() => next?,
                    () = tokio::time::sleep(RECHECK) => {
                        if self.backfill(&ctx, tip).await? {
                            missed = None;
                        }
                        continue;
                    }
                },
            };
            let Some(notification) = next else { return shutting_down().await };

            if let Some(old) = notification.reverted_chain() {
                let blocks = old.blocks().values().rev().map(|b| (b.header().number(), b.hash())).collect();
                self.apply(ChainEvent::Revert { blocks }).await?;
                missed = missed.map(|tip| tip.min(old.first().header().number().saturating_sub(1)));
            }
            if let Some(new) = notification.committed_chain() {
                let first = new.first().header().number();
                if first > self.pipeline.head()?.last_block + 1 && !self.backfill(&ctx, first - 1).await? {
                    missed = Some(new.tip().header().number());
                    tracing::warn!(chain = %self.family.chain_id(), indexed = self.pipeline.head()?.last_block,
                        skipped = ?new.range(),
                        "missed blocks can't be re-executed until the node's staged sync finishes; skipping");
                } else {
                    missed = None;
                    self.commit(&new, self.finalized(ctx.provider())?).await?;
                    if ctx.send_finished_height(new.tip().num_hash()).is_err() {
                        return shutting_down().await;
                    }
                }
            }
            let indexed = self.status.indexed();
            let safe = ctx.provider().safe_block_number()?.unwrap_or(indexed.saturating_sub(self.finality_depth));
            self.status.set_safe(safe.min(indexed));
        }
    }

    /// The block below which revert data can go: the finalized block, but
    /// no higher than the node's persisted tip, since a crash can lose
    /// blocks the node hasn't written yet, finalized or not, and we must be
    /// able to undo them.
    fn finalized<P: BlockNumReader + BlockIdReader>(&self, provider: &P) -> eyre::Result<Option<u64>> {
        let persisted = provider.last_block_number()?;
        Ok(provider.finalized_block_number()?.map(|f| f.min(persisted)))
    }

    /// Indexes blocks after our head up to `to` by re-executing them, for
    /// blocks the node executed while we weren't indexing (a crash during
    /// a staged sync: reth only backfills extensions from the last block
    /// the whole sync finished). Returns false, doing nothing, while the
    /// node can't read our head's state exactly (mid staged sync).
    async fn backfill<Node>(&self, ctx: &ExExContext<Node>, to: u64) -> eyre::Result<bool>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = F::Primitives>>,
    {
        let head = self.pipeline.head()?.last_block;
        if head >= to {
            return Ok(true);
        }
        if Frontiers::read(ctx.provider())?.state_at(head) != StateAt::History {
            return Ok(false);
        }
        tracing::info!(chain = %self.family.chain_id(), from = head + 1, to, "re-executing missed blocks");
        let thresholds = ExecutionStageThresholds {
            max_blocks: Some(crate::reth_config::EXECUTION_COMMIT_BLOCKS),
            ..Default::default()
        };
        let jobs =
            BackfillJobFactory::new(ctx.evm_config().clone(), ctx.provider().clone()).with_thresholds(thresholds);
        let mut chains = jobs.backfill(head + 1..=to).into_stream();
        while let Some(chain) = chains.try_next().await? {
            self.commit(&chain, self.finalized(ctx.provider())?).await?;
        }
        Ok(true)
    }

    /// Reverts indexed blocks the node no longer has as canonical, so the
    /// index starts from a block the node agrees on. A node that crashed
    /// before persisting blocks we had already indexed comes back without
    /// them; reth's extension WAL reverts only the newest such notification
    /// and then treats our head as "ahead", so the rest is ours to undo.
    async fn unwind_to_node<P: BlockHashReader>(&self, provider: &P) -> eyre::Result<SyncState> {
        let head = self.pipeline.head()?;
        if head.last_hash == B256::ZERO || provider.block_hash(head.last_block)? == Some(head.last_hash) {
            return Ok(head);
        }
        let hot = self.pipeline.store().hot();
        let mut stale = Vec::new();
        let mut number = head.last_block;
        while number > head.start_block {
            let Some((ours, _)) = hot.block_hash(number)? else { break };
            if provider.block_hash(number)? == Some(ours) {
                break;
            }
            stale.push((number, ours));
            number -= 1;
        }
        tracing::warn!(chain = %self.family.chain_id(), from = head.last_block, to = number,
            "indexed blocks are not canonical in the node; reverting them");
        self.apply(ChainEvent::Revert { blocks: stale }).await?;
        Ok(self.pipeline.head()?)
    }

    /// Indexes an executed segment.
    pub async fn commit(&self, chain: &Chain<F::Primitives>, finalized: Option<u64>) -> eyre::Result<()> {
        for blocks in executed_block_chunks(&*self.family, chain, CHUNK_BLOCKS)? {
            self.apply(ChainEvent::Commit { blocks, finalized }).await?;
        }
        Ok(())
    }

    async fn apply(&self, event: ChainEvent) -> eyre::Result<()> {
        let report = self.pipeline.handle(event).await?;
        self.status.set_indexed(self.pipeline.head()?.last_block);
        if report.reverted > 0 {
            tracing::info!(chain = %self.family.chain_id(), blocks = report.reverted, "reverted");
        }
        if let Some(reports) = &self.reports
            && (!report.tokens.is_empty() || !report.switched_to_state_query.is_empty())
        {
            let _ = reports.send(report);
        }
        Ok(())
    }
}

/// The node's extension manager has gone away, so the node is shutting
/// down. reth treats an extension that returns as crashed, so wait for the
/// runtime to drop this task instead.
async fn shutting_down() -> eyre::Result<()> {
    futures::future::pending().await
}

/// Where the node should start sending notifications: after the last block
/// we indexed, or after the block before the configured start. A start block
/// the node hasn't reached yet has no hash; the node treats an unknown head
/// beyond its own as "ahead" and skips blocks up to it.
fn resume_point<P: BlockHashReader>(provider: &P, head: &SyncState) -> eyre::Result<BlockNumHash> {
    if head.last_hash != B256::ZERO {
        return Ok(BlockNumHash::new(head.last_block, head.last_hash));
    }
    let hash = provider.block_hash(head.last_block)?.unwrap_or_default();
    Ok(BlockNumHash::new(head.last_block, hash))
}
