//! Driving the node's consensus engine from a head source.
//!
//! The engine needs to be told which block is the chain head (a forkchoice
//! update). A source supplies [`Heads`]: the light client's verified heads,
//! or an RPC's. [`select_heads`] falls back to a second source while the
//! first stalls, and [`drive`] sends each new head to the engine, first
//! handing it the head block itself when a payload source can fetch it
//! (the engine checks the block against its hash, so the payload source
//! needn't be trusted). Without the block, the engine fetches it from its
//! peers.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatusEnum};
use futures::future::BoxFuture;
use megarpc_types::ChainId;
use reth_node_api::{ConsensusEngineHandle, ExecutionPayload, PayloadTypes};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::status::ChainStatus;

/// The blocks a node should treat as its head, safe and finalized blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heads {
    pub head: B256,
    pub safe: B256,
    pub finalized: B256,
}

/// Fetches a block's payload by hash, from somewhere untrusted. `None` if
/// the source doesn't have it.
pub type FetchPayload<D> = Arc<dyn Fn(B256) -> BoxFuture<'static, eyre::Result<Option<D>>> + Send + Sync>;

/// Missing ancestors of a new head fetched and submitted before leaving the
/// rest to the node's own sync from peers.
const MAX_ANCESTORS: usize = 64;

/// Sends each new set of heads to the engine until the heads' sender or the
/// engine goes away.
pub async fn drive<T: PayloadTypes>(
    engine: ConsensusEngineHandle<T>,
    mut heads: watch::Receiver<Option<Heads>>,
    fetch: Option<FetchPayload<T::ExecutionData>>,
) {
    let mut sent: Option<Heads> = None;
    loop {
        let current = *heads.borrow_and_update();
        if let Some(next) = current.filter(|h| Some(*h) != sent) {
            if let Some(fetch) = &fetch
                && sent.map(|s| s.head) != Some(next.head)
                && let Err(e) = submit(&engine, fetch, next.head).await
            {
                tracing::warn!(head = %next.head, error = %format!("{e:#}"), "submitting the head block");
            }
            let state = ForkchoiceState {
                head_block_hash: next.head,
                safe_block_hash: next.safe,
                finalized_block_hash: next.finalized,
            };
            match engine.fork_choice_updated(state, None).await {
                Ok(updated) => {
                    if updated.is_invalid() {
                        tracing::error!(head = %next.head, status = ?updated.payload_status, "engine rejected the head");
                    }
                    sent = Some(next);
                }
                Err(e) => {
                    tracing::debug!(error = %e, "engine gone; stopping");
                    return;
                }
            }
        }
        if heads.changed().await.is_err() {
            return;
        }
    }
}

/// Submits `hash`'s block and, oldest first, as many of its missing
/// ancestors as the payload source has (up to [`MAX_ANCESTORS`]).
async fn submit<T: PayloadTypes>(
    engine: &ConsensusEngineHandle<T>,
    fetch: &FetchPayload<T::ExecutionData>,
    hash: B256,
) -> eyre::Result<()> {
    let mut waiting = Vec::new();
    let mut next = hash;
    loop {
        let Some(payload) = fetch(next).await? else { break };
        let parent = payload.parent_hash();
        match engine.new_payload(payload.clone()).await?.status {
            PayloadStatusEnum::Valid | PayloadStatusEnum::Accepted => break,
            PayloadStatusEnum::Syncing if waiting.len() < MAX_ANCESTORS => {
                // The engine doesn't have the parent yet.
                waiting.push(payload);
                next = parent;
            }
            PayloadStatusEnum::Syncing => break,
            PayloadStatusEnum::Invalid { validation_error } => {
                eyre::bail!("block {next} is invalid: {validation_error}")
            }
        }
    }
    // Buffered descendants connect once their parent is in; submitting them
    // again makes sure.
    for payload in waiting.into_iter().rev() {
        engine.new_payload(payload).await?;
    }
    Ok(())
}

/// Follows `primary`, and `fallback` while the primary hasn't produced a
/// new head for `stall_after`. The chain is reported unhealthy while
/// following the fallback or while both are stalled; a stall is logged when
/// it starts and when it ends.
pub fn select_heads(
    chain: ChainId,
    primary: (String, watch::Receiver<Option<Heads>>),
    fallback: Option<(String, watch::Receiver<Option<Heads>>)>,
    stall_after: Duration,
    status: Arc<ChainStatus>,
) -> watch::Receiver<Option<Heads>> {
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        let (primary_name, mut primary) = primary;
        let (fallback_name, mut fallback) = match fallback {
            Some((name, rx)) => (name, Some(rx)),
            None => (String::new(), None),
        };
        let problem = match &fallback {
            Some(_) => format!("head source {primary_name} stalled; following {fallback_name}"),
            None => format!("head source {primary_name} stalled"),
        };
        let mut stall = Stall { chain, source: primary_name, problem, status, logged: false };
        let mut primary_at = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            let stalled = primary_at.elapsed() > stall_after;
            tokio::select! {
                changed = primary.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if let Some(heads) = *primary.borrow_and_update() {
                        stall.ended(primary_at.elapsed());
                        primary_at = Instant::now();
                        tx.send_replace(Some(heads));
                    }
                }
                Some(changed) = async { Some(fallback.as_mut()?.changed().await) }, if stalled => {
                    if changed.is_ok() && let Some(heads) = *fallback.as_mut().expect("selected").borrow_and_update() {
                        stall.ongoing(primary_at.elapsed());
                        tx.send_replace(Some(heads));
                    }
                }
                _ = tick.tick() => {
                    if stalled {
                        stall.ongoing(primary_at.elapsed());
                    }
                }
            }
            if tx.is_closed() {
                return;
            }
        }
    });
    rx
}

/// A stalled head source, as the chain's health states it and the log
/// records it: once when it stalls, once when it's back.
struct Stall {
    chain: ChainId,
    source: String,
    problem: String,
    status: Arc<ChainStatus>,
    logged: bool,
}

impl Stall {
    /// `quiet` is how long the source has gone without a new head.
    fn ongoing(&mut self, quiet: Duration) {
        if !std::mem::replace(&mut self.logged, true) {
            tracing::warn!(chain = %self.chain, quiet_secs = quiet.as_secs(), "{}", self.problem);
        }
        self.status.set_head_problem(Some(self.problem.clone()));
    }

    fn ended(&mut self, quiet: Duration) {
        if std::mem::take(&mut self.logged) {
            tracing::info!(chain = %self.chain, quiet_secs = quiet.as_secs(), "head source {} is back", self.source);
        }
        self.status.set_head_problem(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heads(n: u8) -> Option<Heads> {
        let hash = B256::repeat_byte(n);
        Some(Heads { head: hash, safe: hash, finalized: hash })
    }

    /// Log output, shared with the subscriber writing it.
    #[derive(Clone, Default)]
    struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logs {
        fn count(&self, text: &str) -> usize {
            String::from_utf8_lossy(&self.0.lock().unwrap()).matches(text).count()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn falls_back_while_the_primary_stalls() {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        let _logging = tracing::subscriber::set_default(subscriber);
        let status = Arc::new(ChainStatus::new(0));
        let (primary_tx, primary) = watch::channel(None);
        let (fallback_tx, fallback) = watch::channel(None);
        let mut selected = select_heads(
            ChainId::ETHEREUM,
            ("helios".into(), primary),
            Some(("rpc_follow".into(), fallback)),
            Duration::from_secs(60),
            status.clone(),
        );

        primary_tx.send_replace(heads(1));
        selected.changed().await.unwrap();
        assert_eq!(*selected.borrow_and_update(), heads(1));

        // While the primary is current, the fallback is ignored.
        fallback_tx.send_replace(heads(2));
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(*selected.borrow(), heads(1));
        assert_eq!(status.head_problem(), None);

        // A minute without a new primary head: switch to the fallback's
        // latest head straight away, follow it, and say so.
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert_eq!(*selected.borrow_and_update(), heads(2));
        assert_eq!(status.head_problem().as_deref(), Some("head source helios stalled; following rpc_follow"));
        fallback_tx.send_replace(heads(3));
        selected.changed().await.unwrap();
        assert_eq!(*selected.borrow_and_update(), heads(3));
        // Logged once, though the stall is restated with every check and fallback head.
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(logs.count("head source helios stalled; following rpc_follow"), 1);

        // The primary comes back.
        primary_tx.send_replace(heads(4));
        selected.changed().await.unwrap();
        assert_eq!(*selected.borrow_and_update(), heads(4));
        assert_eq!(status.head_problem(), None);
        assert_eq!(logs.count("head source helios is back"), 1);
        assert_eq!(logs.count("head source helios stalled"), 1);
    }
}
