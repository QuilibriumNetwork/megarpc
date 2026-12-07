//! Resolving metadata in the background.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, U256};
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, ChainId, ContractCaller, TokenType};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{Fetcher, MetadataError, resolve_nft, resolve_token};

/// A token (or one NFT, when `token_id` is set) to resolve metadata for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub chain_id: ChainId,
    pub token: Address,
    pub token_type: TokenType,
    pub token_id: Option<U256>,
}

#[derive(Clone, Debug)]
pub struct QueueConfig {
    pub workers: usize,
    pub queue_size: usize,
    pub max_retries: u32,
    pub retry_interval: Duration,
}

/// A chain's state and store, as the queue needs them.
#[derive(Clone)]
pub struct ChainHandle {
    pub caller: Arc<dyn ContractCaller>,
    pub store: Arc<ChainStore>,
}

/// A bounded queue of metadata requests worked by a pool of tasks. Requests
/// for tokens that are already resolved are skipped; failures are retried.
pub struct MetadataQueue {
    tx: mpsc::Sender<Request>,
    workers: Vec<JoinHandle<()>>,
}

impl MetadataQueue {
    pub fn start(cfg: QueueConfig, chains: HashMap<ChainId, ChainHandle>, fetcher: Fetcher) -> Self {
        let (tx, rx) = mpsc::channel::<Request>(cfg.queue_size.max(1));
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let chains = Arc::new(chains);
        let workers = (0..cfg.workers.max(1))
            .map(|_| {
                let (rx, chains, fetcher, cfg) = (rx.clone(), chains.clone(), fetcher.clone(), cfg.clone());
                tokio::spawn(async move {
                    loop {
                        let Some(req) = rx.lock().await.recv().await else { return };
                        let Some(chain) = chains.get(&req.chain_id) else { continue };
                        work(&cfg, chain, &fetcher, &req).await;
                    }
                })
            })
            .collect();
        Self { tx, workers }
    }

    /// Queues a request. Returns false (and drops it) when the queue is full;
    /// the token is requested again the next time it appears.
    pub fn enqueue(&self, req: Request) -> bool {
        match self.tx.try_send(req) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(req)) => {
                tracing::debug!(chain = %req.chain_id, token = %req.token, "metadata queue full; dropped");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Stops taking requests and waits for in-flight ones to finish.
    pub async fn shutdown(self) {
        drop(self.tx);
        for worker in self.workers {
            let _ = worker.await;
        }
    }
}

async fn work(cfg: &QueueConfig, chain: &ChainHandle, fetcher: &Fetcher, req: &Request) {
    for attempt in 0..=cfg.max_retries {
        match resolve_once(chain, fetcher, req).await {
            Ok(()) => return,
            Err(e) if attempt < cfg.max_retries => {
                tracing::debug!(chain = %req.chain_id, token = %req.token, error = %e, "metadata resolution failed; retrying");
                tokio::time::sleep(cfg.retry_interval).await;
            }
            Err(e) => {
                tracing::warn!(chain = %req.chain_id, token = %req.token, error = %e, "metadata resolution failed");
            }
        }
    }
}

async fn resolve_once(chain: &ChainHandle, fetcher: &Fetcher, req: &Request) -> Result<(), MetadataError> {
    let cold = chain.store.cold();
    match req.token_id {
        None => {
            if cold.token_metadata(req.token)?.is_some_and(|m| m.resolved_at > 0) {
                return Ok(());
            }
            let meta =
                resolve_token(chain.caller.as_ref(), req.chain_id, req.token, req.token_type, BlockRef::IndexedHead)
                    .await?;
            cold.set_token_metadata(&meta)?;
        }
        Some(id) => {
            if cold.nft_metadata(req.token, id)?.is_some() {
                return Ok(());
            }
            let resolved = resolve_nft(
                chain.caller.as_ref(),
                fetcher,
                req.chain_id,
                req.token,
                req.token_type,
                id,
                BlockRef::IndexedHead,
            )
            .await?;
            if let Some(meta) = resolved {
                cold.set_nft_metadata(&meta)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
