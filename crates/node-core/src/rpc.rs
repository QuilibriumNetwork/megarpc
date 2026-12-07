//! A minimal JSON-RPC client for execution endpoints, failing over between
//! them: enough to follow an RPC's head and fetch blocks by hash.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alloy_primitives::B256;
use eyre::{Result, eyre};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::engine::Heads;

#[derive(Clone, Debug)]
pub struct JsonRpc {
    client: reqwest::Client,
    urls: Arc<Vec<String>>,
    ids: Arc<AtomicU64>,
}

#[derive(Deserialize)]
struct Response {
    result: Option<Value>,
    error: Option<Value>,
}

#[derive(Deserialize)]
struct BlockHash {
    hash: B256,
}

impl JsonRpc {
    pub fn new(urls: impl IntoIterator<Item = String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("static client config");
        Self { client, urls: Arc::new(urls.into_iter().collect()), ids: Arc::default() }
    }

    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
    }

    /// Calls `method` on the first endpoint that answers. `Ok(None)` is a
    /// `null` result.
    pub async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<Option<T>> {
        let mut last = eyre!("no RPC endpoints configured");
        for url in self.urls.iter() {
            match self.call_one(url, method, &params).await {
                Ok(result) => return Ok(result),
                Err(e) => {
                    tracing::debug!(%url, method, error = %e, "RPC call failed");
                    last = e.wrap_err(format!("{method} on {url}"));
                }
            }
        }
        Err(last)
    }

    /// Sends `calls` as one batch to the first endpoint that answers it, and returns each call's
    /// answer in order: its result (`null` included) or its error.
    pub async fn batch(&self, calls: &[(&str, Value)]) -> Result<Vec<Result<Value>>> {
        self.batch_from(0, calls).await
    }

    /// [`Self::batch`], trying the endpoints from the `first`th on (wrapping round), so callers
    /// can spread batches over every endpoint's rate limit.
    pub async fn batch_from(&self, first: usize, calls: &[(&str, Value)]) -> Result<Vec<Result<Value>>> {
        let mut last = eyre!("no RPC endpoints configured");
        let n = self.urls.len().max(1);
        for url in self.urls.iter().cycle().skip(first % n).take(self.urls.len()) {
            match self.batch_one(url, calls).await {
                Ok(answers) => return Ok(answers),
                Err(e) => {
                    tracing::debug!(%url, calls = calls.len(), error = %e, "RPC batch failed");
                    last = e.wrap_err(format!("a batch of {} calls on {url}", calls.len()));
                }
            }
        }
        Err(last)
    }

    async fn batch_one(&self, url: &str, calls: &[(&str, Value)]) -> Result<Vec<Result<Value>>> {
        let first = self.ids.fetch_add(calls.len() as u64, Ordering::Relaxed);
        let body: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(i, (method, params))| json!({ "jsonrpc": "2.0", "id": first + i as u64, "method": method, "params": params }))
            .collect();
        let response: Value = self.client.post(url).json(&body).send().await?.error_for_status()?.json().await?;
        let Value::Array(items) = response else {
            // A whole-batch refusal (rate limits, batches not served) comes back as one object.
            return Err(eyre!("batch answered with {response}"));
        };
        let mut answers: Vec<Option<Result<Value>>> = (0..calls.len()).map(|_| None).collect();
        for item in items {
            let Some(slot) = item
                .get("id")
                .and_then(Value::as_u64)
                .and_then(|id| id.checked_sub(first))
                .and_then(|i| answers.get_mut(i as usize))
            else {
                continue;
            };
            *slot = Some(match item.get("error") {
                Some(error) if !error.is_null() => Err(eyre!("{error}")),
                _ => Ok(item.get("result").cloned().unwrap_or(Value::Null)),
            });
        }
        answers
            .into_iter()
            .enumerate()
            .map(|(i, answer)| answer.ok_or_else(|| eyre!("no answer to {}", calls[i].0)))
            .collect()
    }

    async fn call_one<T: DeserializeOwned>(&self, url: &str, method: &str, params: &Value) -> Result<Option<T>> {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let response: Response = self.client.post(url).json(&body).send().await?.error_for_status()?.json().await?;
        if let Some(error) = response.error {
            return Err(eyre!("{error}"));
        }
        match response.result {
            None | Some(Value::Null) => Ok(None),
            Some(value) => Ok(Some(serde_json::from_value(value)?)),
        }
    }

    async fn block_hash(&self, tag: &str) -> Result<Option<B256>> {
        Ok(self.call::<BlockHash>("eth_getBlockByNumber", json!([tag, false])).await?.map(|b| b.hash))
    }

    /// The endpoint's latest, safe and finalized blocks. Chains (or nodes)
    /// without safe or finalized tags fall back to the latest block.
    pub async fn heads(&self) -> Result<Heads> {
        let head = self.block_hash("latest").await?.ok_or_else(|| eyre!("no latest block"))?;
        let finalized = self.block_hash("finalized").await.ok().flatten().unwrap_or(head);
        let safe = self.block_hash("safe").await.ok().flatten().unwrap_or(finalized);
        Ok(Heads { head, safe, finalized })
    }
}

/// Polls an RPC's heads every `interval` until the receiver is dropped.
/// Trusts the RPC: for bootstrapping, testing, and as a fallback.
pub fn follow_rpc(rpc: JsonRpc, interval: Duration) -> watch::Receiver<Option<Heads>> {
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if tx.is_closed() {
                return;
            }
            match rpc.heads().await {
                Ok(heads) => {
                    tx.send_if_modified(|current| current.replace(heads) != Some(heads));
                }
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "following RPC heads"),
            }
        }
    });
    rx
}
