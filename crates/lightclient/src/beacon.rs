//! A beacon API client for light-client data, failing over between
//! endpoints. Nothing it returns is trusted: every update is verified
//! against the sync committee before it's applied.

use std::time::Duration;

use alloy_primitives::B256;
use eyre::{Result, eyre};
use helios_consensus_core::consensus_spec::ConsensusSpec;
use helios_consensus_core::types::{Bootstrap, FinalityUpdate, OptimisticUpdate, Update};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tree_hash::TreeHash;

/// The most updates one request may ask for (the beacon API's limit).
pub(crate) const MAX_UPDATES_PER_REQUEST: u64 = 128;

#[derive(Clone, Debug)]
pub struct BeaconApi {
    client: reqwest::Client,
    endpoints: Vec<String>,
}

#[derive(Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
struct Data<T> {
    data: T,
}

#[derive(Deserialize)]
struct ApiError {
    code: u16,
    message: String,
}

impl BeaconApi {
    pub fn new(endpoints: impl IntoIterator<Item = String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("static client config");
        let endpoints = endpoints.into_iter().map(|e| e.trim_end_matches('/').to_owned()).collect();
        Self { client, endpoints }
    }

    /// GETs `path` from the first endpoint that answers it.
    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let mut last = eyre!("no beacon API endpoints configured");
        for base in &self.endpoints {
            match self.get_from(base, path).await {
                Ok(value) => return Ok(value),
                Err(e) => {
                    tracing::debug!(endpoint = %base, path, error = %e, "beacon API request failed");
                    last = e.wrap_err(format!("{base}{path}"));
                }
            }
        }
        Err(last)
    }

    async fn get_from<T: DeserializeOwned>(&self, base: &str, path: &str) -> Result<T> {
        let response = self.client.get(format!("{base}{path}")).header("accept", "application/json").send().await?;
        let status = response.status();
        let body = response.bytes().await?;
        if !status.is_success() {
            return Err(match serde_json::from_slice::<ApiError>(&body) {
                Ok(e) => eyre!("{}: {}", e.code, e.message),
                Err(_) => eyre!("HTTP {status}"),
            });
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// The light-client bootstrap for a finalized beacon block root.
    pub async fn bootstrap<S: ConsensusSpec>(&self, root: B256) -> Result<Bootstrap<S>> {
        let data: Data<Bootstrap<S>> = self.get(&format!("/eth/v1/beacon/light_client/bootstrap/{root}")).await?;
        Ok(data.data)
    }

    /// Sync committee updates for `count` periods from `period`.
    pub async fn updates<S: ConsensusSpec>(&self, period: u64, count: u64) -> Result<Vec<Update<S>>> {
        let count = count.min(MAX_UPDATES_PER_REQUEST);
        let updates: Vec<Data<Update<S>>> =
            self.get(&format!("/eth/v1/beacon/light_client/updates?start_period={period}&count={count}")).await?;
        Ok(updates.into_iter().map(|u| u.data).collect())
    }

    /// The newest finality update: an attested head and the finalized
    /// checkpoint it proves.
    pub async fn finality_update<S: ConsensusSpec>(&self) -> Result<FinalityUpdate<S>> {
        let data: Data<FinalityUpdate<S>> = self.get("/eth/v1/beacon/light_client/finality_update").await?;
        Ok(data.data)
    }

    /// The newest optimistic update: the newest head the sync committee
    /// signed. A finality update's attested head can lag it by up to an
    /// epoch: some endpoints keep serving one finality update until the next
    /// checkpoint is finalized.
    pub async fn optimistic_update<S: ConsensusSpec>(&self) -> Result<OptimisticUpdate<S>> {
        let data: Data<OptimisticUpdate<S>> = self.get("/eth/v1/beacon/light_client/optimistic_update").await?;
        Ok(data.data)
    }

    /// The root of the endpoint's finalized block, unverified: the one its
    /// latest finality update proves, which the endpoint can bootstrap
    /// from (the `headers/finalized` root sometimes isn't). Only for
    /// bootstrapping when the operator gives no checkpoint and accepts
    /// trusting the endpoint for it.
    pub async fn finalized_root<S: ConsensusSpec>(&self) -> Result<B256> {
        let update = self.finality_update::<S>().await?;
        Ok(update.finalized_header().beacon().tree_hash_root())
    }
}
