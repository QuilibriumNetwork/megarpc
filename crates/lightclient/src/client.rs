//! The light client: bootstraps from a trusted checkpoint, then follows
//! the beacon chain through sync committee signatures, yielding the
//! execution blocks the chain's validators have attested to and finalized.
//! The flow is Helios's (`ethereum/src/consensus.rs`); the verification is
//! its consensus core, vendored.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::B256;
use eyre::{Result, WrapErr, eyre};
use helios_consensus_core::consensus_spec::{ConsensusSpec, MainnetConsensusSpec};
use helios_consensus_core::types::{GenericUpdate, LightClientHeader, LightClientStore};
use helios_consensus_core::{
    apply_bootstrap, apply_generic_update, apply_update, calc_sync_period, verify_bootstrap, verify_generic_update,
    verify_update,
};
use tokio::sync::watch;
use tree_hash::TreeHash;

use crate::Network;
use crate::beacon::{BeaconApi, MAX_UPDATES_PER_REQUEST};

/// A checkpoint older than this is outside the weak-subjectivity period:
/// the validators who signed it may have exited, so it no longer proves
/// anything about the chain.
pub const MAX_CHECKPOINT_AGE: Duration = Duration::from_secs(14 * 24 * 3600);

/// An execution block the light client verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionRef {
    pub hash: B256,
    /// Absent from Gloas headers, which commit only to the block hash.
    pub number: Option<u64>,
}

/// The newest verified execution heads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedHeads {
    /// The most recent block a sync committee majority attested to.
    pub head: ExecutionRef,
    pub head_slot: u64,
    /// The block the beacon chain finalized.
    pub finalized: ExecutionRef,
    pub finalized_slot: u64,
    /// The finalized beacon block's root: a checkpoint to restart from.
    pub checkpoint: B256,
}

fn execution_ref(header: &LightClientHeader) -> Option<ExecutionRef> {
    match header {
        LightClientHeader::Gloas(header) => Some(ExecutionRef { hash: header.execution_block_hash, number: None }),
        header => header
            .execution()
            .ok()
            .map(|execution| ExecutionRef { hash: *execution.block_hash(), number: Some(*execution.block_number()) }),
    }
}

/// A light client's verified view of one beacon chain.
pub struct LightClient<S: ConsensusSpec = MainnetConsensusSpec> {
    network: Network,
    api: BeaconApi,
    store: LightClientStore<S>,
}

impl<S: ConsensusSpec> LightClient<S> {
    pub fn new(network: Network, api: BeaconApi) -> Self {
        Self { network, api, store: LightClientStore::default() }
    }

    /// Helios's `expected_current_slot` assumes Ethereum's 12-second slots.
    fn current_slot(&self) -> u64 {
        now().saturating_sub(self.network.genesis_time) / self.network.seconds_per_slot
    }

    /// Starts from the finalized beacon block `checkpoint`, then applies
    /// every sync committee update since and the newest finality update.
    pub async fn sync(&mut self, checkpoint: B256) -> Result<()> {
        self.store = LightClientStore::default();
        let bootstrap = self.api.bootstrap::<S>(checkpoint).await.wrap_err("fetching bootstrap")?;
        let slot = bootstrap.header().beacon().slot;
        let age = Duration::from_secs(now().saturating_sub(self.network.slot_time(slot)));
        if age > MAX_CHECKPOINT_AGE {
            return Err(eyre!(
                "checkpoint {checkpoint} (slot {slot}) is {} days old; the light client needs one from the \
                 last {} days",
                age.as_secs() / 86_400,
                MAX_CHECKPOINT_AGE.as_secs() / 86_400
            ));
        }
        verify_bootstrap(&bootstrap, checkpoint, &self.network.forks).wrap_err("verifying bootstrap")?;
        apply_bootstrap(&mut self.store, &bootstrap);

        let current_period = calc_sync_period::<S>(self.current_slot());
        let mut period = calc_sync_period::<S>(self.store.finalized_header.beacon().slot);
        loop {
            let count = (current_period + 1).saturating_sub(period).clamp(1, MAX_UPDATES_PER_REQUEST);
            let mut updates = self.api.updates::<S>(period, count).await.wrap_err("fetching updates")?;
            // Some endpoints answer with periods outside the range asked
            // for, or repeat one; apply each period once, in order.
            let period_of = |update: &helios_consensus_core::types::Update<S>| {
                calc_sync_period::<S>(update.attested_header().beacon().slot)
            };
            updates.retain(|update| (period..period + count).contains(&period_of(update)));
            updates.sort_by_key(period_of);
            updates.dedup_by_key(|update| period_of(update));
            for update in &updates {
                verify_update(update, self.current_slot(), &self.store, self.network.genesis_root, &self.network.forks)
                    .wrap_err("verifying update")?;
                apply_update(&mut self.store, update);
            }
            period += count;
            if period > current_period || updates.is_empty() {
                break;
            }
        }
        self.advance().await
    }

    /// Applies the newest finality update, then the newest optimistic update
    /// (the head), then the next sync committee once it's known. Each is
    /// applied even when another fails.
    pub async fn advance(&mut self) -> Result<()> {
        let (finality, optimistic) = tokio::join!(self.api.finality_update::<S>(), self.api.optimistic_update::<S>());
        let updates = [
            ("finality update", finality.map(|update| GenericUpdate::from(&update))),
            ("optimistic update", optimistic.map(|update| GenericUpdate::from(&update))),
        ];
        let mut errors = Vec::new();
        for (what, update) in updates {
            let applied = update.wrap_err_with(|| format!("fetching {what}")).and_then(|update| {
                verify_generic_update(
                    &update,
                    self.current_slot(),
                    &self.store,
                    self.network.genesis_root,
                    &self.network.forks,
                )
                .wrap_err_with(|| format!("verifying {what}"))?;
                apply_generic_update(&mut self.store, &update);
                Ok(())
            });
            errors.extend(applied.err());
        }
        errors.extend(self.learn_next_committee().await.err());
        if errors.is_empty() {
            return Ok(());
        }
        Err(eyre!("{}", errors.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; ")))
    }

    /// Fetches the next sync committee if the store doesn't know it yet.
    async fn learn_next_committee(&mut self) -> Result<()> {
        if self.store.next_sync_committee.is_some() {
            return Ok(());
        }
        let period = calc_sync_period::<S>(self.store.finalized_header.beacon().slot);
        if let Some(update) = self
            .api
            .updates::<S>(period, 1)
            .await
            .wrap_err("fetching the next sync committee")?
            .iter()
            .find(|update| calc_sync_period::<S>(update.attested_header().beacon().slot) == period)
            && verify_update(update, self.current_slot(), &self.store, self.network.genesis_root, &self.network.forks)
                .is_ok()
        {
            apply_update(&mut self.store, update);
        }
        Ok(())
    }

    /// The verified heads, once the store has execution headers.
    pub fn heads(&self) -> Option<VerifiedHeads> {
        let (optimistic, finalized) = (&self.store.optimistic_header, &self.store.finalized_header);
        Some(VerifiedHeads {
            head: execution_ref(optimistic)?,
            head_slot: optimistic.beacon().slot,
            finalized: execution_ref(finalized)?,
            finalized_slot: finalized.beacon().slot,
            checkpoint: finalized.beacon().tree_hash_root(),
        })
    }

    /// How long until the next update is worth fetching: a third of the way
    /// into the next slot, when the new block's attestations have arrived.
    fn until_next_update(&self) -> Duration {
        let next = self.network.slot_time(self.current_slot() + 1) + self.network.seconds_per_slot / 3;
        Duration::from_secs(next.saturating_sub(now()).max(1))
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Where a follower starts and keeps its checkpoint.
#[derive(Clone, Debug, Default)]
pub struct CheckpointConfig {
    /// A finalized beacon block root the operator trusts.
    pub configured: Option<B256>,
    /// Where the newest finalized root is saved, so a restart within the
    /// weak-subjectivity period needs no configured checkpoint.
    pub file: Option<PathBuf>,
}

impl CheckpointConfig {
    /// The saved checkpoint if there is one, else the configured one.
    fn initial(&self) -> Result<B256> {
        if let Some(file) = &self.file
            && let Ok(text) = std::fs::read_to_string(file)
        {
            return text.trim().parse().wrap_err_with(|| format!("checkpoint in {}", file.display()));
        }
        self.configured.ok_or_else(|| {
            eyre!("the light client needs execution.head.checkpoint: a recent finalized beacon block root")
        })
    }

    fn save(&self, root: B256) {
        if let Some(file) = &self.file
            && let Err(e) = std::fs::write(file, format!("{root}\n"))
        {
            tracing::warn!(file = %file.display(), error = %e, "saving light client checkpoint");
        }
    }
}

/// A running light client's output.
#[derive(Clone, Debug)]
pub struct Follower {
    /// The newest verified heads; `None` until the first sync completes.
    pub heads: watch::Receiver<Option<VerifiedHeads>>,
    /// Why the light client isn't progressing, if it isn't.
    pub error: watch::Receiver<Option<String>>,
}

/// Runs a light client until its receivers are dropped: syncs from the
/// checkpoint (retrying until a beacon endpoint serves verifiable data),
/// then advances every slot.
pub fn follow<S: ConsensusSpec>(network: Network, api: BeaconApi, checkpoints: CheckpointConfig) -> Follower {
    let (heads_tx, heads) = watch::channel(None);
    let (error_tx, error) = watch::channel(None);
    tokio::spawn(async move {
        let mut client = LightClient::<S>::new(network, api);
        let report = |result: &Result<()>| {
            let message = result.as_ref().err().map(|e| format!("{e:#}"));
            if let Some(message) = &message {
                tracing::warn!(error = %message, "light client");
            }
            error_tx.send_replace(message);
        };
        let mut backoff = Duration::from_secs(1);
        loop {
            let result = match checkpoints.initial() {
                Ok(checkpoint) => client.sync(checkpoint).await,
                Err(e) => Err(e),
            };
            report(&result);
            if result.is_ok() {
                break;
            }
            if heads_tx.is_closed() {
                return;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }

        let mut saved = None;
        loop {
            if let Some(verified) = client.heads() {
                if saved != Some(verified.checkpoint) {
                    checkpoints.save(verified.checkpoint);
                    saved = Some(verified.checkpoint);
                }
                heads_tx.send_if_modified(|current| current.replace(verified) != Some(verified));
            }
            if heads_tx.is_closed() {
                return;
            }
            tokio::time::sleep(client.until_next_update()).await;
            let result = client.advance().await;
            report(&result);
        }
    });
    Follower { heads, error }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use helios_consensus_core::types::Bootstrap;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const FINALITY: &str = "/eth/v1/beacon/light_client/finality_update";
    const OPTIMISTIC: &str = "/eth/v1/beacon/light_client/optimistic_update";

    /// Canned beacon API answers (status and body) by path.
    type Answers = Arc<Mutex<HashMap<&'static str, (u16, String)>>>;

    /// A beacon API giving `answers`, and 404 for any other path.
    async fn beacon_api(answers: Answers) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let answers = answers.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let request = String::from_utf8_lossy(&request);
                    let target = request.split(' ').nth(1).unwrap_or_default();
                    let path = target.split('?').next().unwrap_or_default();
                    let (status, body) = answers.lock().unwrap().get(path).cloned().unwrap_or((404, String::new()));
                    let response = format!(
                        "HTTP/1.1 {status} -\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        url
    }

    /// The slot of the beacon block an update's sync committee signed.
    fn attested_slot(update: &str) -> u64 {
        let update: Value = serde_json::from_str(update).unwrap();
        update["data"]["attested_header"]["beacon"]["slot"].as_str().unwrap().parse().unwrap()
    }

    /// Mainnet data recorded from lodestar-mainnet.chainsafe.io: a bootstrap at the finalized slot
    /// 15839104, that endpoint's finality update, then its optimistic updates a few slots later.
    #[tokio::test]
    async fn the_head_follows_optimistic_updates() {
        let finality = include_str!("../testdata/mainnet-finality-update.json");
        let first = include_str!("../testdata/mainnet-optimistic-update-1.json");
        let second = include_str!("../testdata/mainnet-optimistic-update-2.json");
        let mut bootstrap: Value = serde_json::from_str(include_str!("../testdata/mainnet-bootstrap.json")).unwrap();
        let bootstrap: Bootstrap<MainnetConsensusSpec> = serde_json::from_value(bootstrap["data"].take()).unwrap();
        let answers = Answers::default();
        answers.lock().unwrap().extend([
            (FINALITY, (200, finality.to_owned())),
            (OPTIMISTIC, (200, first.to_owned())),
            ("/eth/v1/beacon/light_client/updates", (200, "[]".to_owned())),
        ]);
        let api = BeaconApi::new([beacon_api(answers.clone()).await]);
        let mut client = LightClient::<MainnetConsensusSpec>::new(Network::mainnet(), api);
        apply_bootstrap(&mut client.store, &bootstrap);

        // The finality update's attested block is older than the optimistic update's: the head is
        // the newer one.
        assert!(attested_slot(finality) < attested_slot(first));
        client.advance().await.unwrap();
        let heads = client.heads().unwrap();
        assert_eq!(heads.head_slot, attested_slot(first));
        assert_eq!(heads.finalized_slot, bootstrap.header().beacon().slot);

        // A head the sync committee didn't sign is refused.
        let mut forged: Value = serde_json::from_str(second).unwrap();
        forged["data"]["attested_header"]["beacon"]["state_root"] = json!(B256::repeat_byte(1).to_string());
        answers.lock().unwrap().insert(OPTIMISTIC, (200, forged.to_string()));
        let error = format!("{:#}", client.advance().await.unwrap_err());
        assert!(error.contains("verifying optimistic update"), "{error}");
        assert_eq!(client.heads().unwrap().head_slot, attested_slot(first));

        // The head moves on while the finality update can't be had.
        answers.lock().unwrap().extend([(FINALITY, (503, String::new())), (OPTIMISTIC, (200, second.to_owned()))]);
        let error = format!("{:#}", client.advance().await.unwrap_err());
        assert!(error.contains("fetching finality update"), "{error}");
        assert_eq!(client.heads().unwrap().head_slot, attested_slot(second));
    }

    #[test]
    fn checkpoints_prefer_the_saved_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("checkpoint");
        let configured = B256::repeat_byte(1);
        let config = CheckpointConfig { configured: Some(configured), file: Some(file.clone()) };
        assert_eq!(config.initial().unwrap(), configured);
        config.save(B256::repeat_byte(2));
        assert_eq!(config.initial().unwrap(), B256::repeat_byte(2));
        assert!(CheckpointConfig::default().initial().is_err());
    }
}
