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
use helios_consensus_core::types::{LightClientHeader, LightClientStore};
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update, calc_sync_period, verify_bootstrap, verify_finality_update,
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

    /// Applies the newest finality update, and the next sync committee
    /// once it's known.
    pub async fn advance(&mut self) -> Result<()> {
        let update = self.api.finality_update::<S>().await.wrap_err("fetching finality update")?;
        verify_finality_update(
            &update,
            self.current_slot(),
            &self.store,
            self.network.genesis_root,
            &self.network.forks,
        )
        .wrap_err("verifying finality update")?;
        apply_finality_update(&mut self.store, &update);

        if self.store.next_sync_committee.is_none() {
            let period = calc_sync_period::<S>(self.store.finalized_header.beacon().slot);
            if let Some(update) = self
                .api
                .updates::<S>(period, 1)
                .await?
                .iter()
                .find(|update| calc_sync_period::<S>(update.attested_header().beacon().slot) == period)
                && verify_update(
                    update,
                    self.current_slot(),
                    &self.store,
                    self.network.genesis_root,
                    &self.network.forks,
                )
                .is_ok()
            {
                apply_update(&mut self.store, update);
            }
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
    use super::*;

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
