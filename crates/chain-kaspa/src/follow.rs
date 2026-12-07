//! Following Kaspa's selected chain into the holdings store.
//!
//! A fresh store starts from the node's pruning point: its UTXO set, imported and checked
//! against the pruning point header's UTXO commitment (a MuHash over every entry). From there
//! each chain block is a block of the store, numbered by its blue score: the outputs its accepted
//! transactions create and spend (from the transactions as consensus populates them, with the
//! outputs they spend), and each transaction's movements. A chain block that leaves the selected
//! chain is reverted. A store whose last block the node no longer has (pruned past it, or a
//! pruning point override) starts over.
//!
//! With KRC-20, a fresh store also takes Kasplex's snapshot of the KRC-20 state (at a chain
//! block after the pruning point), and each chain block after the snapshot's has its KRC-20
//! operations applied with the rest (see [`crate::krc20`]).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kaspa_consensus_core::api::ConsensusApi;
use kaspa_consensus_core::errors::consensus::ConsensusError;
use kaspa_consensus_core::header::Header;
use kaspa_consensus_core::muhash::MuHashExtensions;
use kaspa_consensus_core::tx::{TransactionQueryResult, TransactionType};
use kaspa_hashes::Hash;
use kaspa_muhash::MuHash;
use megarpc_index::{HoldingsPipeline, HoldingsReport, IndexError};
use megarpc_store::{HoldingsStore, StoreError};
use megarpc_types::{HoldingsEvent, SyncState, Utxo};

use crate::convert::{self, MissingEntry, b256};
use crate::kcc20::{self, Kcc20};
use crate::krc20::{self, Krc20};

/// Pruning point UTXOs read per call.
const IMPORT_CHUNK: usize = 10_000;

#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    #[error("consensus: {0}")]
    Consensus(#[from] ConsensusError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Index(IndexError),
    #[error(transparent)]
    MissingEntry(#[from] MissingEntry),
    #[error("the UTXO set at {block} hashes to {got}, not its header's commitment {expected}")]
    Commitment { block: Hash, expected: Hash, got: Hash },
    #[error("KRC-20: {0}")]
    Krc20(krc20::Error),
    #[error("KCC-20: {0}")]
    Kcc20(#[from] kcc20::Error),
    /// The store's chain can't be continued from the node: start over from its pruning point.
    #[error("the indexed chain can't be followed from the node any more: {0}")]
    Unfollowable(String),
}

impl From<IndexError> for FollowError {
    fn from(e: IndexError) -> Self {
        match e {
            // A reorganization reaching past what the store keeps undo data for.
            IndexError::Store(StoreError::NoRevertData(n)) => {
                Self::Unfollowable(format!("a reorganization reaches block {n}, which is final here"))
            }
            e => Self::Index(e),
        }
    }
}

impl From<krc20::Error> for FollowError {
    fn from(e: krc20::Error) -> Self {
        match e {
            // The store's KRC-20 state can't continue on this chain: start over with a new
            // snapshot.
            krc20::Error::Snapshot(why) => Self::Unfollowable(format!("KRC-20: {why}")),
            krc20::Error::Head(why) => Self::Unfollowable(format!("KRC-20: {why}")),
            e => Self::Krc20(e),
        }
    }
}

pub type Result<T, E = FollowError> = std::result::Result<T, E>;

pub struct Follower {
    pipeline: HoldingsPipeline,
    /// Chain blocks read per step.
    batch: usize,
    krc20: Option<Krc20>,
    kcc20: Option<Kcc20>,
}

impl Follower {
    pub fn new(pipeline: HoldingsPipeline, batch: usize) -> Self {
        Self { pipeline, batch, krc20: None, kcc20: None }
    }

    /// Follows KCC-20 too.
    pub fn with_kcc20(mut self, kcc20: Kcc20) -> Self {
        self.kcc20 = Some(kcc20);
        self
    }

    /// Follows KRC-20 too.
    pub fn with_krc20(mut self, krc20: Krc20) -> Self {
        self.krc20 = Some(krc20);
        self
    }

    pub fn krc20(&self) -> Option<&Krc20> {
        self.krc20.as_ref()
    }

    pub fn store(&self) -> &Arc<HoldingsStore> {
        self.pipeline.store()
    }

    /// Whether the store has a starting state.
    pub fn started(&self) -> Result<bool> {
        Ok(self.store().sync_state()?.is_some())
    }

    /// Whether the store needs Kasplex's KRC-20 snapshot before it can start.
    pub fn needs_snapshot(&self) -> Result<bool> {
        Ok(self.krc20.is_some() && krc20::Head::load(self.store())?.is_none())
    }

    /// Starts the store over with Kasplex's KRC-20 snapshot, checked against its commitment and
    /// Kasplex's API (no consensus needed: [`import`] then checks its block against the node's
    /// chain).
    ///
    /// [`import`]: Self::import
    pub fn take_snapshot(&self) -> Result<()> {
        let Some(k) = &self.krc20 else { return Ok(()) };
        let store = self.store();
        store.clear()?;
        if let Err(e) = krc20::isd::download(store, k.config()) {
            store.clear()?;
            return Err(FollowError::Krc20(e));
        }
        Ok(())
    }

    /// Starts the store over from the node's pruning point: its UTXO set, checked against the
    /// pruning point's UTXO commitment. With KRC-20, the snapshot taken (see [`take_snapshot`])
    /// is kept, and must be of a chain block of this node's after the pruning point; if it
    /// isn't, it goes, for a new one. Returns how many outputs.
    ///
    /// [`take_snapshot`]: Self::take_snapshot
    pub fn import(&self, consensus: &dyn ConsensusApi) -> Result<u64> {
        let store = self.store();
        let pruning_point = consensus.pruning_point();
        let header = consensus.get_header(pruning_point)?;
        if self.krc20.is_some() {
            store.clear_keeping_state()?;
            let head = krc20::Head::load(store)?
                .ok_or_else(|| FollowError::Krc20(krc20::Error::Snapshot("no snapshot taken".to_owned())))?;
            let at = convert::hash(head.snapshot.hash);
            let unusable = |why: String| -> FollowError {
                if let Err(e) = store.clear() {
                    return e.into();
                }
                FollowError::Krc20(krc20::Error::Snapshot(why))
            };
            if head.active {
                // Operations after the snapshot are in the state: only a fresh snapshot can
                // start again from a pruning point.
                return Err(unusable("the KRC-20 state is past its snapshot".to_owned()));
            }
            let Ok(block) = consensus.get_header(at) else {
                return Err(unusable(format!("this node doesn't have the snapshot's block {at}")));
            };
            if block.daa_score <= header.daa_score {
                return Err(unusable(format!("the snapshot's block {at} is at or before the pruning point")));
            }
            if !consensus.is_chain_block(at)? {
                return Err(unusable(format!("the snapshot's block {at} isn't on this node's selected chain")));
            }
            tracing::info!(chain = %store.chain_id(), snapshot = %at, daa_score = head.snapshot.daa_score,
                "KRC-20 continues from Kasplex's snapshot once the chain reaches it");
        } else {
            store.clear()?;
        }
        tracing::info!(chain = %store.chain_id(), pruning_point = %pruning_point, blue_score = header.blue_score,
            "importing the pruning point's UTXO set");
        let mut from = None;
        let mut count = 0u64;
        loop {
            let chunk = consensus.get_pruning_point_utxos(pruning_point, from, IMPORT_CHUNK, from.is_some())?;
            let utxos: Vec<Utxo> = chunk.iter().map(|(o, e)| convert::utxo(o, e)).collect();
            store.import_utxos(&utxos)?;
            count += utxos.len() as u64;
            match chunk.last() {
                Some((last, _)) if chunk.len() == IMPORT_CHUNK => from = Some(*last),
                _ => break,
            }
        }
        // A genesis's commitment isn't its UTXO set's (consensus never checks it); every other
        // pruning point's is.
        if header.direct_parents().is_empty() {
            tracing::info!(chain = %store.chain_id(), "the pruning point is genesis: its commitment isn't checked");
        } else {
            self.check_commitment(&header)?;
        }
        if let Some(k) = &self.kcc20 {
            k.start(store)?;
        }
        let state = SyncState {
            chain_id: store.chain_id(),
            last_block: header.blue_score,
            last_hash: b256(pruning_point),
            last_update: unix_now(),
            start_block: header.blue_score,
            ..Default::default()
        };
        store.set_start(header.blue_score, b256(pruning_point), header.timestamp / 1000, &state)?;
        tracing::info!(chain = %store.chain_id(), outputs = count, "pruning point UTXO set imported and checked");
        Ok(count)
    }

    /// Checks the store's UTXO set against a chain block header's commitment to it: the
    /// MuHash of every entry, as Kaspa's consensus computes it.
    pub fn check_commitment(&self, header: &Header) -> Result<()> {
        let mut muhash = MuHash::new();
        self.store().for_each_utxo(|u| {
            let (outpoint, entry) = convert::entry(&u).ok_or_else(|| StoreError::Corrupt {
                what: "kaspa utxo",
                detail: format!("{u:?} has no script public key"),
            })?;
            muhash.add_utxo(&outpoint, &entry);
            Ok(())
        })?;
        let got = muhash.finalize();
        if got != header.utxo_commitment {
            return Err(FollowError::Commitment { block: header.hash, expected: header.utxo_commitment, got });
        }
        Ok(())
    }

    /// Reads the selected chain from the store's last block: reverts what left it and applies up
    /// to a batch of the chain blocks after it.
    pub fn step(&self, consensus: &dyn ConsensusApi) -> Result<HoldingsReport> {
        let head = self.pipeline.head()?;
        let low = convert::hash(head.last_hash);
        let path = consensus
            .get_virtual_chain_from_block(low, Some(self.batch))
            .map_err(|e| FollowError::Unfollowable(format!("chain block {low}: {e}")))?;
        let mut report = HoldingsReport::default();
        if !path.removed.is_empty() {
            let blocks = path
                .removed
                .iter()
                .map(|h| Ok((consensus.get_header(*h)?.blue_score, b256(*h))))
                .collect::<Result<_>>()?;
            report.reverted += self.pipeline.handle(HoldingsEvent::Revert { blocks })?.reverted;
        }
        if path.added.is_empty() {
            return Ok(report);
        }
        let mut parent = self.pipeline.head()?.last_hash;
        let mut blocks = Vec::with_capacity(path.added.len());
        let mut krc20 = self.krc20.as_ref().map(|k| k.begin(self.store())).transpose()?;
        let mut kcc20 = self.kcc20.as_ref().map(|k| k.begin(self.store()));
        for hash in &path.added {
            let header = consensus.get_header(*hash)?;
            let txs = match consensus.get_transactions_by_accepting_block(
                *hash,
                None,
                TransactionType::SignableTransaction,
            )? {
                TransactionQueryResult::SignableTransaction(txs) => txs,
                TransactionQueryResult::Transaction(_) => {
                    return Err(FollowError::Unfollowable(format!(
                        "chain block {hash}: transactions came unpopulated"
                    )));
                }
            };
            let mut block = convert::chain_block(&header, &txs, parent)?;
            if let Some(step) = &mut krc20 {
                step.block(&header, &txs, &mut block)?;
            }
            if let Some(step) = &mut kcc20 {
                step.block(&txs, &mut block)?;
            }
            parent = block.hash;
            blocks.push(block);
        }
        if let Some(step) = &krc20
            && step.ops > 0
        {
            tracing::debug!(chain = %self.store().chain_id(), ops = step.ops, accepted = step.accepted,
                op_score = step.head().op_score, checkpoint = %step.head().checkpoint, "KRC-20 operations applied");
        }
        drop(krc20);
        if let Some(step) = &kcc20
            && step.transfers > 0
        {
            tracing::debug!(chain = %self.store().chain_id(), transfers = step.transfers, "KCC-20 transitions applied");
        }
        drop(kcc20);
        report.applied += self.pipeline.handle(HoldingsEvent::Commit { blocks, finalized: None })?.applied;
        Ok(report)
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
