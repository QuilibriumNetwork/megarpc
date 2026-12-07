//! Parlia's state for the node: the headers it has seen and the snapshots (validators, recent
//! signers, the latest attestation) after them, from which each block's execution context comes:
//! its seal checked against the snapshot after its parent (an authorized signer, not over its turn,
//! the difficulty its turn gives), and from Plato, every 200 blocks, the finality reward's weights.
//!
//! Headers reach the cache as the consensus checks them (reth-bsc keeps them the same way: a
//! block's parent may be in the engine's tree, not yet in the database), and come from the
//! database otherwise.
//!
//! A snapshot is built from the latest one below it. With none near (a node started mid-chain),
//! it starts at a validator-set switch at least [`COLD_START_MARGIN`] blocks back: the switch's
//! checkpoint names the validators, the signer history clears there from Bohr (BEP-404), and the
//! headers after it fill the rest in before the block that's asked about.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, U256};

use crate::chainspec::BscFork;
use crate::executor::BscExecutionCtx;
use crate::parlia::{
    DIFF_INTURN, DIFF_NOTURN, DEFAULT_EPOCH_LENGTH, FF_REWARD_DISTRIBUTION_INTERVAL, HeaderSource,
    LORENTZ_EPOCH_LENGTH, MAXWELL_EPOCH_LENGTH, Parlia, Snapshot, SnapshotBuilder,
};

/// How far back a cold start begins.
pub const COLD_START_MARGIN: u64 = 3_000;
/// Headers and snapshots kept (enough for the finality reward's look-back and reorgs).
const KEEP: u64 = 4_096;

/// Where headers come from besides the cache: the node's database.
pub trait HeaderStore: Send + Sync + std::fmt::Debug {
    fn by_hash(&self, hash: B256) -> Option<Header>;
    /// A canonical header.
    fn by_number(&self, number: u64) -> Option<Header>;
}

#[derive(Debug, Default)]
struct Cache {
    headers: HashMap<B256, Header>,
    builder: SnapshotBuilder,
    highest: u64,
}

impl Cache {
    fn prune(&mut self) {
        if self.headers.len() as u64 > 2 * KEEP {
            let floor = self.highest.saturating_sub(KEEP);
            self.headers.retain(|_, h| h.number >= floor);
            self.builder.retain(|s| s.block_number >= floor);
        }
    }
}

/// The node's Parlia state.
#[derive(Debug)]
pub struct Snapshots {
    parlia: Parlia,
    store: Arc<dyn HeaderStore>,
    cache: Mutex<Cache>,
}

/// Headers from the cache, then the store.
struct Source<'a> {
    headers: &'a HashMap<B256, Header>,
    store: &'a dyn HeaderStore,
}

impl HeaderSource for Source<'_> {
    fn header_by_hash(&mut self, hash: B256) -> Option<Header> {
        self.headers.get(&hash).cloned().or_else(|| self.store.by_hash(hash))
    }
}

impl Snapshots {
    pub fn new(parlia: Parlia, store: Arc<dyn HeaderStore>) -> Self {
        Self { parlia, store, cache: Mutex::new(Cache::default()) }
    }

    pub fn parlia(&self) -> &Parlia {
        &self.parlia
    }

    /// Remembers a header (the consensus checks every one before its block runs).
    pub fn insert_header(&self, header: &Header) {
        let mut cache = self.cache.lock().expect("unpoisoned");
        cache.highest = cache.highest.max(header.number);
        cache.headers.insert(header.hash_slow(), header.clone());
        cache.prune();
    }

    pub fn header(&self, hash: B256) -> Option<Header> {
        let cached = self.cache.lock().expect("unpoisoned").headers.get(&hash).cloned();
        cached.or_else(|| self.store.by_hash(hash))
    }

    /// The epoch length in force at a canonical block, if it isn't within a fork's transition
    /// (Lorentz's and Maxwell's lengths take over at the first multiple after they activate).
    fn settled_epoch(&self, number: u64) -> Option<u64> {
        let chain = &self.parlia.chain;
        let here = self.store.by_number(number)?;
        let back = self.store.by_number(number.saturating_sub(MAXWELL_EPOCH_LENGTH))?;
        let active = |fork, h: &Header| chain.is_active(fork, h.number, h.timestamp);
        if active(BscFork::Maxwell, &back) {
            Some(MAXWELL_EPOCH_LENGTH)
        } else if active(BscFork::Maxwell, &here) {
            None
        } else if active(BscFork::Lorentz, &back) {
            Some(LORENTZ_EPOCH_LENGTH)
        } else if active(BscFork::Lorentz, &here) {
            None
        } else {
            Some(DEFAULT_EPOCH_LENGTH)
        }
    }

    /// A snapshot to build `number`'s from: genesis's, or one at a validator-set switch at least
    /// [`COLD_START_MARGIN`] blocks back (at a multiple of 1,000, an epoch's start whatever the
    /// epoch length).
    fn cold_start(&self, number: u64) -> Result<Snapshot, String> {
        let parlia = &self.parlia;
        if number <= COLD_START_MARGIN {
            let genesis = self.store.by_number(0).ok_or("no genesis header")?;
            let validators = parlia.validators(&genesis, DEFAULT_EPOCH_LENGTH).ok_or("genesis names no validators")?;
            return Ok(Snapshot::new(validators.consensus, 0, genesis.hash_slow(), DEFAULT_EPOCH_LENGTH, validators.vote));
        }
        let mut boundary = (number - COLD_START_MARGIN) / MAXWELL_EPOCH_LENGTH * MAXWELL_EPOCH_LENGTH;
        loop {
            let Some(epoch) = self.settled_epoch(boundary) else {
                boundary = boundary.checked_sub(MAXWELL_EPOCH_LENGTH).ok_or("no settled epoch below")?;
                continue;
            };
            let checkpoint = self.store.by_number(boundary).ok_or_else(|| format!("no header {boundary}"))?;
            let validators =
                parlia.validators(&checkpoint, epoch).ok_or_else(|| format!("epoch block {boundary} names no validators"))?;
            let turn_length = parlia.turn_length(&checkpoint, epoch).unwrap_or(1);
            let check_len = (validators.consensus.len() as u64 / 2 + 1) * u64::from(turn_length) - 1;
            let switch = boundary + check_len;
            let header = self.store.by_number(switch).ok_or_else(|| format!("no header {switch}"))?;
            let mut snap = Snapshot::new(validators.consensus, switch, header.hash_slow(), epoch, validators.vote);
            snap.turn_length = Some(turn_length);
            if parlia.chain.is_active(BscFork::Bohr, switch, header.timestamp) {
                snap.recent_proposers = BTreeMap::from([(u64::MAX - switch / epoch, Address::ZERO)]);
            }
            return Ok(snap);
        }
    }

    /// The snapshot after the block `hash`.
    pub fn after(&self, hash: B256) -> Result<Snapshot, String> {
        let mut cache = self.cache.lock().expect("unpoisoned");
        if let Some(snap) = cache.builder.get(&hash) {
            return Ok(snap.clone());
        }
        let Cache { headers, builder, .. } = &mut *cache;
        let header = headers.get(&hash).cloned().or_else(|| self.store.by_hash(hash)).ok_or_else(|| format!("no header {hash}"))?;
        // A snapshot near enough below, or a cold start.
        if !builder.has_within(header.number, COLD_START_MARGIN + MAXWELL_EPOCH_LENGTH) {
            builder.insert(self.cold_start(header.number)?);
        }
        let mut source = Source { headers, store: self.store.as_ref() };
        let snap = builder
            .snapshot_within(&self.parlia, &mut source, hash, 2 * COLD_START_MARGIN + MAXWELL_EPOCH_LENGTH)
            .ok_or_else(|| format!("block {} doesn't follow its snapshot (an unauthorized or repeated signer)", header.number))?;
        cache.highest = cache.highest.max(snap.block_number);
        cache.prune();
        Ok(snap)
    }

    /// From Plato, at every 200th block: the validators' vote weights over the attestations of the
    /// 200 blocks before it (reth-bsc's `distribute_finality_reward`).
    pub fn finality_weights(&self, number: u64, parent: B256) -> Result<(Vec<Address>, Vec<U256>), String> {
        let mut weights: HashMap<Address, U256> = HashMap::new();
        let start = number.saturating_sub(FF_REWARD_DISTRIBUTION_INTERVAL).max(1);
        let mut target = parent;
        for _ in start..number {
            let header = self.header(target).ok_or_else(|| format!("no header {target}"))?;
            let snap = self.after(header.parent_hash)?;
            if let Some(att) = self.parlia.attestation(&header, snap.epoch_num) {
                let justified =
                    self.header(att.data.target_hash).ok_or_else(|| format!("no justified header {}", att.data.target_hash))?;
                let before = self.after(justified.parent_hash)?;
                let votes = att.vote_address_set.count_ones() as usize;
                if votes > before.validators.len() {
                    return Err(format!("block {}: {votes} votes from {} validators", header.number, before.validators.len()));
                }
                let mut valid = 0usize;
                for (i, v) in before.validators.iter().enumerate() {
                    if att.vote_address_set & (1 << i) != 0 {
                        *weights.entry(*v).or_default() += U256::from(1);
                        valid += 1;
                    }
                }
                let quorum = (before.validators.len() * 2).div_ceil(3);
                if valid > quorum {
                    *weights.entry(header.beneficiary).or_default() += U256::from(valid - quorum);
                }
            }
            target = header.parent_hash;
        }
        let mut validators: Vec<Address> = weights.keys().copied().collect();
        validators.sort();
        let weights = validators.iter().map(|v| weights[v]).collect();
        Ok((validators, weights))
    }

    /// A block's execution context, its seal checked: signed by a validator of the snapshot after
    /// its parent, not over its turn (the snapshot after it follows), at the difficulty its turn
    /// gives.
    pub fn context(&self, header: &Header, tx_count: usize) -> Result<BscExecutionCtx, String> {
        self.insert_header(header);
        let parent = self.header(header.parent_hash).ok_or_else(|| format!("no parent of block {}", header.number))?;
        let snapshot = self.after(header.parent_hash)?;
        let signer = self.parlia.signer(header).ok_or_else(|| format!("block {}'s seal doesn't recover", header.number))?;
        if signer != header.beneficiary {
            return Err(format!("block {} is sealed by {signer}, not its coinbase {}", header.number, header.beneficiary));
        }
        let expected = if snapshot.inturn_validator() == signer { DIFF_INTURN } else { DIFF_NOTURN };
        if header.difficulty != expected {
            return Err(format!("block {}'s difficulty is {}, its signer's turn gives {expected}", header.number, header.difficulty));
        }
        // (the snapshot after it: refused for an unauthorized or repeated signer)
        self.after(header.hash_slow())?;
        let chain = &self.parlia.chain;
        let finality_reward = (chain.is_active(BscFork::Plato, header.number, header.timestamp)
            && header.number.is_multiple_of(FF_REWARD_DISTRIBUTION_INTERVAL))
        .then(|| self.finality_weights(header.number, header.parent_hash))
        .transpose()?;
        Ok(BscExecutionCtx { header: header.clone(), parent, snapshot, finality_reward, tx_count_hint: Some(tx_count) })
    }

    /// The justified and finalized blocks after `hash` (fast finality, BEP-126), if its snapshot
    /// is kept (the block ran): its latest attestation's target and source.
    pub fn finality(&self, hash: B256) -> Option<(B256, B256)> {
        let data = self.cache.lock().expect("unpoisoned").builder.get(&hash)?.vote_data;
        (data.target_hash != B256::ZERO).then_some((data.target_hash, data.source_hash))
    }
}
