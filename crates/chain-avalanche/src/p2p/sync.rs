//! Full sync over Avalanche's network, from the EVM block request that state sync serves
//! (`GetBlockRequest`: the accepted block at a height and up to 64 of its ancestors, as many as
//! the answering node reads in 50ms). Archival nodes answer it for any height, so blocks are
//! fetched by height from many peers at once. A block is trusted only once it hash-links to the
//! accepted tip, so a node far behind syncs in two passes, keeping no blocks in between:
//!
//! - downwards, in windows from the accepted tip to the node's head, checking that each window
//!   links to the one above, and keeping one checkpoint (the window's top block's hash) per
//!   window: the walk ends on the node's head, so every checkpoint is on the accepted chain;
//! - upwards, refetching each window, checked against its checkpoint and the one below (or the
//!   node's head), and handing its blocks on in order.
//!
//! The checkpoints (a few hundred KiB for the whole chain) and the pass's progress are kept in the
//! store, so a restart resumes either pass. Most validators state-synced and lack old blocks: the
//! fetcher learns which peers lack which heights and spreads requests over the others.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use eyre::{bail, eyre};
use futures::stream::{FuturesOrdered, FuturesUnordered, StreamExt};

use super::follower::{FetchError, Follower};
use super::identity::NodeId;
use super::network::Peer;
use crate::primitives::AvalancheBlock;

/// Where a sync keeps its checkpoints and progress.
pub trait SyncStore: Send + Sync {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    fn put(&self, key: &[u8], value: &[u8]);
    fn delete(&self, key: &[u8]);
}

/// A sync store in memory (for tests and tools).
#[derive(Debug, Default)]
pub struct MemorySyncStore(Mutex<HashMap<Vec<u8>, Vec<u8>>>);

impl SyncStore for MemorySyncStore {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).get(key).cloned()
    }

    fn put(&self, key: &[u8], value: &[u8]) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).insert(key.to_vec(), value.to_vec());
    }

    fn delete(&self, key: &[u8]) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(key);
    }
}

/// A sync store in the chain's hot store.
pub struct StoreSync {
    store: Arc<megarpc_store::ChainStore>,
}

impl StoreSync {
    pub fn new(store: Arc<megarpc_store::ChainStore>) -> Self {
        Self { store }
    }
}

impl SyncStore for StoreSync {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        match self.store.hot().family_data(key) {
            Ok(value) => value,
            Err(e) => {
                tracing::error!(error = %e, "reading the C-Chain sync's progress");
                None
            }
        }
    }

    fn put(&self, key: &[u8], value: &[u8]) {
        if let Err(e) = self.store.hot().set_family_data(key, value) {
            tracing::error!(error = %e, "recording the C-Chain sync's progress");
        }
    }

    fn delete(&self, key: &[u8]) {
        if let Err(e) = self.store.hot().delete_family_data(key) {
            tracing::error!(error = %e, "clearing the C-Chain sync's progress");
        }
    }
}

const PASS_KEY: &[u8] = b"avalanche/sync/pass";

fn checkpoint_key(height: u64) -> Vec<u8> {
    let mut key = b"avalanche/sync/checkpoint/".to_vec();
    key.extend_from_slice(&height.to_be_bytes());
    key
}

/// Blocks per window (128 requests' worth).
const WINDOW: u64 = 65 * 128;
/// Windows either pass fetches at once.
pub const WINDOWS_AHEAD: usize = 6;
/// Requests a peer has in flight at most.
const PER_PEER: usize = 16;
/// Requests to peers that never served a block, in flight at most.
const PROBES: usize = 16;
/// A peer whose request failed is left alone this long (a throttled one, a few seconds).
const BENCH: Duration = Duration::from_secs(60);
const THROTTLED: Duration = Duration::from_secs(5);

/// A window's top block, checked by the downward pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub hash: B256,
    /// The next checkpoint up (`None` for the pass's top).
    pub above: Option<u64>,
}

impl Checkpoint {
    fn to_bytes(self) -> Vec<u8> {
        let mut out = self.hash.to_vec();
        out.extend_from_slice(&self.above.unwrap_or(u64::MAX).to_be_bytes());
        out
    }

    fn from_bytes(height: u64, raw: &[u8]) -> Option<Self> {
        let raw: &[u8; 40] = raw.try_into().ok()?;
        let above = u64::from_be_bytes(raw[32..].try_into().ok()?);
        Some(Self { height, hash: B256::from_slice(&raw[..32]), above: (above != u64::MAX).then_some(above) })
    }

    fn load(store: &dyn SyncStore, height: u64) -> eyre::Result<Self> {
        let raw =
            store.get(&checkpoint_key(height)).ok_or_else(|| eyre!("the sync's checkpoint at {height} is missing"))?;
        Self::from_bytes(height, &raw).ok_or_else(|| eyre!("the sync's checkpoint at {height} doesn't parse"))
    }
}

/// A sync's progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pass {
    /// The accepted block the pass syncs to.
    pub top: u64,
    /// The node's head when the pass began, and its hash: the pass ends on it.
    pub stop: u64,
    pub stop_hash: B256,
    /// The lowest checkpoint so far (`None` before the first window).
    pub low: Option<u64>,
    /// The lowest block the downward pass checked, and its parent's hash: the hash the block
    /// below must have.
    pub reached: u64,
    pub reached_parent: B256,
    /// Whether the downward pass reached the node's head.
    pub linked: bool,
}

impl Pass {
    /// A pass from the node's head (`stop`, whose hash is `stop_hash`) to the accepted block `top`
    /// (whose hash is `top_hash`).
    pub fn begin(store: &dyn SyncStore, top: u64, top_hash: B256, stop: u64, stop_hash: B256) -> eyre::Result<Self> {
        if top <= stop {
            bail!("the accepted tip {top} isn't above the node's head {stop}");
        }
        let pass = Self { top, stop, stop_hash, low: None, reached: top + 1, reached_parent: top_hash, linked: false };
        store.put(PASS_KEY, &pass.to_bytes());
        Ok(pass)
    }

    /// The pass in progress, if any.
    pub fn load(store: &dyn SyncStore) -> Option<Self> {
        Self::from_bytes(&store.get(PASS_KEY)?)
    }

    fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(97);
        out.extend_from_slice(&self.top.to_be_bytes());
        out.extend_from_slice(&self.stop.to_be_bytes());
        out.extend_from_slice(self.stop_hash.as_slice());
        out.extend_from_slice(&self.low.unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(&self.reached.to_be_bytes());
        out.extend_from_slice(self.reached_parent.as_slice());
        out.push(u8::from(self.linked));
        out
    }

    fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != 97 {
            return None;
        }
        let u64_at = |at: usize| u64::from_be_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
        Some(Self {
            top: u64_at(0),
            stop: u64_at(8),
            stop_hash: B256::from_slice(&raw[16..48]),
            low: Some(u64_at(48)).filter(|l| *l != u64::MAX),
            reached: u64_at(56),
            reached_parent: B256::from_slice(&raw[64..96]),
            linked: raw[96] == 1,
        })
    }

    /// Removes the pass and its checkpoints from the store.
    pub fn clear(&self, store: &dyn SyncStore) {
        let mut at = self.low;
        while let Some(height) = at {
            at = Checkpoint::load(store, height).ok().and_then(|c| c.above);
            store.delete(&checkpoint_key(height));
        }
        store.delete(PASS_KEY);
    }

    /// The windows the downward pass has left, top first.
    fn windows_down(&self) -> impl Iterator<Item = (u64, u64)> + use<> {
        let (stop, mut top) = (self.stop, self.reached.saturating_sub(1));
        std::iter::from_fn(move || {
            if top <= stop {
                return None;
            }
            let lo = (top + 1).saturating_sub(WINDOW).max(stop + 1);
            let window = (lo, top);
            top = lo - 1;
            Some(window)
        })
    }
}

/// A fetched block, its header checked to link; its body is decoded when the block is handed on.
#[derive(Clone, Debug)]
pub struct RawBlock {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub bytes: Vec<u8>,
}

impl RawBlock {
    pub fn decode(&self) -> eyre::Result<AvalancheBlock> {
        let block = super::blocks::decode_block(&self.bytes)?;
        if block.header.hash_slow() != self.hash {
            bail!("block {} decodes to another hash", self.number);
        }
        Ok(block)
    }
}

/// What the fetcher knows of a peer.
#[derive(Clone, Copy, Debug, Default)]
struct Score {
    /// Answers it gave with blocks.
    served: u32,
    /// How long its last answer took.
    latency: Duration,
    /// It had no blocks at or below this height.
    lacks: u64,
    /// It's left alone until then.
    benched: Option<Instant>,
    /// Requests to it in flight.
    in_flight: usize,
}

/// Fetches blocks by height from whichever peers have them.
pub struct Fetcher<'a> {
    follower: &'a Follower,
    scores: Mutex<HashMap<NodeId, Score>>,
}

impl<'a> Fetcher<'a> {
    pub fn new(follower: &'a Follower) -> Self {
        Self { follower, scores: Mutex::default() }
    }

    /// A peer to ask for block `height`: one that served before, with the fewest requests in
    /// flight, else (while few probes are out) one that hasn't served yet.
    fn pick(&self, height: u64) -> Option<Arc<Peer>> {
        let mut scores = self.scores.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let probes: usize = scores.values().filter(|s| s.served == 0).map(|s| s.in_flight).sum();
        let mut best: Option<(Arc<Peer>, (usize, Duration))> = None;
        let mut untested = None;
        for peer in self.follower.network.peers() {
            let s = scores.get(&peer.node_id).copied().unwrap_or_default();
            if s.lacks >= height || s.benched.is_some_and(|t| t > now) || s.in_flight >= PER_PEER {
                continue;
            }
            if s.served > 0 {
                let key = (s.in_flight, s.latency);
                if best.as_ref().is_none_or(|(_, k)| key < *k) {
                    best = Some((peer, key));
                }
            } else if untested.is_none() && probes < PROBES && s.in_flight == 0 {
                untested = Some(peer);
            }
        }
        let peer = best.map(|(p, _)| p).or(untested)?;
        scores.entry(peer.node_id).or_default().in_flight += 1;
        Some(peer)
    }

    /// How many peers served blocks, how many lacked some, and the serving ones' latencies
    /// (median, slowest).
    pub fn stats(&self) -> (usize, usize, Duration, Duration) {
        let scores = self.scores.lock().unwrap_or_else(PoisonError::into_inner);
        let mut latencies: Vec<Duration> = scores.values().filter(|s| s.served > 0).map(|s| s.latency).collect();
        latencies.sort();
        let lacking = scores.values().filter(|s| s.served == 0 && s.lacks > 0).count();
        let median = latencies.get(latencies.len() / 2).copied().unwrap_or_default();
        (latencies.len(), lacking, median, latencies.last().copied().unwrap_or_default())
    }

    fn settle(&self, peer: &Peer, update: impl FnOnce(&mut Score)) {
        let mut scores = self.scores.lock().unwrap_or_else(PoisonError::into_inner);
        let score = scores.entry(peer.node_id).or_default();
        score.in_flight = score.in_flight.saturating_sub(1);
        update(score);
    }

    /// One request: block `top` and its ancestors down to `bottom` (as many as the peer gives).
    async fn ask(
        &self,
        peer: Arc<Peer>,
        top: u64,
        bottom: u64,
    ) -> (Arc<Peer>, Duration, u64, u64, Result<Vec<RawBlock>, FetchError>) {
        let start = Instant::now();
        let parents = u32::try_from(top - bottom).expect("at most 64");
        let result = self.follower.blocks_by_height(&peer, top, parents).await;
        (peer, start.elapsed(), top, bottom, result)
    }

    /// Blocks `lo..=hi`, oldest first, checked to link to each other.
    pub async fn window(&self, lo: u64, hi: u64) -> eyre::Result<Vec<RawBlock>> {
        let mut pending: VecDeque<(u64, u64)> = VecDeque::new();
        let mut top = hi;
        loop {
            let bottom = top.saturating_sub(64).max(lo);
            pending.push_back((top, bottom));
            if bottom == lo {
                break;
            }
            top = bottom - 1;
        }
        let mut got: BTreeMap<u64, Vec<RawBlock>> = BTreeMap::new();
        let mut asked = FuturesUnordered::new();
        let mut waiting_since: Option<Instant> = None;
        loop {
            while let Some(&(top, bottom)) = pending.front() {
                let Some(peer) = self.pick(top) else { break };
                pending.pop_front();
                asked.push(self.ask(peer, top, bottom));
            }
            let Some((peer, took, top, bottom, result)) = asked.next().await else {
                if pending.is_empty() {
                    break;
                }
                // No connected peer may have these blocks: wait for one (or for benched ones).
                let since = *waiting_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(120) {
                    tracing::warn!(
                        block = pending[0].0,
                        "no connected peer serves this block; forgetting what peers lacked"
                    );
                    for s in self.scores.lock().unwrap_or_else(PoisonError::into_inner).values_mut() {
                        s.lacks = 0;
                    }
                    waiting_since = None;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            match result {
                Ok(blocks) if !blocks.is_empty() => {
                    waiting_since = None;
                    self.settle(&peer, |s| {
                        s.served += 1;
                        s.latency = took;
                    });
                    let oldest = top + 1 - blocks.len() as u64;
                    if oldest > bottom {
                        pending.push_front((oldest - 1, bottom));
                    }
                    got.insert(top, blocks);
                }
                Ok(_) | Err(FetchError::NotFound) => {
                    self.settle(&peer, |s| s.lacks = s.lacks.max(top));
                    pending.push_front((top, bottom));
                }
                Err(FetchError::Unsupported) => {
                    self.settle(&peer, |s| s.lacks = u64::MAX);
                    pending.push_front((top, bottom));
                }
                Err(FetchError::Throttled) => {
                    self.settle(&peer, |s| s.benched = Some(Instant::now() + THROTTLED));
                    pending.push_front((top, bottom));
                }
                Err(FetchError::Other(e)) => {
                    tracing::trace!(block = top, error = %format!("{e:#}"), "fetching blocks by height");
                    self.settle(&peer, |s| s.benched = Some(Instant::now() + BENCH));
                    pending.push_front((top, bottom));
                }
            }
        }
        // Newest first, each answer linked to the one above.
        let mut blocks: Vec<RawBlock> = Vec::with_capacity((hi - lo + 1) as usize);
        for (_, answer) in got.into_iter().rev() {
            if let (Some(child), Some(first)) = (blocks.last(), answer.first())
                && child.parent_hash != first.hash
            {
                bail!("blocks {} and {} came from peers that disagree", child.number, first.number);
            }
            blocks.extend(answer);
        }
        blocks.reverse();
        Ok(blocks)
    }

    /// A window with its range.
    async fn window_at(&self, lo: u64, hi: u64) -> (u64, u64, eyre::Result<Vec<RawBlock>>) {
        (lo, hi, self.window(lo, hi).await)
    }

    /// Walks the pass down from its lowest checked block to the node's head, recording a
    /// checkpoint per window.
    pub async fn down(&self, store: &dyn SyncStore, pass: &mut Pass) -> eyre::Result<()> {
        let (started, from) = (Instant::now(), pass.reached);
        let mut logged = Instant::now();
        let mut windows = pass.windows_down();
        let mut fetching = FuturesOrdered::new();
        while !pass.linked {
            while fetching.len() < WINDOWS_AHEAD
                && let Some((lo, hi)) = windows.next()
            {
                fetching.push_back(self.window_at(lo, hi));
            }
            let Some((lo, hi, blocks)) = fetching.next().await else {
                bail!("the downward pass ran out of windows above the node's head {}", pass.stop);
            };
            let blocks = blocks?;
            let (Some(oldest), Some(newest)) = (blocks.first(), blocks.last()) else { bail!("an empty window") };
            if newest.number != hi || oldest.number != lo {
                bail!("window {lo}..={hi} came back as {}..={}", oldest.number, newest.number);
            }
            if newest.hash != pass.reached_parent {
                bail!("block {hi} is {}, not the accepted chain's {}", newest.hash, pass.reached_parent);
            }
            store.put(&checkpoint_key(hi), &Checkpoint { height: hi, hash: newest.hash, above: pass.low }.to_bytes());
            pass.low = Some(hi);
            pass.reached = lo;
            pass.reached_parent = oldest.parent_hash;
            if lo == pass.stop + 1 {
                if oldest.parent_hash != pass.stop_hash {
                    bail!(
                        "the accepted chain's block {lo} has parent {}, not this node's block {} ({})",
                        oldest.parent_hash,
                        pass.stop,
                        pass.stop_hash
                    );
                }
                pass.linked = true;
            }
            store.put(PASS_KEY, &pass.to_bytes());
            if logged.elapsed() > Duration::from_secs(30) || pass.linked {
                let checked = from - pass.reached;
                let rate = checked as f64 / started.elapsed().as_secs_f64().max(1e-3);
                let left = pass.reached - pass.stop - 1;
                tracing::info!(
                    block = pass.reached,
                    top = pass.top,
                    left,
                    blocks_per_second = rate as u64,
                    eta_minutes = (left as f64 / rate.max(1.0) / 60.0) as u64,
                    "checking the accepted chain down to the node's head"
                );
                logged = Instant::now();
            }
        }
        Ok(())
    }

    /// The pass's windows from the one holding `next` up, each with the block below it (the
    /// checkpoint below, or the node's head) and its hash.
    pub fn windows_up(
        &self,
        store: &dyn SyncStore,
        pass: &Pass,
        next: u64,
    ) -> eyre::Result<Vec<(u64, B256, Checkpoint)>> {
        if !pass.linked {
            bail!("the downward pass hasn't reached the node's head");
        }
        let mut windows = Vec::new();
        let (mut below, mut below_hash) = (pass.stop, pass.stop_hash);
        let mut at = pass.low;
        while let Some(height) = at {
            let checkpoint = Checkpoint::load(store, height)?;
            if height >= next {
                windows.push((below, below_hash, checkpoint));
            }
            (below, below_hash) = (height, checkpoint.hash);
            at = checkpoint.above;
        }
        Ok(windows)
    }

    /// The blocks above block `below` (whose hash is `below_hash`) up to `checkpoint`, oldest
    /// first, checked against both.
    pub async fn window_up(&self, below: u64, below_hash: B256, checkpoint: Checkpoint) -> eyre::Result<Vec<RawBlock>> {
        let blocks = self.window(below + 1, checkpoint.height).await?;
        match (blocks.first(), blocks.last()) {
            (Some(oldest), Some(newest)) if oldest.parent_hash == below_hash && newest.hash == checkpoint.hash => {
                Ok(blocks)
            }
            _ => bail!("window {}..={} doesn't match its checkpoints", below + 1, checkpoint.height),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() {
        let pass = Pass {
            top: 101_000_000,
            stop: 7,
            stop_hash: B256::repeat_byte(1),
            low: Some(50_000_000),
            reached: 49_999_000,
            reached_parent: B256::repeat_byte(2),
            linked: false,
        };
        assert_eq!(Pass::from_bytes(&pass.to_bytes()), Some(pass));
        let fresh = Pass { low: None, ..pass };
        assert_eq!(Pass::from_bytes(&fresh.to_bytes()), Some(fresh));
        for above in [None, Some(12)] {
            let c = Checkpoint { height: 9, hash: B256::repeat_byte(3), above };
            assert_eq!(Checkpoint::from_bytes(9, &c.to_bytes()), Some(c));
        }
    }

    #[test]
    fn windows_cover_the_pass() {
        let store = MemorySyncStore::default();
        let pass = Pass::begin(&store, 3 * WINDOW + 10, B256::ZERO, 5, B256::ZERO).unwrap();
        let windows: Vec<_> = pass.windows_down().collect();
        assert_eq!(windows.first().map(|w| w.1), Some(3 * WINDOW + 10));
        assert_eq!(windows.last().map(|w| w.0), Some(6));
        for pair in windows.windows(2) {
            assert_eq!(pair[1].1 + 1, pair[0].0);
        }
        assert!(windows.iter().all(|(lo, hi)| hi - lo < WINDOW));
    }

    #[test]
    fn clearing_removes_every_checkpoint() {
        let store = MemorySyncStore::default();
        let pass = Pass {
            top: 30,
            stop: 0,
            stop_hash: B256::ZERO,
            low: Some(10),
            reached: 1,
            reached_parent: B256::ZERO,
            linked: true,
        };
        for (h, above) in [(10, Some(20)), (20, Some(30)), (30, None)] {
            store.put(&checkpoint_key(h), &Checkpoint { height: h, hash: B256::ZERO, above }.to_bytes());
        }
        store.put(PASS_KEY, &pass.to_bytes());
        assert_eq!(Pass::load(&store), Some(pass));
        pass.clear(&store);
        assert!(store.0.lock().unwrap().is_empty());
    }
}
