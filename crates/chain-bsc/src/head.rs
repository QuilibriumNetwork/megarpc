//! The head from peers: Parlia's validators announce each block they seal, and the node follows
//! the highest announced (at a tie, an in-turn block over an out-of-turn one: Parlia's fork
//! choice weighs in-turn blocks double). Announced blocks go to the engine as payloads (it checks
//! them like any other: seal, execution, roots); a hash alone, it syncs from peers.
//!
//! The safe and finalized blocks are fast finality's (BEP-126): the latest attestation's target
//! and source, as the snapshot after the head's parent holds them once that block has run.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use alloy_primitives::B256;
use futures::FutureExt;
use megarpc_node_core::engine::{FetchPayload, Heads};
use reth_primitives_traits::SealedBlock;
use tokio::sync::{mpsc, watch};

use crate::engine::BscExecutionData;
use crate::network::Announcement;
use crate::parlia::DIFF_INTURN;
use crate::primitives::BscBlock;
use crate::snapshots::Snapshots;

/// Announced blocks kept for the engine to take.
const KEEP: usize = 512;

/// Blocks by hash, and the order they came in.
type Kept = (HashMap<B256, Arc<SealedBlock<BscBlock>>>, VecDeque<B256>);

/// The blocks peers sent whole, by hash.
#[derive(Clone, Debug, Default)]
pub struct AnnouncedBlocks {
    inner: Arc<Mutex<Kept>>,
}

impl AnnouncedBlocks {
    fn insert(&self, hash: B256, block: SealedBlock<BscBlock>) {
        let mut inner = self.inner.lock().expect("unpoisoned");
        let (blocks, order) = &mut *inner;
        if blocks.insert(hash, Arc::new(block)).is_none() {
            order.push_back(hash);
            while order.len() > KEEP {
                if let Some(old) = order.pop_front() {
                    blocks.remove(&old);
                }
            }
        }
    }

    pub fn get(&self, hash: &B256) -> Option<Arc<SealedBlock<BscBlock>>> {
        self.inner.lock().expect("unpoisoned").0.get(hash).cloned()
    }

    /// The payload source the engine driver submits from.
    pub fn fetcher(&self) -> FetchPayload<BscExecutionData> {
        let blocks = self.clone();
        Arc::new(move |hash| {
            let payload = blocks.get(&hash).map(|block| BscExecutionData { block });
            async move { Ok(payload) }.boxed()
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Best {
    number: u64,
    hash: B256,
    in_turn: bool,
    parent: Option<B256>,
}

/// Heads from peers' announcements.
pub fn announced_heads(
    mut announcements: mpsc::UnboundedReceiver<Announcement>,
    snapshots: Arc<Snapshots>,
    blocks: AnnouncedBlocks,
) -> watch::Receiver<Option<Heads>> {
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        let mut best: Option<Best> = None;
        while let Some(announced) = announcements.recv().await {
            let (in_turn, parent) = match &announced.block {
                Some(new_block) => {
                    let block = new_block.0.block.clone();
                    let (in_turn, parent) = (block.header.difficulty == DIFF_INTURN, block.header.parent_hash);
                    blocks.insert(announced.hash, SealedBlock::new_unchecked(block, announced.hash));
                    (in_turn, Some(parent))
                }
                None => (false, None),
            };
            let better = match best {
                None => true,
                Some(b) if announced.number > b.number => true,
                Some(b) => announced.number == b.number && announced.hash != b.hash && in_turn && !b.in_turn,
            };
            let same = best.is_some_and(|b| b.hash == announced.hash);
            if same && let (Some(b), Some(parent)) = (best.as_mut(), parent) {
                // (the hash first, the block after)
                b.in_turn |= in_turn;
                b.parent = Some(parent);
            }
            if !better {
                continue;
            }
            let next = Best { number: announced.number, hash: announced.hash, in_turn, parent };
            best = Some(next);
            let (safe, finalized) = next.parent.and_then(|p| snapshots.finality(p)).unwrap_or((B256::ZERO, B256::ZERO));
            tracing::trace!(block = next.number, hash = %next.hash, peer = %announced.peer, "announced head");
            if tx.send(Some(Heads { head: next.hash, safe, finalized })).is_err() {
                return;
            }
        }
    });
    rx
}
