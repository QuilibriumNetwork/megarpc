//! What each block leaves for the follower, taken as the node imports it: the node keeps state
//! only for its last [`super::STATE_KEPT`] finalized blocks, and a full sync finalizes hundreds
//! of blocks at a time (GRANDPA's justifications come every 512), so a block's events are read
//! while its state is certainly there. The follower takes them once the block is finalized.
//!
//! Import waits while [`MAX_PENDING`] blocks wait for the follower, so a slow index holds the
//! node back rather than lose a block (as Bitcoin's prune lock does).
//!
//! With the EVM indexed, a block's EVM data ([`crate::evm::EvmData`]) is taken too.

use std::collections::HashMap;
use std::sync::Mutex;

use node_subtensor_runtime::opaque::Block;
use sc_client_api::StorageProvider;
use sc_consensus::{BlockCheckParams, BlockImport, BlockImportParams, ImportResult};
use sp_consensus::Error as ConsensusError;
use sp_core::H256;
use sp_runtime::traits::{BlakeTwo256, Hash as _, Header as _};
use sp_storage::StorageKey;
use std::sync::Arc;

use super::client::FullClient;

/// Imported blocks held for the follower at most (well under what the node keeps the state of,
/// less a finality jump).
pub const MAX_PENDING: usize = 2048;

/// A block's data, as the follower needs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub hash: H256,
    pub parent: H256,
    pub number: u32,
    /// Its extrinsics' hashes, in order.
    pub extrinsics: Vec<H256>,
    /// `System::Events`, as stored (`None` if the block came without its state).
    pub events: Option<Vec<u8>>,
    /// `Timestamp::Now`, in milliseconds.
    pub timestamp_ms: u64,
    /// What it did in the EVM (from the EVM's first block, when the EVM is indexed).
    pub evm: Option<crate::evm::EvmData>,
}

pub struct Tap {
    pending: Mutex<HashMap<H256, Imported>>,
    room: tokio::sync::Semaphore,
    /// Whether blocks' EVM data is taken.
    evm: bool,
}

/// A storage item's key: the pallet's and the item's names, hashed as FRAME hashes them.
pub fn storage_key(pallet: &str, item: &str) -> Vec<u8> {
    [sp_core::twox_128(pallet.as_bytes()), sp_core::twox_128(item.as_bytes())].concat()
}

impl Tap {
    /// A tap; `evm` takes blocks' EVM data too.
    pub fn new(evm: bool) -> Arc<Self> {
        Arc::new(Self { pending: Mutex::new(HashMap::new()), room: tokio::sync::Semaphore::new(MAX_PENDING), evm })
    }

    pub fn evm(&self) -> bool {
        self.evm
    }

    /// A block's data, taken by the follower (making room for another).
    pub fn take(&self, hash: &H256) -> Option<Imported> {
        let taken = self.pending.lock().expect("pending").remove(hash);
        if taken.is_some() {
            self.room.add_permits(1);
        }
        taken
    }

    /// Drops what's held for blocks at or below `number` (off the finalized chain by now).
    pub fn discard_through(&self, number: u32) {
        let mut pending = self.pending.lock().expect("pending");
        let before = pending.len();
        pending.retain(|_, b| b.number > number);
        self.room.add_permits(before - pending.len());
    }

    pub fn len(&self) -> usize {
        self.pending.lock().expect("pending").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A block's data, read from the node (for one imported before this process started, or
    /// one the follower reads again); `evm` reads its EVM data too.
    pub fn read(client: &Arc<FullClient>, hash: H256, evm: bool) -> Option<Imported> {
        use sc_client_api::BlockBackend;
        let header = client.header(hash).ok()??;
        let extrinsics = client
            .block_body(hash)
            .ok()
            .flatten()
            .map(|body| body.iter().map(BlakeTwo256::hash_of).collect())
            .unwrap_or_default();
        let parent = *header.parent_hash();
        let (events, timestamp_ms) = state_of(client, hash);
        let evm = if evm { crate::evm::read(client, hash, parent) } else { None };
        Some(Imported { hash, parent, number: *header.number(), extrinsics, events, timestamp_ms, evm })
    }

    fn put(&self, block: Imported) {
        self.pending.lock().expect("pending").insert(block.hash, block);
    }
}

/// A block's events and timestamp, from its state.
fn state_of(client: &FullClient, hash: H256) -> (Option<Vec<u8>>, u64) {
    let events = client.storage(hash, &StorageKey(storage_key("System", "Events"))).ok().flatten().map(|d| d.0);
    let timestamp = client
        .storage(hash, &StorageKey(storage_key("Timestamp", "Now")))
        .ok()
        .flatten()
        .and_then(|d| <[u8; 8]>::try_from(d.0.as_slice()).ok())
        .map_or(0, u64::from_le_bytes);
    (events, timestamp)
}

/// The block import that taps what it imports (the outermost, over the consensus mode's).
pub struct TapBlockImport<I> {
    inner: I,
    client: Arc<FullClient>,
    tap: Arc<Tap>,
}

impl<I> TapBlockImport<I> {
    pub fn new(inner: I, client: Arc<FullClient>, tap: Arc<Tap>) -> Self {
        Self { inner, client, tap }
    }
}

impl<I: Clone> Clone for TapBlockImport<I> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), client: self.client.clone(), tap: self.tap.clone() }
    }
}

#[async_trait::async_trait]
impl<I> BlockImport<Block> for TapBlockImport<I>
where
    I: BlockImport<Block, Error = ConsensusError> + Send + Sync,
{
    type Error = ConsensusError;

    async fn check_block(&self, block: BlockCheckParams<Block>) -> Result<ImportResult, Self::Error> {
        self.inner.check_block(block).await
    }

    async fn import_block(&self, block: BlockImportParams<Block>) -> Result<ImportResult, Self::Error> {
        let hash = block.post_hash();
        let parent = *block.header.parent_hash();
        let number = *block.header.number();
        let extrinsics: Vec<H256> =
            block.body.as_ref().map(|b| b.iter().map(BlakeTwo256::hash_of).collect()).unwrap_or_default();
        // Room for it first: the wait is what holds the node back.
        let permit = self.tap.room.acquire().await.map_err(|e| ConsensusError::Other(Box::new(e)))?;
        let result = self.inner.import_block(block).await;
        if let Ok(ImportResult::Imported(_)) = result {
            let (events, timestamp_ms) = state_of(&self.client, hash);
            let evm = if self.tap.evm { crate::evm::read(&self.client, hash, parent) } else { None };
            permit.forget();
            self.tap.put(Imported { hash, parent, number, extrinsics, events, timestamp_ms, evm });
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_keys_are_frames() {
        // System::Events, as every Substrate chain stores it.
        assert_eq!(
            hex::encode(storage_key("System", "Events")),
            "26aa394eea5630e07c48ae0c9558cef780d41e5e16056765bc8461851072c9d7"
        );
    }

    #[test]
    fn taking_and_discarding_make_room() {
        let tap = Tap::new(false);
        let permit = tap.room.try_acquire().unwrap();
        permit.forget();
        tap.put(Imported { hash: H256::repeat_byte(1), number: 5, ..Default::default() });
        let permit = tap.room.try_acquire().unwrap();
        permit.forget();
        tap.put(Imported { hash: H256::repeat_byte(2), number: 6, ..Default::default() });
        assert_eq!(tap.room.available_permits(), MAX_PENDING - 2);
        assert_eq!(tap.take(&H256::repeat_byte(1)).unwrap().number, 5);
        tap.discard_through(6);
        assert!(tap.is_empty());
        assert_eq!(tap.room.available_permits(), MAX_PENDING);
    }
}
