//! Blocks read again after the kernel has pruned them: BRC2.0's Bitcoin lookups
//! ([`crate::txindex`]) and inscription content. The active chain's block at a height comes
//! from the kernel while it has it, otherwise from a peer (the P2P manager's
//! [`BlockFetcher`]), checked against the block's header (its hash and its merkle and witness
//! commitments) before anything in it is used.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use bitcoin::Block;
use bitcoin::hashes::Hash;

use crate::kernel::{self, Kernel};
use crate::p2p::BlockFetcher;

/// Blocks read kept in memory.
const CACHE: usize = 4;
/// How long one peer request for a block is waited on.
const FETCH_WAIT: Duration = Duration::from_secs(120);

pub struct Blocks {
    kernel: Arc<Kernel>,
    fetcher: Mutex<Option<BlockFetcher>>,
    /// By hash, so a reorganized height is read again.
    cache: Mutex<VecDeque<(B256, Arc<Block>)>>,
    stop: Arc<AtomicBool>,
}

impl Blocks {
    pub fn new(kernel: Arc<Kernel>, stop: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self { kernel, fetcher: Mutex::new(None), cache: Mutex::new(VecDeque::new()), stop })
    }

    pub fn kernel(&self) -> &Arc<Kernel> {
        &self.kernel
    }

    /// Where old blocks come from once the kernel has pruned them.
    pub fn set_fetcher(&self, fetcher: BlockFetcher) {
        *self.fetcher.lock().expect("fetcher") = Some(fetcher);
    }

    /// The active chain's block at `height`. A pruned one is asked of peers until one sends a
    /// good copy, `deadline` passes, or the node stops.
    pub fn block(&self, height: u64, deadline: Option<Instant>) -> Result<Arc<Block>, String> {
        let hash = self.kernel.active_hash(height).ok_or_else(|| format!("no block at height {height}"))?;
        if let Some((_, b)) = self.cache.lock().expect("cache").iter().find(|(h, _)| *h == hash) {
            return Ok(b.clone());
        }
        let block = match self.kernel.read_block(height) {
            Ok(Some((read, block))) if read == hash => block,
            Ok(Some(_)) => return Err(format!("the active chain moved at height {height}")),
            Ok(None) => return Err(format!("no block at height {height}")),
            Err(kernel::Error::Pruned(pruned)) if pruned == hash => self.fetch(height, hash, deadline)?,
            Err(e) => return Err(e.to_string()),
        };
        let block = Arc::new(block);
        let mut cache = self.cache.lock().expect("cache");
        cache.push_front((hash, block.clone()));
        cache.truncate(CACHE);
        Ok(block)
    }

    fn fetch(&self, height: u64, hash: B256, deadline: Option<Instant>) -> Result<Block, String> {
        let mut tries = 0u32;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err("the node is stopping".into());
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(format!("no peer sent block {height} in time"));
            }
            let fetcher = self.fetcher.lock().expect("fetcher").clone();
            let wait = deadline.map_or(FETCH_WAIT, |d| d.saturating_duration_since(Instant::now()).min(FETCH_WAIT));
            let raw = match fetcher {
                Some(f) => f.fetch(hash, wait),
                None => {
                    std::thread::sleep(Duration::from_secs(1));
                    None
                }
            };
            if let Some(raw) = raw {
                match checked(&raw, hash) {
                    Ok(block) => return Ok(block),
                    Err(why) => tracing::warn!(height, %hash, %why, "a peer sent a bad copy of an old block"),
                }
            }
            tries += 1;
            if tries.is_multiple_of(5) {
                tracing::warn!(height, %hash, tries, "still fetching an old block from peers");
            }
        }
    }
}

/// A block as a peer sent it, if it is the block with `hash` and its transactions are the ones
/// its header commits to.
pub fn checked(raw: &[u8], hash: B256) -> Result<Block, String> {
    let block: Block = bitcoin::consensus::deserialize(raw).map_err(|e| e.to_string())?;
    if B256::from(block.block_hash().to_byte_array()) != hash {
        return Err(format!("it is block {}", block.block_hash()));
    }
    if !block.check_merkle_root() {
        return Err("its transactions don't match its merkle root".into());
    }
    if !block.check_witness_commitment() {
        return Err("its witnesses don't match its commitment".into());
    }
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_checked_against_its_hash_and_commitments() {
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        let raw = bitcoin::consensus::serialize(&genesis);
        let hash = B256::from(genesis.block_hash().to_byte_array());
        assert_eq!(checked(&raw, hash).unwrap().block_hash(), genesis.block_hash());
        assert!(checked(&raw, B256::ZERO).unwrap_err().starts_with("it is block"));
        let mut tampered = genesis.clone();
        tampered.txdata[0].output[0].value = bitcoin::Amount::from_sat(1);
        let raw = bitcoin::consensus::serialize(&tampered);
        assert!(checked(&raw, hash).unwrap_err().contains("merkle root"));
    }
}
