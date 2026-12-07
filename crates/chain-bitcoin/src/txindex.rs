//! Transactions by id, for BRC2.0's Bitcoin precompiles: what OPI's nodes ask bitcoind's
//! transaction index (`getrawtransaction`, `getblockheader`), answered from the blocks
//! megarpc validated.
//!
//! The kernel prunes blocks once they are indexed, so megarpc keeps only where each
//! transaction is: a row per transaction, `tX` ‖ the txid's first 8 bytes ‖ its block's height
//! (u32, big-endian), with no value. A lookup finds the heights for its txid's first bytes and
//! reads those blocks ([`crate::blocks`]: the kernel's, or a peer's checked against its
//! header). The rows go through the state view with the block, so a reorg takes them back; the
//! step's own blocks are also held here until they are committed, since BRC2.0 runs before the
//! commit.
//!
//! Answers are those of Core's transaction index on the chain up to the block being executed:
//! genesis's coinbase isn't indexed (Core leaves it out), and of the two pairs of duplicate
//! coinbases (BIP 30) the later is found, as Core's index overwrites the earlier.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use alloy_primitives::B256;
use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, Transaction, Txid};
use brc20_prog::{BitcoinRpc, BitcoinRpcError};
use megarpc_store::HoldingsStore;

use crate::blocks::Blocks;
use crate::state::StateView;

pub const PREFIX: &[u8] = b"tX";

fn prefix_of(txid: &[u8; 32]) -> [u8; 8] {
    txid[..8].try_into().expect("8 bytes")
}

fn key(prefix: &[u8; 8], height: u32) -> Vec<u8> {
    [PREFIX, prefix, &height.to_be_bytes()].concat()
}

pub struct TxIndex {
    store: Arc<HoldingsStore>,
    blocks: Arc<Blocks>,
    /// The step's rows, until they are committed: a txid's first bytes and the heights.
    pending: Mutex<HashMap<[u8; 8], Vec<u32>>>,
}

impl TxIndex {
    pub fn new(store: Arc<HoldingsStore>, blocks: Arc<Blocks>) -> Arc<Self> {
        Arc::new(Self { store, blocks, pending: Mutex::new(HashMap::new()) })
    }

    /// Indexes a block's transactions (none for genesis) through `view`, and holds them for
    /// lookups until the step is committed.
    pub fn index_block(&self, view: &mut StateView<'_>, height: u64, txids: &[[u8; 32]]) {
        if height == 0 {
            return;
        }
        let height = u32::try_from(height).expect("a Bitcoin height");
        let mut pending = self.pending.lock().expect("pending");
        for txid in txids {
            let prefix = prefix_of(txid);
            view.set(key(&prefix, height), Some(Vec::new()));
            pending.entry(prefix).or_default().push(height);
        }
    }

    /// Forgets the step's rows: committed (the store has them) or dropped.
    pub fn step_done(&self) {
        self.pending.lock().expect("pending").clear();
    }

    /// The heights of the blocks with a transaction whose id starts as `txid`'s, highest first.
    fn heights(&self, txid: &[u8; 32]) -> Result<Vec<u32>, BitcoinRpcError> {
        let prefix = prefix_of(txid);
        let mut heights = self.pending.lock().expect("pending").get(&prefix).cloned().unwrap_or_default();
        self.store.scan_state(&[PREFIX, &prefix].concat(), |key, _| {
            if let Ok(h) = key[PREFIX.len() + 8..].try_into() {
                heights.push(u32::from_be_bytes(h));
            }
            Ok(true)
        })?;
        heights.sort_unstable_by(|a, b| b.cmp(a));
        heights.dedup();
        Ok(heights)
    }

    /// The transaction and its block's hash, as Core's transaction index has it. A block that
    /// has to come from a peer is waited for until one sends it or the node stops: BRC2.0 can't
    /// run without the answer.
    fn find(&self, txid: &Txid) -> Result<Option<(Transaction, BlockHash)>, BitcoinRpcError> {
        let bytes = txid.to_byte_array();
        for height in self.heights(&bytes)? {
            let block = self.blocks.block(u64::from(height), None)?;
            if let Some(tx) = block.txdata.iter().find(|tx| tx.compute_txid() == *txid) {
                return Ok(Some((tx.clone(), block.block_hash())));
            }
        }
        Ok(None)
    }
}

impl BitcoinRpc for TxIndex {
    fn get_transaction(&self, txid: &Txid) -> Result<Option<Transaction>, BitcoinRpcError> {
        Ok(self.find(txid)?.map(|(tx, _)| tx))
    }

    fn get_transaction_with_block_hash(
        &self,
        txid: &Txid,
    ) -> Result<Option<(Transaction, Option<BlockHash>)>, BitcoinRpcError> {
        Ok(self.find(txid)?.map(|(tx, hash)| (tx, Some(hash))))
    }

    fn get_block_height(&self, block_hash: &BlockHash) -> Result<usize, BitcoinRpcError> {
        let hash = B256::from(block_hash.to_byte_array());
        match self.blocks.kernel().header_height(hash)? {
            Some(height) => Ok(height as usize),
            None => Err(format!("block {block_hash} isn't known").into()),
        }
    }

    fn network(&self) -> Result<bitcoin::Network, BitcoinRpcError> {
        Ok(self.blocks.kernel().network.bitcoin())
    }
}
