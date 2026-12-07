//! What the node serves its peers, as Core serves them from a pruned node (one that advertises
//! NODE_NETWORK_LIMITED):
//! - `getheaders`: up to 2,000 of the active chain's headers past where the peer's locator meets
//!   it (nothing while the node is in its initial block download, as Core);
//! - `getblocks`: an `inv` of up to 500 of the active chain's blocks past it, stopping at the
//!   first older than a pruned node is likely to keep for the next hour;
//! - `getdata`: blocks within 288 (plus 2) of the tip that Core's rule allows sending
//!   (`BlockRequestAllowed`: the active chain's, and fully validated blocks off it less than a
//!   month old), with witnesses or without as asked, or as a compact block (BIP-152) when one
//!   of the last six is asked for so near the present that the peer can rebuild it from its
//!   mempool (else in full); a request for an older one closes the connection, and blocks the
//!   rule doesn't allow are ignored, as Core does. Transactions are `notfound` (the node keeps
//!   no mempool);
//! - `getblocktxn` (BIP-152): a block's transactions the peer couldn't rebuild a compact block
//!   with, for a block within ten of the tip, else the whole block, as Core answers it; an index
//!   past the block's end closes the connection;
//! - new blocks announced: one new block as a compact block to a peer that chose the node as a
//!   high-bandwidth peer (BIP-152's `sendcmpct` with announce set), else as headers to a peer
//!   that asked for them (BIP-130), when there are at most eight, else by an `inv` of the tip.
//!
//! It runs on its own thread: reading the kernel waits on its lock, which the kernel holds while
//! it connects blocks or flushes, and the manager never waits on it. Blocks asked for are sent
//! one at a time per peer, in turn, and held back while 5 MB of them wait to be written to it
//! (Core's send buffer, past which it stops serving a peer until it reads).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use alloy_primitives::B256;
use bitcoin::bip152::{BlockTransactions, BlockTransactionsRequest, HeaderAndShortIds};
use bitcoin::hashes::Hash;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::p2p::message_blockdata::Inventory;
use bitcoin::p2p::message_compact_blocks::{BlockTxn, CmpctBlock};
use tokio::sync::mpsc::UnboundedSender;

use super::peer::{Command, PeerId};
use crate::kernel::Kernel;

/// Core's `NODE_NETWORK_LIMITED_MIN_BLOCKS`: how far below its tip a pruned node serves blocks.
pub const LIMITED_BLOCKS: u64 = 288;
/// Core's `MAX_HEADERS_RESULTS`.
const MAX_HEADERS: usize = 2000;
/// Core's limit on one `getblocks` answer.
const MAX_BLOCKS_INV: usize = 500;
/// Core's `MIN_BLOCKS_TO_KEEP` less an hour of blocks: what a pruned node's `getblocks`
/// answer stops short of.
const PRUNED_LIKELY_TO_HAVE: u64 = 288 - 6;
/// Core's `MAX_BLOCKS_TO_ANNOUNCE`.
const MAX_BLOCKS_TO_ANNOUNCE: u64 = 8;
/// Core's `MAX_CMPCTBLOCK_DEPTH`: how far below the tip a block asked for as a compact block is
/// still sent as one.
const MAX_CMPCTBLOCK_DEPTH: u64 = 5;
/// Core's `MAX_BLOCKTXN_DEPTH`: how far below the tip `getblocktxn` is answered with
/// transactions rather than the block.
const MAX_BLOCKTXN_DEPTH: u64 = 10;
/// BIP-152's version with witnesses, the only one Core serves (`CMPCTBLOCKS_VERSION`).
pub const CMPCTBLOCKS_VERSION: u64 = 2;
/// Core's `CanDirectFetch`: the tip is within 20 target spacings (10 minutes on every network) of
/// the present, so peers fetching from it are near it too.
const DIRECT_FETCH_SECONDS: i64 = 20 * 600;
/// Core's `DEFAULT_MAXSENDBUFFER`: blocks waiting to be written to a peer past this many bytes
/// hold back the next one.
const SEND_BUFFER: usize = 5_000_000;
/// Items a peer may have waiting to be served (Core's `MAX_INV_SZ`).
const MAX_WAITING: usize = 50_000;

/// A request to answer, and the connection to answer it on.
pub enum Job {
    Headers {
        to: UnboundedSender<Command>,
        locator: Vec<bitcoin::BlockHash>,
        stop: bitcoin::BlockHash,
    },
    Blocks {
        to: UnboundedSender<Command>,
        locator: Vec<bitcoin::BlockHash>,
        stop: bitcoin::BlockHash,
    },
    /// `sending` counts the bytes of blocks queued to the connection, which it takes off as it
    /// writes them.
    Data {
        peer: PeerId,
        to: UnboundedSender<Command>,
        sending: Arc<AtomicUsize>,
        inv: Vec<Inventory>,
    },
    /// BIP-152's `getblocktxn`, queued with the peer's `getdata` items.
    BlockTxn {
        peer: PeerId,
        to: UnboundedSender<Command>,
        sending: Arc<AtomicUsize>,
        request: BlockTransactionsRequest,
    },
    /// The active chain has moved past `known`, the highest block the peer is known to have.
    /// `headers`: it asked for headers (BIP-130); `compact`: it asked for new blocks as compact
    /// blocks (BIP-152's high-bandwidth mode).
    Announce {
        to: UnboundedSender<Command>,
        headers: bool,
        compact: bool,
        known: u64,
    },
}

fn b256(h: impl Hash<Bytes = [u8; 32]>) -> B256 {
    B256::from(h.to_byte_array())
}

/// A request a peer has waiting.
enum Item {
    Inv(Inventory),
    BlockTxn(BlockTransactionsRequest),
}

/// A peer's `getdata` items (and `getblocktxn` requests) still to serve.
struct Waiting {
    to: UnboundedSender<Command>,
    sending: Arc<AtomicUsize>,
    items: VecDeque<Item>,
    notfound: Vec<Inventory>,
}

/// Answers jobs until the manager goes.
pub fn run(kernel: Arc<Kernel>, jobs: Receiver<Job>) {
    let mut waiting: HashMap<PeerId, Waiting> = HashMap::new();
    loop {
        let wait = if waiting.is_empty() { Duration::from_secs(1) } else { Duration::from_millis(10) };
        match jobs.recv_timeout(wait) {
            Ok(job) => take(&kernel, job, &mut waiting),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while let Ok(job) = jobs.try_recv() {
            take(&kernel, job, &mut waiting);
        }
        let tip = kernel.tip().0;
        for w in waiting.values_mut() {
            if w.sending.load(Ordering::Relaxed) < SEND_BUFFER {
                serve_next(&kernel, tip, w);
            }
        }
        waiting.retain(|_, w| !w.items.is_empty() && !w.to.is_closed());
    }
}

fn take(kernel: &Kernel, job: Job, waiting: &mut HashMap<PeerId, Waiting>) {
    let (peer, to, sending, items) = match job {
        Job::Data { peer, to, sending, inv } => (peer, to, sending, inv.into_iter().map(Item::Inv).collect()),
        Job::BlockTxn { peer, to, sending, request } => (peer, to, sending, vec![Item::BlockTxn(request)]),
        job => return serve(kernel, job),
    };
    let w = waiting.entry(peer).or_insert_with(|| Waiting { to, sending, items: VecDeque::new(), notfound: Vec::new() });
    if w.items.len() + items.len() > MAX_WAITING {
        tracing::debug!(peer, "a peer asked for more than it reads");
        let _ = w.to.send(Command::Close);
        w.items.clear();
        return;
    }
    w.items.extend(items);
}

/// Queues a message to the peer as bytes, counted with the blocks it waits on.
fn send_counted(w: &Waiting, m: &NetworkMessage) -> bool {
    let payload = super::message::payload(m);
    w.sending.fetch_add(payload.len(), Ordering::Relaxed);
    w.to.send(Command::SendRaw { command: m.cmd(), payload }).is_ok()
}

/// A compact block (BIP-152, version 2) of a block, as Core builds one: the coinbase prefilled,
/// every other transaction by its short id under a fresh nonce.
pub fn compact_block(raw: &[u8], nonce: u64) -> Option<NetworkMessage> {
    let block: bitcoin::Block = bitcoin::consensus::deserialize(raw).ok()?;
    let compact_block = HeaderAndShortIds::from_block(&block, nonce, CMPCTBLOCKS_VERSION as u32, &[]).ok()?;
    Some(NetworkMessage::CmpctBlock(CmpctBlock { compact_block }))
}

/// Whether the tip is near enough to the present that a peer asking for its blocks is at it
/// (Core's `CanDirectFetch`).
fn can_direct_fetch(kernel: &Kernel) -> bool {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    i64::from(kernel.tip_time()) > now - DIRECT_FETCH_SECONDS
}

/// Serves a peer's items up to its next block (or all, if no block is left), then what wasn't
/// found once nothing is.
fn serve_next(kernel: &Kernel, tip: u64, w: &mut Waiting) {
    while let Some(item) = w.items.pop_front() {
        let item = match item {
            Item::Inv(item) => item,
            Item::BlockTxn(request) => match serve_block_txn(kernel, tip, w, request) {
                Served::Sent => break,
                Served::Nothing => continue,
                Served::Close => return,
            },
        };
        match item {
            Inventory::Block(h) | Inventory::WitnessBlock(h) | Inventory::CompactBlock(h) => {
                match serve_block(kernel, tip, w, &item, b256(h)) {
                    Served::Sent => break,
                    Served::Nothing => {}
                    Served::Close => return,
                }
            }
            Inventory::Transaction(_) | Inventory::WitnessTransaction(_) | Inventory::WTx(_) => w.notfound.push(item),
            _ => {}
        }
    }
    if w.items.is_empty() && !w.notfound.is_empty() {
        send(&w.to, NetworkMessage::NotFound(std::mem::take(&mut w.notfound)));
    }
}

/// What answering one request did.
enum Served {
    Sent,
    Nothing,
    /// The connection is closing.
    Close,
}

/// Answers a `getdata` for a block, as Core's `ProcessGetBlockData`.
fn serve_block(kernel: &Kernel, tip: u64, w: &mut Waiting, item: &Inventory, hash: B256) -> Served {
    let Ok(Some((height, allowed))) = kernel.block_request(hash) else { return Served::Nothing };
    if !allowed {
        tracing::debug!(%hash, "ignoring a request for an old block that isn't on the active chain");
        return Served::Nothing;
    }
    if tip.saturating_sub(height) > LIMITED_BLOCKS + 2 {
        tracing::debug!(height, tip, "a peer asked for a block older than a pruned node serves");
        let _ = w.to.send(Command::Close);
        w.items.clear();
        return Served::Close;
    }
    let Ok(Some(raw)) = kernel.read_raw_block_by_hash(hash) else { return Served::Nothing };
    let (command, payload) = match item {
        Inventory::Block(_) => ("block", without_witnesses(&raw)),
        Inventory::CompactBlock(_) if can_direct_fetch(kernel) && height + MAX_CMPCTBLOCK_DEPTH >= tip => {
            match compact_block(&raw, super::peer::rand_nonce()) {
                Some(m) => return if send_counted(w, &m) { Served::Sent } else { stop(w) },
                None => return Served::Nothing,
            }
        }
        // A witness block, or a compact block asked for too far back: the block with witnesses.
        _ => ("block", raw),
    };
    w.sending.fetch_add(payload.len(), Ordering::Relaxed);
    if w.to.send(Command::SendRaw { command, payload }).is_err() {
        return stop(w);
    }
    Served::Sent
}

/// Answers a `getblocktxn`, as Core does: the transactions asked for, from a block within ten of
/// the tip, else the whole block (with witnesses), as if it had been asked for.
fn serve_block_txn(kernel: &Kernel, tip: u64, w: &mut Waiting, request: BlockTransactionsRequest) -> Served {
    let hash = b256(request.block_hash);
    let Ok(Some((height, _))) = kernel.block_request(hash) else { return Served::Nothing };
    if height + MAX_BLOCKTXN_DEPTH < tip {
        tracing::debug!(height, tip, "a peer sent a getblocktxn for a block more than ten deep");
        return serve_block(kernel, tip, w, &Inventory::WitnessBlock(request.block_hash), hash);
    }
    let Ok(Some(raw)) = kernel.read_raw_block_by_hash(hash) else { return Served::Nothing };
    let Ok(block) = bitcoin::consensus::deserialize::<bitcoin::Block>(&raw) else { return Served::Nothing };
    match BlockTransactions::from_request(&request, &block) {
        Ok(transactions) => {
            if send_counted(w, &NetworkMessage::BlockTxn(BlockTxn { transactions })) {
                Served::Sent
            } else {
                stop(w)
            }
        }
        Err(_) => {
            tracing::debug!(%hash, "a peer sent a getblocktxn with out-of-bounds transaction indexes");
            let _ = w.to.send(Command::Close);
            w.items.clear();
            Served::Close
        }
    }
}

/// The peer's connection is gone: nothing more to serve it.
fn stop(w: &mut Waiting) -> Served {
    w.items.clear();
    Served::Close
}

fn send(to: &UnboundedSender<Command>, m: NetworkMessage) {
    let _ = to.send(Command::Send(m));
}

fn serve(kernel: &Kernel, job: Job) {
    match job {
        Job::Headers { to, locator, stop } => {
            if !kernel.events.synced() {
                return;
            }
            let start = if locator.is_empty() {
                // No locator: the header of the block asked for, alone.
                match kernel.active_height(b256(stop)) {
                    Ok(Some(height)) => height,
                    _ => return,
                }
            } else {
                kernel.fork_point(&locator.iter().map(|h| b256(*h)).collect::<Vec<_>>()) + 1
            };
            let count = if locator.is_empty() { 1 } else { MAX_HEADERS };
            let mut headers = kernel.active_headers(start, count);
            if let Some(i) = headers.iter().position(|h| h.block_hash() == stop) {
                headers.truncate(i + 1);
            }
            send(&to, NetworkMessage::Headers(headers));
        }
        Job::Blocks { to, locator, stop } => {
            let start = kernel.fork_point(&locator.iter().map(|h| b256(*h)).collect::<Vec<_>>()) + 1;
            let tip = kernel.tip().0;
            let mut inv = Vec::new();
            for height in start..=tip {
                let Some(hash) = kernel.active_hash(height) else { break };
                if hash == b256(stop) || height + PRUNED_LIKELY_TO_HAVE <= tip {
                    break;
                }
                inv.push(Inventory::Block(bitcoin::BlockHash::from_byte_array(hash.0)));
                if inv.len() >= MAX_BLOCKS_INV {
                    break;
                }
            }
            if !inv.is_empty() {
                send(&to, NetworkMessage::Inv(inv));
            }
        }
        // Queued per peer by `take`.
        Job::Data { .. } | Job::BlockTxn { .. } => {}
        // As Core's `SendMessages`: one new block as a compact block to a high-bandwidth peer, a
        // few as headers to a peer that prefers them, else an `inv` of the tip.
        Job::Announce { to, headers, compact, known } => {
            let (tip, hash) = kernel.tip();
            if known >= tip {
                return;
            }
            let count = tip - known;
            if compact && count == 1 {
                let message = kernel
                    .read_raw_block_by_hash(hash)
                    .ok()
                    .flatten()
                    .and_then(|raw| compact_block(&raw, super::peer::rand_nonce()));
                if let Some(m) = message {
                    send(&to, m);
                    return;
                }
            }
            if headers && count <= MAX_BLOCKS_TO_ANNOUNCE {
                send(&to, NetworkMessage::Headers(kernel.active_headers(known + 1, count as usize)));
            } else {
                send(&to, NetworkMessage::Inv(vec![Inventory::Block(bitcoin::BlockHash::from_byte_array(hash.0))]));
            }
        }
    }
}

/// A block as a peer that didn't ask for witnesses gets it: each transaction without them.
pub fn without_witnesses(raw: &[u8]) -> Vec<u8> {
    match bitcoin::consensus::deserialize::<bitcoin::Block>(raw) {
        Ok(mut block) => {
            for tx in &mut block.txdata {
                for input in &mut tx.input {
                    input.witness.clear();
                }
            }
            bitcoin::consensus::serialize(&block)
        }
        // The kernel's own block always decodes.
        Err(_) => raw.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Witness, transaction};

    #[test]
    fn a_block_without_witnesses_is_its_legacy_serialization() {
        let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        let mut tx = block.txdata[0].clone();
        tx.version = transaction::Version::TWO;
        tx.input[0].witness = Witness::from_slice(&[[7u8; 32]]);
        block.txdata.push(tx);
        let raw = bitcoin::consensus::serialize(&block);
        let stripped = without_witnesses(&raw);
        assert!(stripped.len() < raw.len());
        let back: bitcoin::Block = bitcoin::consensus::deserialize(&stripped).unwrap();
        assert!(back.txdata.iter().all(|tx| tx.input.iter().all(|i| i.witness.is_empty())));
        assert_eq!(back.block_hash(), block.block_hash());
        assert_eq!(back.txdata[1].compute_txid(), block.txdata[1].compute_txid());
    }
}
