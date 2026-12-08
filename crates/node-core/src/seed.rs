//! Token balances from history the node can't re-execute: a reth snapshot's receipts.
//!
//! A node started from a snapshot never executes the blocks before it, so the indexer never sees
//! their Transfer events. Their receipts are in the snapshot, though: this scan reads every block's
//! receipts from genesis to the snapshot's block, checks them against the chain (each header links
//! to its parent from the chain spec's genesis; from Byzantium each block's receipts hash to its
//! receipts root, and before it, when receipts commit to state roots reth doesn't keep, their logs
//! to its logs bloom), and applies their token transfers' balance changes as a seed (balances
//! only). Then it waits until the node's canonical chain, which its head source verifies, extends
//! the snapshot's block, and indexing resumes after it. Token balances so come out exactly as an
//! index built from genesis has them. Native balances come from the node's state.
//!
//! The scan resumes where it stopped (the store's seed cursor). The node must keep every receipt
//! until it is done: reth's live pruner waits for the execution extension's first finished height,
//! but a staged sync's prune stage doesn't, so the node is launched without receipt pruning while
//! a seed is unfinished ([`holds_receipts`]). For the same reason it keeps its state history and
//! block bodies from the block the index resumes at, which it catches up from by re-executing,
//! while the index is far behind its chain ([`history_hold`]).

use std::time::Duration;

use alloy_consensus::proofs::calculate_receipt_root;
use alloy_consensus::{BlockHeader, Header as ConsensusHeader, ReceiptWithBloom, TxReceipt};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{B256, Bloom, Log, U256};
use eyre::{bail, eyre};
use megarpc_index::IndexPipeline;
use megarpc_store::ChainStore;
use megarpc_types::{ChainId, ExecutedBlock, ExecutedTx, Header, LogEntry};
use reth_chainspec::EthereumHardforks;
use reth_node_core::args::PruningArgs;
use reth_prune_types::{MINIMUM_UNWIND_SAFE_DISTANCE, PruneMode, PruneSegment};
use reth_storage_api::{BlockHashReader, BlockNumReader, HeaderProvider, PruneCheckpointReader, ReceiptProvider};

use crate::ChainStatus;

/// What a seed covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedPlan {
    /// The snapshot's block: history is checked (and balances seeded) through it, and indexing
    /// resumes after it.
    pub block: u64,
    /// The chain's genesis hash, which the snapshot's first header must have.
    pub genesis: B256,
    /// The first block whose receipts commit to their outcome (Byzantium). Before it, a receipt
    /// commits to an intermediate state root reth doesn't keep, so those blocks' receipts are
    /// checked against their logs bloom only.
    pub byzantium: u64,
    /// Apply balances (a pruned node's index starts at the snapshot), or only check the history
    /// (an archive node's index is built from genesis by re-executing it).
    pub apply: bool,
}

/// Blocks read and checked at once.
const BATCH: u64 = 2_000;
/// How often the scan looks for the node's chain past the snapshot.
const POLL: Duration = Duration::from_secs(10);

/// Checks a batch: each header's number and parent link (from `parent`, the hash before it), and
/// its receipts against its receipts root, or before Byzantium its logs bloom. Returns the last
/// block's hash.
fn check_batch<R>(
    headers: &[ConsensusHeader],
    receipts: &[Vec<R>],
    from: u64,
    mut parent: B256,
    byzantium: u64,
) -> eyre::Result<(Vec<B256>, B256)>
where
    R: TxReceipt<Log = Log> + Clone + Send + Sync,
    ReceiptWithBloom<R>: Encodable2718,
{
    if headers.len() != receipts.len() {
        bail!("blocks {from}..: {} headers but {} blocks of receipts", headers.len(), receipts.len());
    }
    // the hashes and the receipts' commitments, in parallel; then the links, in order
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let chunk = headers.len().div_ceil(threads).max(1);
    let hashes: Vec<eyre::Result<B256>> = std::thread::scope(|scope| {
        let jobs: Vec<_> = headers
            .chunks(chunk)
            .zip(receipts.chunks(chunk))
            .enumerate()
            .map(|(c, (hs, rs))| {
                scope.spawn(move || {
                    hs.iter()
                        .zip(rs)
                        .enumerate()
                        .map(|(i, (h, rs))| {
                            let number = from + (c * chunk + i) as u64;
                            if h.number != number {
                                bail!("block {number}'s header is block {}'s", h.number);
                            }
                            if number >= byzantium {
                                let with_bloom: Vec<_> = rs.iter().map(|r| r.clone().into_with_bloom()).collect();
                                let root = calculate_receipt_root(&with_bloom);
                                if root != h.receipts_root {
                                    bail!(
                                        "block {number}'s receipts hash to {root}, not its receipts root {}",
                                        h.receipts_root
                                    );
                                }
                            } else {
                                let bloom =
                                    rs.iter().fold(Bloom::ZERO, |b, r| b | alloy_primitives::logs_bloom(r.logs()));
                                if bloom != h.logs_bloom {
                                    bail!("block {number}'s receipts' logs don't make its logs bloom");
                                }
                            }
                            Ok(h.hash_slow())
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        jobs.into_iter().flat_map(|j| j.join().expect("a check thread panicked")).collect()
    });
    let mut out = Vec::with_capacity(hashes.len());
    for (i, (header, hash)) in headers.iter().zip(hashes).enumerate() {
        let hash = hash?;
        if header.parent_hash != parent {
            bail!(
                "block {}'s parent is {}, not block {}'s hash {parent}",
                from + i as u64,
                header.parent_hash,
                from + i as u64 - 1
            );
        }
        parent = hash;
        out.push(hash);
    }
    Ok((out, parent))
}

/// A block as the indexer reads it, from its header and receipts alone: its transactions'
/// outcomes and logs, without their bodies (the seed needs only token transfers' logs).
fn receipts_block<R: TxReceipt<Log = Log>>(
    chain_id: ChainId,
    header: &ConsensusHeader,
    hash: B256,
    receipts: &[R],
) -> ExecutedBlock {
    let mut log_index = 0u32;
    let mut cumulative = 0u64;
    let txs = receipts
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let gas_used = r.cumulative_gas_used().saturating_sub(cumulative);
            cumulative = r.cumulative_gas_used();
            let logs = r
                .logs()
                .iter()
                .map(|log| {
                    let entry = LogEntry {
                        index: log_index,
                        address: log.address,
                        topics: log.topics().to_vec(),
                        data: log.data.data.clone(),
                    };
                    log_index += 1;
                    entry
                })
                .collect();
            ExecutedTx { index: index as u32, success: r.status(), gas_used, logs, ..Default::default() }
        })
        .collect();
    ExecutedBlock {
        chain_id,
        header: Header {
            number: header.number,
            hash,
            parent_hash: header.parent_hash,
            timestamp: header.timestamp,
            coinbase: header.beneficiary,
            base_fee: header.base_fee_per_gas.map(U256::from),
            difficulty: header.difficulty,
            extra_data: header.extra_data.clone(),
        },
        txs,
        ..Default::default()
    }
}

/// Whether a node whose datadir came from a snapshot must keep every receipt: until the seed is
/// done, which is when the store starts indexing.
pub fn holds_receipts(store: &ChainStore) -> eyre::Result<bool> {
    Ok(store.hot().sync_state()?.is_none())
}

/// How many blocks the chain may be past the index's head at launch before a pruned node keeps its
/// history for the index: half what pruning keeps, so a staged sync while the index catches up
/// can't prune up to its head.
pub const HOLD_LAG: u64 = MINIMUM_UNWIND_SAFE_DISTANCE / 2;

/// The block a pruned node must keep its state history and block bodies from, if it must: the
/// index catches up by re-executing from its head, which needs the head's state and the blocks
/// after it, and a staged sync's prune stage doesn't wait for the index. While the seed is
/// unfinished that is the snapshot's block, where indexing resumes; after it, the index's head,
/// when `lag` says the chain is at least [`HOLD_LAG`] blocks past it.
pub fn history_hold(
    store: &ChainStore,
    plan: &SeedPlan,
    lag: impl FnOnce(u64) -> eyre::Result<u64>,
) -> eyre::Result<Option<u64>> {
    let Some(state) = store.hot().sync_state()? else { return Ok(Some(plan.block)) };
    Ok((lag(state.last_block)? >= HOLD_LAG).then_some(state.last_block))
}

/// Keeps `pruning` from pruning state history and block bodies from block `from` on. A segment
/// that keeps them already (unpruned, or pruned only before an earlier block) is left as it is.
pub fn hold_history<S: EthereumHardforks>(pruning: &mut PruningArgs, spec: &S, from: u64) {
    let modes = pruning.prune_config(spec).map(|c| c.segments).unwrap_or_default();
    let keeps = |mode: Option<PruneMode>| match mode {
        None => true,
        Some(PruneMode::Before(n)) => n <= from,
        Some(_) => false,
    };
    if !keeps(modes.account_history) {
        (pruning.account_history_full, pruning.account_history_distance) = (false, None);
        pruning.account_history_before = Some(from);
    }
    if !keeps(modes.storage_history) {
        (pruning.storage_history_full, pruning.storage_history_distance) = (false, None);
        pruning.storage_history_before = Some(from);
    }
    if !keeps(modes.bodies_history) {
        (pruning.bodies_pre_merge, pruning.bodies_distance) = (false, None);
        pruning.bodies_before = Some(from);
    }
}

/// Runs the seed to its end (see the module's docs), resuming where it stopped; does nothing
/// once the store is indexing.
pub async fn run<P, R>(
    provider: P,
    pipeline: &IndexPipeline,
    chain_id: ChainId,
    plan: SeedPlan,
    status: &ChainStatus,
) -> eyre::Result<()>
where
    P: HeaderProvider<Header = ConsensusHeader>
        + ReceiptProvider<Receipt = R>
        + BlockHashReader
        + BlockNumReader
        + PruneCheckpointReader
        + Clone
        + Send
        + Sync
        + 'static,
    R: TxReceipt<Log = Log> + Clone + Send + Sync + 'static,
    ReceiptWithBloom<R>: Encodable2718,
{
    let store = pipeline.store().clone();
    if store.hot().sync_state()?.is_some() {
        return Ok(());
    }
    let cursor = store.seed_cursor()?;
    let mut next = cursor.map_or(1, |c| c + 1);
    if let Some(pruned) = provider.get_prune_checkpoint(PruneSegment::Receipts)?.and_then(|c| c.block_number)
        && pruned >= next
        && next <= plan.block
    {
        bail!(
            "the node has pruned the receipts through block {pruned}, but the seed needs them from block {next}: \
             the datadir must be installed from a snapshot again"
        );
    }
    let mut parent = if let Some(c) = cursor {
        let p = provider.clone();
        tokio::task::spawn_blocking(move || p.header_by_number(c))
            .await??
            .map(|h| h.hash_slow())
            .ok_or_else(|| eyre!("the node has no header for block {c}, where the seed stopped"))?
    } else {
        let p = provider.clone();
        let genesis = tokio::task::spawn_blocking(move || p.header_by_number(0))
            .await??
            .ok_or_else(|| eyre!("the node has no genesis header"))?
            .hash_slow();
        if genesis != plan.genesis {
            bail!("the snapshot's genesis is {genesis}, not the chain's {}", plan.genesis);
        }
        genesis
    };
    let what =
        if plan.apply { "seeding balances from the snapshot's receipts" } else { "checking the snapshot's history" };
    tracing::info!(chain = %chain_id, from = next, to = plan.block, "{what}");
    while next <= plan.block {
        let to = (next + BATCH - 1).min(plan.block);
        let p = provider.clone();
        let byzantium = plan.byzantium;
        let (headers, receipts, hashes, last) = tokio::task::spawn_blocking(move || -> eyre::Result<_> {
            let headers: Vec<ConsensusHeader> = p.headers_range(next..=to)?;
            let receipts = p.receipts_by_block_range(next..=to)?;
            let (hashes, last) = check_batch(&headers, &receipts, next, parent, byzantium)?;
            Ok((headers, receipts, hashes, last))
        })
        .await??;
        if plan.apply {
            let blocks: Vec<ExecutedBlock> = headers
                .iter()
                .zip(&hashes)
                .zip(&receipts)
                .map(|((h, hash), rs)| receipts_block(chain_id, h, *hash, rs))
                .collect();
            pipeline.seed(&blocks, to, megarpc_types::BlockRef::Number(plan.block)).await?;
        } else {
            store.seed(&[], to)?;
        }
        parent = last;
        next = to + 1;
        status.set_head_problem(Some(format!("{what}: block {to} of {}", plan.block)));
        if to % 100_000 < BATCH {
            tracing::info!(chain = %chain_id, block = to, of = plan.block, "{what}");
        }
    }

    // the snapshot's chain is the node's: its head source verifies the chain it extends
    loop {
        let p = provider.clone();
        let (best, hash) = tokio::task::spawn_blocking(move || -> eyre::Result<_> {
            Ok((p.best_block_number()?, p.block_hash(plan.block)?))
        })
        .await??;
        if hash.is_some_and(|h| h != parent) {
            bail!("the node's block {} is {}, not the snapshot's {parent}", plan.block, hash.unwrap_or_default());
        }
        if best > plan.block {
            break;
        }
        status.set_head_problem(Some(format!(
            "waiting for the node's verified chain to extend the snapshot's block {}",
            plan.block
        )));
        tokio::time::sleep(POLL).await;
    }
    if plan.apply {
        let p = provider.clone();
        let header = tokio::task::spawn_blocking(move || p.header_by_number(plan.block))
            .await??
            .ok_or_else(|| eyre!("the node has no header for the snapshot's block {}", plan.block))?;
        pipeline.finish_seed(plan.block, parent, header.parent_hash())?;
    }
    status.set_head_problem(None);
    tracing::info!(chain = %chain_id, block = plan.block, "{what}: done");
    if plan.apply {
        tracing::info!(chain = %chain_id,
            "the receipts the seed read are pruned from the node's next start; the history kept for the index \
             from its first start after the index has caught up");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, LogData};
    use reth_ethereum_primitives::Receipt;

    use super::*;

    fn receipt(success: bool, cumulative: u64, logs: Vec<Log>) -> Receipt {
        Receipt { tx_type: alloy_consensus::TxType::Eip1559, success, cumulative_gas_used: cumulative, logs }
    }

    /// A small chain: three headers committing to their receipts.
    fn chain(byzantium: u64) -> (Vec<ConsensusHeader>, Vec<Vec<Receipt>>, B256) {
        let genesis = ConsensusHeader::default();
        let mut parent = genesis.hash_slow();
        let (mut headers, mut all) = (Vec::new(), Vec::new());
        for n in 1..=3u64 {
            let log = Log {
                address: Address::repeat_byte(n as u8),
                data: LogData::new_unchecked(vec![B256::repeat_byte(1)], Default::default()),
            };
            let receipts = vec![receipt(true, 21_000, vec![log]), receipt(false, 42_000, vec![])];
            let with_bloom: Vec<_> = receipts.iter().map(|r| r.clone().into_with_bloom()).collect();
            let bloom = receipts.iter().fold(Bloom::ZERO, |b, r| b | alloy_primitives::logs_bloom(r.logs()));
            let header = ConsensusHeader {
                number: n,
                parent_hash: parent,
                receipts_root: if n >= byzantium { calculate_receipt_root(&with_bloom) } else { B256::repeat_byte(9) },
                logs_bloom: bloom,
                ..Default::default()
            };
            parent = header.hash_slow();
            headers.push(header);
            all.push(receipts);
        }
        (headers, all, genesis.hash_slow())
    }

    #[test]
    fn a_held_minimal_node_prunes_no_receipts() {
        use reth_node_core::args::PruningArgs;
        use reth_prune_types::{PruneMode, PrunePurpose};

        let held = PruningArgs { minimal: true, receipts_before: Some(0), ..Default::default() };
        let config = held.prune_config(&*reth_chainspec::MAINNET).unwrap();
        assert_eq!(config.segments.receipts, Some(PruneMode::Before(0)));
        // the rest of minimal mode stays
        let minimal =
            PruningArgs { minimal: true, ..Default::default() }.prune_config(&*reth_chainspec::MAINNET).unwrap();
        assert_eq!(config.segments.bodies_history, minimal.segments.bodies_history);
        assert_ne!(minimal.segments.receipts, config.segments.receipts);
        let target = PruneMode::Before(0).prune_target_block(26_572_212, PruneSegment::Receipts, PrunePurpose::User);
        assert_eq!(target.unwrap(), None);
    }
    fn store() -> (tempfile::TempDir, ChainStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = ChainStore::open(ChainId::evm(1), dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap();
        (dir, store)
    }

    const PLAN: SeedPlan = SeedPlan { block: 26_579_397, genesis: B256::ZERO, byzantium: 4_370_000, apply: true };

    #[test]
    fn history_is_held_from_where_the_index_resumes() {
        let (_dir, store) = store();
        // the seed unfinished: from the snapshot's block, however recent
        assert_eq!(history_hold(&store, &PLAN, |_| Ok(0)).unwrap(), Some(PLAN.block));

        let head = PLAN.block + 5;
        let state = megarpc_types::SyncState {
            chain_id: ChainId::evm(1),
            start_block: head,
            last_block: head,
            ..Default::default()
        };
        store.finish_seed(&state, B256::ZERO).unwrap();
        assert_eq!(history_hold(&store, &PLAN, |_| Ok(HOLD_LAG - 1)).unwrap(), None, "close behind: pruned as usual");
        assert_eq!(history_hold(&store, &PLAN, |b| Ok(if b == head { HOLD_LAG } else { 0 })).unwrap(), Some(head));
    }

    #[test]
    fn a_held_node_keeps_history_from_the_block_and_the_rest_of_its_pruning() {
        use reth_prune_types::PrunePurpose;

        let mainnet = &*reth_chainspec::MAINNET;
        let from = PLAN.block;
        let modes = |args: &PruningArgs| args.prune_config(mainnet).map(|c| c.segments).unwrap_or_default();

        let mut minimal = PruningArgs { minimal: true, ..Default::default() };
        let before = modes(&minimal);
        hold_history(&mut minimal, mainnet, from);
        let held = modes(&minimal);
        for mode in [held.account_history, held.storage_history, held.bodies_history] {
            assert_eq!(mode, Some(PruneMode::Before(from)));
        }
        assert_eq!((held.receipts, held.sender_recovery), (before.receipts, before.sender_recovery));
        // reth prunes nothing from the block on, however far the chain goes
        for segment in [PruneSegment::AccountHistory, PruneSegment::StorageHistory, PruneSegment::Bodies] {
            for tip in [from, from + 10_064, from + 1_000_000] {
                let target = PruneMode::Before(from).prune_target_block(tip, segment, PrunePurpose::User).unwrap();
                assert!(target.is_none_or(|(last, _)| last < from), "{segment:?} at tip {tip}: {target:?}");
            }
        }

        // a full node's bodies are kept from the merge on already
        let mut full = PruningArgs { full: true, ..Default::default() };
        let before = modes(&full);
        hold_history(&mut full, mainnet, from);
        let held = modes(&full);
        assert_eq!(held.bodies_history, before.bodies_history);
        assert_eq!(held.account_history, Some(PruneMode::Before(from)));

        // an archive node prunes nothing
        let mut archive = PruningArgs::default();
        hold_history(&mut archive, mainnet, from);
        assert_eq!(modes(&archive), modes(&PruningArgs::default()));
    }

    #[test]
    fn a_chain_committing_to_its_receipts_checks() {
        let (headers, receipts, genesis) = chain(0);
        let (hashes, last) = check_batch(&headers, &receipts, 1, genesis, 0).unwrap();
        assert_eq!(hashes.len(), 3);
        assert_eq!(last, headers[2].hash_slow());
        // a later batch links from the last hash
        assert!(check_batch(&headers[1..], &receipts[1..], 2, hashes[0], 0).is_ok());
    }

    #[test]
    fn altered_history_is_refused() {
        let (headers, mut receipts, genesis) = chain(0);
        // a receipt's log altered: its block's receipts root no longer matches
        receipts[1][0].logs[0].data = LogData::new_unchecked(vec![B256::repeat_byte(2)], Default::default());
        let err = check_batch(&headers, &receipts, 1, genesis, 0).unwrap_err().to_string();
        assert!(err.contains("block 2's receipts hash"), "{err}");
        // a header that doesn't link
        let (headers, receipts, _) = chain(0);
        assert!(
            check_batch(&headers, &receipts, 1, B256::repeat_byte(7), 0).unwrap_err().to_string().contains("parent")
        );
        // a missing block of receipts
        assert!(check_batch(&headers, &receipts[..2], 1, genesis, 0).is_err());
    }

    #[test]
    fn before_byzantium_receipts_are_checked_against_the_bloom() {
        // the headers' receipts roots are placeholders below block 4: only the blooms check
        let (headers, mut receipts, genesis) = chain(4);
        assert!(check_batch(&headers, &receipts, 1, genesis, 4).is_ok());
        receipts[0][0].logs[0].address = Address::repeat_byte(0xee);
        assert!(check_batch(&headers, &receipts, 1, genesis, 4).unwrap_err().to_string().contains("logs bloom"));
    }

    #[test]
    fn receipt_blocks_carry_logs_in_block_order() {
        let (headers, receipts, _) = chain(0);
        let block = receipts_block(ChainId::evm(1), &headers[0], headers[0].hash_slow(), &receipts[0]);
        assert_eq!(block.txs.len(), 2);
        assert_eq!(block.txs[0].logs[0].index, 0);
        assert!(block.txs[0].success && !block.txs[1].success);
        assert_eq!((block.txs[0].gas_used, block.txs[1].gas_used), (21_000, 21_000));
    }
}
