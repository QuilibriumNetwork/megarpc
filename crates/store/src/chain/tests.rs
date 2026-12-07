use alloy_primitives::{Address, B256, I256, U256, address};
use megarpc_types::{BalanceDelta, ChainId, IndexedBlock, SyncState, TokenType, Transfer, TransferQuery};

use super::ChainStore;

const CHAIN: ChainId = ChainId::evm(1);
const ALICE: Address = address!("0xaaaa000000000000000000000000000000000001");
const BOB: Address = address!("0xbbbb000000000000000000000000000000000001");
const USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");

fn open(dir: &tempfile::TempDir) -> ChainStore {
    ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap()
}

/// A block moving `value` USDC from Alice to Bob. `fork` distinguishes
/// sibling blocks at the same height.
fn hash(fork: u8, number: u64) -> B256 {
    let mut bytes = [0u8; 32];
    bytes[0] = fork;
    bytes[31] = number as u8;
    B256::from(bytes)
}

fn block(number: u64, value: u64, fork: u8) -> IndexedBlock {
    let hash = hash(fork, number);
    let parent = if number == 1 { B256::ZERO } else { self::hash(0, number - 1) };
    let transfer = Transfer {
        chain_id: CHAIN,
        block_number: number,
        block_hash: hash,
        from: ALICE,
        to: BOB,
        token_address: USDC,
        value: U256::from(value),
        token_type: TokenType::Erc20,
        ..Default::default()
    };
    let delta = |owner, d: i64| BalanceDelta {
        chain_id: CHAIN,
        owner,
        token_address: USDC,
        token_type: TokenType::Erc20,
        delta: I256::try_from(d).unwrap(),
        block_number: number,
        ..Default::default()
    };
    IndexedBlock {
        chain_id: CHAIN,
        number,
        hash,
        parent_hash: parent,
        timestamp: number,
        transfers: vec![transfer],
        deltas: vec![delta(ALICE, -(value as i64)), delta(BOB, value as i64)],
    }
}

fn state_at(b: &IndexedBlock) -> SyncState {
    SyncState { chain_id: CHAIN, last_block: b.number, last_hash: b.hash, ..Default::default() }
}

fn history(s: &ChainStore) -> Vec<(u64, U256)> {
    let page = s.cold().transfers(BOB, &TransferQuery::default()).unwrap();
    page.transfers.iter().map(|t| (t.block_number, t.value)).collect()
}

#[test]
fn applies_to_both_stores() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
    s.apply(&[b1.clone(), b2.clone()], &state_at(&b2), 0).unwrap();
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(30));
    assert_eq!(history(&s), vec![(2, U256::from(20)), (1, U256::from(10))]);
    assert_eq!(s.cold().cursor().unwrap(), Some((2, b2.hash)));
}

#[test]
fn a_crash_after_the_hot_commit_is_repaired_on_open() {
    let dir = tempfile::tempdir().unwrap();
    {
        let s = open(&dir);
        let b1 = block(1, 10, 0);
        s.apply(std::slice::from_ref(&b1), &state_at(&b1), 0).unwrap();
        // Block 2 reaches the hot store, then the process dies.
        let b2 = block(2, 20, 0);
        s.hot().apply_blocks(std::slice::from_ref(&b2), &state_at(&b2), 0).unwrap();
        assert_eq!(history(&s).len(), 1);
    }
    let s = open(&dir);
    assert_eq!(history(&s), vec![(2, U256::from(20)), (1, U256::from(10))]);
}

#[test]
fn a_crash_during_a_revert_is_repaired_on_open() {
    let dir = tempfile::tempdir().unwrap();
    {
        let s = open(&dir);
        let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
        s.apply(&[b1.clone(), b2.clone()], &state_at(&b2), 0).unwrap();
        // Block 2 is reverted in the hot store, then the process dies.
        s.hot().revert_blocks(&[2], &state_at(&b1)).unwrap();
    }
    let s = open(&dir);
    assert_eq!(history(&s), vec![(1, U256::from(10))]);
}

#[test]
fn history_without_a_hot_store_is_refused_not_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let b1 = block(1, 10, 0);
    {
        let s = open(&dir);
        s.apply(std::slice::from_ref(&b1), &state_at(&b1), 0).unwrap();
    }
    // A wrong hot store path finds an empty store.
    let err = ChainStore::open(CHAIN, dir.path().join("elsewhere"), dir.path().join("cold.db"), 8).unwrap_err();
    assert!(err.to_string().contains("has history to block 1"), "{err}");
    let s = open(&dir);
    assert_eq!(history(&s), vec![(1, U256::from(10))]);
    assert_eq!(s.cold().cursor().unwrap(), Some((1, b1.hash)));
}

#[test]
fn a_crash_mid_reorg_rebuilds_the_replaced_history() {
    let dir = tempfile::tempdir().unwrap();
    {
        let s = open(&dir);
        let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
        s.apply(&[b1.clone(), b2.clone()], &state_at(&b2), 0).unwrap();
        // A sibling replaces block 2 in the hot store only.
        s.hot().revert_blocks(&[2], &state_at(&b1)).unwrap();
        let sibling = block(2, 99, 1);
        s.hot().apply_blocks(std::slice::from_ref(&sibling), &state_at(&sibling), 0).unwrap();
    }
    let s = open(&dir);
    assert_eq!(history(&s), vec![(2, U256::from(99)), (1, U256::from(10))]);
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(109));
}

#[test]
fn revert_moves_both_stores_back() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
    s.apply(&[b1.clone(), b2.clone()], &state_at(&b2), 0).unwrap();
    let reverted = s.revert(&[2], &state_at(&b1)).unwrap();
    assert_eq!(reverted[0].number, 2);
    assert_eq!(history(&s), vec![(1, U256::from(10))]);
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(10));
}

#[test]
fn revert_data_is_kept_until_final_and_in_history() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    for n in 1..=6 {
        let b = block(n, n, 0);
        s.apply(std::slice::from_ref(&b), &state_at(&b), 4).unwrap();
    }
    // Pruned below min(finalized 4, cold cursor before the last apply 5).
    for n in 1..=6 {
        assert_eq!(s.hot().revert_data(n).unwrap().is_some(), n >= 4, "block {n}");
    }
}

#[test]
fn indexing_that_starts_above_genesis_replays_from_its_start() {
    let dir = tempfile::tempdir().unwrap();
    {
        let s = open(&dir);
        let b = block(101, 5, 0);
        let state = SyncState { start_block: 100, ..state_at(&b) };
        s.hot().apply_blocks(std::slice::from_ref(&b), &state, 0).unwrap();
    }
    let s = open(&dir);
    assert_eq!(history(&s), vec![(101, U256::from(5))]);
}

fn internal(b: &IndexedBlock, value: u64, seq: u32) -> Transfer {
    Transfer {
        chain_id: CHAIN,
        block_number: b.number,
        block_hash: b.hash,
        kind: megarpc_types::TransferKind::Internal,
        sub_index: seq,
        from: ALICE,
        to: BOB,
        value: U256::from(value),
        token_type: TokenType::Native,
        ..Default::default()
    }
}

#[test]
fn internal_transfers_join_their_blocks_history_and_move_the_trace_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
    s.apply(&[b1.clone(), b2.clone()], &state_at(&b2), 0).unwrap();
    assert_eq!(s.trace_cursor().unwrap(), 0);

    assert!(s.record_internal(1, b1.hash, &[internal(&b1, 3, 0), internal(&b1, 4, 1)]).unwrap());
    assert_eq!(s.trace_cursor().unwrap(), 1);
    // Recording the same block again (a retry after a crash) adds nothing.
    assert!(s.record_internal(1, b1.hash, &[internal(&b1, 3, 0), internal(&b1, 4, 1)]).unwrap());
    let native = TransferQuery { token_type: Some(TokenType::Native), ..Default::default() };
    assert_eq!(s.cold().transfers(BOB, &native).unwrap().total, 2);

    // A block that isn't indexed with that hash is refused.
    assert!(!s.record_internal(2, hash(9, 2), &[]).unwrap());
    assert!(!s.record_internal(3, hash(0, 3), &[]).unwrap());
    assert_eq!(s.trace_cursor().unwrap(), 1);
}

#[test]
fn reverting_traced_blocks_moves_the_trace_cursor_back() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
    s.apply(&[b1.clone(), b2.clone()], &state_at(&b2), 0).unwrap();
    assert!(s.record_internal(1, b1.hash, &[internal(&b1, 3, 0)]).unwrap());
    assert!(s.record_internal(2, b2.hash, &[internal(&b2, 5, 0)]).unwrap());

    s.revert(&[2], &state_at(&b1)).unwrap();
    assert_eq!(s.trace_cursor().unwrap(), 1);
    let native = TransferQuery { token_type: Some(TokenType::Native), ..Default::default() };
    let left: Vec<_> = s.cold().transfers(BOB, &native).unwrap().transfers.iter().map(|t| t.block_number).collect();
    assert_eq!(left, vec![1], "block 2's internal transfers went with it");
}

/// A seed applies balances only, resumably, and indexing then continues after its block, with
/// history from there on.
#[test]
fn a_seed_sets_balances_then_indexing_continues_after_it() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    // the seed: blocks 1 and 2's balance changes, in two steps
    let (b1, b2) = (block(1, 10, 0), block(2, 20, 0));
    s.seed(&b1.deltas, 1).unwrap();
    assert_eq!(s.seed_cursor().unwrap(), Some(1));
    s.seed(&b2.deltas, 2).unwrap();
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(30));
    assert!(s.hot().sync_state().unwrap().is_none(), "not indexing yet");
    assert!(history(&s).is_empty(), "a seed writes no history");

    let end = SyncState { chain_id: CHAIN, start_block: 2, last_block: 2, last_hash: b2.hash, ..Default::default() };
    s.finish_seed(&end, b2.parent_hash).unwrap();
    assert_eq!(s.seed_cursor().unwrap(), None);
    assert!(s.seed(&b1.deltas, 3).is_err(), "no seeding once indexing");
    assert_eq!(s.hot().block_hash(2).unwrap().map(|(h, _)| h), Some(b2.hash));

    // indexing continues at block 3, on the seeded balances
    let b3 = block(3, 5, 0);
    s.apply(std::slice::from_ref(&b3), &SyncState { start_block: 2, ..state_at(&b3) }, 0).unwrap();
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(35));
    assert_eq!(history(&s), vec![(3, U256::from(5))], "history from the seed's end on");

    // reopened, the same
    drop(s);
    let s = open(&dir);
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(35));
}

/// A windowed store writes no history for blocks already older than the window, and prunes
/// what ages out of it, keeping balances.
#[test]
fn windowed_history_drops_old_blocks_and_keeps_balances() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let at = |number: u64, timestamp: u64| IndexedBlock { timestamp, ..block(number, number * 10, 0) };
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    s.set_history_window(Some(std::time::Duration::from_secs(3_600)));
    // block 1 is two hours old: no history; blocks 2 and 3 are recent
    let (b1, b2, b3) = (at(1, now - 7_200), at(2, now - 1_800), at(3, now - 60));
    s.apply(&[b1, b2.clone()], &state_at(&b2), 0).unwrap();
    assert_eq!(history(&s), vec![(2, U256::from(20))]);
    s.apply(std::slice::from_ref(&b3), &state_at(&b3), 0).unwrap();
    assert_eq!(history(&s), vec![(3, U256::from(30)), (2, U256::from(20))]);
    assert_eq!(s.hot().erc20_balance(BOB, USDC).unwrap(), U256::from(60), "balances keep everything");

    // the window shrinks: block 2 ages out; the head's block stays
    s.set_history_window(Some(std::time::Duration::from_secs(600)));
    assert_eq!(s.prune_history().unwrap(), 1);
    assert_eq!(history(&s), vec![(3, U256::from(30))]);
    assert_eq!(s.cold().cursor().unwrap(), Some((3, b3.hash)));
    // no window: nothing pruned
    s.set_history_window(None);
    assert_eq!(s.prune_history().unwrap(), 0);
}
