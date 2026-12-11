use alloy_primitives::{Address, B256, I256, U256, address};
use megarpc_types::{BalanceDelta, ChainId, IndexedBlock, SyncState, TokenType};
use proptest::prelude::*;

use super::{BalanceSource, HotStore, StoreEvent};

const CHAIN: ChainId = ChainId::evm(1);
const OWNER: Address = address!("0xaaaa000000000000000000000000000000000001");
const OTHER: Address = address!("0xbbbb000000000000000000000000000000000001");
const THIRD: Address = address!("0xcccc000000000000000000000000000000000001");
const TOKEN: Address = address!("0xdddd000000000000000000000000000000000001");
const TOKEN2: Address = address!("0xdddd000000000000000000000000000000000002");

fn store() -> (tempfile::TempDir, HotStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = HotStore::open(dir.path(), CHAIN, 8).unwrap();
    (dir, store)
}

fn i(v: i64) -> I256 {
    I256::try_from(v).unwrap()
}

fn delta(owner: Address, token_type: TokenType, token: Address, id: Option<u64>, d: i64) -> BalanceDelta {
    BalanceDelta {
        chain_id: CHAIN,
        owner,
        token_address: token,
        token_id: id.map(U256::from),
        token_type,
        delta: i(d),
        block_number: 0,
    }
}

fn block(number: u64, deltas: Vec<BalanceDelta>) -> IndexedBlock {
    IndexedBlock {
        chain_id: CHAIN,
        number,
        hash: B256::with_last_byte(number as u8),
        parent_hash: B256::with_last_byte(number.saturating_sub(1) as u8),
        deltas: deltas.into_iter().map(|d| BalanceDelta { block_number: number, ..d }).collect(),
        ..Default::default()
    }
}

fn state(last_block: u64) -> SyncState {
    SyncState { chain_id: CHAIN, last_block, last_hash: B256::with_last_byte(last_block as u8), ..Default::default() }
}

fn apply(s: &HotStore, blocks: Vec<IndexedBlock>) {
    let last = blocks.last().unwrap().number;
    s.apply_blocks(&blocks, &state(last), 0).unwrap();
}

#[test]
fn native_balance_set_get() {
    let (_d, s) = store();
    apply(&s, vec![block(1, vec![delta(OWNER, TokenType::Native, Address::ZERO, None, 1_000_000)])]);
    assert_eq!(s.native_balance(OWNER).unwrap(), U256::from(1_000_000));
    assert_eq!(s.native_balance(OTHER).unwrap(), U256::ZERO);
}

#[test]
fn erc20_balance_set_get() {
    let (_d, s) = store();
    apply(&s, vec![block(1, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 500)])]);
    assert_eq!(s.erc20_balance(OWNER, TOKEN).unwrap(), U256::from(500));
    apply(&s, vec![block(2, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, -500)])]);
    assert_eq!(s.erc20_balance(OWNER, TOKEN).unwrap(), U256::ZERO);
    assert!(s.tokens_for_owner(OWNER).unwrap().is_empty(), "a zero balance is unlisted");
}

#[test]
fn erc721_owner_follows_transfers() {
    let (_d, s) = store();
    apply(&s, vec![block(1, vec![delta(OWNER, TokenType::Erc721, TOKEN, Some(42), 1)])]);
    assert_eq!(s.erc721_owner(TOKEN, U256::from(42)).unwrap(), Some(OWNER));
    apply(
        &s,
        vec![block(
            2,
            vec![
                delta(OWNER, TokenType::Erc721, TOKEN, Some(42), -1),
                delta(OTHER, TokenType::Erc721, TOKEN, Some(42), 1),
            ],
        )],
    );
    assert_eq!(s.erc721_owner(TOKEN, U256::from(42)).unwrap(), Some(OTHER));
    assert_eq!(s.erc721_owner(TOKEN, U256::from(43)).unwrap(), None);
}

#[test]
fn erc1155_balances_accumulate_and_list() {
    let (_d, s) = store();
    for n in 1..=3 {
        apply(&s, vec![block(n, vec![delta(OWNER, TokenType::Erc1155, TOKEN, Some(7), 10)])]);
    }
    assert_eq!(s.erc1155_balance(OWNER, TOKEN, U256::from(7)).unwrap(), U256::from(30));
    let held = s.erc1155_for_owner(OWNER).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].token_id, held[0].balance), (U256::from(7), U256::from(30)));
    apply(&s, vec![block(4, vec![delta(OWNER, TokenType::Erc1155, TOKEN, Some(7), -30)])]);
    assert!(s.erc1155_for_owner(OWNER).unwrap().is_empty());
}

#[test]
fn an_erc1155_going_negative_is_answered_from_state_and_stays_listed() {
    let (_d, s) = store();
    apply(&s, vec![block(1, vec![delta(OWNER, TokenType::Erc1155, TOKEN, Some(7), 10)])]);
    // 5 leave an owner the logs never paid
    let report =
        s.apply_blocks(&[block(2, vec![delta(OTHER, TokenType::Erc1155, TOKEN, Some(7), -5)])], &state(2), 0).unwrap();
    assert!(report.switched_to_state_query.contains(&TOKEN));
    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::StateQuery);
    assert_eq!(s.erc1155_balance(OTHER, TOKEN, U256::from(7)).unwrap(), U256::ZERO, "a negative total reads as zero");
    // listed, for the state to say what it holds
    let listed = s.erc1155_for_owner(OTHER).unwrap();
    assert_eq!(
        listed.iter().map(|p| (p.token_address, p.token_id, p.balance)).collect::<Vec<_>>(),
        vec![(TOKEN, U256::from(7), U256::ZERO)]
    );
    assert_eq!(s.erc1155_for_owner(OWNER).unwrap()[0].balance, U256::from(10));

    // reverted, the position goes; the token stays answered from state
    s.revert_blocks(&[2], &state(1)).unwrap();
    assert!(s.erc1155_for_owner(OTHER).unwrap().is_empty());
    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::StateQuery);
}

#[test]
fn a_seed_answers_from_state_a_token_that_dips_and_recovers_within_it() {
    let (_d, s) = store();
    let at = |n: u64, d: BalanceDelta| BalanceDelta { block_number: n, ..d };
    let deltas = vec![
        // TOKEN: below zero after block 1, back to zero after block 2
        at(1, delta(OWNER, TokenType::Erc20, TOKEN, None, -5)),
        at(2, delta(OWNER, TokenType::Erc20, TOKEN, None, 5)),
        // TOKEN2's position: paid before it's spent, never below zero
        at(1, delta(OWNER, TokenType::Erc1155, TOKEN2, Some(1), 5)),
        at(2, delta(OWNER, TokenType::Erc1155, TOKEN2, Some(1), -5)),
    ];
    let report = s.seed(&deltas, 2).unwrap();
    assert_eq!(report.switched_to_state_query.into_iter().collect::<Vec<_>>(), vec![TOKEN]);
    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::StateQuery);
    assert_eq!(s.balance_source(TOKEN2).unwrap(), BalanceSource::Logs);
    assert_eq!(s.get(&super::keys::erc20_balance(CHAIN, OWNER, TOKEN)).unwrap(), None, "the sum is zero");

    // an ERC-1155 that dips does too, from the balance before the seed's blocks
    let deltas = vec![
        at(3, delta(OWNER, TokenType::Erc1155, TOKEN2, Some(1), -2)),
        at(4, delta(OWNER, TokenType::Erc1155, TOKEN2, Some(1), 2)),
    ];
    s.seed(&deltas, 4).unwrap();
    assert_eq!(s.balance_source(TOKEN2).unwrap(), BalanceSource::StateQuery);
}

#[test]
fn tokens_for_owner_lists_positive_erc20s() {
    let (_d, s) = store();
    apply(
        &s,
        vec![block(
            1,
            vec![
                delta(OWNER, TokenType::Erc20, TOKEN, None, 100),
                delta(OWNER, TokenType::Erc20, TOKEN2, None, 200),
                delta(OTHER, TokenType::Erc20, TOKEN, None, 5),
            ],
        )],
    );
    let tokens = s.tokens_for_owner(OWNER).unwrap();
    let held: Vec<_> = tokens.iter().map(|t| (t.token_address, t.balance)).collect();
    assert_eq!(held, vec![(TOKEN, U256::from(100)), (TOKEN2, U256::from(200))]);
}

#[test]
fn nfts_for_owner_lists_holdings() {
    let (_d, s) = store();
    apply(
        &s,
        vec![block(
            5,
            vec![
                delta(OWNER, TokenType::Erc721, TOKEN, Some(1), 1),
                delta(OWNER, TokenType::Erc721, TOKEN, Some(2), 1),
                delta(OTHER, TokenType::Erc721, TOKEN, Some(3), 1),
            ],
        )],
    );
    let nfts = s.nfts_for_owner(OWNER).unwrap();
    assert_eq!(nfts.len(), 2);
    assert!(nfts.iter().all(|n| n.block_number == 5 && n.token_address == TOKEN));
}

#[test]
fn applied_blocks_keep_hashes_revert_data_and_state() {
    let (_d, s) = store();
    let b = block(9, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 1)]);
    s.apply_blocks(std::slice::from_ref(&b), &state(9), 0).unwrap();
    assert_eq!(s.block_hash(9).unwrap(), Some((b.hash, b.parent_hash)));
    assert_eq!(s.block_hash(10).unwrap(), None);
    assert_eq!(s.revert_data(9).unwrap(), Some(b));
    assert_eq!(s.sync_state().unwrap(), Some(state(9)));

    let moved = SyncState { target_block: 100, is_syncing: true, ..state(9) };
    s.set_sync_state(&moved).unwrap();
    assert_eq!(s.sync_state().unwrap(), Some(moved));
}

#[test]
fn revert_restores_a_negative_erc20_exactly() {
    let (_d, s) = store();
    // 100 leaves an owner the index never saw receive it.
    let report =
        s.apply_blocks(&[block(1, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, -100)])], &state(1), 0).unwrap();
    assert!(report.switched_to_state_query.contains(&TOKEN));
    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::StateQuery);
    assert_eq!(s.erc20_balance(OWNER, TOKEN).unwrap(), U256::ZERO, "a negative total reads as zero");
    assert!(s.tokens_for_owner(OWNER).unwrap().is_empty());

    apply(&s, vec![block(2, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 30)])]);
    let reverted = s.revert_blocks(&[2, 1], &state(0)).unwrap();
    assert_eq!(reverted.iter().map(|b| b.number).collect::<Vec<_>>(), vec![2, 1]);

    assert_eq!(s.get(&super::keys::erc20_balance(CHAIN, OWNER, TOKEN)).unwrap(), None, "fully reverted");
    assert_eq!(s.block_hash(1).unwrap(), None);
    assert_eq!(s.block_hash(2).unwrap(), None);
    assert_eq!(s.sync_state().unwrap(), Some(state(0)));
}

#[test]
fn a_transfer_of_two_to_the_255_applies_and_reverts() {
    let (_d, s) = store();
    // a Transfer's value is any uint256: 2^255 is I256::MIN as a delta, for both sides
    let half = I256::from_raw(U256::from(1) << 255usize);
    let moved = |owner, d| BalanceDelta { delta: d, ..delta(owner, TokenType::Erc20, TOKEN, None, 0) };
    apply(&s, vec![block(1, vec![moved(OWNER, half.wrapping_neg()), moved(OTHER, half)])]);
    assert_eq!(s.get(&super::keys::erc20_balance(CHAIN, OWNER, TOKEN)).unwrap().map(|v| v.len()), Some(33));

    // the next block reads both back; the balances are sums mod 2^256
    let back = vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 1), delta(OTHER, TokenType::Erc20, TOKEN, None, -1)];
    apply(&s, vec![block(2, back)]);
    assert_eq!(s.erc20_balance(OWNER, TOKEN).unwrap(), U256::ZERO, "a negative total reads as zero");
    assert_eq!(s.erc20_balance(OTHER, TOKEN).unwrap(), I256::MAX.into_raw(), "2^255 - 1");

    s.revert_blocks(&[2, 1], &state(0)).unwrap();
    assert_eq!(s.get(&super::keys::erc20_balance(CHAIN, OWNER, TOKEN)).unwrap(), None, "fully reverted");
    assert_eq!(s.get(&super::keys::erc20_balance(CHAIN, OTHER, TOKEN)).unwrap(), None, "fully reverted");
}

#[test]
fn revert_data_is_pruned_below_the_given_block() {
    let (_d, s) = store();
    for n in 1..=5 {
        s.apply_blocks(&[block(n, vec![])], &state(n), n.saturating_sub(2)).unwrap();
    }
    for n in 1..=5 {
        assert_eq!(s.revert_data(n).unwrap().is_some(), n >= 3, "block {n}");
        assert!(s.block_hash(n).unwrap().is_some(), "hashes are kept");
    }
    assert!(matches!(s.revert_blocks(&[2], &state(1)), Err(crate::StoreError::NoRevertData(2))));

    // The prune floor survives a reopen.
    let path = _d.path().to_owned();
    drop(s);
    let s = HotStore::open(&path, CHAIN, 8).unwrap();
    assert_eq!(s.revert_floor.load(std::sync::atomic::Ordering::Relaxed), 3);
}

#[test]
fn erc721_handoffs_within_a_block() {
    let (_d, s) = store();
    let nft = |owner, d| delta(owner, TokenType::Erc721, TOKEN, Some(7), d);
    apply(&s, vec![block(1, vec![nft(OWNER, 1)])]);
    // OWNER -> OTHER, credit listed before the debit.
    apply(&s, vec![block(2, vec![nft(OTHER, 1), nft(OWNER, -1)])]);
    assert_eq!(s.erc721_owner(TOKEN, U256::from(7)).unwrap(), Some(OTHER));
    // OTHER -> OWNER -> THIRD: OWNER nets to zero.
    apply(&s, vec![block(3, vec![nft(THIRD, 1), nft(OWNER, 0), nft(OTHER, -1)])]);
    assert_eq!(s.erc721_owner(TOKEN, U256::from(7)).unwrap(), Some(THIRD));
    assert!(s.nfts_for_owner(OWNER).unwrap().is_empty());
    assert!(s.nfts_for_owner(OTHER).unwrap().is_empty());

    s.revert_blocks(&[3, 2], &state(1)).unwrap();
    assert_eq!(s.erc721_owner(TOKEN, U256::from(7)).unwrap(), Some(OWNER));
    assert_eq!(s.nfts_for_owner(OWNER).unwrap().len(), 1);
}

#[test]
fn a_stale_erc721_debit_keeps_the_real_owner() {
    let (_d, s) = store();
    apply(&s, vec![block(1, vec![delta(OTHER, TokenType::Erc721, TOKEN, Some(9), 1)])]);
    // A debit for an owner the index never credited (incomplete history).
    apply(&s, vec![block(2, vec![delta(OWNER, TokenType::Erc721, TOKEN, Some(9), -1)])]);
    assert_eq!(s.erc721_owner(TOKEN, U256::from(9)).unwrap(), Some(OTHER));
}

#[test]
fn blocks_in_one_batch_see_each_others_changes() {
    let (_d, s) = store();
    let b1 = block(1, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 100)]);
    let b2 = block(2, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, -40)]);
    let b3 = block(3, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 15)]);
    s.apply_blocks(&[b1, b2, b3], &state(3), 0).unwrap();
    assert_eq!(s.erc20_balance(OWNER, TOKEN).unwrap(), U256::from(75));
    assert!(s.balance_source(TOKEN).unwrap() == BalanceSource::Logs);
}

#[test]
fn rejects_blocks_for_another_chain() {
    let (_d, s) = store();
    let mut b = block(1, vec![]);
    b.chain_id = ChainId::evm(10);
    assert!(s.apply_blocks(&[b], &state(1), 0).is_err());
}

#[test]
fn small_settings_round_trip() {
    let (_d, s) = store();
    assert_eq!(s.contract_kind(TOKEN).unwrap(), None);
    s.set_contract_kind(TOKEN, TokenType::Erc721).unwrap();
    assert_eq!(s.contract_kind(TOKEN).unwrap(), Some(TokenType::Erc721));

    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::Logs);
    s.set_balance_source(TOKEN, BalanceSource::StateQuery).unwrap();
    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::StateQuery);
    s.set_balance_source(TOKEN, BalanceSource::Logs).unwrap();
    assert_eq!(s.balance_source(TOKEN).unwrap(), BalanceSource::Logs);

    assert_eq!(s.trace_cursor().unwrap(), None);
    s.set_trace_cursor(1234).unwrap();
    assert_eq!(s.trace_cursor().unwrap(), Some(1234));
}

fn arb_delta() -> impl Strategy<Value = BalanceDelta> {
    let owner = prop::sample::select(vec![OWNER, OTHER, THIRD]);
    let token = prop::sample::select(vec![TOKEN, TOKEN2]);
    let kind = prop::sample::select(vec![TokenType::Native, TokenType::Erc20, TokenType::Erc721, TokenType::Erc1155]);
    (owner, token, kind, -50i64..50, 0u64..3).prop_map(|(owner, token, kind, d, id)| {
        let d = if kind == TokenType::Erc721 { d.signum() } else { d };
        delta(owner, kind, token, (kind == TokenType::Erc721 || kind == TokenType::Erc1155).then_some(id), d)
    })
}

/// Collapses deltas to one per key, as the indexer produces them.
fn per_key(deltas: Vec<BalanceDelta>) -> Vec<BalanceDelta> {
    let mut merged: Vec<BalanceDelta> = Vec::new();
    for d in deltas {
        match merged.iter_mut().find(|m| {
            (m.owner, m.token_address, m.token_id, m.token_type) == (d.owner, d.token_address, d.token_id, d.token_type)
        }) {
            Some(m) => m.delta += d.delta,
            None => merged.push(d),
        }
    }
    merged
}

/// Every balance, signed total and listing the arbitrary deltas can touch, and where each token is
/// answered from.
fn fungible_view(s: &HotStore) -> Vec<String> {
    let mut out = Vec::new();
    for owner in [OWNER, OTHER, THIRD] {
        for token in [TOKEN, TOKEN2] {
            out.push(format!("erc20 {owner} {token} {}", s.erc20_balance(owner, token).unwrap()));
            for id in 0..3 {
                out.push(format!(
                    "erc1155 {owner} {token} {id} {}",
                    s.erc1155_balance(owner, token, U256::from(id)).unwrap()
                ));
            }
        }
        out.push(format!("native {owner} {}", s.native_balance(owner).unwrap()));
        out.push(format!(
            "listed {owner} {:?} {:?}",
            s.tokens_for_owner(owner).unwrap(),
            s.erc1155_for_owner(owner).unwrap()
        ));
    }
    for token in [TOKEN, TOKEN2] {
        out.push(format!("source {token} {:?}", s.balance_source(token).unwrap()));
    }
    out.push(format!("{:?} {:?}", s.erc20_page(None, 1_000).unwrap(), s.erc1155_page(None, 1_000).unwrap()));
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// A seed answers from state exactly the tokens applying its blocks one by one does: one
    /// holding per token, so whether a token switches is up to whether its holding dips.
    #[test]
    fn a_seed_answers_from_state_the_tokens_its_blocks_one_by_one_do(
        base in prop::collection::vec(0i64..50, 4),
        steps in prop::collection::vec(prop::collection::vec(-50i64..50, 4), 1..6),
        kind in prop::sample::select(vec![TokenType::Erc20, TokenType::Erc1155]),
    ) {
        let tokens: Vec<Address> = (0..4u8).map(|i| Address::with_last_byte(0xd0 + i)).collect();
        let id = (kind == TokenType::Erc1155).then_some(0);
        let at = |number: u64, amounts: &[i64]| {
            block(number, tokens.iter().zip(amounts).filter(|(_, a)| **a != 0).map(|(t, a)| delta(OWNER, kind, *t, id, *a)).collect())
        };
        let base = at(1, &base);
        let blocks: Vec<_> = steps.iter().enumerate().map(|(i, amounts)| at(i as u64 + 2, amounts)).collect();
        let last = blocks.last().unwrap().number;

        let (_d1, applied) = store();
        for b in std::iter::once(&base).chain(&blocks) {
            applied.apply_blocks(std::slice::from_ref(b), &state(b.number), 0).unwrap();
        }
        let (_d2, seeded) = store();
        seeded.seed(&base.deltas, 1).unwrap();
        seeded.seed(&blocks.iter().flat_map(|b| b.deltas.clone()).collect::<Vec<_>>(), last).unwrap();

        for token in &tokens {
            prop_assert_eq!(seeded.balance_source(*token).unwrap(), applied.balance_source(*token).unwrap(), "{}", token);
        }
        prop_assert_eq!(seeded.erc20_page(None, 100).unwrap(), applied.erc20_page(None, 100).unwrap());
        prop_assert_eq!(seeded.erc1155_page(None, 100).unwrap(), applied.erc1155_page(None, 100).unwrap());
    }

    /// A seed of blocks' changes ends where applying the blocks one by one does: the same
    /// balances and listings, and the same tokens answered from state.
    #[test]
    fn a_seed_ends_where_its_blocks_applied_one_by_one_do(
        base in prop::collection::vec(arb_delta(), 0..12),
        blocks in prop::collection::vec(prop::collection::vec(arb_delta(), 0..12), 1..6),
    ) {
        let fungible = |deltas: Vec<BalanceDelta>| -> Vec<BalanceDelta> {
            per_key(deltas).into_iter().filter(|d| d.token_type != TokenType::Erc721).collect()
        };
        // holdings start non-negative, so which tokens end up answered from state is up to the blocks
        let base = block(1, fungible(base).into_iter().map(|d| BalanceDelta { delta: d.delta.abs(), ..d }).collect());
        let blocks: Vec<_> =
            blocks.into_iter().enumerate().map(|(i, deltas)| block(i as u64 + 2, fungible(deltas))).collect();
        let last = blocks.last().unwrap().number;

        let (_d1, applied) = store();
        applied.apply_blocks(&[base.clone()], &state(1), 0).unwrap();
        for b in &blocks {
            applied.apply_blocks(std::slice::from_ref(b), &state(b.number), 0).unwrap();
        }

        let (_d2, seeded) = store();
        seeded.seed(&base.deltas, 1).unwrap();
        let in_order: Vec<BalanceDelta> = blocks.iter().flat_map(|b| b.deltas.clone()).collect();
        seeded.seed(&in_order, last).unwrap();

        prop_assert_eq!(fungible_view(&seeded), fungible_view(&applied));
    }

    /// Applying blocks and reverting them leaves every fungible balance as it was.
    #[test]
    fn apply_then_revert_is_the_identity(
        base in prop::collection::vec(arb_delta(), 0..12),
        blocks in prop::collection::vec(prop::collection::vec(arb_delta(), 0..12), 1..5),
    ) {
        let (_d, s) = store();
        let base: Vec<_> = per_key(base).into_iter().filter(|d| d.token_type != TokenType::Erc721).collect();
        s.apply_blocks(&[block(1, base)], &state(1), 0).unwrap();

        let snapshot = |s: &HotStore| {
            let mut out = Vec::new();
            for owner in [OWNER, OTHER, THIRD] {
                for token in [TOKEN, TOKEN2] {
                    out.push(s.erc20_balance(owner, token).unwrap());
                    for id in 0..3 {
                        out.push(s.erc1155_balance(owner, token, U256::from(id)).unwrap());
                    }
                }
                out.push(s.native_balance(owner).unwrap());
            }
            out
        };
        let before = snapshot(&s);

        let blocks: Vec<_> = blocks
            .into_iter()
            .enumerate()
            .map(|(i, deltas)| {
                let deltas = per_key(deltas).into_iter().filter(|d| d.token_type != TokenType::Erc721).collect();
                block(i as u64 + 2, deltas)
            })
            .collect();
        let numbers: Vec<u64> = blocks.iter().rev().map(|b| b.number).collect();
        s.apply_blocks(&blocks, &state(*numbers.first().unwrap()), 0).unwrap();
        s.revert_blocks(&numbers, &state(1)).unwrap();

        prop_assert_eq!(snapshot(&s), before);
    }
}

#[test]
fn positions_page_in_key_order_and_corrections_replace_them() {
    let (_d, s) = store();
    apply(
        &s,
        vec![block(
            1,
            vec![
                delta(OWNER, TokenType::Erc20, TOKEN, None, 5),
                delta(OWNER, TokenType::Erc20, TOKEN2, None, -3),
                delta(OTHER, TokenType::Erc20, TOKEN, None, 7),
                delta(OWNER, TokenType::Erc721, TOKEN, Some(9), 1),
                delta(OTHER, TokenType::Erc1155, TOKEN2, Some(4), 2),
            ],
        )],
    );
    let all = s.erc20_page(None, 10).unwrap();
    assert_eq!(all, vec![(OWNER, TOKEN, i(5)), (OWNER, TOKEN2, i(-3)), (OTHER, TOKEN, i(7))]);
    // Pages resume after the last key seen.
    assert_eq!(s.erc20_page(None, 2).unwrap(), all[..2]);
    assert_eq!(s.erc20_page(Some((OWNER, TOKEN2)), 2).unwrap(), all[2..]);
    assert_eq!(s.erc721_page(None, 10).unwrap(), vec![(TOKEN, U256::from(9), OWNER)]);
    assert_eq!(s.erc1155_page(None, 10).unwrap(), vec![(OTHER, TOKEN2, U256::from(4), i(2))]);

    s.correct_erc20(OWNER, TOKEN2, U256::from(11)).unwrap();
    assert_eq!(s.erc20_balance(OWNER, TOKEN2).unwrap(), U256::from(11));
    assert!(s.tokens_for_owner(OWNER).unwrap().iter().any(|t| t.token_address == TOKEN2));
    s.correct_erc20(OTHER, TOKEN, U256::ZERO).unwrap();
    assert!(s.tokens_for_owner(OTHER).unwrap().is_empty());

    s.correct_erc721(TOKEN, U256::from(9), Some(THIRD), 2).unwrap();
    assert_eq!(s.erc721_owner(TOKEN, U256::from(9)).unwrap(), Some(THIRD));
    assert!(s.nfts_for_owner(OWNER).unwrap().is_empty());
    assert_eq!(s.nfts_for_owner(THIRD).unwrap()[0].block_number, 2);
    s.correct_erc721(TOKEN, U256::from(9), None, 2).unwrap();
    assert!(s.erc721_page(None, 10).unwrap().is_empty());
    assert!(s.nfts_for_owner(THIRD).unwrap().is_empty());

    s.correct_erc1155(OTHER, TOKEN2, U256::from(4), U256::from(6)).unwrap();
    assert_eq!(s.erc1155_balance(OTHER, TOKEN2, U256::from(4)).unwrap(), U256::from(6));
}

#[test]
fn a_token_answered_from_state_is_reported_once() {
    let (_d, s) = store();
    let seq = s.change_seq();
    const NONE: Vec<Address> = Vec::new();
    let switched = |s: &HotStore, b: IndexedBlock| {
        let n = b.number;
        s.apply_blocks(&[b], &state(n), 0).unwrap().switched_to_state_query.into_iter().collect::<Vec<_>>()
    };
    // 100 leaves an owner the index never saw receive it: the token switches
    assert_eq!(switched(&s, block(1, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, -100)])), vec![TOKEN]);
    // its running totals stay negative, or go negative, as it goes on moving: nothing switches
    assert_eq!(switched(&s, block(2, vec![delta(OWNER, TokenType::Erc20, TOKEN, None, 30)])), NONE);
    assert_eq!(switched(&s, block(3, vec![delta(OTHER, TokenType::Erc20, TOKEN, None, -1)])), NONE);
    // the same for an ERC-1155's positions
    assert_eq!(switched(&s, block(4, vec![delta(OWNER, TokenType::Erc1155, TOKEN2, Some(7), -5)])), vec![TOKEN2]);
    assert_eq!(switched(&s, block(5, vec![delta(OWNER, TokenType::Erc1155, TOKEN2, Some(7), -5)])), NONE);
    assert_eq!(switched(&s, block(6, vec![delta(OTHER, TokenType::Erc1155, TOKEN2, Some(7), -1)])), NONE);

    // so followers are told to read a token's holders again only when it switches
    let (events, _) = s.changes_since(seq, usize::MAX).unwrap().unwrap();
    let switches: Vec<(u64, Vec<Address>)> = events
        .windows(2)
        .filter_map(|w| match w {
            [StoreEvent::Applied { number, .. }, StoreEvent::Switched { tokens }] => Some((*number, tokens.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(switches, vec![(1, vec![TOKEN]), (4, vec![TOKEN2])], "{events:?}");
    assert_eq!(events.iter().filter(|e| matches!(e, StoreEvent::Switched { .. })).count(), 2);
    assert!(!events.contains(&StoreEvent::Reset));
}

#[test]
fn a_switched_tokens_holders_are_found() {
    let (_d, s) = store();
    apply(
        &s,
        vec![block(
            1,
            vec![
                delta(OWNER, TokenType::Erc20, TOKEN, None, 5),
                delta(OTHER, TokenType::Erc20, TOKEN2, None, 5),
                delta(THIRD, TokenType::Erc1155, TOKEN2, Some(9), 1),
                // an NFT isn't a balance a state read answers
                delta(THIRD, TokenType::Erc721, TOKEN, Some(1), 1),
            ],
        )],
    );
    let holders = |tokens: &[Address]| s.holders_of(&tokens.iter().copied().collect()).unwrap();
    assert_eq!(holders(&[TOKEN]), [OWNER].into());
    assert_eq!(holders(&[TOKEN2]), [OTHER, THIRD].into());
    assert_eq!(holders(&[TOKEN, TOKEN2]), [OWNER, OTHER, THIRD].into());
    assert!(holders(&[]).is_empty());

    // setting a token's source tells followers once, and only when it changes
    let seq = s.change_seq();
    s.set_balance_source(TOKEN, BalanceSource::StateQuery).unwrap();
    s.set_balance_source(TOKEN, BalanceSource::StateQuery).unwrap();
    s.set_balance_source(TOKEN, BalanceSource::Logs).unwrap();
    let (events, _) = s.changes_since(seq, usize::MAX).unwrap().unwrap();
    assert_eq!(
        events,
        vec![StoreEvent::Switched { tokens: vec![TOKEN] }, StoreEvent::Switched { tokens: vec![TOKEN] }]
    );
}

#[test]
fn followers_see_every_holdings_change_in_order() {
    let (_dir, store) = store();
    let seq = store.change_seq();
    let (alice, bob, token) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(9));
    store.correct_erc20(alice, token, U256::from(5)).unwrap();
    store.correct_erc721(token, U256::from(1), Some(bob), 3).unwrap();
    store.correct_erc721(token, U256::from(1), Some(alice), 4).unwrap();
    let (events, next) = store.changes_since(seq, usize::MAX).unwrap().unwrap();
    assert_eq!(
        events,
        vec![
            StoreEvent::Corrected { owners: vec![alice] },
            StoreEvent::Corrected { owners: vec![bob] },
            StoreEvent::Corrected { owners: vec![bob, alice] },
        ]
    );
    assert_eq!(next, seq + 3);
    assert_eq!(store.changes_since(next, usize::MAX).unwrap().unwrap().0, vec![]);
    assert!(store.changes_since(next + 1, usize::MAX).unwrap().is_none(), "a sequence number not reached yet");
    // read a few at a time
    let (some, after) = store.changes_since(seq, 2).unwrap().unwrap();
    assert_eq!((some.len(), after), (2, seq + 2));
    assert_eq!(store.changes_since(after, 2).unwrap().unwrap().0.len(), 1);
}

#[test]
fn the_change_log_survives_restarts_and_keeps_its_newest_events() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, token) = (Address::repeat_byte(1), Address::repeat_byte(9));
    let (id, next) = {
        let mut store = HotStore::open(dir.path(), CHAIN, 8).unwrap();
        store.set_log_capacity(5);
        for n in 0..8u64 {
            store.correct_erc20(alice, token, U256::from(n + 1)).unwrap();
        }
        // the three oldest are gone: a follower that far behind starts over
        assert!(store.changes_since(2, 100).unwrap().is_none());
        assert_eq!(store.changes_since(3, 100).unwrap().unwrap().0.len(), 5);
        (store.change_log_id(), store.change_seq())
    };
    assert_eq!(next, 8);
    let mut store = HotStore::open(dir.path(), CHAIN, 8).unwrap();
    store.set_log_capacity(5);
    assert_eq!(store.change_log_id(), id, "the same store, the same log");
    assert_eq!(store.change_seq(), 8);
    assert!(store.changes_since(2, 100).unwrap().is_none());
    let (events, after) = store.changes_since(3, 100).unwrap().unwrap();
    assert_eq!(events, vec![StoreEvent::Corrected { owners: vec![alice] }; 5]);
    assert_eq!(after, 8);
    // numbering goes on from where it was
    store.correct_erc20(alice, token, U256::from(1)).unwrap();
    assert_eq!(store.changes_since(8, 100).unwrap().unwrap().1, 9);
    assert!(store.changes_since(3, 100).unwrap().is_none());
    // another store has another log
    let other = tempfile::tempdir().unwrap();
    assert_ne!(HotStore::open(other.path(), CHAIN, 8).unwrap().change_log_id(), id);
}

#[test]
fn owners_are_walked_once_each_in_order() {
    let (_dir, store) = store();
    let (a, b, c, d) =
        (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3), Address::repeat_byte(4));
    let token = Address::repeat_byte(9);
    for t in 0..5u8 {
        store.correct_erc20(c, Address::repeat_byte(0x10 + t), U256::from(1)).unwrap();
    }
    store.correct_erc20(a, token, U256::from(5)).unwrap();
    store.correct_erc721(token, U256::from(1), Some(b), 3).unwrap();
    store.correct_erc1155(d, token, U256::from(2), U256::from(7)).unwrap();
    store.correct_erc1155(a, token, U256::from(2), U256::from(7)).unwrap();
    assert_eq!(store.owners_after(None, 10).unwrap(), vec![a, b, c, d]);
    assert_eq!(store.owners_after(None, 2).unwrap(), vec![a, b]);
    assert_eq!(store.owners_after(Some(b), 10).unwrap(), vec![c, d]);
    assert_eq!(store.owners_after(Some(d), 10).unwrap(), Vec::<Address>::new());
}

#[test]
fn every_owners_holdings_come_in_one_pass_in_address_order() {
    let (dir, s) = store();
    apply(
        &s,
        vec![block(
            1,
            vec![
                // THIRD: an ERC-1155 position and an NFT; OTHER: an ERC-20 sent away again
                delta(THIRD, TokenType::Erc1155, TOKEN, Some(0x1_0000), 300),
                delta(THIRD, TokenType::Erc721, TOKEN2, Some(7), 1),
                delta(OTHER, TokenType::Erc20, TOKEN, None, 5),
                delta(OTHER, TokenType::Erc20, TOKEN, None, -5),
                // OWNER: two ERC-20s, one overdrawn by the logs
                delta(OWNER, TokenType::Erc20, TOKEN, None, 1 << 40),
                delta(OWNER, TokenType::Erc20, TOKEN2, None, -3),
            ],
        )],
    );
    // read beside the store still open for writing, as another process would
    let reader = HotStore::open_read_only(dir.path(), CHAIN).unwrap();
    let mut seen = Vec::new();
    reader
        .for_each_owner(|h| {
            seen.push(h);
            Ok(())
        })
        .unwrap();
    let owner = super::OwnerHoldings { owner: OWNER, erc20: vec![(TOKEN, 6)], ..Default::default() };
    let third = super::OwnerHoldings {
        owner: THIRD,
        erc721: vec![(TOKEN2, 1)],
        erc1155: vec![(TOKEN, 3, 2)],
        ..Default::default()
    };
    // OTHER holds nothing any more, so it's left out
    assert_eq!(seen, vec![owner, third]);
    drop(s);
}
