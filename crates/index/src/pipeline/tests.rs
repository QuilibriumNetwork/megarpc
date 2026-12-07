use std::collections::HashMap;
use std::sync::Arc;

use alloy_primitives::{Address, Bytes, U256};
use async_trait::async_trait;
use megarpc_store::{BalanceSource, ChainStore};
use megarpc_types::{
    AccountDiff, BackendError, BlockRef, CallOutcome, ChainEvent, ContractCaller, ExecutedBlock, InternalTransfer,
    TokenType, TransferQuery, Uncle, Withdrawal,
};
use parking_lot::Mutex;

use super::*;
use crate::attribution::{DaoFork, EthereumAttribution};
use crate::testutil::*;

fn store(dir: &tempfile::TempDir) -> Arc<ChainStore> {
    Arc::new(ChainStore::open(CHAIN, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap())
}

fn pipeline(store: Arc<ChainStore>) -> IndexPipeline {
    IndexPipeline::new(PipelineConfig::new(CHAIN), store, None, None)
}

/// A block on `fork` whose single transaction moves `amount` USDC.
fn usdc_block(number: u64, fork: u8, from: Address, to: Address, amount: u64) -> ExecutedBlock {
    let mut t = tx(0, from, USDC);
    t.logs = vec![erc20_log(0, USDC, from, to, amount)];
    fork_block(number, fork, vec![t])
}

fn commit(blocks: Vec<ExecutedBlock>) -> ChainEvent {
    ChainEvent::Commit { blocks, finalized: None }
}

fn usdc(p: &IndexPipeline, owner: Address) -> U256 {
    p.store().hot().erc20_balance(owner, USDC).unwrap()
}

#[tokio::test]
async fn applies_committed_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline(store(&dir));
    let report = p
        .handle(commit(vec![usdc_block(1, 0, Address::ZERO, ALICE, 500), usdc_block(2, 0, ALICE, BOB, 200)]))
        .await
        .unwrap();
    assert_eq!(report.applied, 2);
    assert_eq!(report.tokens, [(USDC, TokenType::Erc20)].into());
    assert_eq!((usdc(&p, ALICE), usdc(&p, BOB)), (U256::from(300), U256::from(200)));
    let head = p.head().unwrap();
    assert_eq!((head.last_block, head.last_hash), (2, hash(0, 2)));
    let history = p.store().cold().transfers(ALICE, &TransferQuery::default()).unwrap();
    assert_eq!(history.total, 2);
}

#[tokio::test]
async fn rejects_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline(store(&dir));
    let err = p.handle(commit(vec![usdc_block(2, 0, ALICE, BOB, 1)])).await.unwrap_err();
    assert!(matches!(err, crate::IndexError::Gap { number: 2, last: 0 }), "{err}");
    assert_eq!(usdc(&p, BOB), U256::ZERO);
}

#[tokio::test]
async fn rejects_a_block_that_does_not_extend_the_indexed_chain() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline(store(&dir));
    p.handle(commit(vec![usdc_block(1, 0, Address::ZERO, ALICE, 5)])).await.unwrap();
    let mut orphan = usdc_block(2, 0, ALICE, BOB, 1);
    orphan.header.parent_hash = hash(9, 1);
    assert!(matches!(p.handle(commit(vec![orphan])).await, Err(crate::IndexError::ParentMismatch { .. })));
}

#[tokio::test]
async fn re_delivered_blocks_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = vec![usdc_block(1, 0, Address::ZERO, ALICE, 500), usdc_block(2, 0, ALICE, BOB, 200)];
    {
        let p = pipeline(store(&dir));
        p.handle(commit(blocks.clone())).await.unwrap();
    }
    // After a restart the execution extension resumes from our head, but
    // may hand us blocks we already have.
    let p = pipeline(store(&dir));
    let mut again = blocks;
    again.push(usdc_block(3, 0, BOB, CAROL, 50));
    let report = p.handle(commit(again)).await.unwrap();
    assert_eq!(report.applied, 1);
    assert_eq!((usdc(&p, ALICE), usdc(&p, BOB), usdc(&p, CAROL)), (U256::from(300), U256::from(150), U256::from(50)));
    assert_eq!(p.store().cold().transfers(BOB, &TransferQuery::default()).unwrap().total, 2);
}

#[tokio::test]
async fn a_different_block_at_an_indexed_height_replaces_it() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline(store(&dir));
    p.handle(commit(vec![usdc_block(1, 0, Address::ZERO, ALICE, 500), usdc_block(2, 0, ALICE, BOB, 200)]))
        .await
        .unwrap();

    let report = p.handle(commit(vec![usdc_block(2, 1, ALICE, CAROL, 300)])).await.unwrap();
    assert_eq!((report.reverted, report.applied), (1, 1));
    assert_eq!((usdc(&p, ALICE), usdc(&p, BOB), usdc(&p, CAROL)), (U256::from(200), U256::ZERO, U256::from(300)));
    assert_eq!(p.head().unwrap().last_hash, hash(1, 2));
}

#[tokio::test]
async fn revert_then_commit_follows_a_reorg() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline(store(&dir));
    let b1 = usdc_block(1, 0, Address::ZERO, ALICE, 500);
    let b2 = usdc_block(2, 0, ALICE, BOB, 200);
    let b3 = usdc_block(3, 0, BOB, CAROL, 100);
    p.handle(commit(vec![b1, b2.clone(), b3.clone()])).await.unwrap();

    // Revert newest first, including a block we never indexed (ignored).
    let report = p
        .handle(ChainEvent::Revert { blocks: vec![(4, hash(0, 4)), (3, b3.header.hash), (2, b2.header.hash)] })
        .await
        .unwrap();
    assert_eq!(report.reverted, 2);
    assert_eq!(usdc(&p, ALICE), U256::from(500));

    p.handle(commit(vec![usdc_block(2, 1, ALICE, CAROL, 10)])).await.unwrap();
    assert_eq!((usdc(&p, ALICE), usdc(&p, CAROL), usdc(&p, BOB)), (U256::from(490), U256::from(10), U256::ZERO));
    assert_eq!(p.store().cold().transfers(BOB, &TransferQuery::default()).unwrap().total, 0);
}

#[tokio::test]
async fn blocks_at_or_below_the_start_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PipelineConfig { start_block: 10, ..PipelineConfig::new(CHAIN) };
    let p = IndexPipeline::new(cfg, store(&dir), None, None);
    let mut b11 = usdc_block(11, 0, Address::ZERO, ALICE, 5);
    b11.header.parent_hash = hash(7, 10); // unknown; not checked at the start
    p.handle(commit(vec![usdc_block(10, 0, Address::ZERO, ALICE, 1), b11])).await.unwrap();
    assert_eq!(usdc(&p, ALICE), U256::from(5));
    assert_eq!(p.head().unwrap().start_block, 10);
}

#[tokio::test]
async fn large_commits_are_applied_in_batches() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PipelineConfig { max_batch_blocks: 3, ..PipelineConfig::new(CHAIN) };
    let p = IndexPipeline::new(cfg, store(&dir), None, None);
    let blocks: Vec<_> = (1..=10).map(|n| usdc_block(n, 0, Address::ZERO, ALICE, 1)).collect();
    assert_eq!(p.handle(commit(blocks)).await.unwrap().applied, 10);
    assert_eq!(usdc(&p, ALICE), U256::from(10));
}

#[tokio::test]
async fn a_negative_log_balance_switches_the_token_to_state_queries() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline(store(&dir));
    // A rebasing token: Alice spends more than any event gave her.
    let report = p.handle(commit(vec![usdc_block(1, 0, ALICE, BOB, 10)])).await.unwrap();
    assert_eq!(report.switched_to_state_query, [USDC].into());
    assert_eq!(p.store().hot().balance_source(USDC).unwrap(), BalanceSource::StateQuery);
}

/// Answers supportsInterface for a fixed set of ERC-721 contracts, reverts
/// for `reverts`, and counts calls.
#[derive(Default)]
struct FakeCaller {
    erc721: Vec<Address>,
    /// Pre-ERC-165 NFTs: answer `ownerOf` with Carol.
    owners: Vec<Address>,
    reverts: Vec<Address>,
    fail: Vec<Address>,
    calls: Mutex<HashMap<Address, u32>>,
}

#[async_trait]
impl ContractCaller for FakeCaller {
    async fn call(&self, to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        *self.calls.lock().entry(to).or_default() += 1;
        if self.fail.contains(&to) {
            return Err(BackendError::Unavailable("pruned".into()));
        }
        if self.reverts.contains(&to) {
            return Ok(CallOutcome::Revert(Bytes::new()));
        }
        let mut out = [0u8; 32];
        if self.erc721.contains(&to) && data[4..8] == [0x9a, 0x20, 0x48, 0x3d] {
            out[31] = 1;
        }
        if self.owners.contains(&to) && data[..4] == [0x63, 0x52, 0x21, 0x1e] {
            out[12..].copy_from_slice(CAROL.as_slice());
        }
        Ok(CallOutcome::Success(out.to_vec().into()))
    }
}

#[tokio::test]
async fn unindexed_transfers_are_classified_once_at_their_block() {
    let dir = tempfile::tempdir().unwrap();
    let (kitty, old_token, plain, broken) =
        (NFT, Address::repeat_byte(0x20), Address::repeat_byte(0x30), Address::repeat_byte(0x40));
    let caller = Arc::new(FakeCaller {
        erc721: vec![kitty],
        reverts: vec![old_token],
        fail: vec![broken],
        ..Default::default()
    });
    let p = IndexPipeline::new(PipelineConfig::new(CHAIN), store(&dir), Some(caller.clone()), None);

    let mut t = tx(0, ALICE, kitty);
    t.logs = vec![
        unindexed_log(0, kitty, ALICE, BOB, 7),
        unindexed_log(1, old_token, Address::ZERO, BOB, 100),
        unindexed_log(2, plain, Address::ZERO, BOB, 3),
        unindexed_log(3, kitty, BOB, CAROL, 7),
    ];
    p.handle(commit(vec![fork_block(1, 0, vec![t])])).await.unwrap();

    let hot = p.store().hot();
    assert_eq!(hot.erc721_owner(kitty, U256::from(7)).unwrap(), Some(CAROL));
    assert_eq!(hot.erc20_balance(BOB, old_token).unwrap(), U256::from(100));
    assert_eq!(hot.erc20_balance(BOB, plain).unwrap(), U256::from(3));
    assert_eq!(hot.contract_kind(kitty).unwrap(), Some(TokenType::Erc721));

    let mut t = tx(0, CAROL, kitty);
    t.logs = vec![unindexed_log(0, kitty, CAROL, ALICE, 7)];
    p.handle(commit(vec![fork_block(2, 0, vec![t])])).await.unwrap();
    assert_eq!(caller.calls.lock()[&kitty], 2, "final ID, then the draft ID; cached after");

    let mut t = tx(0, ALICE, broken);
    t.logs = vec![unindexed_log(0, broken, ALICE, BOB, 1)];
    assert!(p.handle(commit(vec![fork_block(3, 0, vec![t])])).await.is_err(), "no guessing when the call fails");
}

#[tokio::test]
async fn fully_indexed_transfers_from_fungible_tokens_are_amounts() {
    let dir = tempfile::tempdir().unwrap();
    // A 2016 token that indexed the amount, an NFT from before ERC-165, and
    // a standard ERC-721.
    let (early_token, early_nft, standard) =
        (Address::repeat_byte(0x50), Address::repeat_byte(0x60), Address::repeat_byte(0x70));
    let caller = Arc::new(FakeCaller {
        erc721: vec![standard],
        owners: vec![early_nft],
        reverts: vec![early_token],
        ..Default::default()
    });
    let p = IndexPipeline::new(PipelineConfig::new(CHAIN), store(&dir), Some(caller), None);
    let mut t = tx(0, ALICE, early_token);
    t.logs = vec![
        erc721_log(0, early_token, Address::ZERO, BOB, 500),
        erc721_log(1, early_nft, Address::ZERO, CAROL, 9),
        erc721_log(2, standard, Address::ZERO, BOB, 4),
    ];
    p.handle(commit(vec![fork_block(1, 0, vec![t])])).await.unwrap();

    let hot = p.store().hot();
    assert_eq!(hot.erc20_balance(BOB, early_token).unwrap(), U256::from(500));
    assert_eq!(hot.erc721_owner(early_token, U256::from(500)).unwrap(), None);
    assert_eq!(hot.erc721_owner(early_nft, U256::from(9)).unwrap(), Some(CAROL));
    assert_eq!(hot.erc721_owner(standard, U256::from(4)).unwrap(), Some(BOB));

    // With no state to ask, they're taken as ERC-721, as before.
    let dir = tempfile::tempdir().unwrap();
    let p = IndexPipeline::new(PipelineConfig::new(CHAIN), store(&dir), None, None);
    let mut t = tx(0, ALICE, early_token);
    t.logs = vec![erc721_log(0, early_token, Address::ZERO, BOB, 500)];
    p.handle(commit(vec![fork_block(1, 0, vec![t])])).await.unwrap();
    assert_eq!(p.store().hot().erc721_owner(early_token, U256::from(500)).unwrap(), Some(BOB));
}

#[tokio::test]
async fn deltas_mode_keeps_native_balances_from_transfers_and_attribution() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PipelineConfig { native_mode: NativeMode::Deltas, ..PipelineConfig::new(CHAIN) };
    let p = IndexPipeline::new(cfg, store(&dir), None, Some(Arc::new(EthereumAttribution::mainnet(None))));
    let mut t = tx(0, ALICE, BOB);
    t.value = U256::from(1_000);
    t.gas_used = 10;
    t.effective_gas_price = Some(U256::from(3));
    let mut b = fork_block(1, 0, vec![t]);
    b.header.coinbase = CAROL;
    b.header.base_fee = Some(U256::from(1));
    b.withdrawals = vec![Withdrawal { address: BOB, amount_gwei: 2, ..Default::default() }];
    p.handle(commit(vec![b])).await.unwrap();

    let hot = p.store().hot();
    // Alice's balance went negative (she was never credited); reads clamp.
    assert_eq!(hot.native_balance(ALICE).unwrap(), U256::ZERO);
    assert_eq!(hot.native_balance(BOB).unwrap(), U256::from(1_000 + 2_000_000_000u64));
    assert_eq!(hot.native_balance(CAROL).unwrap(), U256::from(20), "tip of 2 per gas");
}

fn diff(address: Address, before: u64, after: u64) -> AccountDiff {
    AccountDiff { address, before: U256::from(before), after: U256::from(after) }
}

#[test]
fn reconciliation_explains_fees_tips_withdrawals_and_internal_transfers() {
    let dir = tempfile::tempdir().unwrap();
    let p = IndexPipeline::new(
        PipelineConfig::new(CHAIN),
        store(&dir),
        None,
        Some(Arc::new(EthereumAttribution::mainnet(None))),
    );
    let mut t = tx(0, ALICE, BOB);
    t.value = U256::from(100);
    t.gas_used = 10;
    t.effective_gas_price = Some(U256::from(5));
    let mut b = fork_block(20_000_000, 0, vec![t]);
    b.header.coinbase = CAROL;
    b.header.base_fee = Some(U256::from(4));
    b.withdrawals = vec![Withdrawal { address: ALICE, amount_gwei: 1, ..Default::default() }];
    // Bob forwards 30 to Carol from inside the call.
    let internal = [InternalTransfer { tx_index: 0, seq: 0, from: BOB, to: CAROL, value: U256::from(30), burn: false }];
    b.account_diffs =
        vec![diff(ALICE, 1_000, 1_000 - 100 - 50 + 1_000_000_000), diff(BOB, 0, 70), diff(CAROL, 0, 30 + 10)];
    assert_eq!(p.reconcile(&b, &internal).unwrap(), 0);

    // Without the internal transfer, Bob and Carol don't add up.
    assert_eq!(p.reconcile(&b, &[]).unwrap(), 2);
    assert_eq!(p.store().cold().mismatch_count().unwrap(), 2);
}

#[test]
fn proof_of_work_rewards_and_uncles() {
    let attribution = EthereumAttribution::mainnet(None);
    let mut b = fork_block(5_000_000, 0, vec![]);
    b.header.difficulty = U256::from(1);
    b.header.coinbase = ALICE;
    b.uncles = vec![Uncle { number: 4_999_999, coinbase: BOB }];
    let changes = crate::attribution::FamilyAttribution::system_changes(&attribution, &b);
    let eth = |n: u128| I256::try_from(n).unwrap();
    // Byzantium: 3 ETH plus 1/32 per uncle; the uncle gets 7/8.
    assert_eq!(changes[&ALICE], eth(3_000_000_000_000_000_000 + 93_750_000_000_000_000));
    assert_eq!(changes[&BOB], eth(2_625_000_000_000_000_000));

    b.header.difficulty = U256::ZERO;
    assert!(
        crate::attribution::FamilyAttribution::system_changes(&attribution, &b).is_empty(),
        "no rewards after the merge"
    );

    b.header.number = 100;
    b.header.difficulty = U256::from(1);
    b.uncles.clear();
    let frontier = crate::attribution::FamilyAttribution::system_changes(&attribution, &b);
    assert_eq!(frontier[&ALICE], eth(5_000_000_000_000_000_000));
}

#[test]
fn the_dao_fork_moves_drained_balances_to_the_refund_contract() {
    let dir = tempfile::tempdir().unwrap();
    let dao = DaoFork { block: 1_920_000, drain: vec![ALICE, BOB], refund: CAROL };
    let p = IndexPipeline::new(
        PipelineConfig::new(CHAIN),
        store(&dir),
        None,
        Some(Arc::new(EthereumAttribution::mainnet(Some(dao)))),
    );
    let mut b = fork_block(1_920_000, 0, vec![]);
    b.account_diffs = vec![diff(ALICE, 10, 0), diff(BOB, 5, 0), diff(CAROL, 1, 16)];
    assert_eq!(p.reconcile(&b, &[]).unwrap(), 0);
}

use alloy_primitives::I256;
