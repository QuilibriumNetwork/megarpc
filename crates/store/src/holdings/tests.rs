use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::{B256, I256, U256};
use std::sync::Arc;

use alloy_primitives::Bytes;
use megarpc_types::{
    AccountId, Activity, AssetId, AssetInfo, ChainId, Holding, HoldingChange, HoldingsBlock, InscriptionId, OutPoint,
    RuneId, StateWrite, SyncState, Ticker, Utxo,
};

use super::{HoldingsStore, StateHoldings, keys};
use crate::StoreError;

const DAY: u64 = 86_400;
/// Block timestamps start here; `now` is passed explicitly.
const T0: u64 = 1_800_000_000;

fn store(window: Duration) -> (tempfile::TempDir, HoldingsStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::BITCOIN_REGTEST, 8, window).unwrap();
    (dir, store)
}

/// A locking script, as an account.
fn script(n: u8) -> AccountId {
    AccountId::new(vec![0x00, 0x14, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n])
}

fn outpoint(tx: u8, index: u32) -> OutPoint {
    OutPoint { txid: B256::repeat_byte(tx), index }
}

fn utxo(tx: u8, index: u32, account: &AccountId, value: u64, height: u64) -> Utxo {
    Utxo { outpoint: outpoint(tx, index), account: account.clone(), value, height, coinbase: false, covenant: None }
}

fn block(number: u64) -> HoldingsBlock {
    HoldingsBlock {
        number,
        hash: B256::with_last_byte(number as u8),
        parent_hash: B256::with_last_byte(number.saturating_sub(1) as u8),
        timestamp: T0 + number * 600,
        ..Default::default()
    }
}

fn state(last_block: u64) -> SyncState {
    SyncState { chain_id: ChainId::BITCOIN_REGTEST, last_block, ..Default::default() }
}

fn apply(s: &HoldingsStore, blocks: &[HoldingsBlock]) {
    let last = blocks.last().unwrap().number;
    s.apply_blocks(blocks, &state(last), 0, T0).unwrap();
}

fn native(s: &HoldingsStore, account: &AccountId) -> u64 {
    s.balance(account, &AssetId::Native).unwrap().to::<u64>()
}

fn delta(account: &AccountId, asset: AssetId, d: i64) -> HoldingChange {
    HoldingChange::Delta { account: account.clone(), asset, delta: I256::try_from(d).unwrap() }
}

/// Everything the store holds for the chain, leaving out the bookkeeping a revert legitimately
/// changes (block and undo records, sync state, meta).
fn contents(s: &HoldingsStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    s.db.iterator(rocksdb::IteratorMode::Start)
        .map(|item| item.unwrap())
        .filter(|(k, _)| ![keys::BLOCK, keys::UNDO, keys::SYNC_STATE, keys::META].contains(&k[0]))
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect()
}

#[test]
fn evm_chains_keep_their_own_stores() {
    let dir = tempfile::tempdir().unwrap();
    assert!(HoldingsStore::open(dir.path(), ChainId::ETHEREUM, 8, Duration::ZERO).is_err());
}

#[test]
fn native_balances_are_the_unspent_outputs() {
    let (_dir, s) = store(Duration::ZERO);
    let (a, b) = (script(1), script(2));
    let mut b1 = block(1);
    b1.created = vec![utxo(1, 0, &a, 5_000, 1), utxo(1, 1, &a, 7_000, 1), utxo(1, 2, &b, 1_000, 1)];
    apply(&s, &[b1]);
    assert_eq!((native(&s, &a), native(&s, &b)), (12_000, 1_000));

    // Block 2 spends one of a's outputs to b, and b spends that new output within the block.
    let mut b2 = block(2);
    b2.created = vec![utxo(2, 0, &b, 4_000, 2), utxo(2, 1, &a, 900, 2), utxo(3, 0, &b, 3_900, 2)];
    b2.spent = vec![utxo(1, 0, &a, 5_000, 1), utxo(2, 0, &b, 4_000, 2)];
    apply(&s, &[b2]);
    assert_eq!((native(&s, &a), native(&s, &b)), (7_900, 4_900));
    let utxos = s.utxos(&a, None, 10).unwrap();
    assert_eq!(
        utxos.iter().map(|u| (u.outpoint, u.value)).collect::<Vec<_>>(),
        [(outpoint(1, 1), 7_000), (outpoint(2, 1), 900)]
    );
    assert_eq!(utxos[0].height, 1);
    // Paged.
    assert_eq!(s.utxos(&a, None, 1).unwrap().len(), 1);
    assert_eq!(s.utxos(&a, Some(outpoint(1, 1)), 10).unwrap()[0].outpoint, outpoint(2, 1));
    assert_eq!(s.holdings(&a).unwrap(), [Holding { asset: AssetId::Native, amount: U256::from(7_900) }]);
}

#[test]
fn spending_what_isnt_there_writes_nothing() {
    let (_dir, s) = store(Duration::ZERO);
    let a = script(1);
    let mut b1 = block(1);
    b1.created = vec![utxo(1, 0, &a, 5_000, 1)];
    apply(&s, &[b1]);
    let before = contents(&s);

    let mut b2 = block(2);
    b2.created = vec![utxo(2, 0, &a, 1, 2)];
    b2.spent = vec![utxo(9, 0, &a, 5_000, 1)];
    let missing = s.apply_blocks(&[b2.clone()], &state(2), 0, T0).unwrap_err();
    assert!(matches!(missing, StoreError::Invalid(ref m) if m.contains("isn't an unspent output")), "{missing}");
    // The wrong value, too.
    b2.spent = vec![utxo(1, 0, &a, 4_999, 1)];
    assert!(s.apply_blocks(&[b2], &state(2), 0, T0).is_err());
    assert_eq!(contents(&s), before);
    assert_eq!(s.sync_state().unwrap().unwrap().last_block, 1);
}

#[test]
fn balances_never_leave_their_range() {
    let (_dir, s) = store(Duration::ZERO);
    let a = script(1);
    let rune = AssetId::Rune(RuneId { block: 840_000, tx: 3 });
    let mut b1 = block(1);
    b1.changes = vec![delta(&a, rune.clone(), 10)];
    apply(&s, &[b1]);
    let mut b2 = block(2);
    b2.changes = vec![delta(&a, rune.clone(), -11)];
    assert!(s.apply_blocks(&[b2], &state(2), 0, T0).is_err());
    assert_eq!(s.balance(&a, &rune).unwrap(), U256::from(10));
}

#[test]
fn reverted_blocks_leave_no_trace() {
    let (_dir, s) = store(Duration::from_secs(30 * DAY));
    let (a, b) = (script(1), script(2));
    let rune = AssetId::Rune(RuneId { block: 840_000, tx: 3 });
    let inscription = AssetId::Inscription(InscriptionId { txid: B256::repeat_byte(0x77), index: 0 });
    let info = |name: &str| AssetInfo { name: name.to_owned(), symbol: "R".to_owned(), decimals: 2 };

    let mut b1 = block(1);
    b1.created = vec![utxo(1, 0, &a, 5_000, 1)];
    b1.changes = vec![delta(&a, rune.clone(), 100), delta(&a, inscription.clone(), 1)];
    b1.assets = vec![(rune.clone(), info("FIRST"))];
    b1.activity = vec![Activity {
        txid: B256::repeat_byte(1),
        tx_index: 0,
        account: a.clone(),
        asset: AssetId::Native,
        received: U256::from(5_000),
        sent: U256::ZERO,
    }];
    apply(&s, &[b1]);
    let after_1 = contents(&s);
    assert_eq!(s.owner(&inscription).unwrap(), Some(a.clone()));

    // Block 2 spends a's output to b, moves the inscription and some runes, renames the rune;
    // block 3 overwrites a balance read from state.
    let mut b2 = block(2);
    b2.spent = vec![utxo(1, 0, &a, 5_000, 1)];
    b2.created = vec![utxo(2, 0, &b, 4_800, 2), utxo(2, 1, &a, 100, 2)];
    b2.changes = vec![
        delta(&a, rune.clone(), -40),
        delta(&b, rune.clone(), 40),
        delta(&a, inscription.clone(), -1),
        delta(&b, inscription.clone(), 1),
    ];
    b2.assets = vec![(rune.clone(), info("SECOND"))];
    b2.activity = vec![Activity {
        txid: B256::repeat_byte(2),
        tx_index: 1,
        account: b.clone(),
        asset: AssetId::Native,
        received: U256::from(4_800),
        sent: U256::ZERO,
    }];
    let mut b3 = block(3);
    b3.changes = vec![HoldingChange::Set { account: b.clone(), asset: rune.clone(), amount: U256::from(7) }];
    apply(&s, &[b2, b3]);
    assert_eq!(s.owner(&inscription).unwrap(), Some(b.clone()));
    assert_eq!(s.balance(&b, &rune).unwrap(), U256::from(7));
    assert_eq!(s.asset_info(&rune).unwrap().unwrap().name, "SECOND");
    assert_eq!(s.activity(&b, None, 10).unwrap().len(), 1);

    s.revert_blocks(&[3, 2], &state(1)).unwrap();
    assert_eq!(contents(&s), after_1);
    assert_eq!(s.owner(&inscription).unwrap(), Some(a.clone()));
    assert_eq!(s.asset_info(&rune).unwrap().unwrap().name, "FIRST");
    assert!(s.block(2).unwrap().is_none());
    assert_eq!(s.sync_state().unwrap().unwrap().last_block, 1);
}

/// Bitcoin's two pre-BIP-30 duplicate coinbases overwrote the outputs they repeated.
#[test]
fn a_duplicate_output_replaces_the_one_it_repeats() {
    let (_dir, s) = store(Duration::ZERO);
    let a = script(1);
    let mut b1 = block(1);
    b1.created = vec![Utxo { coinbase: true, ..utxo(1, 0, &a, 5_000, 1) }];
    apply(&s, &[b1]);
    let after_1 = contents(&s);
    let mut b2 = block(2);
    b2.created = vec![Utxo { coinbase: true, ..utxo(1, 0, &a, 5_000, 2) }];
    apply(&s, &[b2]);
    assert_eq!(native(&s, &a), 5_000);
    assert_eq!(s.utxos(&a, None, 10).unwrap()[0].height, 2);
    s.revert_blocks(&[2], &state(1)).unwrap();
    assert_eq!(contents(&s), after_1);
}

#[test]
fn activity_is_kept_for_the_window_newest_first() {
    let (_dir, s) = store(Duration::from_secs(DAY));
    let a = script(1);
    let entry = |tx: u8, tx_index: u32, asset: AssetId| Activity {
        txid: B256::repeat_byte(tx),
        tx_index,
        account: a.clone(),
        asset,
        received: U256::from(tx),
        sent: U256::ZERO,
    };
    let rune = AssetId::Rune(RuneId { block: 1, tx: 0 });
    let mut blocks: Vec<_> = (1..=3).map(block).collect();
    blocks[0].activity = vec![entry(1, 0, AssetId::Native)];
    blocks[1].activity = vec![entry(2, 0, AssetId::Native), entry(3, 4, AssetId::Native), entry(3, 4, rune.clone())];
    blocks[2].activity = vec![entry(4, 1, AssetId::Native)];
    s.apply_blocks(&blocks, &state(3), 0, T0).unwrap();

    let all = s.activity(&a, None, 10).unwrap();
    let order: Vec<_> = all.iter().map(|e| (e.block, e.activity.tx_index)).collect();
    assert_eq!(order, [(3, 1), (2, 4), (2, 4), (2, 0), (1, 0)]);
    assert_eq!(all[0].timestamp, T0 + 1_800);
    // A page never ends inside a transaction: the second entry's transaction comes whole.
    let page = s.activity(&a, None, 2).unwrap();
    assert_eq!(page.len(), 3);
    let next = s.activity(&a, Some((2, 4)), 10).unwrap();
    assert_eq!(next.iter().map(|e| (e.block, e.activity.tx_index)).collect::<Vec<_>>(), [(2, 0), (1, 0)]);
    assert!(s.activity(&a, Some((1, 0)), 10).unwrap().is_empty());

    // A day after block 2, blocks 1 and 2 leave the window when the next block is applied.
    let now = T0 + 1_200 + DAY + 1;
    s.apply_blocks(&[block(4)], &state(4), 0, now).unwrap();
    let kept: Vec<_> = s.activity(&a, None, 10).unwrap().iter().map(|e| e.block).collect();
    assert_eq!(kept, [3]);
    assert_eq!(s.activity_floor().unwrap(), 3);
    // Blocks older than the window when they arrive keep none.
    let mut old = block(5);
    old.timestamp = T0;
    old.activity = vec![entry(5, 0, AssetId::Native)];
    s.apply_blocks(&[old], &state(5), 0, now).unwrap();
    assert_eq!(s.activity(&a, None, 10).unwrap().len(), 1);
}

#[test]
fn no_window_keeps_no_activity() {
    let (_dir, s) = store(Duration::ZERO);
    let a = script(1);
    let mut b1 = block(1);
    b1.activity = vec![Activity {
        txid: B256::ZERO,
        tx_index: 0,
        account: a.clone(),
        asset: AssetId::Native,
        received: U256::from(1),
        sent: U256::ZERO,
    }];
    apply(&s, &[b1]);
    assert!(s.activity(&a, None, 10).unwrap().is_empty());
}

#[test]
fn final_blocks_lose_their_undo_data_and_records() {
    let (dir, s) = store(Duration::ZERO);
    let a = script(1);
    let blocks: Vec<_> = (1..=5)
        .map(|n| {
            let mut b = block(n);
            b.created = vec![utxo(n as u8, 0, &a, 10, n)];
            b
        })
        .collect();
    s.apply_blocks(&blocks, &state(5), 4, T0).unwrap();
    assert!(s.block(3).unwrap().is_none());
    assert!(s.block(4).unwrap().is_some());
    assert!(matches!(s.revert_blocks(&[5, 4, 3], &state(2)), Err(StoreError::NoRevertData(3))));
    s.revert_blocks(&[5], &state(4)).unwrap();
    assert_eq!(native(&s, &a), 40);

    // The floors survive a reopen.
    drop(s);
    let s = HoldingsStore::open(dir.path(), ChainId::BITCOIN_REGTEST, 8, Duration::ZERO).unwrap();
    assert_eq!(s.undo_floor.load(std::sync::atomic::Ordering::Relaxed), 4);
    assert_eq!(native(&s, &a), 40);
}

#[test]
fn state_read_chains_set_balances_and_key_accounts_by_themselves() {
    let dir = tempfile::tempdir().unwrap();
    let s = HoldingsStore::open(dir.path(), ChainId::SOLANA, 8, Duration::ZERO).unwrap();
    let wallet = AccountId::new(vec![7u8; 32]);
    let mint = AssetId::SplToken(B256::repeat_byte(9));
    let mut b1 = block(1);
    b1.changes = vec![
        HoldingChange::Set { account: wallet.clone(), asset: AssetId::Native, amount: U256::from(2_039_280) },
        HoldingChange::Set { account: wallet.clone(), asset: mint.clone(), amount: U256::from(5) },
    ];
    s.apply_blocks(&[b1], &SyncState { chain_id: ChainId::SOLANA, last_block: 1, ..Default::default() }, 0, T0)
        .unwrap();
    assert_eq!(s.holdings(&wallet).unwrap().len(), 2);
    let mut b2 = block(2);
    b2.changes = vec![HoldingChange::Set { account: wallet.clone(), asset: mint.clone(), amount: U256::ZERO }];
    s.apply_blocks(&[b2], &SyncState { chain_id: ChainId::SOLANA, last_block: 2, ..Default::default() }, 0, T0)
        .unwrap();
    assert_eq!(s.holdings(&wallet).unwrap(), [Holding { asset: AssetId::Native, amount: U256::from(2_039_280) }]);
    // A Solana account is its 32-byte key.
    assert!(s.balance(&script(1), &AssetId::Native).is_err());
}

fn write(key: &str, value: Option<&str>) -> StateWrite {
    StateWrite {
        key: Bytes::copy_from_slice(key.as_bytes()),
        value: value.map(|v| Bytes::copy_from_slice(v.as_bytes())),
    }
}

#[test]
fn chain_state_rows_apply_and_revert_with_their_blocks() {
    let (_dir, s) = store(Duration::ZERO);
    s.import_state(&[(b"kRa".to_vec(), b"imported".to_vec())]).unwrap();
    let before = contents(&s);
    let mut b1 = block(1);
    b1.state = vec![write("kRa", Some("one")), write("kRb", Some("new")), write("kRa", Some("two"))];
    let mut b2 = block(2);
    b2.state = vec![write("kRa", None), write("kRc", Some("third"))];
    apply(&s, &[b1, b2]);
    assert_eq!(s.state(b"kRa").unwrap(), None);
    assert_eq!(s.state(b"kRb").unwrap().as_deref(), Some(&b"new"[..]));
    let mut seen = Vec::new();
    s.scan_state(b"kR", |k, v| {
        seen.push((k.to_vec(), v.to_vec()));
        Ok(true)
    })
    .unwrap();
    assert_eq!(seen, [(b"kRb".to_vec(), b"new".to_vec()), (b"kRc".to_vec(), b"third".to_vec())]);
    s.revert_blocks(&[2], &state(1)).unwrap();
    assert_eq!(s.state(b"kRa").unwrap().as_deref(), Some(&b"two"[..]));
    assert_eq!(s.state(b"kRc").unwrap(), None);
    s.revert_blocks(&[1], &state(0)).unwrap();
    assert_eq!(contents(&s), before);
}

#[test]
fn a_fresh_start_can_keep_the_chain_state() {
    let (_dir, s) = store(Duration::ZERO);
    let a = script(1);
    let mut b1 = block(1);
    b1.created = vec![utxo(1, 0, &a, 50, 1)];
    apply(&s, &[b1]);
    s.import_state(&[(b"kRa".to_vec(), b"kept".to_vec())]).unwrap();
    let info = AssetInfo { name: "Tok".into(), symbol: "TOK".into(), decimals: 8 };
    let tok = AssetId::Krc20(Ticker::new("tok").unwrap());
    s.import_assets(&[(tok.clone(), info.clone())]).unwrap();
    s.clear_keeping_state().unwrap();
    assert_eq!(native(&s, &a), 0);
    assert!(s.sync_state().unwrap().is_none());
    assert_eq!(s.state(b"kRa").unwrap().as_deref(), Some(&b"kept"[..]));
    assert_eq!(s.asset_info(&tok).unwrap(), Some(info));
    s.clear().unwrap();
    assert_eq!(s.state(b"kRa").unwrap(), None);
}

#[test]
fn one_protocols_rows_can_be_deleted() {
    let (_dir, s) = store(Duration::ZERO);
    s.import_state(&[
        (b"cBa".to_vec(), vec![1]),
        (b"cOb".to_vec(), vec![2]),
        (b"kRa".to_vec(), vec![3]),
        (b"d".to_vec(), vec![4]),
    ])
    .unwrap();
    s.delete_state_prefix(b"c").unwrap();
    assert_eq!(s.state(b"cBa").unwrap(), None);
    assert_eq!(s.state(b"cOb").unwrap(), None);
    assert_eq!(s.state(b"kRa").unwrap().as_deref(), Some(&[3][..]));
    assert_eq!(s.state(b"d").unwrap().as_deref(), Some(&[4][..]));
    assert!(s.delete_state_prefix(b"").is_err());
    assert!(s.delete_state_prefix(&[0xff]).is_err());
}

/// Holdings in a chain's own rows: one token, whose row holds the amount.
struct RowHoldings;

impl StateHoldings for RowHoldings {
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> crate::Result<Vec<Holding>> {
        let asset = AssetId::Krc20(Ticker::new("tok").unwrap());
        Ok(self
            .balance(store, account, &asset)?
            .filter(|a| !a.is_zero())
            .map(|amount| Holding { asset, amount })
            .into_iter()
            .collect())
    }

    fn balance(&self, store: &HoldingsStore, account: &AccountId, asset: &AssetId) -> crate::Result<Option<U256>> {
        if !matches!(asset, AssetId::Krc20(_)) {
            return Ok(None);
        }
        let key = [b"bal".as_slice(), account.as_bytes()].concat();
        Ok(Some(store.state(&key)?.map_or(U256::ZERO, |v| U256::from_be_slice(&v))))
    }

    fn asset_info(&self, _store: &HoldingsStore, asset: &AssetId) -> crate::Result<Option<AssetInfo>> {
        Ok(matches!(asset, AssetId::Krc20(_)).then(|| AssetInfo {
            name: "From state".into(),
            symbol: "S".into(),
            decimals: 9,
        }))
    }
}

#[test]
fn asset_info_comes_from_the_store_then_the_chains_state() {
    let (_dir, s) = store(Duration::ZERO);
    s.set_state_holdings(Arc::new(RowHoldings));
    let (tok, other) = (AssetId::Krc20(Ticker::new("tok").unwrap()), AssetId::Krc20(Ticker::new("oth").unwrap()));
    let stored = AssetInfo { name: "Stored".into(), symbol: "TOK".into(), decimals: 8 };
    s.import_assets(&[(tok.clone(), stored.clone())]).unwrap();
    assert_eq!(s.asset_info(&tok).unwrap(), Some(stored));
    assert_eq!(s.asset_info(&other).unwrap().map(|i| i.name), Some("From state".to_owned()));
    assert_eq!(s.asset_info(&AssetId::Native).unwrap(), None);
}

#[test]
fn holdings_kept_in_chain_state_are_served_with_the_rest() {
    let (_dir, s) = store(Duration::ZERO);
    let a = script(1);
    let mut b1 = block(1);
    b1.created = vec![utxo(1, 0, &a, 50, 1)];
    apply(&s, &[b1]);
    s.set_state_holdings(Arc::new(RowHoldings));
    s.import_state(&[([b"bal".as_slice(), a.as_bytes()].concat(), vec![7])]).unwrap();
    let tok = AssetId::Krc20(Ticker::new("tok").unwrap());
    assert_eq!(s.balance(&a, &tok).unwrap(), U256::from(7));
    assert_eq!(native(&s, &a), 50);
    assert_eq!(
        s.holdings(&a).unwrap(),
        [Holding { asset: AssetId::Native, amount: U256::from(50) }, Holding { asset: tok, amount: U256::from(7) }]
    );
    let info = AssetInfo { name: "Tok".into(), symbol: "TOK".into(), decimals: 8 };
    s.import_assets(&[(AssetId::Krc20(Ticker::new("tok").unwrap()), info.clone())]).unwrap();
    assert_eq!(s.asset_info(&AssetId::Krc20(Ticker::new("TOK").unwrap())).unwrap(), Some(info));
}
