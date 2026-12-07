use alloy_primitives::{Address, U256, address};
use evm2::block::BundleState;
use evm2::block::bundle_state::{AccountInfoRevert, AccountRevert, AccountStatus, BundleAccount};
use evm2::evm::AccountInfo;
use megarpc_types::AccountDiff;

use super::account_diffs;

const ALICE: Address = address!("0xaaaa000000000000000000000000000000000001");
const BOB: Address = address!("0xbbbb000000000000000000000000000000000001");
const CAROL: Address = address!("0xcccc000000000000000000000000000000000001");
const DAVE: Address = address!("0xdddd000000000000000000000000000000000001");

fn info(balance: u64) -> AccountInfo {
    AccountInfo::empty().with_balance(U256::from(balance))
}

fn revert(account: AccountInfoRevert) -> AccountRevert {
    AccountRevert { account, storage: Default::default(), previous_status: AccountStatus::Loaded, wipe_storage: false }
}

fn present(bundle: &mut BundleState, address: Address, now: Option<AccountInfo>) {
    bundle.state.insert(
        address,
        BundleAccount { info: now, original_info: None, storage: Default::default(), status: AccountStatus::Changed },
    );
}

fn diff(address: Address, before: u64, after: u64) -> AccountDiff {
    AccountDiff { address, before: U256::from(before), after: U256::from(after) }
}

/// Three blocks: Alice pays 10 then 40 (with a storage-only change in
/// between), Bob is created with 40, Carol self-destructs with 7, and Dave
/// only bumps his nonce.
fn three_blocks() -> BundleState {
    let mut bundle = BundleState::default();
    present(&mut bundle, ALICE, Some(info(50)));
    present(&mut bundle, BOB, Some(info(40)));
    present(&mut bundle, CAROL, None);
    present(&mut bundle, DAVE, Some(info(5).with_nonce(2)));
    bundle.reverts.push(vec![(ALICE, revert(AccountInfoRevert::RevertTo(info(100))))]);
    bundle.reverts.push(vec![
        (ALICE, revert(AccountInfoRevert::DoNothing)),
        (BOB, revert(AccountInfoRevert::DeleteIt)),
        (DAVE, revert(AccountInfoRevert::RevertTo(info(5).with_nonce(1)))),
    ]);
    bundle.reverts.push(vec![
        (CAROL, revert(AccountInfoRevert::RevertTo(info(7)))),
        (ALICE, revert(AccountInfoRevert::RevertTo(info(90)))),
    ]);
    bundle
}

#[test]
fn each_block_gets_the_balances_it_changed() {
    let diffs = account_diffs(&three_blocks(), 3).unwrap();
    assert_eq!(diffs[0], vec![diff(ALICE, 100, 90)]);
    assert_eq!(diffs[1], vec![diff(BOB, 0, 40)], "storage-only and nonce-only changes aren't balance changes");
    assert_eq!(diffs[2], vec![diff(ALICE, 90, 50), diff(CAROL, 7, 0)], "sorted by address");
}

#[test]
fn a_bundle_without_one_revert_per_block_is_refused() {
    assert!(account_diffs(&three_blocks(), 2).is_err());
    assert!(account_diffs(&BundleState::default(), 1).is_err());
}
