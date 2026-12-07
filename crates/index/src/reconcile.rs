//! Checking explained native balance changes against what execution did.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, I256};
use megarpc_types::{ExecutedBlock, Transfer};

use crate::attribution::FamilyAttribution;
use crate::native::{add, tx_changes};

/// An account whose native balance change in a block isn't explained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    pub address: Address,
    /// The change the block's transfers, fees and system credits explain.
    pub explained: I256,
    /// The change execution made.
    pub actual: I256,
}

/// Every native balance change the block explains: its transactions'
/// transfers and fees, the chain's system changes, and what its system
/// calls credited. `transfers` must include the block's internal transfers
/// for contracts to reconcile.
pub fn explained_changes(
    block: &ExecutedBlock,
    transfers: &[Transfer],
    attribution: &dyn FamilyAttribution,
) -> BTreeMap<Address, I256> {
    let mut changes = tx_changes(block, transfers);
    for (addr, change) in attribution.system_changes(block) {
        add(&mut changes, addr, change);
    }
    for credit in &block.system_credits {
        add(&mut changes, credit.address, I256::from_raw(credit.amount));
    }
    changes
}

/// Compares explained changes with the block's account diffs. An account
/// missing from either side changed by zero there.
pub fn reconcile(block: &ExecutedBlock, explained: &BTreeMap<Address, I256>) -> Vec<Mismatch> {
    let actual: BTreeMap<Address, I256> =
        block.account_diffs.iter().map(|d| (d.address, I256::from_raw(d.after) - I256::from_raw(d.before))).collect();
    let addresses: BTreeSet<Address> = actual.keys().chain(explained.keys()).copied().collect();
    addresses
        .into_iter()
        .filter_map(|address| {
            let explained = explained.get(&address).copied().unwrap_or_default();
            let actual = actual.get(&address).copied().unwrap_or_default();
            (explained != actual).then_some(Mismatch { address, explained, actual })
        })
        .collect()
}
