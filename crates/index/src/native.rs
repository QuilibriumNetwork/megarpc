//! Native balance changes that a block's transactions explain.

use std::collections::BTreeMap;

use alloy_primitives::{Address, I256, U256};
use megarpc_types::{ExecutedBlock, TokenType, Transfer};

/// Adds `change` to `addr`'s entry.
pub fn add(changes: &mut BTreeMap<Address, I256>, addr: Address, change: I256) {
    *changes.entry(addr).or_default() += change;
}

fn signed(v: U256) -> I256 {
    I256::from_raw(v)
}

/// What each sender paid in gas fees, successful or not, and the fees its
/// transaction moved besides them ([`ExecutedTx::extra_fees`], e.g. the OP
/// stack's L1 data fee, from the sender to its vault). Where the gas fees go
/// is chain-specific and comes from a
/// [`FamilyAttribution`](crate::attribution::FamilyAttribution).
///
/// [`ExecutedTx::extra_fees`]: megarpc_types::ExecutedTx::extra_fees
pub fn fee_changes(block: &ExecutedBlock) -> BTreeMap<Address, I256> {
    let mut changes = BTreeMap::new();
    for tx in &block.txs {
        if let Some(price) = tx.effective_gas_price {
            let mut fee = price * U256::from(tx.gas_used);
            if let Some(blob_price) = tx.blob_gas_price {
                fee += blob_price * U256::from(tx.blob_gas_used);
            }
            add(&mut changes, tx.from, -signed(fee));
        }
        for change in &tx.extra_fees {
            add(&mut changes, change.address, change.delta);
        }
    }
    changes
}

/// Native balance changes from a block's transactions: native transfers
/// (top-level values, deposit mints and any internal transfers among
/// `transfers`) plus [`fee_changes`].
pub fn tx_changes(block: &ExecutedBlock, transfers: &[Transfer]) -> BTreeMap<Address, I256> {
    let mut changes = fee_changes(block);
    for t in transfers.iter().filter(|t| t.token_type == TokenType::Native) {
        if t.debits_sender() {
            add(&mut changes, t.from, -signed(t.value));
        }
        if t.credits_recipient() {
            add(&mut changes, t.to, signed(t.value));
        }
    }
    changes
}
