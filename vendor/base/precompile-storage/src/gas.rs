//! megarpc: the gas schedule the native precompiles charge, on evm2.
//!
//! Upstream charges through revm 42's `GasParams::default()`, which is Osaka's table
//! (`SpecId::default()` is `OSAKA` in revm-primitives 42), whatever fork the block runs. This
//! module keeps that: the same method names and formulas (revm-context-interface 42's
//! `cfg/gas_params.rs`), reading evm2's Osaka table, whose `GasId`s are revm's.

use alloy_primitives::U256;
use evm2::version::{GasId, GasParams as Table};
use evm2::{SpecId, Version};

/// revm-interpreter 42's `gas::KECCAK256`.
pub const KECCAK256: u64 = 30;
/// revm-interpreter 42's `gas::KECCAK256WORD`.
pub const KECCAK256WORD: u64 = 6;
/// revm-interpreter 42's `gas::LOG`.
pub const LOG: u64 = 375;
/// revm-interpreter 42's `gas::COPY`.
pub const COPY: u64 = 3;

/// An SSTORE's values (revm's `SStoreResult`): the slot's at the transaction's start, before this
/// write, and written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SStoreResult {
    pub original_value: U256,
    pub present_value: U256,
    pub new_value: U256,
}

impl SStoreResult {
    pub fn is_new_eq_present(&self) -> bool {
        self.new_value == self.present_value
    }

    pub fn is_original_eq_present(&self) -> bool {
        self.original_value == self.present_value
    }

    pub fn is_original_eq_new(&self) -> bool {
        self.original_value == self.new_value
    }

    pub fn is_original_zero(&self) -> bool {
        self.original_value.is_zero()
    }

    pub fn is_present_zero(&self) -> bool {
        self.present_value.is_zero()
    }

    pub fn is_new_zero(&self) -> bool {
        self.new_value.is_zero()
    }

    pub fn new_values_changes_present(&self) -> bool {
        !self.is_new_eq_present()
    }
}

/// revm 42's `GasParams`: Osaka's by default.
#[derive(Clone, Copy, Debug)]
pub struct GasParams(&'static Version);

impl Default for GasParams {
    fn default() -> Self {
        Self(Version::base(SpecId::OSAKA))
    }
}

impl GasParams {
    /// A fork's table (upstream's tests use Amsterdam's).
    pub fn new_spec(spec: SpecId) -> Self {
        Self(Version::base(spec))
    }

    fn table(&self) -> &Table {
        &self.0.gas_params
    }

    pub fn get(&self, id: GasId) -> u64 {
        self.table().get(id)
    }

    pub fn warm_storage_read_cost(&self) -> u64 {
        self.get(GasId::WarmStorageReadCost)
    }

    pub fn cold_account_additional_cost(&self) -> u64 {
        self.get(GasId::ColdAccountAdditionalCost)
    }

    pub fn cold_storage_additional_cost(&self) -> u64 {
        self.get(GasId::ColdStorageAdditionalCost)
    }

    pub fn cold_storage_cost(&self) -> u64 {
        self.get(GasId::ColdStorageCost)
    }

    pub fn call_stipend(&self) -> u64 {
        self.get(GasId::CallStipend)
    }

    pub fn create_cost(&self) -> u64 {
        self.get(GasId::Create)
    }

    pub fn code_deposit_cost(&self, len: usize) -> u64 {
        self.get(GasId::CodeDepositCost).saturating_mul(len as u64)
    }

    pub fn log_cost(&self, n: u8, len: u64) -> u64 {
        self.get(GasId::Logdata).saturating_mul(len).saturating_add(self.get(GasId::Logtopic) * n as u64)
    }

    pub fn sstore_static_gas(&self) -> u64 {
        self.get(GasId::SstoreStatic)
    }

    pub fn sstore_set_without_load_cost(&self) -> u64 {
        self.get(GasId::SstoreSetWithoutLoadCost)
    }

    pub fn sstore_reset_without_cold_load_cost(&self) -> u64 {
        self.get(GasId::SstoreResetWithoutColdLoadCost)
    }

    pub fn sstore_clearing_slot_refund(&self) -> u64 {
        self.get(GasId::SstoreClearingSlotRefund)
    }

    pub fn sstore_set_refund(&self) -> u64 {
        self.get(GasId::SstoreSetRefund)
    }

    pub fn sstore_reset_refund(&self) -> u64 {
        self.get(GasId::SstoreResetRefund)
    }

    pub fn sstore_dynamic_gas(&self, is_istanbul: bool, vals: &SStoreResult, is_cold: bool) -> u64 {
        if !is_istanbul {
            return if vals.is_present_zero() && !vals.is_new_zero() {
                self.sstore_set_without_load_cost()
            } else {
                self.sstore_reset_without_cold_load_cost()
            };
        }
        let mut gas = 0;
        if is_cold {
            gas += self.cold_storage_cost();
        }
        if vals.new_values_changes_present() && vals.is_original_eq_present() {
            gas += if vals.is_original_zero() {
                self.sstore_set_without_load_cost()
            } else {
                self.sstore_reset_without_cold_load_cost()
            };
        }
        gas
    }

    pub fn sstore_refund(&self, is_istanbul: bool, vals: &SStoreResult) -> i64 {
        let sstore_clearing_slot_refund = self.sstore_clearing_slot_refund() as i64;
        if !is_istanbul {
            if !vals.is_present_zero() && vals.is_new_zero() {
                return sstore_clearing_slot_refund;
            }
            return 0;
        }
        if vals.is_new_eq_present() {
            return 0;
        }
        if vals.is_original_eq_present() && vals.is_new_zero() {
            return sstore_clearing_slot_refund;
        }
        let mut refund = 0;
        if !vals.is_original_zero() {
            if vals.is_present_zero() {
                refund -= sstore_clearing_slot_refund;
            } else if vals.is_new_zero() {
                refund += sstore_clearing_slot_refund;
            }
        }
        if vals.is_original_eq_new() {
            refund += if vals.is_original_zero() {
                self.sstore_set_refund() as i64
            } else {
                self.sstore_reset_refund() as i64
            };
        }
        refund
    }
}

/// revm's precompile gas tracker (`interpreter::Gas` over revm-context-interface 42's
/// `GasTracker`), as far as the providers use it.
#[derive(Clone, Copy, Debug)]
pub struct Gas {
    limit: u64,
    remaining: u64,
    refunded: i64,
}

impl Gas {
    pub const fn new(limit: u64) -> Self {
        Self { limit, remaining: limit, refunded: 0 }
    }

    pub const fn limit(&self) -> u64 {
        self.limit
    }

    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    pub const fn refunded(&self) -> i64 {
        self.refunded
    }

    pub const fn total_gas_spent(&self) -> u64 {
        self.limit.saturating_sub(self.remaining)
    }

    /// False, spending nothing, when the cost can't be covered.
    pub const fn record_regular_cost(&mut self, cost: u64) -> bool {
        if let Some(remaining) = self.remaining.checked_sub(cost) {
            self.remaining = remaining;
            return true;
        }
        false
    }

    pub const fn record_refund(&mut self, refund: i64) {
        self.refunded += refund;
    }
}

/// A journal position (revm's `JournalCheckpoint`'s fields), to roll back to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalCheckpoint {
    pub log_i: usize,
    pub journal_i: usize,
    pub selfdestructed_i: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// revm 42's Osaka values.
    #[test]
    fn osaka_matches_revm_42() {
        let g = GasParams::default();
        assert_eq!(g.warm_storage_read_cost(), 100);
        assert_eq!(g.cold_account_additional_cost(), 2500);
        assert_eq!(g.cold_storage_additional_cost(), 2000);
        assert_eq!(g.cold_storage_cost(), 2100);
        assert_eq!(g.call_stipend(), 2300);
        assert_eq!(g.create_cost(), 32000);
        assert_eq!(g.code_deposit_cost(2), 400);
        assert_eq!(g.log_cost(2, 10), 2 * 375 + 80);
        assert_eq!(g.sstore_static_gas(), 100);
        assert_eq!(g.sstore_set_without_load_cost(), 19900);
        assert_eq!(g.sstore_reset_without_cold_load_cost(), 2800);
        assert_eq!(g.sstore_clearing_slot_refund(), 4800);
        assert_eq!(g.sstore_set_refund(), 19900);
        assert_eq!(g.sstore_reset_refund(), 2800);
    }
}
