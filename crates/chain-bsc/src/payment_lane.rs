//! BEP-703's payment lane (reth-bsc v0.1.4-hotfix's `consensus/payment_lane/`, MIT, which follows
//! go-bsc's `core/paymentlane`): from the block after Jenner's, a share of each block's gas is
//! reserved for payments (transfers to accounts without code, and calls to the contracts the
//! `0x2007` contract lists). It changes no ordering, price or state: a block is invalid if the
//! reservation it left idle didn't fit (`gas_used + idle ≤ gas_limit`).
//!
//! The ratio and the listed contracts are the parent state's, read by view calls; the quota is
//! the ratio of this block's gas limit.

use std::collections::HashSet;

use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::{SolCall, sol};

/// The lane's ratio's denominator, its ceiling, and the listing's page and size limits.
pub const RATIO_DENOM: u64 = 10_000;
pub const MAX_LANE_RATIO: u64 = 1_000;
pub const PAGE_SIZE: u64 = 128;
pub const MAX_LISTED_CONTRACTS: u64 = 100_000;

sol! {
    function getPaymentLaneRatio() external view returns (uint256);
    function getPaymentContracts(uint256 offset, uint256 limit)
        external
        view
        returns (address[] paymentContracts, uint256 totalLength);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneType {
    General,
    Payment,
}

/// The lane's configuration in the parent state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaneMeta {
    pub ratio: u64,
    pub listed: HashSet<Address>,
}

pub fn ratio_call() -> Bytes {
    getPaymentLaneRatioCall {}.abi_encode().into()
}

pub fn contracts_call(offset: u64) -> Bytes {
    getPaymentContractsCall { offset: U256::from(offset), limit: U256::from(PAGE_SIZE) }.abi_encode().into()
}

pub fn decode_ratio(ret: &[u8]) -> Result<u64, String> {
    let ratio = getPaymentLaneRatioCall::abi_decode_returns(ret).map_err(|e| format!("getPaymentLaneRatio: {e}"))?;
    match u64::try_from(ratio) {
        Ok(narrowed) if narrowed > 0 && narrowed <= MAX_LANE_RATIO => Ok(narrowed),
        _ => Err(format!("payment lane ratio {ratio} outside 0 < ratio <= {MAX_LANE_RATIO}")),
    }
}

/// The listing's pages, checked as they come (a consistent total, pages within it, no repeats).
#[derive(Debug, Default)]
pub struct PageWalk {
    total: Option<u64>,
    listed: HashSet<Address>,
}

impl PageWalk {
    /// Takes the page at `offset`: the next offset, or `None` when the listing is complete.
    pub fn accept(&mut self, offset: u64, ret: &[u8]) -> Result<Option<u64>, String> {
        let page = getPaymentContractsCall::abi_decode_returns(ret).map_err(|e| format!("getPaymentContracts: {e}"))?;
        let total = u64::try_from(page.totalLength).map_err(|_| format!("payment contract count {}", page.totalLength))?;
        match self.total {
            None if total > MAX_LISTED_CONTRACTS => {
                return Err(format!("payment contract count {total} exceeds {MAX_LISTED_CONTRACTS}"));
            }
            None => self.total = Some(total),
            Some(first) if total != first => return Err(format!("payment contract count changed: {first}, {total}")),
            Some(_) => {}
        }
        if total == 0 {
            return Ok(None);
        }
        let n = page.paymentContracts.len() as u64;
        if n == 0 || n > PAGE_SIZE || offset > total || n > total - offset {
            return Err(format!("payment contract page of {n} at {offset} of {total}"));
        }
        for address in page.paymentContracts {
            if !self.listed.insert(address) {
                return Err(format!("payment contract {address} listed twice"));
            }
        }
        let next = offset + n;
        Ok((next < total).then_some(next))
    }

    pub fn finish(self) -> Result<HashSet<Address>, String> {
        let total = self.total.ok_or("the payment contract listing read no pages")?;
        if self.listed.len() as u64 != total {
            return Err(format!("the payment contract listing has {} of {total}", self.listed.len()));
        }
        Ok(self.listed)
    }
}

/// A transaction's lane: a user's legacy, EIP-2930 or EIP-1559 call to a listed contract, or a
/// value transfer to an account without code (the code is the state's before the transaction).
pub fn classify(
    is_system: bool,
    to: Option<Address>,
    tx_type: u8,
    value: U256,
    listed: &HashSet<Address>,
    code_is_empty: impl FnOnce(Address) -> Result<bool, String>,
) -> Result<LaneType, String> {
    if is_system {
        return Ok(LaneType::General);
    }
    let Some(to) = to else { return Ok(LaneType::General) };
    if !matches!(tx_type, 0x00..=0x02) {
        return Ok(LaneType::General);
    }
    if listed.contains(&to) {
        return Ok(LaneType::Payment);
    }
    if value.is_zero() {
        return Ok(LaneType::General);
    }
    Ok(if code_is_empty(to)? { LaneType::Payment } else { LaneType::General })
}

/// The block's lane: its quota (the ratio of its gas limit) and what payments used.
#[derive(Clone, Debug)]
pub struct Lane {
    pub meta: LaneMeta,
    pub quota: u64,
    pub used: u64,
}

impl Lane {
    pub fn new(meta: LaneMeta, gas_limit: u64) -> Self {
        let quota = (u128::from(meta.ratio) * u128::from(gas_limit) / u128::from(RATIO_DENOM)) as u64;
        Self { meta, quota, used: 0 }
    }

    pub fn record(&mut self, lane: LaneType, gas: u64) {
        if lane == LaneType::Payment {
            self.used += gas;
        }
    }

    /// The reservation left idle fits in the block: `gas_used + idle ≤ gas_limit`.
    pub fn verify(&self, gas_limit: u64, gas_used: u64) -> Result<(), String> {
        let idle = self.quota.saturating_sub(self.used);
        match gas_used.checked_add(idle) {
            Some(total) if total <= gas_limit => Ok(()),
            _ => Err(format!(
                "payment lane inequality violated: gas used {gas_used} payment {} quota {} limit {gas_limit}",
                self.used, self.quota
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quota_is_a_ratio_of_the_gas_limit() {
        let lane = |ratio, gas_limit| Lane::new(LaneMeta { ratio, listed: HashSet::new() }, gas_limit).quota;
        assert_eq!(lane(500, 55_000_000), 2_750_000);
        assert_eq!(lane(1_000, 55_000_000), 5_500_000);
        assert_eq!(lane(500, 30_000_001), 1_500_000);
        assert_eq!(lane(1_000, i64::MAX as u64), 922_337_203_685_477_580);
    }

    /// reth-bsc's cases: gas limit 100, quota 20.
    #[test]
    fn the_lane_is_a_floor_not_a_ceiling() {
        let lane = |used| Lane { meta: LaneMeta::default(), quota: 20, used };
        for (general, payment, rejects) in [(80, 20, false), (81, 19, true), (60, 40, false), (79, 0, false), (81, 0, true)] {
            assert_eq!(lane(payment).verify(100, general + payment).is_err(), rejects, "{general} + {payment}");
        }
    }

    #[test]
    fn transfers_to_code_free_accounts_and_listed_calls_are_payments() {
        let listed: HashSet<Address> = [Address::repeat_byte(7)].into();
        let never = |_| -> Result<bool, String> { panic!("no code probe") };
        assert_eq!(classify(false, Some(Address::repeat_byte(7)), 2, U256::ZERO, &listed, never), Ok(LaneType::Payment));
        assert_eq!(classify(true, Some(Address::repeat_byte(7)), 2, U256::ZERO, &listed, never), Ok(LaneType::General));
        assert_eq!(classify(false, Some(Address::repeat_byte(7)), 3, U256::ZERO, &listed, never), Ok(LaneType::General));
        assert_eq!(classify(false, Some(Address::repeat_byte(1)), 0, U256::ZERO, &listed, never), Ok(LaneType::General));
        assert_eq!(classify(false, Some(Address::repeat_byte(1)), 0, U256::from(1), &listed, |_| Ok(true)), Ok(LaneType::Payment));
        assert_eq!(classify(false, Some(Address::repeat_byte(1)), 0, U256::from(1), &listed, |_| Ok(false)), Ok(LaneType::General));
        assert_eq!(classify(false, None, 0, U256::from(1), &listed, never), Ok(LaneType::General));
    }
}
