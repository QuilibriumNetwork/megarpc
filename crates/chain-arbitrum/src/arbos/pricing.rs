//! ArbOS's pricing (Nitro v2.0.8 `arbos/l1pricing`, `arbos/l2pricing`).
//!
//! **L2**: a gas backlog, filled by each transaction's compute gas and drained by the speed
//! limit for the time between blocks; above `tolerance × speed limit` the base fee is the minimum
//! times e^(excess / (inertia × speed limit)).
//!
//! **L1**: each transaction's calldata is priced in units (16 per byte of its brotli-0
//! compression) at the current price per unit; the fees collect in the L1 pricer's pool, and each
//! batch posting report pays the posters' costs and rewards from it and moves the price toward
//! the point where fees match costs.

use alloy_primitives::{Address, I256, U256, address};

use super::collections::AddressSet;
use super::math::{
    approx_exp_basis_points, div_euclid, mul_by_bips, natural_to_bips, saturating_cast, saturating_ucast, signed,
    unsigned_saturating,
};
use super::storage::{ArbError, Ctx, Res, Space};

/// The sequencer's batch poster: blocks it posts carry it as their beneficiary.
pub const BATCH_POSTER_ADDRESS: Address = address!("0xA4B000000000000000000073657175656e636572");
/// Where L1 data fees collect.
pub const L1_PRICER_FUNDS_POOL_ADDRESS: Address = address!("0xA4B00000000000000000000000000000000000f6");

/// Gas per non-zero calldata byte (EIP-2028), the unit of L1 data.
pub const TX_DATA_NON_ZERO_GAS: u64 = 16;

pub const INITIAL_SPEED_LIMIT_PER_SECOND_V6: u64 = 7_000_000;
pub const INITIAL_PER_BLOCK_GAS_LIMIT_V6: u64 = 32_000_000;
pub const INITIAL_PER_BATCH_GAS_COST_V6: i64 = 100_000;
pub const GETH_BLOCK_GAS_LIMIT: u64 = 1 << 50;

/// L2 pricing (subspace 1).
#[derive(Debug, Clone)]
pub struct L2Pricing {
    pub space: Space,
}

const SPEED_LIMIT: u64 = 0;
const PER_BLOCK_GAS_LIMIT: u64 = 1;
const BASE_FEE: u64 = 2;
const MIN_BASE_FEE: u64 = 3;
const GAS_BACKLOG: u64 = 4;
const PRICING_INERTIA: u64 = 5;
const BACKLOG_TOLERANCE: u64 = 6;
/// ArbOS 50 on: the per-transaction gas limit; zero before.
const PER_TX_GAS_LIMIT: u64 = 7;
/// ArbOS 50 on: the pricing constraints, a count and then each constraint's subspace.
const CONSTRAINTS: u8 = 0;
const CONSTRAINT_TARGET: u64 = 0;
const CONSTRAINT_WINDOW: u64 = 1;
const CONSTRAINT_BACKLOG: u64 = 2;
/// At most this many constraints at ArbOS 51 to 59.
pub const MAX_PRICING_CONSTRAINTS: usize = 20;
/// ArbOS 60 on: the multi-gas constraints, and the per-resource base fees (nine "next", then nine
/// "current").
const MULTI_CONSTRAINTS: u8 = 1;
const RESOURCE_FEES: u8 = 2;
/// The resource kinds (`ArbMultiGasConstraintsTypes.ResourceKind`).
pub const RESOURCE_KINDS: u64 = 9;
pub const RESOURCE_SINGLE_DIM: u64 = 6;
/// A multi-gas constraint's offsets: target, window, backlog, the largest weight, then a weight
/// per kind.
const MULTI_TARGET: u64 = 0;
const MULTI_WINDOW: u64 = 1;
const MULTI_BACKLOG: u64 = 2;
const MULTI_MAX_WEIGHT: u64 = 3;
const MULTI_WEIGHTS: u64 = 4;
/// The largest exponent `setMultiGasPricingConstraints` accepts.
pub const MAX_MULTI_GAS_EXPONENT: u64 = 85_000;

/// A multi-gas constraint (ArbOS 60 on): its target, window, backlog and a weight per kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultiConstraint {
    pub target: u64,
    pub window: u32,
    pub backlog: u64,
    pub weights: [u64; RESOURCE_KINDS as usize],
}

impl MultiConstraint {
    fn max_weight(&self) -> u64 {
        self.weights.iter().copied().max().unwrap_or(0)
    }
}

/// The pricing model in force, chosen afresh at each use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PricingModel {
    Legacy,
    /// ArbOS 50's constraints.
    SingleGas,
    /// ArbOS 60's multi-gas constraints.
    MultiGas,
}

/// The multi-gas model's exponent per kind, in basis points; SingleDim's is 0.
pub fn multi_gas_exponents(constraints: &[MultiConstraint]) -> [u64; RESOURCE_KINDS as usize] {
    let mut exponents = [0u64; RESOURCE_KINDS as usize];
    for c in constraints.iter().filter(|c| c.backlog > 0) {
        let span = u64::from(c.window).saturating_mul(c.target.saturating_mul(c.max_weight())).clamp(1, CAP63);
        for (kind, exponent) in exponents.iter_mut().enumerate() {
            let weight = c.weights[kind];
            if weight == 0 || kind as u64 == RESOURCE_SINGLE_DIM {
                continue;
            }
            let scaled = c.backlog.saturating_mul(weight).min(CAP63).saturating_mul(10_000).min(CAP63);
            *exponent = exponent.saturating_add(scaled / span).min(CAP63);
        }
    }
    exponents
}

/// A pricing constraint (ArbOS 50 on): a target in gas a second, the window in seconds its
/// backlog is judged over, and its backlog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Constraint {
    pub target: u64,
    pub window: u64,
    pub backlog: u64,
}

const CAP63: u64 = i64::MAX as u64;

impl L2Pricing {
    pub fn per_tx_gas_limit(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, PER_TX_GAS_LIMIT)
    }

    pub fn set_per_tx_gas_limit(&self, ctx: &mut Ctx<'_>, limit: u64) -> Res<()> {
        self.space.set_u64_at(ctx, PER_TX_GAS_LIMIT, limit)
    }

    pub fn speed_limit(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, SPEED_LIMIT)
    }

    pub fn per_block_gas_limit(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, PER_BLOCK_GAS_LIMIT)
    }

    pub fn base_fee(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.space.uint_at(ctx, BASE_FEE)
    }

    pub fn min_base_fee(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.space.uint_at(ctx, MIN_BASE_FEE)
    }

    pub fn gas_backlog(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, GAS_BACKLOG)
    }

    pub fn pricing_inertia(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, PRICING_INERTIA)
    }

    pub fn backlog_tolerance(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, BACKLOG_TOLERANCE)
    }

    pub fn set_speed_limit(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, SPEED_LIMIT, v)
    }

    pub fn set_per_block_gas_limit(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, PER_BLOCK_GAS_LIMIT, v)
    }

    pub fn set_base_fee(&self, ctx: &mut Ctx<'_>, v: U256) -> Res<()> {
        self.space.set_uint_at(ctx, BASE_FEE, v)
    }

    pub fn set_min_base_fee(&self, ctx: &mut Ctx<'_>, v: U256) -> Res<()> {
        self.space.set_uint_at(ctx, MIN_BASE_FEE, v)
    }

    pub fn set_gas_backlog(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, GAS_BACKLOG, v)
    }

    pub fn set_pricing_inertia(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, PRICING_INERTIA, v)
    }

    pub fn set_backlog_tolerance(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, BACKLOG_TOLERANCE, v)
    }

    fn constraint_space(&self, index: u64) -> Space {
        self.space.sub(&[CONSTRAINTS]).sub(&index.to_be_bytes())
    }

    /// How many pricing constraints there are (one storage read).
    pub fn constraint_count(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.sub(&[CONSTRAINTS]).u64_at(ctx, 0)
    }

    pub fn constraint(&self, ctx: &mut Ctx<'_>, index: u64) -> Res<Constraint> {
        let space = self.constraint_space(index);
        Ok(Constraint {
            target: space.u64_at(ctx, CONSTRAINT_TARGET)?,
            window: space.u64_at(ctx, CONSTRAINT_WINDOW)?,
            backlog: space.u64_at(ctx, CONSTRAINT_BACKLOG)?,
        })
    }

    fn set_constraint_backlog(&self, ctx: &mut Ctx<'_>, index: u64, backlog: u64) -> Res<()> {
        self.constraint_space(index).set_u64_at(ctx, CONSTRAINT_BACKLOG, backlog)
    }

    /// `setGasPricingConstraints`: the list replaces the old one, whose leftover entries are
    /// zeroed. The caller has checked it.
    pub fn set_constraints(&self, ctx: &mut Ctx<'_>, constraints: &[Constraint]) -> Res<()> {
        let old = self.constraint_count(ctx)?;
        for (i, c) in constraints.iter().enumerate() {
            let space = self.constraint_space(i as u64);
            space.set_u64_at(ctx, CONSTRAINT_TARGET, c.target)?;
            space.set_u64_at(ctx, CONSTRAINT_WINDOW, c.window)?;
            space.set_u64_at(ctx, CONSTRAINT_BACKLOG, c.backlog)?;
        }
        for i in constraints.len() as u64..old {
            let space = self.constraint_space(i);
            for offset in [CONSTRAINT_TARGET, CONSTRAINT_WINDOW, CONSTRAINT_BACKLOG] {
                space.set_u64_at(ctx, offset, 0)?;
            }
        }
        self.space.sub(&[CONSTRAINTS]).set_u64_at(ctx, 0, constraints.len() as u64)
    }

    /// The model in force: ArbOS 60's multi-gas constraints once there are any, else ArbOS 50's
    /// constraints once there are any, else the backlog; the counts are read afresh each time.
    pub fn model(&self, ctx: &mut Ctx<'_>, version: u64) -> Res<PricingModel> {
        if version >= 60 && self.multi_constraint_count(ctx)? > 0 {
            return Ok(PricingModel::MultiGas);
        }
        Ok(if version >= 50 && self.constraint_count(ctx)? > 0 {
            PricingModel::SingleGas
        } else {
            PricingModel::Legacy
        })
    }

    fn multi_space(&self) -> Space {
        self.space.sub(&[MULTI_CONSTRAINTS])
    }

    fn multi_constraint_space(&self, index: u64) -> Space {
        self.multi_space().sub(&index.to_be_bytes())
    }

    pub fn multi_constraint_count(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.multi_space().u64_at(ctx, 0)
    }

    /// A multi-gas constraint (twelve reads: kind 0's weight isn't).
    pub fn multi_constraint(&self, ctx: &mut Ctx<'_>, index: u64) -> Res<MultiConstraint> {
        let space = self.multi_constraint_space(index);
        let mut c = MultiConstraint {
            target: space.u64_at(ctx, MULTI_TARGET)?,
            window: u32::try_from(space.u64_at(ctx, MULTI_WINDOW)?).unwrap_or(u32::MAX),
            backlog: space.u64_at(ctx, MULTI_BACKLOG)?,
            weights: [0; RESOURCE_KINDS as usize],
        };
        space.u64_at(ctx, MULTI_MAX_WEIGHT)?;
        for kind in 1..RESOURCE_KINDS {
            c.weights[kind as usize] = space.u64_at(ctx, MULTI_WEIGHTS + kind)?;
        }
        Ok(c)
    }

    /// `setMultiGasPricingConstraints`: the old list cleared, the new one written; the caller has
    /// checked it.
    pub fn set_multi_constraints(&self, ctx: &mut Ctx<'_>, constraints: &[MultiConstraint]) -> Res<()> {
        for i in 0..self.multi_constraint_count(ctx)? {
            let space = self.multi_constraint_space(i);
            for offset in 0..MULTI_WEIGHTS + RESOURCE_KINDS {
                space.set_u64_at(ctx, offset, 0)?;
            }
        }
        for (i, c) in constraints.iter().enumerate() {
            let space = self.multi_constraint_space(i as u64);
            space.set_u64_at(ctx, MULTI_TARGET, c.target)?;
            space.set_u64_at(ctx, MULTI_WINDOW, u64::from(c.window))?;
            space.set_u64_at(ctx, MULTI_BACKLOG, c.backlog)?;
            space.set_u64_at(ctx, MULTI_MAX_WEIGHT, c.max_weight())?;
            for kind in 0..RESOURCE_KINDS {
                space.set_u64_at(ctx, MULTI_WEIGHTS + kind, c.weights[kind as usize])?;
            }
        }
        self.multi_space().set_u64_at(ctx, 0, constraints.len() as u64)
    }

    /// A resource kind's current base fee (offset 9 + kind).
    pub fn current_resource_fee(&self, ctx: &mut Ctx<'_>, kind: u64) -> Res<U256> {
        self.space.sub(&[RESOURCE_FEES]).uint_at(ctx, RESOURCE_KINDS + kind)
    }

    /// The block-start commit of the per-resource fees: with the multi-gas model in force, each
    /// kind's "next" fee becomes its current one.
    pub fn commit_resource_fees(&self, ctx: &mut Ctx<'_>, version: u64) -> Res<()> {
        if self.model(ctx, version)? != PricingModel::MultiGas {
            return Ok(());
        }
        let fees = self.space.sub(&[RESOURCE_FEES]);
        for kind in 0..RESOURCE_KINDS {
            let next = fees.uint_at(ctx, kind)?;
            fees.set_uint_at(ctx, RESOURCE_KINDS + kind, next)?;
        }
        Ok(())
    }

    fn multi_backlog(&self, ctx: &mut Ctx<'_>, index: u64) -> Res<u64> {
        self.multi_constraint_space(index).u64_at(ctx, MULTI_BACKLOG)
    }

    fn set_multi_backlog(&self, ctx: &mut Ctx<'_>, index: u64, backlog: u64) -> Res<()> {
        self.multi_constraint_space(index).set_u64_at(ctx, MULTI_BACKLOG, backlog)
    }

    /// A transaction's gas onto the backlogs: its compute gas, or in the multi-gas model each
    /// constraint's weighted sum of `record` (which the model needs).
    pub fn grow_backlog(
        &self,
        ctx: &mut Ctx<'_>,
        version: u64,
        gas: u64,
        record: Option<&crate::multigas::MultiGas>,
    ) -> Res<()> {
        match self.model(ctx, version)? {
            PricingModel::Legacy => self.add_to_gas_pool(ctx, -saturating_cast(gas)),
            PricingModel::SingleGas => {
                for i in 0..self.constraint_count(ctx)? {
                    let backlog = self.constraint_space(i).u64_at(ctx, CONSTRAINT_BACKLOG)?;
                    self.set_constraint_backlog(ctx, i, backlog.saturating_add(gas))?;
                }
                Ok(())
            }
            PricingModel::MultiGas => {
                let record =
                    record.ok_or_else(|| ArbError::Fatal("the multi-gas model without a resource record".into()))?;
                for i in 0..self.multi_constraint_count(ctx)? {
                    let c = self.multi_constraint(ctx, i)?;
                    let mut backlog = c.backlog;
                    for (kind, weight) in c.weights.iter().enumerate().filter(|(_, w)| **w != 0) {
                        backlog = backlog.saturating_add(weight.saturating_mul(record.get(kind)));
                    }
                    self.set_multi_backlog(ctx, i, backlog)?;
                }
                Ok(())
            }
        }
    }

    /// A redeem's donated gas off the backlogs (the multi-gas model takes it as single-dimensional
    /// gas).
    pub fn shrink_backlog(&self, ctx: &mut Ctx<'_>, version: u64, gas: u64) -> Res<()> {
        match self.model(ctx, version)? {
            PricingModel::Legacy => self.add_to_gas_pool(ctx, saturating_cast(gas)),
            PricingModel::SingleGas => {
                for i in 0..self.constraint_count(ctx)? {
                    let backlog = self.constraint_space(i).u64_at(ctx, CONSTRAINT_BACKLOG)?;
                    self.set_constraint_backlog(ctx, i, backlog.saturating_sub(gas))?;
                }
                Ok(())
            }
            PricingModel::MultiGas => {
                for i in 0..self.multi_constraint_count(ctx)? {
                    let weight = self.multi_constraint_space(i).u64_at(ctx, MULTI_WEIGHTS + RESOURCE_SINGLE_DIM)?;
                    let backlog = self.multi_backlog(ctx, i)?;
                    self.set_multi_backlog(ctx, i, backlog.saturating_sub(weight.saturating_mul(gas)))?;
                }
                Ok(())
            }
        }
    }

    /// The multi-gas model's start-block update: each backlog pays off its target for the time
    /// passed, each kind's next fee is the minimum times the exponential of its exponent, and the
    /// base fee is the largest of them.
    fn update_multi_gas(&self, ctx: &mut Ctx<'_>, time_passed: u64) -> Res<()> {
        let mut constraints = Vec::new();
        for i in 0..self.multi_constraint_count(ctx)? {
            let mut c = self.multi_constraint(ctx, i)?;
            c.backlog = c.backlog.saturating_sub(time_passed.saturating_mul(c.target));
            self.set_multi_backlog(ctx, i, c.backlog)?;
            constraints.push(c);
        }
        let exponents = multi_gas_exponents(&constraints);
        let min_base_fee = self.min_base_fee(ctx)?;
        let fees = self.space.sub(&[RESOURCE_FEES]);
        let mut base_fee = min_base_fee;
        for (kind, exponent) in exponents.iter().enumerate() {
            let fee = if *exponent == 0 {
                min_base_fee
            } else {
                unsigned_saturating(mul_by_bips(signed(min_base_fee), approx_exp_basis_points(*exponent as i64)))
            };
            fees.set_uint_at(ctx, kind as u64, fee)?;
            base_fee = base_fee.max(fee);
        }
        self.space.set_uint_at(ctx, BASE_FEE, base_fee)
    }

    /// The constraint model's start-block update: each backlog pays off its target for the time
    /// passed, and the base fee is the minimum times the exponential of the summed exponents.
    fn update_constrained(&self, ctx: &mut Ctx<'_>, time_passed: u64) -> Res<()> {
        let mut exponent: u64 = 0;
        for i in 0..self.constraint_count(ctx)? {
            let c = self.constraint(ctx, i)?;
            let backlog = c.backlog.saturating_sub(time_passed.saturating_mul(c.target));
            self.set_constraint_backlog(ctx, i, backlog)?;
            if backlog > 0 {
                let scaled = backlog.min(CAP63).saturating_mul(10_000).min(CAP63);
                let span = c.window.saturating_mul(c.target).clamp(1, CAP63);
                exponent = exponent.saturating_add(scaled / span).min(CAP63);
            }
        }
        let min_base_fee = self.min_base_fee(ctx)?;
        let base_fee = if exponent == 0 {
            min_base_fee
        } else {
            unsigned_saturating(mul_by_bips(signed(min_base_fee), approx_exp_basis_points(exponent as i64)))
        };
        self.space.set_uint_at(ctx, BASE_FEE, base_fee)
    }

    /// `AddToGasPool`: positive gas pays the backlog off, negative adds to it.
    pub fn add_to_gas_pool(&self, ctx: &mut Ctx<'_>, gas: i64) -> Res<()> {
        let backlog = self.gas_backlog(ctx)?;
        self.set_gas_backlog(ctx, saturating_ucast((backlog as i64).saturating_sub(gas)))
    }

    /// `UpdatePricingModel`, at the start of each block, at ArbOS `version`.
    pub fn update_pricing_model(&self, ctx: &mut Ctx<'_>, time_passed: u64, version: u64) -> Res<()> {
        match self.model(ctx, version)? {
            PricingModel::MultiGas => return self.update_multi_gas(ctx, time_passed),
            PricingModel::SingleGas => return self.update_constrained(ctx, time_passed),
            PricingModel::Legacy => {}
        }
        // Saturating where a product or conversion could overflow, as the latest release has it
        // (the same results otherwise).
        let speed_limit = self.speed_limit(ctx)?;
        self.add_to_gas_pool(ctx, saturating_cast(time_passed.saturating_mul(speed_limit)))?;
        let inertia = self.pricing_inertia(ctx)?;
        let tolerance = self.backlog_tolerance(ctx)?;
        let backlog = self.gas_backlog(ctx)?;
        let min_base_fee = self.min_base_fee(ctx)?;
        let mut base_fee = min_base_fee;
        let tolerated = tolerance.saturating_mul(speed_limit);
        if backlog > tolerated {
            let excess = saturating_cast(backlog - tolerated);
            let exponent = natural_to_bips(excess) / saturating_cast(inertia.saturating_mul(speed_limit)).max(1);
            base_fee = unsigned_saturating(mul_by_bips(signed(min_base_fee), approx_exp_basis_points(exponent)));
        }
        self.space.set_uint_at(ctx, BASE_FEE, base_fee)
    }
}

/// L1 pricing (subspace 0).
#[derive(Debug, Clone)]
pub struct L1Pricing {
    pub space: Space,
    pub posters: BatchPosters,
}

const PAY_REWARDS_TO: u64 = 0;
const EQUILIBRATION_UNITS: u64 = 1;
const INERTIA: u64 = 2;
const PER_UNIT_REWARD: u64 = 3;
const LAST_UPDATE_TIME: u64 = 4;
const FUNDS_DUE_FOR_REWARDS: u64 = 5;
const UNITS_SINCE_UPDATE: u64 = 6;
const PRICE_PER_UNIT: u64 = 7;
const LAST_SURPLUS: u64 = 8;
const PER_BATCH_GAS_COST: u64 = 9;
const AMORTIZED_COST_CAP_BIPS: u64 = 10;
/// ArbOS ≥ 10: what the pool holds of the fees L1 pricing took in, set to the pool's balance by the
/// upgrade to ArbOS 10 and kept by its credits and payments since, so that funds sent to the pool
/// otherwise don't count.
const L1_FEES_AVAILABLE: u64 = 11;
/// ArbOS 50 on: the parent chain's gas floor per calldata token, for batch-posting reports' floor.
const PARENT_GAS_FLOOR_PER_TOKEN: u64 = 12;

impl L1Pricing {
    pub fn open(space: Space) -> Self {
        let posters = BatchPosters::open(space.sub(&[0]));
        Self { space, posters }
    }

    pub fn pay_rewards_to(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.space.address_at(ctx, PAY_REWARDS_TO)
    }

    pub fn equilibration_units(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.space.uint_at(ctx, EQUILIBRATION_UNITS)
    }

    pub fn inertia(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, INERTIA)
    }

    pub fn per_unit_reward(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, PER_UNIT_REWARD)
    }

    pub fn last_update_time(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, LAST_UPDATE_TIME)
    }

    pub fn funds_due_for_rewards(&self, ctx: &mut Ctx<'_>) -> Res<I256> {
        self.space.int_at(ctx, FUNDS_DUE_FOR_REWARDS)
    }

    pub fn units_since_update(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, UNITS_SINCE_UPDATE)
    }

    pub fn price_per_unit(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.space.uint_at(ctx, PRICE_PER_UNIT)
    }

    pub fn last_surplus(&self, ctx: &mut Ctx<'_>) -> Res<I256> {
        self.space.int_at(ctx, LAST_SURPLUS)
    }

    pub fn per_batch_gas_cost(&self, ctx: &mut Ctx<'_>) -> Res<i64> {
        self.space.i64_at(ctx, PER_BATCH_GAS_COST)
    }

    pub fn amortized_cost_cap_bips(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, AMORTIZED_COST_CAP_BIPS)
    }

    pub fn set_pay_rewards_to(&self, ctx: &mut Ctx<'_>, v: Address) -> Res<()> {
        self.space.set_address_at(ctx, PAY_REWARDS_TO, v)
    }

    pub fn set_equilibration_units(&self, ctx: &mut Ctx<'_>, v: U256) -> Res<()> {
        self.space.set_uint_at(ctx, EQUILIBRATION_UNITS, v)
    }

    pub fn set_inertia(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, INERTIA, v)
    }

    pub fn set_per_unit_reward(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, PER_UNIT_REWARD, v)
    }

    pub fn set_price_per_unit(&self, ctx: &mut Ctx<'_>, v: U256) -> Res<()> {
        self.space.set_uint_at(ctx, PRICE_PER_UNIT, v)
    }

    /// The floor per token: 0 before ArbOS 50, without reading it.
    pub fn parent_gas_floor_per_token(&self, ctx: &mut Ctx<'_>, version: u64) -> Res<u64> {
        if version < 50 {
            return Ok(0);
        }
        self.space.u64_at(ctx, PARENT_GAS_FLOOR_PER_TOKEN)
    }

    pub fn set_parent_gas_floor_per_token(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, PARENT_GAS_FLOOR_PER_TOKEN, v)
    }

    pub fn set_per_batch_gas_cost(&self, ctx: &mut Ctx<'_>, v: i64) -> Res<()> {
        self.space.set_i64_at(ctx, PER_BATCH_GAS_COST, v)
    }

    pub fn set_amortized_cost_cap_bips(&self, ctx: &mut Ctx<'_>, v: u64) -> Res<()> {
        self.space.set_u64_at(ctx, AMORTIZED_COST_CAP_BIPS, v)
    }

    pub fn l1_fees_available(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.space.uint_at(ctx, L1_FEES_AVAILABLE)
    }

    pub fn set_l1_fees_available(&self, ctx: &mut Ctx<'_>, v: U256) -> Res<()> {
        self.space.set_uint_at(ctx, L1_FEES_AVAILABLE, v)
    }

    /// A poster fee into the pool (ArbOS ≥ 10).
    pub fn add_to_l1_fees_available(&self, ctx: &mut Ctx<'_>, amount: U256) -> Res<()> {
        let available = self.l1_fees_available(ctx)?;
        self.set_l1_fees_available(ctx, available.saturating_add(amount))
    }

    /// What the pool can pay: its fees (ArbOS ≥ 10) or its balance.
    fn available_funds(&self, ctx: &mut Ctx<'_>, arbos_version: u64) -> Res<U256> {
        if arbos_version >= 10 { self.l1_fees_available(ctx) } else { ctx.host.balance(L1_PRICER_FUNDS_POOL_ADDRESS) }
    }

    /// Pays `amount` out of the pool, and out of its fees from ArbOS 10.
    fn pay_from_pool(&self, ctx: &mut Ctx<'_>, arbos_version: u64, to: Address, amount: U256) -> Res<()> {
        ctx.transfer(Some(L1_PRICER_FUNDS_POOL_ADDRESS), Some(to), amount)?;
        if arbos_version >= 10 {
            let available = self.l1_fees_available(ctx)?;
            self.set_l1_fees_available(ctx, available.saturating_sub(amount))?;
        }
        Ok(())
    }

    pub fn set_last_surplus(&self, ctx: &mut Ctx<'_>, v: I256, arbos_version: u64) -> Res<()> {
        if arbos_version < 7 {
            self.space.set_int_pre_v7_at(ctx, LAST_SURPLUS, v)
        } else {
            self.space.set_int_saturating_at(ctx, LAST_SURPLUS, v)
        }
    }

    pub fn add_to_units_since_update(&self, ctx: &mut Ctx<'_>, units: u64) -> Res<()> {
        let old = self.units_since_update(ctx)?;
        self.space.set_u64_at(ctx, UNITS_SINCE_UPDATE, old.wrapping_add(units))
    }

    /// A transaction's L1 data units: 16 per byte of its fast brotli compression at `level`, for
    /// transactions the sequencer posted (`getPosterUnitsWithoutCache`); none for ArbOS's kinds.
    pub fn poster_units(encoded_tx: &[u8], ty: u8, poster: Address, level: u32) -> u64 {
        if poster != BATCH_POSTER_ADDRESS || !tx_type_has_poster_costs(ty) {
            return 0;
        }
        crate::compress::brotli_fast_len(encoded_tx, level) * TX_DATA_NON_ZERO_GAS
    }

    /// `GetPosterInfo`: the poster cost (units × price) and the units.
    pub fn poster_info(
        &self,
        ctx: &mut Ctx<'_>,
        encoded_tx: &[u8],
        ty: u8,
        poster: Address,
        level: u32,
    ) -> Res<(U256, u64)> {
        let units = Self::poster_units(encoded_tx, ty, poster, level);
        if units == 0 {
            return Ok((U256::ZERO, 0));
        }
        let price = self.price_per_unit(ctx)?;
        Ok((price * U256::from(units), units))
    }

    /// `UpdateForBatchPosterSpending` (ArbOS ≥ 2): credits the poster with what the batch cost,
    /// pays rewards and the poster from the pool as it can, and reprices toward equilibrium.
    #[allow(clippy::too_many_arguments)]
    pub fn update_for_batch_poster_spending(
        &self,
        ctx: &mut Ctx<'_>,
        arbos_version: u64,
        update_time: u64,
        current_time: u64,
        batch_poster: Address,
        wei_spent: U256,
        l1_base_fee: U256,
    ) -> Res<()> {
        if arbos_version < 2 {
            return Err(ArbError::Fatal(
                "L1 pricing before ArbOS 2 isn't implemented (not used by Arbitrum One)".into(),
            ));
        }
        let poster = self.posters.open_poster(ctx, batch_poster, true)?;
        let mut funds_due_for_rewards = self.funds_due_for_rewards(ctx)?;
        let mut last_update_time = self.last_update_time(ctx)?;
        if last_update_time == 0 && update_time > 0 {
            last_update_time = update_time - 1;
        }
        if update_time > current_time || update_time < last_update_time {
            return Err(ArbError::State("invalid timestamp".into()));
        }
        let (mut numerator, mut denominator) = (update_time - last_update_time, current_time - last_update_time);
        if denominator == 0 {
            (numerator, denominator) = (1, 1);
        }
        let units_since_update = self.units_since_update(ctx)?;
        let units_allocated = units_since_update.saturating_mul(numerator) / denominator;
        self.space.set_u64_at(ctx, UNITS_SINCE_UPDATE, units_since_update - units_allocated)?;

        let mut wei_spent = wei_spent;
        if arbos_version >= 3 {
            let cap_bips = self.amortized_cost_cap_bips(ctx)?;
            if cap_bips != 0 {
                let cap = mul_by_bips(signed(l1_base_fee * U256::from(units_allocated)), saturating_cast(cap_bips));
                let cap = unsigned_saturating(cap);
                if cap < wei_spent {
                    wei_spent = cap;
                }
            }
        }
        let due_to_poster = poster.funds_due(ctx)?;
        poster.set_funds_due(ctx, &self.posters, due_to_poster + signed(wei_spent))?;

        let per_unit_reward = self.per_unit_reward(ctx)?;
        let reward = U256::from(units_allocated) * U256::from(per_unit_reward);
        funds_due_for_rewards += signed(reward);
        self.space.set_int_saturating_at(ctx, FUNDS_DUE_FOR_REWARDS, funds_due_for_rewards)?;

        let available = self.available_funds(ctx, arbos_version)?;
        let payment_for_rewards = reward.min(available);
        funds_due_for_rewards -= signed(payment_for_rewards);
        self.space.set_int_saturating_at(ctx, FUNDS_DUE_FOR_REWARDS, funds_due_for_rewards)?;
        let pay_rewards_to = self.pay_rewards_to(ctx)?;
        self.pay_from_pool(ctx, arbos_version, pay_rewards_to, payment_for_rewards)?;

        let available = self.available_funds(ctx, arbos_version)?;
        let mut balance_due_to_poster = poster.funds_due(ctx)?;
        let to_transfer = unsigned_saturating(balance_due_to_poster).min(available);
        if balance_due_to_poster.is_positive() && !to_transfer.is_zero() {
            let pay_to = poster.pay_to(ctx)?;
            self.pay_from_pool(ctx, arbos_version, pay_to, to_transfer)?;
            balance_due_to_poster -= signed(to_transfer);
            poster.set_funds_due(ctx, &self.posters, balance_due_to_poster)?;
        }
        self.space.set_u64_at(ctx, LAST_UPDATE_TIME, update_time)?;

        if units_allocated > 0 {
            let total_funds_due = self.posters.total_funds_due(ctx)?;
            let funds_due_for_rewards = self.funds_due_for_rewards(ctx)?;
            let pool = signed(self.available_funds(ctx, arbos_version)?);
            let surplus = pool - (total_funds_due + funds_due_for_rewards);
            let inertia = self.inertia(ctx)?;
            let equil_units = signed(self.equilibration_units(ctx)?);
            let inertia_units = div_euclid(equil_units, I256::try_from(inertia).unwrap());
            let price = signed(self.price_per_unit(ctx)?);
            let units = I256::try_from(units_allocated).unwrap();
            let alloc_plus_inert = inertia_units + units;
            let old_surplus = self.last_surplus(ctx)?;
            let desired_derivative = div_euclid(-surplus, equil_units);
            let actual_derivative = div_euclid(surplus - old_surplus, units);
            let change_derivative_by = desired_derivative - actual_derivative;
            let price_change = div_euclid(change_derivative_by * units, alloc_plus_inert);
            self.set_last_surplus(ctx, surplus, arbos_version)?;
            let new_price = price + price_change;
            self.set_price_per_unit(ctx, unsigned_saturating(new_price))?;
        }
        Ok(())
    }
}

/// Whether a transaction type pays for L1 data (`TxTypeHasPosterCosts`): ArbOS's kinds don't.
pub const fn tx_type_has_poster_costs(ty: u8) -> bool {
    use crate::tx::{CONTRACT_TX_TYPE, INTERNAL_TX_TYPE, RETRY_TX_TYPE, SUBMIT_RETRYABLE_TX_TYPE, UNSIGNED_TX_TYPE};
    !matches!(ty, UNSIGNED_TX_TYPE | CONTRACT_TX_TYPE | RETRY_TX_TYPE | INTERNAL_TX_TYPE | SUBMIT_RETRYABLE_TX_TYPE)
}

/// The batch posters (L1 pricing subspace 0): the total funds due at 0, the posters' set in
/// subspace 0, and each poster's state (funds due at 0, pay-to at 1) under its address in
/// subspace 1.
#[derive(Debug, Clone)]
pub struct BatchPosters {
    space: Space,
    addresses: AddressSet,
    info: Space,
}

#[derive(Debug, Clone)]
pub struct BatchPoster {
    space: Space,
}

impl BatchPosters {
    pub fn open(space: Space) -> Self {
        let addresses = AddressSet::open(space.sub(&[0]));
        let info = space.sub(&[1]);
        Self { space, addresses, info }
    }

    pub fn total_funds_due(&self, ctx: &mut Ctx<'_>) -> Res<I256> {
        self.space.int_at(ctx, 0)
    }

    pub fn contains(&self, ctx: &mut Ctx<'_>, poster: Address) -> Res<bool> {
        self.addresses.is_member(ctx, poster)
    }

    pub fn all(&self, ctx: &mut Ctx<'_>) -> Res<Vec<Address>> {
        self.addresses.members(ctx, u64::MAX)
    }

    fn state(&self, poster: Address) -> BatchPoster {
        BatchPoster { space: self.info.sub(poster.as_slice()) }
    }

    pub fn open_poster(&self, ctx: &mut Ctx<'_>, poster: Address, create: bool) -> Res<BatchPoster> {
        if !self.addresses.is_member(ctx, poster)? {
            if !create {
                return Err(ArbError::State("batch poster doesn't exist".into()));
            }
            return self.add_poster(ctx, poster, poster);
        }
        Ok(self.state(poster))
    }

    pub fn add_poster(&self, ctx: &mut Ctx<'_>, poster: Address, pay_to: Address) -> Res<BatchPoster> {
        if self.addresses.is_member(ctx, poster)? {
            return Err(ArbError::State("tried to add a batch poster that already exists".into()));
        }
        let state = self.state(poster);
        state.space.set_int_checked_at(ctx, 0, I256::ZERO)?;
        state.space.set_address_at(ctx, 1, pay_to)?;
        self.addresses.add(ctx, poster)?;
        Ok(state)
    }
}

impl BatchPoster {
    pub fn funds_due(&self, ctx: &mut Ctx<'_>) -> Res<I256> {
        self.space.int_at(ctx, 0)
    }

    /// Sets the poster's funds due, keeping the table's total in step.
    pub fn set_funds_due(&self, ctx: &mut Ctx<'_>, table: &BatchPosters, value: I256) -> Res<()> {
        let previous = self.funds_due(ctx)?;
        let total = table.total_funds_due(ctx)?;
        table.space.set_int_saturating_at(ctx, 0, total + value - previous)?;
        self.space.set_int_saturating_at(ctx, 0, value)
    }

    pub fn pay_to(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.space.address_at(ctx, 1)
    }

    pub fn set_pay_to(&self, ctx: &mut Ctx<'_>, address: Address) -> Res<()> {
        self.space.set_address_at(ctx, 1, address)
    }
}
