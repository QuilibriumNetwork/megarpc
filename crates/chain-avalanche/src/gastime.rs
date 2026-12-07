//! SAE's gas clock (ACP-194 with ACP-176's pricing; `vms/saevm/{gastime,proxytime}`,
//! `vms/saevm/cchain/dynamic`, `vms/components/gas`).
//!
//! Time advances as gas is consumed, at twice the target per second; gas consumed above the
//! target accrues *excess*, which wall time drains, and the price is an exponential of the excess
//! (no lower than the voted minimum). From Helicon a block pays the base fee of its parent's
//! executed gas time fast-forwarded to its own time; once executed, its gas time ticks by the gas
//! it consumed and adopts its own header's target and minimum price. Headers carry the gas times
//! of the blocks they settle, so the clock can be rebuilt from them.

use alloy_primitives::U256;

use crate::header::{AvalancheHeader, Settled};

/// A fast exponential (`gas.CalculatePrice`): `min_price · e^(excess / k)`, saturating at
/// `u64::MAX`.
pub fn calculate_price(min_price: u64, excess: u64, k: u64) -> u64 {
    let numerator = U256::from(excess);
    let denominator = U256::from(k);
    let mut i = U256::from(1);
    let mut output = U256::ZERO;
    let mut accum = U256::from(min_price) * denominator;
    let max_output = denominator * U256::from(u64::MAX);
    while !accum.is_zero() {
        output += accum;
        if output >= max_output {
            return u64::MAX;
        }
        accum = accum * numerator / denominator / i;
        i += U256::from(1);
    }
    (output / denominator).to::<u64>()
}

/// `a · b / den` (rounded up if `ceil`), with the remainder; `None` on overflow (`intmath.mulDiv`).
fn mul_div(a: u64, b: u64, den: u64, ceil: bool) -> Option<(u64, u64)> {
    let mut product = u128::from(a) * u128::from(b);
    if ceil {
        product += u128::from(den) - 1;
    }
    let quo = product / u128::from(den);
    let quo = u64::try_from(quo).ok()?;
    Some((quo, (product % u128::from(den)) as u64))
}

/// `ceil(num / den)` (`intmath.CeilDiv`).
pub fn ceil_div(num: u64, den: u64) -> u64 {
    ((u128::from(num) + u128::from(den) - 1) / u128::from(den)) as u64
}

fn bounded_subtract(a: u64, b: u64, floor: u64) -> u64 {
    match floor.checked_add(b) {
        Some(min_a) if a > min_a => a - b,
        _ => floor,
    }
}

fn bounded_add(a: u64, b: u64, ceil: u64) -> u64 {
    if b >= ceil || a >= ceil - b { ceil } else { a + b }
}

fn bounded_multiply(a: u64, b: u64, ceil: u64) -> u64 {
    if b != 0 && a > ceil / b { ceil } else { a * b }
}

/// Seconds and a fraction of one at some rate (`proxytime.Time[gas.Gas]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProxyTime {
    seconds: u64,
    fraction: u64,
    hertz: u64,
}

impl ProxyTime {
    pub fn new(unix: u64, fraction: u64, hertz: u64) -> Self {
        let mut t = Self { seconds: unix, fraction: 0, hertz };
        t.tick(fraction);
        t
    }

    /// A wall-clock time at nanosecond resolution (`proxytime.Of`).
    pub fn of(unix: u64, nanos: u64) -> Self {
        Self::new(unix, nanos, 1_000_000_000)
    }

    pub fn unix(&self) -> u64 {
        self.seconds
    }

    pub fn fraction(&self) -> u64 {
        self.fraction
    }

    pub fn rate(&self) -> u64 {
        self.hertz
    }

    pub fn tick(&mut self, d: u64) {
        let total = u128::from(self.fraction) + u128::from(d);
        self.seconds += (total / u128::from(self.hertz)) as u64;
        self.fraction = (total % u128::from(self.hertz)) as u64;
    }

    /// Moves to `to + to_frac` if that is later, returning how far it moved.
    fn fast_forward_to(&mut self, mut to: u64, mut to_frac: u64) -> (u64, u64) {
        to += to_frac / self.hertz;
        to_frac %= self.hertz;
        let future = if to != self.seconds { to > self.seconds } else { to_frac > self.fraction };
        if !future {
            return (0, 0);
        }
        let mut sec = to - self.seconds;
        let frac = if self.fraction > to_frac {
            sec -= 1;
            self.hertz - (self.fraction - to_frac)
        } else {
            to_frac - self.fraction
        };
        self.seconds = to;
        self.fraction = to_frac;
        (sec, frac)
    }

    fn set_rate(&mut self, hertz: u64) {
        let (mut frac, _) =
            mul_div(self.fraction, hertz, self.hertz, true).expect("a fraction scales without overflow");
        if frac >= hertz {
            frac -= hertz;
            self.seconds += 1;
        }
        self.fraction = frac;
        self.hertz = hertz;
    }
}

/// How the price follows the excess (`gastime.GasPriceConfig`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GasPriceConfig {
    pub target_to_excess_scaling: u64,
    pub min_price: u64,
    pub static_pricing: bool,
}

/// The C-Chain's target-to-excess scaling (`87 ≈ 60 / ln 2`: the price doubles after a minute
/// at twice the target).
pub const TARGET_TO_EXCESS_SCALING: u64 = 87;

/// The gas clock (`gastime.Time`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GasTime {
    pub time: ProxyTime,
    target: u64,
    excess: u64,
    config: GasPriceConfig,
}

/// The rate at a target (`TargetToRate`: time runs at twice the target).
const TARGET_TO_RATE: u64 = 2;
const MAX_TARGET: u64 = u64::MAX / TARGET_TO_RATE;

fn clamp_target(target: u64) -> u64 {
    target.clamp(1, MAX_TARGET)
}

fn rate_of(target: u64) -> u64 {
    clamp_target(target) * TARGET_TO_RATE
}

fn excess_scaling_factor(target: u64, scaling: u64) -> u64 {
    bounded_multiply(target, scaling, u64::MAX)
}

fn price_at(excess: u64, k: u64) -> u64 {
    calculate_price(1, excess, k)
}

/// The least excess at which the price reaches `price` (`excessForPrice`).
fn excess_for_price(price: u64, k: u64) -> u64 {
    if price <= 1 {
        return 0;
    }
    let (mut lo, mut hi) = (1u64, u64::MAX);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if price_at(mid, k) >= price { hi = mid } else { lo = mid + 1 }
    }
    if price_at(lo, k) > price { lo - 1 } else { lo }
}

/// A config that isn't usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GasTimeError {
    #[error("the target-to-excess scaling must be non-zero")]
    ZeroScaling,
    #[error("the minimum price must be non-zero")]
    ZeroMinPrice,
    #[error("a zero target")]
    ZeroTarget,
}

impl GasPriceConfig {
    fn validate(&self) -> Result<(), GasTimeError> {
        if self.target_to_excess_scaling == 0 {
            return Err(GasTimeError::ZeroScaling);
        }
        if self.min_price == 0 {
            return Err(GasTimeError::ZeroMinPrice);
        }
        Ok(())
    }
}

impl GasTime {
    /// A clock at a wall time whose price starts at `price` (`gastime.New`).
    pub fn new(unix: u64, nanos: u64, target: u64, price: u64, config: GasPriceConfig) -> Result<Self, GasTimeError> {
        let target = clamp_target(target);
        let excess = excess_for_price(price, excess_scaling_factor(target, config.target_to_excess_scaling));
        let mut time = ProxyTime::of(unix, nanos);
        time.set_rate(rate_of(target));
        Self::from_proxy_time(time, excess, config)
    }

    /// `gastime.FromProxyTime`: the target is half the rate.
    pub fn from_proxy_time(time: ProxyTime, excess: u64, config: GasPriceConfig) -> Result<Self, GasTimeError> {
        config.validate()?;
        let excess = if config.static_pricing { 0 } else { excess };
        let target = time.rate() / TARGET_TO_RATE;
        if target == 0 {
            return Err(GasTimeError::ZeroTarget);
        }
        let mut t = Self { time, target, excess, config };
        t.enforce_min_excess();
        Ok(t)
    }

    pub fn target(&self) -> u64 {
        self.target
    }

    pub fn excess(&self) -> u64 {
        self.excess
    }

    fn scaling_factor(&self) -> u64 {
        excess_scaling_factor(self.target, self.config.target_to_excess_scaling)
    }

    /// The price, no lower than the minimum.
    pub fn price(&self) -> u64 {
        price_at(self.excess, self.scaling_factor()).max(self.config.min_price)
    }

    /// The settlement markers a header would carry for this time.
    pub fn settled(&self, height: u64) -> Settled {
        Settled { height, gas_unix: self.time.unix(), gas_numerator: self.time.fraction(), excess: self.excess }
    }

    fn enforce_min_excess(&mut self) {
        let k = self.scaling_factor();
        if price_at(self.excess, k) >= self.config.min_price {
            return;
        }
        self.excess = self.excess.max(excess_for_price(self.config.min_price, k));
    }

    /// Consumes gas: time advances, and the share above the target accrues as excess.
    pub fn tick(&mut self, gas: u64) {
        self.time.tick(gas);
        if self.config.static_pricing {
            return;
        }
        let (rate, target) = (self.time.rate(), self.target);
        let (quo, _) = mul_div(gas, rate - target, rate, false).expect("(R-T)/R < 1");
        self.excess = bounded_add(self.excess, quo, u64::MAX);
    }

    fn fast_forward_to(&mut self, to: u64, to_frac: u64) {
        let (sec, frac) = self.time.fast_forward_to(to, to_frac);
        if sec == 0 && frac == 0 {
            return;
        }
        let (rate, target) = (self.time.rate(), self.target);
        if self.excess / target >= sec {
            self.excess -= sec * target;
        } else {
            self.excess = 0;
        }
        let (quo, _) = mul_div(frac, target, rate, false).expect("T/R < 1");
        self.excess = bounded_subtract(self.excess, quo, 0);
        self.enforce_min_excess();
    }

    /// Fast-forwards to a block's time (`BeforeBlock`).
    pub fn before_block(&mut self, unix: u64, nanos: u64) {
        let (g, _) = mul_div(nanos, self.time.rate(), 1_000_000_000, true).expect("nanos fit");
        self.fast_forward_to(unix, g);
    }

    /// Accounts a block's consumed gas and adopts its target and pricing (`AfterBlock`).
    pub fn after_block(&mut self, used: u64, target: u64, config: GasPriceConfig) -> Result<(), GasTimeError> {
        config.validate()?;
        let target = clamp_target(target);
        self.tick(used);
        self.excess = if config.static_pricing {
            0
        } else {
            let new_k = U256::from(target) * U256::from(config.target_to_excess_scaling);
            let old_k = U256::from(self.target) * U256::from(self.config.target_to_excess_scaling);
            let x = (U256::from(self.excess) * new_k + old_k - U256::from(1)) / old_k;
            x.try_into().unwrap_or(u64::MAX)
        };
        self.target = target;
        self.time.set_rate(rate_of(target));
        self.config = config;
        self.enforce_min_excess();
        Ok(())
    }
}

impl GasTime {
    /// The clock's fixed encoding (megarpc's own): seconds, fraction, rate, target, excess, the
    /// excess scaling, the minimum price and whether pricing is static.
    pub fn to_bytes(&self) -> [u8; 57] {
        let mut out = [0u8; 57];
        let fields = [
            self.time.seconds,
            self.time.fraction,
            self.time.hertz,
            self.target,
            self.excess,
            self.config.target_to_excess_scaling,
            self.config.min_price,
        ];
        for (i, v) in fields.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&v.to_be_bytes());
        }
        out[56] = u8::from(self.config.static_pricing);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 57 {
            return None;
        }
        let at = |i: usize| u64::from_be_bytes(bytes[i * 8..i * 8 + 8].try_into().expect("eight bytes"));
        let time = ProxyTime { seconds: at(0), fraction: at(1), hertz: at(2) };
        let config =
            GasPriceConfig { target_to_excess_scaling: at(5), min_price: at(6), static_pricing: bytes[56] != 0 };
        (time.hertz != 0).then_some(Self { time, target: at(3), excess: at(4), config })
    }
}

/// ACP-176's gas target, from a voted exponent (`dynamic.TargetExponent`).
pub fn target_of(exponent: u64) -> u64 {
    const MIN_TARGET: u64 = 1_000_000;
    calculate_price(MIN_TARGET, exponent, 1 << 25)
}

/// ACP-283's minimum price, from a voted exponent (`dynamic.PriceExponent`).
pub fn min_price_of(exponent: u64) -> u64 {
    const CONVERSION_RATE: u64 = 415_828_534_307_635_077;
    calculate_price(1, exponent, CONVERSION_RATE)
}

/// ACP-226's minimum block delay in milliseconds, from a voted exponent (`dynamic.DelayExponent`).
pub fn min_delay_ms_of(exponent: u64) -> u64 {
    calculate_price(1, exponent, 1 << 20)
}

/// Fortuna's ACP-176 state in a header's extra data: capacity, excess and target excess, 8 bytes
/// each.
const ACP176_STATE_SIZE: usize = 24;

/// The gas target and pricing a block's header sets for the clock (`hooks.GasConfigAfter`): its
/// voted target (Helicon's field, else Fortuna's target excess at the end of its ACP-176 state,
/// else the initial one) and its voted minimum price (else 1).
pub fn config_after(header: &AvalancheHeader, fortuna: bool) -> (u64, GasPriceConfig) {
    let exponent = match header.ext.target_exponent {
        Some(e) => e,
        None if !fortuna || header.inner.number == 0 => 0,
        None => {
            let extra = &header.inner.extra_data;
            if extra.len() < ACP176_STATE_SIZE {
                // avalanchego logs and falls back to the initial exponent.
                0
            } else {
                u64::from_be_bytes(extra[16..24].try_into().expect("eight bytes"))
            }
        }
    };
    let min_price = min_price_of(header.ext.min_price_exponent.unwrap_or(0));
    (
        target_of(exponent),
        GasPriceConfig { target_to_excess_scaling: TARGET_TO_EXCESS_SCALING, min_price, static_pricing: false },
    )
}

/// A block's time: its second and, from Granite, its millisecond (`blockTime`).
pub fn block_time(header: &AvalancheHeader) -> (u64, u64) {
    (header.inner.timestamp, (header.time_ms() % 1000) * 1_000_000)
}

/// The executed gas time of a block that settled itself (`SynchronousGasTime`): its header's
/// base fee as the price, from its own time.
pub fn synchronous(header: &AvalancheHeader, fortuna: bool) -> Result<GasTime, GasTimeError> {
    let (target, config) = config_after(header, fortuna);
    let (unix, nanos) = block_time(header);
    GasTime::new(unix, nanos, target, header.inner.base_fee_per_gas.unwrap_or(0), config)
}

/// The executed gas time of `settled` as `settler`'s header records it (`hook.SettledGasTime`).
pub fn settled(settled: &AvalancheHeader, settler: &AvalancheHeader, fortuna: bool) -> Result<GasTime, GasTimeError> {
    let (target, config) = config_after(settled, fortuna);
    let s = settler.settled();
    let time = ProxyTime::new(s.gas_unix, s.gas_numerator, rate_of(target));
    GasTime::from_proxy_time(time, s.excess, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices() {
        assert_eq!(calculate_price(1, 0, 87), 1);
        assert_eq!(min_price_of(0), 1);
        assert_eq!(target_of(0), 1_000_000);
        // `dynamic.InitialDelayExponent` is chosen to give a 2 s delay.
        assert_eq!(min_delay_ms_of(7_970_124), 2_000);
        assert_eq!(calculate_price(1, u64::MAX, 1), u64::MAX);
    }

    /// Rebuilding a settled block's gas time from the next block that settles it, then stepping
    /// it through the following blocks by their gas, lands on the gas time a later header
    /// records (mainnet blocks after Helicon; `testdata/sae.json`).
    #[test]
    fn clock_follows_mainnet() {
        let blocks: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/sae.json")).expect("test blocks parse");
        let headers: Vec<AvalancheHeader> =
            blocks.iter().map(|b| serde_json::from_value(b["header"].clone()).unwrap()).collect();
        // Gas consumed: the receipts' and the atomic transactions' (SAE's `GasConsumed`).
        let consumed: Vec<u64> = blocks
            .iter()
            .map(|b| {
                let data: alloy_primitives::Bytes = serde_json::from_value(b["extData"].clone()).unwrap();
                let atomic: u64 = crate::atomic::parse(&data, true).unwrap().iter().map(|t| t.gas()).sum();
                b["consumed"].as_u64().unwrap() + atomic
            })
            .collect();
        let by_number = |n: u64| headers.iter().position(|h| h.inner.number == n);
        // The first header whose settled block is in the data, and the gas time it records.
        let (settler, start) = headers
            .iter()
            .find_map(|h| by_number(h.settled().height).map(|start| (h, start)))
            .expect("a settled block in the test data");
        let mut clock = settled(&headers[start], settler, true).unwrap();
        // Every later header that settles a block in the data must agree with the clock.
        let mut checked = 0;
        for i in start + 1..headers.len() {
            let (unix, nanos) = block_time(&headers[i]);
            clock.before_block(unix, nanos);
            let (target, config) = config_after(&headers[i], true);
            clock.after_block(consumed[i], target, config).unwrap();
            let number = headers[i].inner.number;
            for h in &headers {
                if h.settled().height == number {
                    assert_eq!(
                        clock.settled(number),
                        h.settled(),
                        "block {number}'s gas time, as {} records it",
                        h.inner.number
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked >= 5, "{checked} settlements checked");
    }
}
