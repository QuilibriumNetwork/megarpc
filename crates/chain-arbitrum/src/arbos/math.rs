//! Nitro v2.0.8's `util/arbmath`: basis points, saturating arithmetic, and the approximations
//! ArbOS's pricing uses. Signed big-integer division is Go's `big.Int.Div`, which is Euclidean
//! (it floors for a positive divisor).

use alloy_primitives::{I256, U256};

pub type Bips = i64;
pub const ONE_IN_BIPS: Bips = 10_000;

pub const fn saturating_cast(value: u64) -> i64 {
    if value > i64::MAX as u64 { i64::MAX } else { value as i64 }
}

pub const fn saturating_ucast(value: i64) -> u64 {
    if value < 0 { 0 } else { value as u64 }
}

pub const fn natural_to_bips(natural: i64) -> Bips {
    natural.saturating_mul(ONE_IN_BIPS)
}

/// `ApproxExpBasisPoints`: e^(value/10000) in basis points, by a fourth-order Horner sum.
pub fn approx_exp_basis_points(value: Bips) -> Bips {
    let negative = value < 0;
    let x = value.unsigned_abs();
    let bips = ONE_IN_BIPS as u64;
    let mut res = bips + x / 4;
    res = bips + res.saturating_mul(x) / (3 * bips);
    res = bips + res.saturating_mul(x) / (2 * bips);
    res = bips + res.saturating_mul(x) / bips;
    if negative { saturating_cast(bips * bips / res) } else { saturating_cast(res) }
}

/// Go's `big.Int.Div`: Euclidean division (the remainder is never negative).
pub fn div_euclid(a: I256, b: I256) -> I256 {
    let (q, r) = (a / b, a % b);
    if r.is_negative() { if b.is_positive() { q - I256::ONE } else { q + I256::ONE } } else { q }
}

/// `BigMulByBips`: value × bips / 10000, dividing Euclidean.
pub fn mul_by_bips(value: I256, bips: Bips) -> I256 {
    div_euclid(value * I256::try_from(bips).unwrap(), I256::try_from(ONE_IN_BIPS).unwrap())
}

/// An unsigned value as signed (values here stay far below 2^255).
pub fn signed(value: U256) -> I256 {
    I256::from_raw(value)
}

/// A non-negative signed value as unsigned; negative ones are clamped to 0.
pub fn unsigned_saturating(value: I256) -> U256 {
    if value.is_negative() { U256::ZERO } else { value.into_raw() }
}

/// `BigToUintSaturating`.
pub fn u64_saturating(value: I256) -> u64 {
    if value.is_negative() { 0 } else { u64::try_from(value.into_raw()).unwrap_or(u64::MAX) }
}

/// `Log2ceil`: the bit length.
pub const fn log2_ceil(value: u64) -> u64 {
    64 - value.leading_zeros() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_is_close() {
        assert_eq!(approx_exp_basis_points(0), 10_000);
        // e ≈ 2.7183: the fourth-order sum gives 2.7083.
        assert_eq!(approx_exp_basis_points(10_000), 27_083);
        assert_eq!(approx_exp_basis_points(-10_000), 3_692);
        // The constraint model's check values.
        for (x, e) in [(10, 10_010), (23, 10_023), (139, 10_139), (421, 10_429), (3_068, 13_590), (20_000, 70_000)] {
            assert_eq!(approx_exp_basis_points(x), e, "X({x})");
        }
    }

    #[test]
    fn division_floors_like_go() {
        let i = |v: i64| I256::try_from(v).unwrap();
        assert_eq!(div_euclid(i(-7), i(2)), i(-4));
        assert_eq!(div_euclid(i(7), i(2)), i(3));
        assert_eq!(div_euclid(i(-7), i(-2)), i(4));
    }
}
