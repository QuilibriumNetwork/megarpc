//! Arithmetic modulo the ciphertext modulus `Q`, a 46-bit prime with `Q ≡ 1 (mod 2N)` so the ring
//! `Z_Q[x]/(x^N + 1)` has a negacyclic number-theoretic transform.

/// The ciphertext modulus: the largest prime below 2^46 that is 1 modulo 4096.
pub const Q: u64 = 70_368_744_067_073;
/// Bits in `Q`.
pub const Q_BITS: u32 = 46;
/// The ring dimension.
pub const N: usize = 2048;
/// log2(N).
pub(crate) const LOG_N: u32 = 11;
/// A generator of `Z_Q^*`.
pub(crate) const GENERATOR: u64 = 5;

/// floor(2^104 / Q), for [`reduce_wide`].
const BARRETT_MU: u128 = (1u128 << 104) / Q as u128;

#[inline]
pub(crate) const fn add(a: u64, b: u64) -> u64 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline]
pub(crate) const fn sub(a: u64, b: u64) -> u64 {
    if a >= b { a - b } else { a + Q - b }
}

/// `x mod Q` for any `x < 2^104` (a sum of up to 2^12 products of reduced values).
#[inline]
pub(crate) const fn reduce_wide(x: u128) -> u64 {
    let estimate = ((x >> 46) * BARRETT_MU) >> 58;
    // the estimate is at most two below floor(x / Q)
    let mut r = (x - estimate * Q as u128) as u64;
    if r >= Q {
        r -= Q;
    }
    if r >= Q {
        r -= Q;
    }
    r
}

#[inline]
pub(crate) const fn mul(a: u64, b: u64) -> u64 {
    reduce_wide(a as u128 * b as u128)
}

/// Shoup's precomputation for multiplying by the constant `w`.
#[inline]
pub(crate) const fn shoup(w: u64) -> u64 {
    (((w as u128) << 64) / Q as u128) as u64
}

/// `a * w mod Q` for `a < Q`, with `w_shoup = shoup(w)`.
#[inline]
pub(crate) const fn mul_shoup(a: u64, w: u64, w_shoup: u64) -> u64 {
    let hi = ((a as u128 * w_shoup as u128) >> 64) as u64;
    let r = a.wrapping_mul(w).wrapping_sub(hi.wrapping_mul(Q));
    if r >= Q { r - Q } else { r }
}

pub(crate) const fn pow(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mul(acc, base);
        }
        base = mul(base, base);
        exp >>= 1;
    }
    acc
}

pub(crate) const fn inv(a: u64) -> u64 {
    pow(a, Q - 2)
}

/// `x` (mod Q) as a signed value in (-Q/2, Q/2].
#[inline]
pub(crate) const fn centered(x: u64) -> i64 {
    if x > Q / 2 { x as i64 - Q as i64 } else { x as i64 }
}

/// A signed value as its residue mod Q.
#[inline]
pub(crate) const fn from_signed(x: i64) -> u64 {
    let r = x % Q as i64;
    if r < 0 { (r + Q as i64) as u64 } else { r as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q_is_an_ntt_prime() {
        assert_eq!(Q % (2 * N as u64), 1);
        assert_eq!(64 - Q.leading_zeros(), Q_BITS);
        // Fermat with several bases (Q is prime; checked when it was chosen)
        for a in [2u64, 3, 5, 7, 11, 13] {
            assert_eq!(pow(a, Q - 1), 1);
        }
        // the generator's order is Q - 1: not 1 at (Q-1)/f for each prime factor f of Q - 1
        for f in [2u64, 11, 47, 59, 563_219] {
            assert_eq!((Q - 1) % f, 0);
            assert_ne!(pow(GENERATOR, (Q - 1) / f), 1);
        }
    }

    #[test]
    fn wide_reduction_matches_the_remainder() {
        let mut x: u128 = 0x1234_5678_9abc_def0_1357_9bdf;
        for _ in 0..10_000 {
            x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835).wrapping_add(1);
            let v = x >> 24; // < 2^104
            assert_eq!(reduce_wide(v) as u128, v % Q as u128);
        }
        assert_eq!(reduce_wide((1u128 << 104) - 1) as u128, ((1u128 << 104) - 1) % Q as u128);
    }

    #[test]
    fn shoup_multiplication_matches() {
        let w = 61_171_021_016_798;
        let ws = shoup(w);
        for a in [0, 1, Q - 1, Q / 2, 123_456_789_012] {
            assert_eq!(mul_shoup(a, w, ws), mul(a, w));
            assert_eq!(mul(a, w) as u128, a as u128 * w as u128 % Q as u128);
        }
        assert_eq!(mul(inv(12345), 12345), 1);
        assert_eq!(centered(Q - 1), -1);
        assert_eq!(from_signed(-1), Q - 1);
    }
}
