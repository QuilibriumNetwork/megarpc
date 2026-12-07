//! The negacyclic number-theoretic transform over `Z_Q[x]/(x^N + 1)`: forward by Cooley-Tukey,
//! inverse by Gentleman-Sande, with the powers of a primitive 2N-th root of unity in bit-reversed
//! order (Longa and Naehrig's formulation). Products of polynomials are pointwise in the
//! transformed domain.

use std::sync::OnceLock;

use crate::arith::{self, GENERATOR, LOG_N, N, Q};

struct Tables {
    /// psi^bitrev(i), and Shoup's precomputation for each.
    psi: Vec<(u64, u64)>,
    /// psi^-bitrev(i).
    psi_inv: Vec<(u64, u64)>,
    n_inv: (u64, u64),
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let psi = arith::pow(GENERATOR, (Q - 1) / (2 * N as u64));
        assert_eq!(arith::pow(psi, N as u64), Q - 1, "psi is a primitive 2N-th root of unity");
        let psi_inv = arith::inv(psi);
        let bitrev = |i: usize| i.reverse_bits() >> (usize::BITS - LOG_N);
        let with_shoup = |w: u64| (w, arith::shoup(w));
        let n_inv = arith::inv(N as u64);
        Tables {
            psi: (0..N).map(|i| with_shoup(arith::pow(psi, bitrev(i) as u64))).collect(),
            psi_inv: (0..N).map(|i| with_shoup(arith::pow(psi_inv, bitrev(i) as u64))).collect(),
            n_inv: with_shoup(n_inv),
        }
    })
}

/// Transforms `a` (coefficients, each below `Q`) in place.
pub(crate) fn forward(a: &mut [u64]) {
    debug_assert_eq!(a.len(), N);
    let psi = &tables().psi;
    let mut t = N;
    let mut m = 1;
    while m < N {
        t >>= 1;
        for i in 0..m {
            let (w, ws) = psi[m + i];
            let j1 = 2 * i * t;
            let (lo, hi) = a[j1..j1 + 2 * t].split_at_mut(t);
            for (u, v) in lo.iter_mut().zip(hi.iter_mut()) {
                let x = *u;
                let y = arith::mul_shoup(*v, w, ws);
                *u = arith::add(x, y);
                *v = arith::sub(x, y);
            }
        }
        m <<= 1;
    }
}

/// Inverts [`forward`] in place.
pub(crate) fn inverse(a: &mut [u64]) {
    debug_assert_eq!(a.len(), N);
    let tables = tables();
    let mut t = 1;
    let mut m = N;
    while m > 1 {
        let h = m >> 1;
        let mut j1 = 0;
        for i in 0..h {
            let (w, ws) = tables.psi_inv[h + i];
            let (lo, hi) = a[j1..j1 + 2 * t].split_at_mut(t);
            for (u, v) in lo.iter_mut().zip(hi.iter_mut()) {
                let x = *u;
                let y = *v;
                *u = arith::add(x, y);
                *v = arith::mul_shoup(arith::sub(x, y), w, ws);
            }
            j1 += 2 * t;
        }
        t <<= 1;
        m = h;
    }
    let (n_inv, n_inv_shoup) = tables.n_inv;
    for x in a.iter_mut() {
        *x = arith::mul_shoup(*x, n_inv, n_inv_shoup);
    }
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng};

    use super::*;

    fn schoolbook(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut out = vec![0u64; N];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let p = arith::mul(x, y);
                let k = i + j;
                if k < N {
                    out[k] = arith::add(out[k], p);
                } else {
                    out[k - N] = arith::sub(out[k - N], p);
                }
            }
        }
        out
    }

    #[test]
    fn the_transform_multiplies_negacyclically() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let a: Vec<u64> = (0..N).map(|_| rng.random_range(0..Q)).collect();
        let b: Vec<u64> = (0..N).map(|_| rng.random_range(0..Q)).collect();
        let (mut fa, mut fb) = (a.clone(), b.clone());
        forward(&mut fa);
        forward(&mut fb);
        let mut prod: Vec<u64> = fa.iter().zip(&fb).map(|(x, y)| arith::mul(*x, *y)).collect();
        inverse(&mut prod);
        assert_eq!(prod, schoolbook(&a, &b));
        inverse(&mut fa);
        assert_eq!(fa, a, "the inverse undoes the transform");
    }

    #[test]
    fn x_times_x_to_the_n_minus_one_is_minus_one() {
        let mut x = vec![0u64; N];
        x[1] = 1;
        let mut top = vec![0u64; N];
        top[N - 1] = 1;
        forward(&mut x);
        forward(&mut top);
        let mut prod: Vec<u64> = x.iter().zip(&top).map(|(a, b)| arith::mul(*a, *b)).collect();
        inverse(&mut prod);
        let mut expected = vec![0u64; N];
        expected[0] = Q - 1;
        assert_eq!(prod, expected);
    }
}

#[cfg(test)]
mod timing {
    /// `cargo test --release -p megarpc-pir ntt_speed -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn ntt_speed() {
        let mut polys: Vec<Vec<u64>> =
            (0..8192u64).map(|i| (0..super::N as u64).map(|k| (i * 7919 + k) % 4096).collect()).collect();
        let t = std::time::Instant::now();
        for p in polys.iter_mut() {
            super::forward(p);
        }
        let e = t.elapsed();
        println!("8192 forward NTTs: {:?} ({:.2} us each)", e, e.as_secs_f64() * 1e6 / 8192.0);
    }
}
