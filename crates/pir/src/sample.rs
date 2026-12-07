//! Randomness: uniform ring elements expanded from a public seed, the error distribution and the
//! secret distribution.
//!
//! - Uniform elements (the `a` halves of ciphertexts) come from SHAKE128 over the seed and the
//!   element's position, so a ciphertext travels as its other half and the seed. They are sampled
//!   directly in the transformed domain (the transform is a bijection, so this is still uniform).
//! - Errors follow the centered binomial distribution with eta = 21 (variance 10.5, standard
//!   deviation 3.24), at least the HE Standard's sigma = 8/sqrt(2 pi) = 3.19.
//! - Secrets are uniformly ternary, the HE Standard's "(-1, 1)" distribution.

use rand::{CryptoRng, RngCore};
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};

use crate::arith::{self, N, Q};

/// A public seed the `a` halves of a query's ciphertexts expand from.
pub type Seed = [u8; 32];

/// What a uniform element is for, so no two uses share one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Use {
    /// The first dimension's ciphertext for a row.
    Row = 1,
    /// A column of a folding level's GSW ciphertext.
    Gsw = 2,
}

const DOMAIN: &[u8] = b"megarpc-pir/uniform/v1";
const LOW_46: u64 = (1 << 46) - 1;

/// The uniform element (in the transformed domain) at (`use_`, `i`, `j`) under `seed`.
pub(crate) fn uniform(seed: &Seed, use_: Use, i: u32, j: u32) -> Vec<u64> {
    let mut xof = Shake128::default();
    xof.update(DOMAIN);
    xof.update(seed);
    xof.update(&[use_ as u8]);
    xof.update(&i.to_le_bytes());
    xof.update(&j.to_le_bytes());
    let mut reader = xof.finalize_xof();
    let mut out = Vec::with_capacity(N);
    let mut buf = [0u8; 8 * 128];
    'fill: loop {
        reader.read(&mut buf);
        for word in buf.as_chunks::<8>().0 {
            let v = u64::from_le_bytes(*word) & LOW_46;
            // rejection keeps it uniform; Q is 2^46 - 110591, so almost nothing is rejected
            if v < Q {
                out.push(v);
                if out.len() == N {
                    break 'fill;
                }
            }
        }
    }
    out
}

/// One error coefficient: the centered binomial distribution with eta = 21.
#[inline]
pub(crate) fn error<R: RngCore + CryptoRng>(rng: &mut R) -> i64 {
    const MASK: u64 = (1 << 21) - 1;
    let bits = rng.next_u64();
    i64::from((bits & MASK).count_ones()) - i64::from(((bits >> 21) & MASK).count_ones())
}

/// An error polynomial, as residues.
pub(crate) fn error_poly<R: RngCore + CryptoRng>(rng: &mut R) -> Vec<u64> {
    (0..N).map(|_| arith::from_signed(error(rng))).collect()
}

/// One uniformly ternary coefficient.
pub(crate) fn ternary<R: RngCore + CryptoRng>(rng: &mut R) -> i64 {
    loop {
        let v = rng.next_u32() & 3;
        if v < 3 {
            return i64::from(v) - 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;

    use super::*;

    #[test]
    fn the_distributions_have_their_moments() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let samples: Vec<i64> = (0..200_000).map(|_| error(&mut rng)).collect();
        let mean = samples.iter().sum::<i64>() as f64 / samples.len() as f64;
        let var = samples.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / samples.len() as f64;
        assert!(mean.abs() < 0.05, "{mean}");
        assert!((var - 10.5).abs() < 0.2, "{var}");
        let t: Vec<i64> = (0..30_000).map(|_| ternary(&mut rng)).collect();
        for v in [-1, 0, 1] {
            let share = t.iter().filter(|&&x| x == v).count() as f64 / t.len() as f64;
            assert!((share - 1.0 / 3.0).abs() < 0.02, "{v}: {share}");
        }
    }

    #[test]
    fn uniform_elements_are_reproducible_and_distinct() {
        let seed = [9u8; 32];
        let a = uniform(&seed, Use::Row, 3, 0);
        assert_eq!(a, uniform(&seed, Use::Row, 3, 0));
        assert_ne!(a, uniform(&seed, Use::Row, 4, 0));
        assert_ne!(a, uniform(&seed, Use::Gsw, 3, 0));
        assert!(a.iter().all(|&x| x < Q));
        // roughly uniform: the mean is near Q/2
        let mean = a.iter().map(|&x| x as f64).sum::<f64>() / N as f64;
        assert!((mean / Q as f64 - 0.5).abs() < 0.05);
    }
}
