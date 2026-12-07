//! A database's shape and the scheme's parameters.

use crate::arith::{N, Q, Q_BITS};
use crate::bits::packed_len;
use crate::{Error, Result};

/// Wire version of queries and responses.
pub const VERSION: u8 = 1;

/// The parameters a query and the database it's answered against share.
///
/// The ring is fixed: dimension [`N`] = 2048, a 46-bit prime modulus [`Q`], ternary secrets and
/// errors of standard deviation 3.24. The HE Standard (v1.1, Table 2, BKZ.qsieve cost model)
/// gives log2(q) <= 51 for 128-bit security against quantum attacks at n = 2048 with a ternary
/// secret; 46 is below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    /// Plaintext bits per coefficient (the plaintext modulus is 2^log_p).
    pub log_p: u32,
    /// log2 of the first dimension (rows, selected by RLWE ciphertexts).
    pub nu1: u32,
    /// log2 of the second dimension (columns, folded by GSW ciphertexts).
    pub nu2: u32,
    /// Digits in a GSW ciphertext's gadget.
    pub gsw_digits: u32,
    /// Bits per gadget digit.
    pub gsw_digit_bits: u32,
    /// The response's first component is switched to 2^q1_bits ...
    pub q1_bits: u32,
    /// ... and its second to 2^q2_bits.
    pub q2_bits: u32,
}

impl Params {
    /// The default parameters for a database of 2^(nu1 + nu2) records of
    /// [`Self::record_bytes`] = 3,072 bytes.
    pub fn new(nu1: u32, nu2: u32) -> Result<Self> {
        Self { log_p: 12, nu1, nu2, gsw_digits: 4, gsw_digit_bits: 12, q1_bits: 15, q2_bits: 22 }.checked()
    }

    /// Checks the parameters are usable together.
    pub fn checked(self) -> Result<Self> {
        let fail = |why: &str| Err(Error::Params(why.to_owned()));
        if !(1..=16).contains(&self.log_p) || !(N * self.log_p as usize).is_multiple_of(8) {
            return fail("log_p must be 1..=16 and N * log_p a whole number of bytes");
        }
        if self.nu1 > 12 {
            // the first dimension sums 2^nu1 products of 92 bits in 104
            return fail("nu1 must be at most 12");
        }
        if self.nu1 + self.nu2 > 24 {
            return fail("at most 2^24 records");
        }
        if self.gsw_digits == 0 || self.gsw_digit_bits * self.gsw_digits < Q_BITS || self.gsw_digit_bits > 24 {
            return fail("the gadget's digits must span the modulus");
        }
        if self.q1_bits < self.log_p + 2 || self.q2_bits < self.q1_bits || self.q2_bits >= Q_BITS {
            return fail("need log_p + 2 <= q1_bits <= q2_bits < 46");
        }
        Ok(self)
    }

    pub const fn rows(&self) -> usize {
        1 << self.nu1
    }

    pub const fn cols(&self) -> usize {
        1 << self.nu2
    }

    /// How many records the database holds.
    pub const fn records(&self) -> usize {
        1 << (self.nu1 + self.nu2)
    }

    /// Bytes in each record.
    pub const fn record_bytes(&self) -> usize {
        N * self.log_p as usize / 8
    }

    /// The plaintext scaling factor floor(Q / p).
    pub(crate) const fn delta(&self) -> u64 {
        Q >> self.log_p
    }

    /// Polynomials a query carries: one per row, then 2 * digits per folding level.
    pub const fn query_polys(&self) -> usize {
        self.rows() + (self.nu2 * 2 * self.gsw_digits) as usize
    }

    /// A query's size in bytes (fixed for the parameters).
    pub const fn query_bytes(&self) -> usize {
        HEADER_BYTES + 32 + self.query_polys() * packed_len(N, Q_BITS)
    }

    /// A response's size in bytes (fixed for the parameters).
    pub const fn response_bytes(&self) -> usize {
        HEADER_BYTES + packed_len(N, self.q1_bits) + packed_len(N, self.q2_bits)
    }

    /// The parameters' header, as queries and responses carry it.
    pub fn header(&self) -> [u8; HEADER_BYTES] {
        [
            VERSION,
            self.log_p as u8,
            self.nu1 as u8,
            self.nu2 as u8,
            self.gsw_digits as u8,
            self.gsw_digit_bits as u8,
            self.q1_bits as u8,
            self.q2_bits as u8,
        ]
    }

    pub(crate) fn from_header(h: &[u8]) -> Result<Self> {
        if h.len() < HEADER_BYTES || h[0] != VERSION {
            return Err(Error::Malformed("unknown version"));
        }
        Self {
            log_p: h[1].into(),
            nu1: h[2].into(),
            nu2: h[3].into(),
            gsw_digits: h[4].into(),
            gsw_digit_bits: h[5].into(),
            q1_bits: h[6].into(),
            q2_bits: h[7].into(),
        }
        .checked()
    }
}

pub(crate) const HEADER_BYTES: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_shape_has_its_sizes() {
        let p = Params::new(7, 6).unwrap();
        assert_eq!(p.record_bytes(), 3072);
        assert_eq!(p.records(), 8192);
        assert_eq!(p.query_polys(), 128 + 48);
        // 176 polynomials of 2048 46-bit values
        assert_eq!(p.query_bytes(), 8 + 32 + 176 * 11_776);
        assert_eq!(p.response_bytes(), 8 + 3840 + 5632);
        assert_eq!(Params::from_header(&p.header()).unwrap(), p);
        assert!(Params::new(13, 1).is_err());
        assert!(Params { gsw_digits: 3, ..p }.checked().is_err());
    }
}
