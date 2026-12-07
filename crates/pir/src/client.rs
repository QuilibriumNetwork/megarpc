//! The client: a secret key, queries for a record's index, and decoding responses.

use rand::{CryptoRng, RngCore};

use crate::arith::{self, N, Q, Q_BITS};
use crate::bits;
use crate::params::{HEADER_BYTES, Params};
use crate::sample::{self, Seed, Use};
use crate::{Error, Result};

/// A client's RLWE secret: uniformly ternary. It never leaves the client.
#[derive(Clone)]
pub struct SecretKey {
    coeffs: Vec<i64>,
    /// The secret in the transformed domain.
    ntt: Vec<u64>,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl SecretKey {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let coeffs: Vec<i64> = (0..N).map(|_| sample::ternary(rng)).collect();
        Self::from_coeffs(coeffs)
    }

    fn from_coeffs(coeffs: Vec<i64>) -> Self {
        let mut ntt: Vec<u64> = coeffs.iter().map(|&c| arith::from_signed(c)).collect();
        crate::ntt::forward(&mut ntt);
        Self { coeffs, ntt }
    }

    /// The secret as N bytes (each coefficient + 1), for storing it.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.coeffs.iter().map(|&c| (c + 1) as u8).collect()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != N || bytes.iter().any(|&b| b > 2) {
            return Err(Error::Malformed("a secret key is N bytes of 0, 1 or 2"));
        }
        Ok(Self::from_coeffs(bytes.iter().map(|&b| i64::from(b) - 1).collect()))
    }
}

/// An encrypted request for one record: an RLWE ciphertext per row (encrypting 1 for the
/// record's row, 0 for the others) and a GSW ciphertext per folding level (encrypting that bit of
/// the record's column). Every ciphertext's uniform half expands from the seed, so only the other
/// halves travel.
#[derive(Clone, PartialEq, Eq)]
pub struct Query {
    pub params: Params,
    pub seed: Seed,
    /// Each ciphertext's first component, in the transformed domain: rows, then each level's
    /// 2 * digits GSW columns.
    pub(crate) polys: Vec<Vec<u64>>,
}

impl std::fmt::Debug for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Query").field("params", &self.params).finish_non_exhaustive()
    }
}

impl Query {
    /// Builds a query for record `index` under `sk`.
    pub fn new<R: RngCore + CryptoRng>(params: &Params, sk: &SecretKey, index: usize, rng: &mut R) -> Result<Self> {
        if index >= params.records() {
            return Err(Error::Index { index, records: params.records() });
        }
        let row = index % params.rows();
        let col = index / params.rows();
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut polys = Vec::with_capacity(params.query_polys());
        for i in 0..params.rows() {
            let message = if i == row { params.delta() } else { 0 };
            polys.push(encrypt(sk, &sample::uniform(&seed, Use::Row, i as u32, 0), message, None, rng));
        }
        let digits = params.gsw_digits as usize;
        for level in 0..params.nu2 {
            let bit = (col >> level) & 1 == 1;
            for k in 0..2 * digits {
                let a = sample::uniform(&seed, Use::Gsw, level, k as u32);
                let gadget = |j: usize| 1u64 << (params.gsw_digit_bits as usize * j);
                // the first `digits` columns carry z^k in the first component, the rest z^k * s
                let (first, times_s) = match (bit, k < digits) {
                    (false, _) => (0, None),
                    (true, true) => (gadget(k), None),
                    (true, false) => (0, Some(gadget(k - digits))),
                };
                polys.push(encrypt(sk, &a, first, times_s, rng));
            }
        }
        Ok(Self { params: *params, seed, polys })
    }

    /// The parameters a query or response header names.
    pub fn params_from_header(header: &[u8]) -> Result<Params> {
        Params::from_header(header)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.query_bytes());
        out.extend_from_slice(&self.params.header());
        out.extend_from_slice(&self.seed);
        for p in &self.polys {
            bits::pack(p, Q_BITS, &mut out);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let params = Params::from_header(bytes)?;
        if bytes.len() != params.query_bytes() {
            return Err(Error::Malformed("a query's length doesn't match its parameters"));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[HEADER_BYTES..HEADER_BYTES + 32]);
        let poly_bytes = bits::packed_len(N, Q_BITS);
        let mut polys = Vec::with_capacity(params.query_polys());
        for chunk in bytes[HEADER_BYTES + 32..].chunks_exact(poly_bytes) {
            let p = bits::unpack(chunk, Q_BITS, N);
            if p.iter().any(|&x| x >= Q) {
                return Err(Error::Malformed("a query's value is out of range"));
            }
            polys.push(p);
        }
        Ok(Self { params, seed, polys })
    }
}

/// The first component (transformed) of an RLWE ciphertext whose uniform half is `a` (transformed)
/// and whose phase c0 + c1 * s is `constant + e`, plus `scale * s` if given.
fn encrypt<R: RngCore + CryptoRng>(
    sk: &SecretKey,
    a: &[u64],
    constant: u64,
    scale_of_s: Option<u64>,
    rng: &mut R,
) -> Vec<u64> {
    let mut m = sample::error_poly(rng);
    m[0] = arith::add(m[0], constant);
    crate::ntt::forward(&mut m);
    (0..N)
        .map(|k| {
            let mut c0 = arith::sub(m[k], arith::mul(a[k], sk.ntt[k]));
            if let Some(scale) = scale_of_s {
                c0 = arith::add(c0, arith::mul(scale, sk.ntt[k]));
            }
            c0
        })
        .collect()
}

/// The server's answer: one RLWE ciphertext encrypting the record, its components switched to
/// small power-of-two moduli.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub params: Params,
    pub(crate) c0: Vec<u64>,
    pub(crate) c1: Vec<u64>,
}

impl Response {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.response_bytes());
        out.extend_from_slice(&self.params.header());
        bits::pack(&self.c0, self.params.q1_bits, &mut out);
        bits::pack(&self.c1, self.params.q2_bits, &mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let params = Params::from_header(bytes)?;
        if bytes.len() != params.response_bytes() {
            return Err(Error::Malformed("a response's length doesn't match its parameters"));
        }
        let body = &bytes[HEADER_BYTES..];
        let split = bits::packed_len(N, params.q1_bits);
        Ok(Self {
            params,
            c0: bits::unpack(&body[..split], params.q1_bits, N),
            c1: bits::unpack(&body[split..], params.q2_bits, N),
        })
    }

    /// The record, and how close the worst coefficient came to decoding wrongly (its error as a
    /// fraction of the half-gap between plaintext values; below 1 decodes correctly).
    pub fn decode_with_margin(&self, sk: &SecretKey) -> (Vec<u8>, f64) {
        let p = &self.params;
        let q2 = 1u64 << p.q2_bits;
        // c1 * s over the integers: |c1| < 2^22 and s is ternary, so every coefficient of the
        // product is below 2^33 < Q/2 and the transform's result, centered, is exact
        let mut c1: Vec<u64> = self.c1.clone();
        crate::ntt::forward(&mut c1);
        let mut prod: Vec<u64> = c1.iter().zip(&sk.ntt).map(|(a, b)| arith::mul(*a, *b)).collect();
        crate::ntt::inverse(&mut prod);
        let shift_up = p.q2_bits - p.q1_bits;
        let step_bits = p.q2_bits - p.log_p;
        let half_step = 1i64 << (step_bits - 1);
        let mut worst = 0f64;
        let digits: Vec<u64> = (0..N)
            .map(|k| {
                let u = arith::centered(prod[k]).rem_euclid(q2 as i64) as u64;
                let v = ((self.c0[k] << shift_up) + u) & (q2 - 1);
                let m = ((v + (1 << (step_bits - 1))) >> step_bits) & ((1 << p.log_p) - 1);
                let err = (v as i64 - ((m << step_bits) as i64)).rem_euclid(q2 as i64);
                let err = if err > (q2 / 2) as i64 { err - q2 as i64 } else { err };
                worst = worst.max(err.unsigned_abs() as f64 / half_step as f64);
                m
            })
            .collect();
        let mut out = Vec::with_capacity(p.record_bytes());
        bits::pack(&digits, p.log_p, &mut out);
        (out, worst)
    }

    /// The record.
    pub fn decode(&self, sk: &SecretKey) -> Vec<u8> {
        self.decode_with_margin(sk).0
    }
}
