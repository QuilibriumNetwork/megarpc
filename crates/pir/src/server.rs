//! The server: records encoded as plaintext polynomials in the transformed domain, and answering
//! queries over them.
//!
//! Answering a query for record (row, col):
//! 1. First dimension: for each column, the sum over rows of (row ciphertext) x (record), which
//!    encrypts that column's record in the query's row.
//! 2. Folding: each level halves the columns, picking by the GSW ciphertext of one bit of the
//!    column (`C_even + GSW(b) [x] (C_odd - C_even)`), until one ciphertext is left.
//! 3. Its components are switched to the small moduli 2^q1 and 2^q2.
//!
//! A database is laid out column by column; inside a column, in tiles of [`TILE`] coefficients:
//! tile `t` of every row, row after row, then tile `t + 1`. Answering streams a column in order,
//! summing a tile's coefficients across rows in registers, and a record is `N / TILE` runs of
//! `TILE` values ([`record_runs`]), so it can be rewritten in place. A database can live in memory
//! ([`Database`]) or in a file read a column at a time ([`Answerer`]).

use crate::arith::{self, N, Q};
use crate::bits;
use crate::client::{Query, Response};
use crate::params::Params;
use crate::sample::{self, Use};
use crate::{Error, Result};

/// Coefficients stored (and summed) together, row after row.
pub const TILE: usize = 8;

/// Where record `index`'s values are in its database, as (offset of a run of [`TILE`] values,
/// the run's first coefficient), for every run.
pub fn record_runs(params: &Params, index: usize) -> impl Iterator<Item = (usize, usize)> + use<> {
    let rows = params.rows();
    let (row, col) = (index % rows, index / rows);
    let column = col * rows * N;
    (0..N / TILE).map(move |t| (column + t * rows * TILE + row * TILE, t * TILE))
}

/// A database's values for its records, in order, as stored ([`record_runs`]'s layout).
fn tile(params: &Params, records: &[Vec<u64>], out: &mut [u64]) {
    for (index, poly) in records.iter().enumerate() {
        for (offset, k) in record_runs(params, index) {
            out[offset..offset + TILE].copy_from_slice(&poly[k..k + TILE]);
        }
    }
}

/// A ciphertext in coefficient form.
struct Ct {
    c0: Vec<u64>,
    c1: Vec<u64>,
}

/// Record `record` (zero-padded) as a plaintext polynomial in the transformed domain: what a
/// database stores for it.
pub fn encode(params: &Params, record: &[u8]) -> Result<Vec<u64>> {
    if record.len() > params.record_bytes() {
        return Err(Error::RecordTooLong { len: record.len(), max: params.record_bytes() });
    }
    let mut padded = record.to_vec();
    padded.resize(params.record_bytes(), 0);
    // each digit as a centered residue, so plaintexts are small and add little noise
    let half = 1u64 << (params.log_p - 1);
    let mut poly: Vec<u64> = bits::unpack(&padded, params.log_p, N)
        .into_iter()
        .map(|m| if m >= half { Q - ((1 << params.log_p) - m) } else { m })
        .collect();
    crate::ntt::forward(&mut poly);
    Ok(poly)
}

/// The record a stored polynomial encodes ([`encode`]'s inverse).
pub fn decode(params: &Params, poly: &[u64]) -> Result<Vec<u8>> {
    if poly.len() != N {
        return Err(Error::Malformed("a stored record is N values"));
    }
    let mut coeffs = poly.to_vec();
    crate::ntt::inverse(&mut coeffs);
    let mask = (1u64 << params.log_p) - 1;
    let digits: Vec<u64> = coeffs.iter().map(|&c| (arith::centered(c) as u64) & mask).collect();
    let mut out = Vec::with_capacity(params.record_bytes());
    bits::pack(&digits, params.log_p, &mut out);
    Ok(out)
}

/// Answers a query a column at a time: [`Self::column`] for each column in order, then
/// [`Self::finish`]. The database's columns can come from anywhere (memory, a file).
pub struct Answerer<'q> {
    params: Params,
    query: &'q Query,
    /// The row ciphertexts' components, tiled as a column is.
    q0: Vec<u64>,
    q1: Vec<u64>,
    cts: Vec<Ct>,
}

impl<'q> Answerer<'q> {
    pub fn new(params: &Params, query: &'q Query) -> Result<Self> {
        if query.params != *params {
            return Err(Error::Params("the query was made for other parameters".to_owned()));
        }
        let rows = params.rows();
        let a: Vec<Vec<u64>> = (0..rows).map(|i| sample::uniform(&query.seed, Use::Row, i as u32, 0)).collect();
        // the rows' ciphertexts laid out as one column of records is
        let column = Params { nu2: 0, ..*params };
        let mut q0 = vec![0u64; rows * N];
        let mut q1 = vec![0u64; rows * N];
        tile(&column, &query.polys[..rows], &mut q0);
        tile(&column, &a, &mut q1);
        Ok(Self { params: *params, query, q0, q1, cts: Vec::with_capacity(params.cols()) })
    }

    /// Takes the next column: `rows * N` values in the stored layout.
    pub fn column(&mut self, block: &[u64]) -> Result<()> {
        let rows = self.params.rows();
        if block.len() != rows * N || self.cts.len() == self.params.cols() {
            return Err(Error::Malformed("a column is rows * N values, and there are cols of them"));
        }
        let mut c0 = vec![0u64; N];
        let mut c1 = vec![0u64; N];
        // a tile at a time across every row, so the sums stay in registers
        for (t, tiles) in block.chunks_exact(rows * TILE).enumerate() {
            let (q0, q1) = (&self.q0[t * rows * TILE..], &self.q1[t * rows * TILE..]);
            let mut acc0 = [0u128; TILE];
            let mut acc1 = [0u128; TILE];
            for (i, d) in tiles.as_chunks::<TILE>().0.iter().enumerate() {
                let (x0, x1) = (&q0[i * TILE..(i + 1) * TILE], &q1[i * TILE..(i + 1) * TILE]);
                for k in 0..TILE {
                    acc0[k] += u128::from(x0[k]) * u128::from(d[k]);
                    acc1[k] += u128::from(x1[k]) * u128::from(d[k]);
                }
            }
            for k in 0..TILE {
                c0[t * TILE + k] = arith::reduce_wide(acc0[k]);
                c1[t * TILE + k] = arith::reduce_wide(acc1[k]);
            }
        }
        crate::ntt::inverse(&mut c0);
        crate::ntt::inverse(&mut c1);
        self.cts.push(Ct { c0, c1 });
        Ok(())
    }

    /// Folds the columns and switches the result to the small moduli.
    pub fn finish(self) -> Result<Response> {
        let p = self.params;
        if self.cts.len() != p.cols() {
            return Err(Error::Malformed("not every column was given"));
        }
        let rows = p.rows();
        let digits = p.gsw_digits as usize;
        let mut cts = self.cts;
        for level in 0..p.nu2 {
            let base = rows + level as usize * 2 * digits;
            let gsw: Vec<(&[u64], Vec<u64>)> = (0..2 * digits)
                .map(|k| {
                    (
                        self.query.polys[base + k].as_slice(),
                        sample::uniform(&self.query.seed, Use::Gsw, level, k as u32),
                    )
                })
                .collect();
            let mut next = Vec::with_capacity(cts.len() / 2);
            let mut it = cts.into_iter();
            while let (Some(even), Some(odd)) = (it.next(), it.next()) {
                next.push(select(&p, &gsw, even, odd));
            }
            cts = next;
        }
        let ct = cts.pop().ok_or(Error::Params("an empty database".to_owned()))?;
        Ok(Response {
            params: p,
            c0: ct.c0.iter().map(|&x| switch(x, p.q1_bits)).collect(),
            c1: ct.c1.iter().map(|&x| switch(x, p.q2_bits)).collect(),
        })
    }
}

/// A database of `params.records()` records held in memory (tests and benchmarks; megarpc keeps
/// its databases in files).
#[derive(Clone)]
pub struct Database {
    params: Params,
    data: Vec<u64>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database").field("params", &self.params).finish_non_exhaustive()
    }
}

impl Database {
    /// A database of empty (all-zero) records.
    pub fn new(params: Params) -> Self {
        Self { params, data: vec![0; params.records() * N] }
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Memory the database holds, in bytes.
    pub fn memory_bytes(&self) -> usize {
        self.data.len() * 8
    }

    /// Sets record `index` (shorter records are zero-padded).
    pub fn set(&mut self, index: usize, record: &[u8]) -> Result<()> {
        if index >= self.params.records() {
            return Err(Error::Index { index, records: self.params.records() });
        }
        let poly = encode(&self.params, record)?;
        for (offset, k) in record_runs(&self.params, index) {
            self.data[offset..offset + TILE].copy_from_slice(&poly[k..k + TILE]);
        }
        Ok(())
    }

    /// Record `index`.
    pub fn get(&self, index: usize) -> Result<Vec<u8>> {
        if index >= self.params.records() {
            return Err(Error::Index { index, records: self.params.records() });
        }
        let mut poly = vec![0u64; N];
        for (offset, k) in record_runs(&self.params, index) {
            poly[k..k + TILE].copy_from_slice(&self.data[offset..offset + TILE]);
        }
        decode(&self.params, &poly)
    }

    /// Answers `query`.
    pub fn answer(&self, query: &Query) -> Result<Response> {
        let mut answerer = Answerer::new(&self.params, query)?;
        for column in self.data.chunks_exact(self.params.rows() * N) {
            answerer.column(column)?;
        }
        answerer.finish()
    }
}

/// `even + GSW(b) [x] (odd - even)`: an encryption of `odd`'s plaintext if b = 1, else `even`'s.
fn select(p: &Params, gsw: &[(&[u64], Vec<u64>)], even: Ct, odd: Ct) -> Ct {
    let digits = p.gsw_digits as usize;
    let mut decomposed = Vec::with_capacity(2 * digits);
    for (o, e) in [(&odd.c0, &even.c0), (&odd.c1, &even.c1)] {
        let diff: Vec<u64> = o.iter().zip(e.iter()).map(|(a, b)| arith::sub(*a, *b)).collect();
        decomposed.extend(decompose(&diff, digits, p.gsw_digit_bits));
    }
    for d in decomposed.iter_mut() {
        crate::ntt::forward(d);
    }
    let mut out0 = vec![0u64; N];
    let mut out1 = vec![0u64; N];
    for k in 0..N {
        let (mut s0, mut s1) = (0u128, 0u128);
        for (d, (g0, g1)) in decomposed.iter().zip(gsw) {
            s0 += u128::from(d[k]) * u128::from(g0[k]);
            s1 += u128::from(d[k]) * u128::from(g1[k]);
        }
        out0[k] = arith::reduce_wide(s0);
        out1[k] = arith::reduce_wide(s1);
    }
    crate::ntt::inverse(&mut out0);
    crate::ntt::inverse(&mut out1);
    Ct {
        c0: out0.iter().zip(&even.c0).map(|(a, b)| arith::add(*a, *b)).collect(),
        c1: out1.iter().zip(&even.c1).map(|(a, b)| arith::add(*a, *b)).collect(),
    }
}

/// The balanced base-2^digit_bits digits of each (centered) coefficient, as residues.
fn decompose(poly: &[u64], digits: usize, digit_bits: u32) -> Vec<Vec<u64>> {
    let z = 1i64 << digit_bits;
    let mut out = vec![vec![0u64; N]; digits];
    for (k, &c) in poly.iter().enumerate() {
        let mut x = arith::centered(c);
        for digit in out.iter_mut() {
            let mut d = x.rem_euclid(z);
            if d >= z / 2 {
                d -= z;
            }
            digit[k] = arith::from_signed(d);
            x = (x - d) >> digit_bits;
        }
        debug_assert_eq!(x, 0, "the digits span the modulus");
    }
    out
}

/// round(x * 2^bits / Q) mod 2^bits.
#[inline]
fn switch(x: u64, bits: u32) -> u64 {
    let scaled = ((u128::from(x) << bits) + u128::from(Q / 2)) / u128::from(Q);
    (scaled as u64) & ((1 << bits) - 1)
}

#[cfg(test)]
mod tests {
    use rand::{Rng, RngCore, SeedableRng};

    use super::*;
    use crate::client::SecretKey;

    fn filled(params: Params, rng: &mut impl RngCore) -> (Database, Vec<Vec<u8>>) {
        let mut db = Database::new(params);
        let records: Vec<Vec<u8>> = (0..params.records())
            .map(|_| {
                let mut r = vec![0u8; params.record_bytes()];
                rng.fill_bytes(&mut r);
                r
            })
            .collect();
        for (i, r) in records.iter().enumerate() {
            db.set(i, r).unwrap();
        }
        (db, records)
    }

    #[test]
    fn every_record_comes_back() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        let params = Params::new(3, 3).unwrap();
        let (db, records) = filled(params, &mut rng);
        let sk = SecretKey::generate(&mut rng);
        let mut worst = 0f64;
        for (i, record) in records.iter().enumerate() {
            let query = Query::new(&params, &sk, i, &mut rng).unwrap();
            let query = Query::from_bytes(&query.to_bytes()).unwrap();
            let response = Response::from_bytes(&db.answer(&query).unwrap().to_bytes()).unwrap();
            let (got, margin) = response.decode_with_margin(&sk);
            assert_eq!(&got, record, "record {i}");
            worst = worst.max(margin);
        }
        assert!(worst < 0.5, "worst error {worst} of the half-gap");
    }

    #[test]
    fn a_full_size_shape_decodes_with_room_to_spare() {
        // the widest first dimension and most folds the server will be configured with
        let mut rng = rand::rngs::StdRng::seed_from_u64(12);
        let params = Params::new(9, 5).unwrap();
        let mut db = Database::new(params);
        // worst-case plaintexts: every digit at -p/2, the largest centered value
        let mut extreme = Vec::new();
        bits::pack(&vec![1 << (params.log_p - 1); N], params.log_p, &mut extreme);
        for i in 0..params.records() {
            db.set(i, &extreme).unwrap();
        }
        let sk = SecretKey::generate(&mut rng);
        let target = rng.random_range(0..params.records());
        let mut record = vec![0u8; params.record_bytes()];
        rng.fill_bytes(&mut record);
        db.set(target, &record).unwrap();
        let query = Query::new(&params, &sk, target, &mut rng).unwrap();
        let (got, margin) = db.answer(&query).unwrap().decode_with_margin(&sk);
        assert_eq!(got, record);
        assert!(margin < 0.5, "error {margin} of the half-gap");
    }

    #[test]
    fn updates_take_effect_and_the_wire_sizes_are_fixed() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(13);
        let params = Params::new(2, 2).unwrap();
        let (mut db, _) = filled(params, &mut rng);
        let sk = SecretKey::generate(&mut rng);
        let query = Query::new(&params, &sk, 5, &mut rng).unwrap();
        db.set(5, b"short record").unwrap();
        let response = db.answer(&query).unwrap();
        assert_eq!(&response.decode(&sk)[..12], b"short record");
        assert!(response.decode(&sk)[12..].iter().all(|&b| b == 0));
        assert_eq!(query.to_bytes().len(), params.query_bytes());
        assert_eq!(response.to_bytes().len(), params.response_bytes());
        // a different index under the same parameters has the same size
        let other = Query::new(&params, &sk, 0, &mut rng).unwrap();
        assert_eq!(other.to_bytes().len(), params.query_bytes());
        assert!(Query::new(&params, &sk, 16, &mut rng).is_err());
        assert!(db.set(0, &vec![0; params.record_bytes() + 1]).is_err());
    }

    #[test]
    fn stored_records_decode_back() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(15);
        let params = Params::new(2, 2).unwrap();
        let mut db = Database::new(params);
        let mut record = vec![0u8; params.record_bytes()];
        rng.fill_bytes(&mut record);
        db.set(3, &record).unwrap();
        assert_eq!(db.get(3).unwrap(), record);
        assert_eq!(db.get(4).unwrap(), vec![0u8; params.record_bytes()]);
        assert_eq!(decode(&params, &encode(&params, b"abc").unwrap()).unwrap()[..3], *b"abc");
    }

    #[test]
    fn decomposition_recomposes() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(14);
        let poly: Vec<u64> = (0..N).map(|_| rng.random_range(0..Q)).collect();
        let parts = decompose(&poly, 4, 12);
        for k in 0..N {
            let mut acc = 0u64;
            for (j, d) in parts.iter().enumerate() {
                let c = arith::centered(d[k]);
                assert!(c.abs() <= 1 << 11);
                acc = arith::add(acc, arith::mul(d[k], 1 << (12 * j)));
            }
            assert_eq!(acc, poly[k]);
        }
    }
}
