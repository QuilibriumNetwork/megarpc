//! Blobs and their KZG commitments: EigenDA's SRS, the transform between a blob's evaluation and
//! coefficient forms, the payload encoding, and the commitment Σ c_i·S_i.

use std::path::Path;

use alloy_primitives::U256;
use ark_bn254::{Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cert::{Big, G1, G2};

/// The most symbols a blob may have: the SRS points EigenDA loads (16 MiB of them).
pub const MAX_SYMBOLS: usize = 1 << 19;
/// The SHA-256 of the SRS's first [`MAX_SYMBOLS`] points.
pub const SRS_SHA256: [u8; 32] =
    alloy_primitives::hex!("8f18b9c04ed4bddcdb73001fb693703197328cecabdfa9025f647410b0c50d7f");
/// Where the SRS is published: the archived eigenda-proxy repository's `resources/g1.point` (MIT),
/// 2^20 points whose first 2^19 are the SRS.
pub const SRS_URL: &str =
    "https://raw.githubusercontent.com/Layr-Labs/eigenda-proxy/1a6b431eb68aeb1294be9a212dbe02d0d7b2786a/resources/g1.point";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KzgError {
    #[error("the SRS isn't EigenDA's: its first {MAX_SYMBOLS} points hash to {0}")]
    SrsHash(String),
    #[error("SRS point {0} is malformed")]
    SrsPoint(usize),
    #[error("a blob of {0} symbols exceeds the SRS")]
    TooLong(usize),
    #[error("a symbol isn't below the scalar field's modulus")]
    NonCanonical,
    #[error("a blob's length isn't a power of two")]
    NotPowerOfTwo,
}

/// EigenDA's SRS: S_i = [τ^i]G1.
pub struct Srs {
    points: Vec<G1Affine>,
}

impl std::fmt::Debug for Srs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Srs").field("points", &self.points.len()).finish()
    }
}

/// A compressed SRS point: x big-endian with its two top bits flagging y.
fn decompress(bytes: &[u8]) -> Option<G1Affine> {
    let flags = bytes[0] >> 6;
    if flags == 0b01 {
        return Some(G1Affine::zero());
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(bytes);
    x[0] &= 0x3f;
    let x = fq(&x)?;
    let (smaller, larger) = G1Affine::get_ys_from_x_unchecked(x)?;
    match flags {
        0b10 => Some(G1Affine::new_unchecked(x, smaller)),
        0b11 => Some(G1Affine::new_unchecked(x, larger)),
        _ => None,
    }
}

impl Srs {
    /// The SRS from `g1.point` bytes: their first [`MAX_SYMBOLS`] points, checked against
    /// [`SRS_SHA256`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KzgError> {
        let bytes = &bytes[..bytes.len().min(MAX_SYMBOLS * 32)];
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        if hash != SRS_SHA256 {
            return Err(KzgError::SrsHash(alloy_primitives::hex::encode(hash)));
        }
        Self::from_bytes_unchecked(bytes)
    }

    /// The points of `bytes` without the hash check (a prefix of the SRS, for tests).
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, KzgError> {
        let count = bytes.len() / 32;
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(1, 16);
        let per = count.div_ceil(threads).max(1);
        let mut points = vec![G1Affine::zero(); count];
        let failed = std::sync::Mutex::new(None);
        std::thread::scope(|scope| {
            for (chunk_index, chunk) in points.chunks_mut(per).enumerate() {
                let failed = &failed;
                scope.spawn(move || {
                    for (i, point) in chunk.iter_mut().enumerate() {
                        let index = chunk_index * per + i;
                        match decompress(&bytes[index * 32..index * 32 + 32]) {
                            Some(p) => *point = p,
                            None => {
                                failed.lock().expect("unpoisoned").get_or_insert(index);
                                return;
                            }
                        }
                    }
                });
            }
        });
        if let Some(index) = failed.into_inner().expect("unpoisoned") {
            return Err(KzgError::SrsPoint(index));
        }
        Ok(Self { points })
    }

    /// The SRS from a `g1.point` file.
    pub fn load(path: &Path) -> std::io::Result<Result<Self, KzgError>> {
        let bytes = std::fs::read(path)?;
        Ok(Self::from_bytes(&bytes))
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// Σ c_i·S_i.
    pub fn commit(&self, coefficients: &[Fr]) -> Result<G1Affine, KzgError> {
        let n = coefficients.len();
        if n > self.points.len() || n > MAX_SYMBOLS {
            return Err(KzgError::TooLong(n));
        }
        let point = G1Projective::msm(&self.points[..n], coefficients).expect("as many scalars as points");
        Ok(point.into_affine())
    }
}

/// A base-field element from 32 big-endian bytes, if below p.
pub fn fq(bytes: &[u8; 32]) -> Option<Fq> {
    Fq::from_bigint(ark_ff::BigInt::<4>::from_bits_be(&bits(bytes)))
}

/// A symbol as a scalar, if canonical (below r).
pub fn fr(bytes: &[u8]) -> Option<Fr> {
    let bytes: &[u8; 32] = bytes.try_into().ok()?;
    Fr::from_bigint(ark_ff::BigInt::<4>::from_bits_be(&bits(bytes)))
}

fn bits(bytes: &[u8; 32]) -> Vec<bool> {
    bytes.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1 == 1)).collect()
}

/// A scalar's 32 big-endian bytes.
pub fn fr_bytes(value: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&value.into_bigint().to_bytes_be());
    out
}

fn fq_bytes(value: &Fq) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&value.into_bigint().to_bytes_be());
    out
}

/// A primitive n-th root of unity: 5^((r−1)/n).
pub fn root_of_unity(n: usize) -> Fr {
    debug_assert!(n.is_power_of_two() && n <= 1 << 28);
    Fr::from(5u64).pow(Fr::MODULUS >> n.trailing_zeros())
}

/// The transform Σ_j a_j·ω^(ij), in place, natural order on both sides.
fn fft(values: &mut [Fr], omega: Fr) {
    let n = values.len();
    if n <= 1 {
        return;
    }
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - bits);
        if i < j {
            values.swap(i, j);
        }
    }
    let mut m = 1;
    while m < n {
        let step = omega.pow([(n / (2 * m)) as u64]);
        let mut twiddles = Vec::with_capacity(m);
        let mut w = Fr::one();
        for _ in 0..m {
            twiddles.push(w);
            w *= step;
        }
        for k in (0..n).step_by(2 * m) {
            for j in 0..m {
                let t = twiddles[j] * values[k + j + m];
                let u = values[k + j];
                values[k + j] = u + t;
                values[k + j + m] = u - t;
            }
        }
        m *= 2;
    }
}

/// Evaluations to coefficients: c_j = n⁻¹·Σ_i e_i·ω^(−ij).
pub fn to_coefficients(mut evaluations: Vec<Fr>) -> Vec<Fr> {
    let n = evaluations.len();
    if n == 0 {
        return evaluations;
    }
    let omega = root_of_unity(n).inverse().expect("a root of unity is invertible");
    fft(&mut evaluations, omega);
    let n_inv = Fr::from(n as u64).inverse().expect("n is invertible");
    for e in &mut evaluations {
        *e *= n_inv;
    }
    evaluations
}

/// Coefficients to evaluations: e_i = Σ_j c_j·ω^(ij).
pub fn to_evaluations(mut coefficients: Vec<Fr>) -> Vec<Fr> {
    let n = coefficients.len();
    if n > 0 {
        fft(&mut coefficients, root_of_unity(n));
    }
    coefficients
}

/// The number of symbols a payload of `len` bytes encodes to: 2^⌈log2(1 + ⌈len/31⌉)⌉.
pub fn symbols_for(len: usize) -> usize {
    (1 + len.div_ceil(31)).next_power_of_two()
}

/// A payload's encoded payload (evaluation form).
pub fn encode(payload: &[u8]) -> Vec<Fr> {
    let n = symbols_for(payload.len());
    let mut header = [0u8; 32];
    header[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    let mut symbols = Vec::with_capacity(n);
    symbols.push(fr(&header).expect("the header is canonical"));
    for chunk in payload.chunks(31) {
        let mut symbol = [0u8; 32];
        symbol[1..1 + chunk.len()].copy_from_slice(chunk);
        symbols.push(fr(&symbol).expect("a leading zero byte keeps a symbol canonical"));
    }
    symbols.resize(n, Fr::zero());
    symbols
}

/// A blob's bytes as coefficients: zero-padded on the right to `n` symbols, each canonical.
pub fn blob_coefficients(blob: &[u8], n: usize) -> Result<Vec<Fr>, KzgError> {
    if !n.is_power_of_two() {
        return Err(KzgError::NotPowerOfTwo);
    }
    if blob.len() > n * 32 {
        return Err(KzgError::TooLong(blob.len().div_ceil(32)));
    }
    let mut padded = blob.to_vec();
    padded.resize(n * 32, 0);
    padded.chunks(32).map(|s| fr(s).ok_or(KzgError::NonCanonical)).collect()
}

/// Why a blob didn't decode to a payload.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("the encoded payload is malformed: {0}")]
    Malformed(&'static str),
}

/// A blob's payload, V2's strict rules.
pub fn decode_strict(coefficients: Vec<Fr>) -> Result<Vec<u8>, DecodeError> {
    let bad = |why| Err(DecodeError::Malformed(why));
    let n = coefficients.len();
    if n == 0 || !n.is_power_of_two() {
        return bad("its symbol count isn't a power of two");
    }
    let symbols: Vec<[u8; 32]> = to_evaluations(coefficients).iter().map(fr_bytes).collect();
    let header = &symbols[0];
    if header[0] != 0 {
        return bad("its first byte isn't zero");
    }
    if header[1] != 0 {
        return bad("an unknown encoding version");
    }
    let len = u32::from_be_bytes(header[2..6].try_into().expect("4 bytes")) as usize;
    if header[6..].iter().any(|b| *b != 0) {
        return bad("its header's padding isn't zero");
    }
    let mut body = Vec::with_capacity(31 * (n - 1));
    for symbol in &symbols[1..] {
        if symbol[0] != 0 {
            return bad("a symbol doesn't start with a zero byte");
        }
        body.extend_from_slice(&symbol[1..]);
    }
    if body.len() < len {
        return bad("its body is shorter than its length");
    }
    if body[len..].iter().any(|b| *b != 0) {
        return bad("its padding after the payload isn't zero");
    }
    body.truncate(len);
    Ok(body)
}

/// A blob's payload, the V1 disperser's lenient rules.
pub fn decode_lenient(blob: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let bad = |why| Err(DecodeError::Malformed(why));
    let n = blob.len().div_ceil(32);
    if n == 0 || !n.is_power_of_two() {
        return bad("its symbol count isn't a power of two");
    }
    let Ok(coefficients) = blob_coefficients(blob, n) else { return bad("a symbol isn't canonical") };
    let encoded: Vec<u8> = to_evaluations(coefficients).iter().flat_map(fr_bytes).collect();
    if encoded.len() <= 32 {
        return bad("it holds no more than its header");
    }
    if encoded[1] != 0 {
        return bad("an unknown encoding version");
    }
    let len = u32::from_be_bytes(encoded[2..6].try_into().expect("4 bytes")) as usize;
    let body: Vec<u8> = encoded[32..].chunks(32).flat_map(|s| s[1..].iter().copied()).collect();
    if body.len() < len {
        return bad("its body is shorter than its length");
    }
    Ok(body[..len].to_vec())
}

/// A payload's commitment over `n` symbols, if its encoding has exactly `n`.
pub fn payload_commitment(srs: &Srs, payload: &[u8]) -> Result<(G1Affine, usize), KzgError> {
    let evaluations = encode(payload);
    let n = evaluations.len();
    if n > MAX_SYMBOLS {
        return Err(KzgError::TooLong(n));
    }
    Ok((srs.commit(&to_coefficients(evaluations))?, n))
}

/// A coordinate reduced modulo p.
fn reduce(value: &Big) -> Fq {
    Fq::from_be_bytes_mod_order(value.bytes())
}

/// Whether an element of F_p is above (p−1)/2.
fn above_half(value: &Fq) -> bool {
    value.into_bigint() > Fq::MODULUS_MINUS_ONE_DIV_TWO
}

/// The cert's G1 commitment as a curve point: X reduced mod p, the root on Y's side.
pub fn g1_point(point: &G1) -> Option<G1Affine> {
    let x = reduce(&point.x);
    let y = reduce(&point.y);
    let (smaller, larger) = G1Affine::get_ys_from_x_unchecked(x)?;
    Some(G1Affine::new_unchecked(x, if above_half(&y) { larger } else { smaller }))
}

fn g2_sign(y: &Fq2) -> bool {
    if y.c1.is_zero() { above_half(&y.c0) } else { above_half(&y.c1) }
}

/// A cert's G2 point as a curve point in the prime-order subgroup.
pub fn g2_point(point: &G2) -> Option<G2Affine> {
    // stored imaginary part first
    let x = Fq2::new(reduce(&point.x[1]), reduce(&point.x[0]));
    let y = Fq2::new(reduce(&point.y[1]), reduce(&point.y[0]));
    let (a, b) = G2Affine::get_ys_from_x_unchecked(x)?;
    let root = if g2_sign(&a) == g2_sign(&y) { a } else { b };
    let rebuilt = G2Affine::new_unchecked(x, root);
    rebuilt.is_in_correct_subgroup_assuming_on_curve().then_some(rebuilt)
}

/// A rebuilt G1 point as two uint256s.
pub fn g1_words(point: &G1Affine) -> [U256; 2] {
    let (x, y) = point.xy().unwrap_or_default();
    [U256::from_be_bytes(fq_bytes(&x)), U256::from_be_bytes(fq_bytes(&y))]
}

/// A rebuilt G2 point as stored: X then Y, imaginary part first.
pub fn g2_words(point: &G2Affine) -> [[U256; 2]; 2] {
    let (x, y) = point.xy().unwrap_or_default();
    let w = |v: &Fq| U256::from_be_bytes(fq_bytes(v));
    [[w(&x.c1), w(&x.c0)], [w(&y.c1), w(&y.c0)]]
}

/// A V1 cert's commitment: its x and y read as integers mod p, if on the curve.
pub fn v1_point(x: &[u8], y: &[u8]) -> Option<G1Affine> {
    let point = G1Affine::new_unchecked(Fq::from_be_bytes_mod_order(x), Fq::from_be_bytes_mod_order(y));
    point.is_on_curve().then_some(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_root_of_unity() {
        let expected: U256 = "19103219067921713944291392827692070036145651957329286315305642004821462161904".parse().unwrap();
        assert_eq!(U256::from_be_bytes(fr_bytes(&root_of_unity(1 << 28))), expected);
        // for n = 2 the root is r − 1
        assert_eq!(root_of_unity(2), -Fr::one());
    }

    #[test]
    fn encoding_round_trips() {
        for len in [0usize, 1, 30, 31, 32, 62, 1000] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let evaluations = encode(&payload);
            assert_eq!(evaluations.len(), symbols_for(len));
            let blob = to_coefficients(evaluations);
            assert_eq!(decode_strict(blob.clone()).unwrap(), payload);
            let bytes: Vec<u8> = blob.iter().flat_map(fr_bytes).collect();
            if len == 0 {
                // (the lenient decoding needs more than the header)
                assert!(decode_lenient(&bytes).is_err());
            } else {
                assert_eq!(decode_lenient(&bytes).unwrap(), payload);
            }
        }
        assert_eq!(symbols_for(1_831), 64);
    }
}
