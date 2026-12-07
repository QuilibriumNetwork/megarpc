//! Single-server private information retrieval from lattices, for megarpc's private queries.
//!
//! The scheme follows Spiral's shape (Menon and Wu, 2022): a client's query is a set of RLWE
//! ciphertexts selecting a row and GSW ciphertexts selecting a column, the server multiplies its
//! plaintext records into the row ciphertexts, folds the columns with external products, and
//! switches the result to small moduli. Unlike Spiral, the query is sent expanded (one ciphertext
//! per row, no query compression or key-switching keys): megarpc registers a query once per
//! address and answers it many times, so the server does no expansion work per lookup and the
//! client needs no automorphism keys.
//!
//! Security rests only on Ring-LWE (n = 2048, 46-bit q, ternary secret, error sigma 3.24); see
//! [`Params`]. Nothing here is constant-time on the server side, which sees only ciphertexts.

mod arith;
mod bits;
mod client;
mod ntt;
mod params;
mod sample;
mod server;

pub use arith::{N, Q, Q_BITS};
pub use client::{Query, Response, SecretKey};
pub use params::{Params, VERSION};
pub use sample::Seed;
pub use server::{Answerer, Database, TILE, decode, encode, record_runs};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid parameters: {0}")]
    Params(String),
    #[error("record {index} is outside a database of {records}")]
    Index { index: usize, records: usize },
    #[error("a record of {len} bytes doesn't fit in {max}")]
    RecordTooLong { len: usize, max: usize },
    #[error("malformed: {0}")]
    Malformed(&'static str),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A PIR scheme as megarpc's private queries use one, so another can replace this one without
/// touching tables or transport.
pub trait PirScheme {
    type Params: Copy;
    type Secret;
    type Query;
    type Database;
    type Response;

    fn keygen<R: rand::RngCore + rand::CryptoRng>(rng: &mut R) -> Self::Secret;
    fn query<R: rand::RngCore + rand::CryptoRng>(
        params: &Self::Params,
        secret: &Self::Secret,
        index: usize,
        rng: &mut R,
    ) -> Result<Self::Query>;
    fn preprocess(params: Self::Params, records: &mut dyn Iterator<Item = (usize, Vec<u8>)>) -> Result<Self::Database>;
    fn answer(db: &Self::Database, query: &Self::Query) -> Result<Self::Response>;
    fn decode(secret: &Self::Secret, response: &Self::Response) -> Vec<u8>;
}

/// This crate's scheme.
#[derive(Debug)]
pub struct RlwePir;

impl PirScheme for RlwePir {
    type Params = Params;
    type Secret = SecretKey;
    type Query = Query;
    type Database = Database;
    type Response = Response;

    fn keygen<R: rand::RngCore + rand::CryptoRng>(rng: &mut R) -> SecretKey {
        SecretKey::generate(rng)
    }

    fn query<R: rand::RngCore + rand::CryptoRng>(
        params: &Params,
        secret: &SecretKey,
        index: usize,
        rng: &mut R,
    ) -> Result<Query> {
        Query::new(params, secret, index, rng)
    }

    fn preprocess(params: Params, records: &mut dyn Iterator<Item = (usize, Vec<u8>)>) -> Result<Database> {
        let mut db = Database::new(params);
        for (index, record) in records {
            db.set(index, &record)?;
        }
        Ok(db)
    }

    fn answer(db: &Database, query: &Query) -> Result<Response> {
        db.answer(query)
    }

    fn decode(secret: &SecretKey, response: &Response) -> Vec<u8> {
        response.decode(secret)
    }
}
