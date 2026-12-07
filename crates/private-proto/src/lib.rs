//! What megarpc's private-query server and its clients share: the tables' keys and record
//! encodings, the wire messages, the post-quantum envelope (ML-KEM-768) and signed documents
//! (ML-DSA-65).

pub mod envelope;
pub mod signed;
pub mod tables;
pub mod verify;
pub mod wire;

pub use megarpc_pir as pir;
pub use megarpc_pq_token as token;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("envelope: {0}")]
    Envelope(&'static str),
    #[error("signature: {0}")]
    Signature(&'static str),
    #[error("encoding: {0}")]
    Encoding(&'static str),
    #[error("encode: {0}")]
    Encode(String),
    #[error("decode: {0}")]
    Decode(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
