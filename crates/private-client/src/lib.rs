//! A client for megarpc's private queries.
//!
//! Balances, nonces and token holdings are read by PIR: megarpc answers a query without learning
//! which record it was for, only which bucket. Everything goes through a [`Transport`] that should
//! be an anonymous network (Quilibrium's onion routing), so megarpc can't tell who asks or which
//! requests come from the same wallet; with a direct connection the client fails closed unless
//! told otherwise. The rest of a wallet's JSON-RPC goes over the same transport in the clear,
//! one anonymous token per request (see [`router`]).

mod client;
pub mod ids;
pub mod router;
pub mod transport;

pub use client::{AccountState, AddressStatus, Client, ClientConfig, Status};
pub use megarpc_private_proto as proto;
pub use router::RpcError;
#[cfg(feature = "native")]
pub use transport::{DirectHttp, NativePlatform};
pub use transport::{Platform, Transport};

use megarpc_private_proto::wire::ErrorKind;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the transport doesn't hide the sender; set allow_direct to use it anyway")]
    NotAnonymous,
    #[error("no tokens ready: refill the pool in the background first")]
    NoTokens,
    #[error("no API key for issuing tokens")]
    NoApiKey,
    #[error("transport: {0}")]
    Transport(String),
    #[error("megarpc refused ({kind:?}): {message}")]
    Server { kind: ErrorKind, message: String },
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("an unexpected reply")]
    Unexpected,
    #[error("the address holds more than megarpc keeps privately: ask in the clear")]
    Truncated,
    #[error("megarpc's answer doesn't match the root it signed: {0}")]
    Integrity(#[from] megarpc_private_proto::verify::IntegrityError),
    #[error(transparent)]
    Proto(#[from] megarpc_private_proto::Error),
    #[error(transparent)]
    Pir(#[from] megarpc_private_proto::pir::Error),
    #[error(transparent)]
    Token(#[from] megarpc_private_proto::token::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
