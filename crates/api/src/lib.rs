//! megarpc's APIs. [`QueryService`] holds the logic; the gRPC, REST,
//! JSON-RPC and GraphQL transports are thin layers over it with the Go
//! version's wire formats.

mod encode;
pub mod graphql;
pub mod grpc;
pub mod jsonrpc;
pub mod rest;
mod server;
mod service;
mod views;

pub use server::{ServeHandle, serve};
pub use service::{
    ActivityPage, AssetHolding, ChainData, ChainEntry, ChainInfo, Holdings, Portfolio, QueryService, UtxoPage,
};

/// What went wrong answering a query, independent of transport.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

impl From<megarpc_store::StoreError> for ApiError {
    fn from(e: megarpc_store::StoreError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<megarpc_types::BackendError> for ApiError {
    fn from(e: megarpc_types::BackendError) -> Self {
        match e {
            megarpc_types::BackendError::Unavailable(m) => Self::Unavailable(m),
            megarpc_types::BackendError::Internal(m) => Self::Internal(m),
        }
    }
}

pub type Result<T, E = ApiError> = std::result::Result<T, E>;
