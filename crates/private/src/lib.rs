//! megarpc's private query endpoint.
//!
//! - [`table`]: a table of records in buckets of bins, each bucket a PIR database
//!   (`megarpc-pir`) updated in place.
//! - [`chain`]: a chain's accounts and holdings tables, built from its node and index and kept at
//!   the index's block.
//! - [`tokens`]: post-quantum anonymous tokens (`megarpc-pq-token`): issuance and spending.
//! - [`registry`]: queries registered once under a pseudonym and answered many times.
//! - [`service`] and [`http`]: sealed requests in, sealed replies out.

pub mod chain;
pub mod http;
pub mod keys;
pub mod registry;
pub mod service;
pub mod table;
#[cfg(feature = "testing")]
pub mod testing;
pub mod tokens;

pub use chain::{ChainTables, TableSettings};
pub use keys::ServerKeys;
pub use service::{PrivateService, RpcHandler};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("the table isn't built yet")]
    NotReady,
    #[error("no private tables for that chain")]
    UnknownChain,
    #[error("the table's layout has changed: register again")]
    EpochGone,
    #[error("no such registration")]
    UnknownPseudonym,
    #[error("the query isn't fully uploaded")]
    Incomplete,
    #[error("quota used up")]
    Quota,
    #[error("invalid token: {0}")]
    TokenInvalid(String),
    #[error("token already spent")]
    TokenSpent,
    #[error("the token's root isn't a current published root")]
    TokenRootUnknown,
    #[error("unauthorized")]
    Unauthorized,
    #[error("the issuance epoch is still open")]
    IssuanceOpen,
    #[error("a bucket can't hold its records")]
    Full,
    #[error("internal: {0}")]
    Internal(&'static str),
    #[error("{0}")]
    Failed(String),
    #[error("storage: {0}")]
    Storage(String),
    #[error("keys: {0}")]
    Keys(String),
    #[error("sealed to a key megarpc no longer has: fetch its info again")]
    UnknownKey,
    #[error(transparent)]
    Pir(#[from] megarpc_private_proto::pir::Error),
    #[error(transparent)]
    Proto(#[from] megarpc_private_proto::Error),
    #[error(transparent)]
    Token(#[from] megarpc_private_proto::token::Error),
    #[error(transparent)]
    Store(#[from] megarpc_store::StoreError),
    #[error(transparent)]
    Backend(#[from] megarpc_types::BackendError),
    #[error("token metadata: {0}")]
    Metadata(String),
}

impl From<megarpc_metadata::MetadataError> for Error {
    fn from(e: megarpc_metadata::MetadataError) -> Self {
        match e {
            megarpc_metadata::MetadataError::Backend(e) => Self::Backend(e),
            megarpc_metadata::MetadataError::Store(e) => Self::Store(e),
            e => Self::Metadata(e.to_string()),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Serves the endpoint on `address` until `shutdown`.
pub async fn serve(
    address: &str,
    service: std::sync::Arc<PrivateService>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let listener = tokio::net::TcpListener::bind(address).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        axum::serve(listener, http::router(service))
            .with_graceful_shutdown(async move {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        return;
                    }
                }
            })
            .await
    });
    Ok((addr, task))
}
