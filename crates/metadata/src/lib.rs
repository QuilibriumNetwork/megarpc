//! Token and NFT metadata, resolved in the background from chain state and
//! token URIs.

mod fetch;
mod queue;
mod resolve;

pub use fetch::{FetchError, Fetcher};
pub use queue::{ChainHandle, MetadataQueue, QueueConfig, Request};
pub use resolve::{resolve_nft, resolve_token};

#[derive(Debug, thiserror::Error)]
pub enum MetadataError {
    #[error(transparent)]
    Backend(#[from] megarpc_types::BackendError),
    #[error(transparent)]
    Store(#[from] megarpc_store::StoreError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
}
