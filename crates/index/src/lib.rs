//! megarpc indexing, independent of any execution client.
//!
//! An embedded node's execution extension reports [`ChainEvent`]s; the
//! [`IndexPipeline`] turns committed blocks into token transfers and balance
//! deltas ([`parse`]), classifies contracts whose Transfer events don't say
//! what they are ([`classify`]), and applies or reverts them in the chain's
//! store. Native balances come from the node's state; [`native`] and
//! [`attribution`] explain each block's native balance changes so
//! [`reconcile`] can check them against what execution actually did.
//!
//! Non-EVM chains, which keep no history, go through the [`HoldingsPipeline`]
//! into their holdings store instead.
//!
//! [`ChainEvent`]: megarpc_types::ChainEvent

pub mod attribution;
pub mod classify;
mod deltas;
mod holdings;
pub mod native;
pub mod parse;
mod pipeline;
pub mod reconcile;
#[cfg(test)]
mod testutil;

pub use deltas::compute_deltas;
pub use holdings::{HoldingsConfig, HoldingsPipeline, HoldingsReport};
pub use pipeline::{HandleReport, IndexPipeline, NativeMode, PipelineConfig};

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error(transparent)]
    Store(#[from] megarpc_store::StoreError),
    #[error(transparent)]
    Backend(#[from] megarpc_types::BackendError),
    #[error("block {number} doesn't follow the last indexed block {last}")]
    Gap { number: u64, last: u64 },
    #[error("block {number}'s parent {parent} isn't the indexed block {indexed}")]
    ParentMismatch { number: u64, parent: alloy_primitives::B256, indexed: alloy_primitives::B256 },
}

pub type Result<T, E = IndexError> = std::result::Result<T, E>;
