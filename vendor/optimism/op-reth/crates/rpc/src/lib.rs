//! OP-Reth RPC support.
//!
//! megarpc: ported to reth v2.11. Upstream's flashblocks (pending state and receipts streamed by
//! the sequencer) and its proofs `ExEx` endpoints (`debug_` overrides and historical `eth_getProof`)
//! are not vendored, so the eth API serves reth's defaults where upstream consults them.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/paradigmxyz/reth/issues/"
)]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod engine;
pub mod error;
pub mod eth;
pub mod historical;
pub mod metrics;
pub mod miner;
pub mod sdm_admin;
pub mod sequencer;
pub mod witness;

#[cfg(feature = "client")]
pub use engine::OpEngineApiClient;
pub use engine::{OP_ENGINE_CAPABILITIES, OpEngineApi, OpEngineApiServer};
pub use error::{OpEthApiError, OpInvalidTransactionError, SequencerClientError};
pub use eth::{OpEthApi, OpEthApiBuilder, OpFlashblocksEthApiBuilder, OpReceiptBuilder};
pub use metrics::SequencerMetrics;
pub use sequencer::SequencerClient;
