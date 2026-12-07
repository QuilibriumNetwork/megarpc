//! megarpc inside an embedded reth node.
//!
//! Each chain family (`megarpc-chain-*`) launches its reth node with an
//! [`Indexer`] installed as an execution extension. The extension converts
//! every executed chain segment into chain-neutral [`ExecutedBlock`]s
//! ([`convert`]) and hands them to the chain's
//! [`IndexPipeline`](megarpc_index::IndexPipeline), resuming from the store's
//! own head after a restart. [`RethBackend`] answers the API's state reads
//! (native balances, contract calls) from the node at the indexed head, and
//! a [`TraceWorker`] re-executes indexed blocks to record internal native
//! transfers and reconcile every balance change.
//!
//! [`ExecutedBlock`]: megarpc_types::ExecutedBlock

pub mod accounts;
mod backend;
pub mod convert;
pub mod engine;
mod exex;
mod family;
pub mod freezer;
pub mod geth;
pub mod head;
mod history;
pub mod inproc;
pub mod launch;
pub mod legacy;
pub mod network;
pub mod payload;
pub mod replay;
pub mod reth_config;
pub mod rpc;
pub mod seed;
mod setup;
mod status;
pub mod trace;

pub use backend::{CallTx, RethBackend, StateCaller};
pub use exex::Indexer;
pub use family::{BlockOf, Family, HeaderOf, ProviderState, ReceiptOf, StateReader, TxOf};
pub use inproc::InProcessRpc;
pub use launch::Launched;
pub use setup::IndexerSetup;
pub use status::ChainStatus;
pub use trace::{InternalTransfers, Moved, TraceWorker, TracedBlock, trace_block, trace_block_on};
