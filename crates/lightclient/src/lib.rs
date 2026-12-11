//! An Ethereum beacon light client, so an embedded execution node can
//! follow the chain head without trusting any single RPC.
//!
//! [`follow`] bootstraps from a finalized beacon block root the operator
//! trusts (or the one it saved last time), verifies every sync committee,
//! finality and optimistic update with Helios's consensus core, and
//! publishes the execution blocks the validators attested to and finalized. Beacon API
//! endpoints are only a transport: data that doesn't verify is rejected.

mod beacon;
mod client;
mod network;
mod spec;

pub use beacon::BeaconApi;
pub use client::{CheckpointConfig, ExecutionRef, Follower, LightClient, MAX_CHECKPOINT_AGE, VerifiedHeads, follow};
pub use helios_consensus_core::consensus_spec::{ConsensusSpec, MainnetConsensusSpec};
pub use network::Network;
pub use spec::GnosisConsensusSpec;
