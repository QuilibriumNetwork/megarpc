//! Avalanche's p2p network, as a follower of the C-Chain: [`network`] connects to nodes as
//! avalanchego does, [`blocks`] reads Snowman's containers, [`follower`] finds the accepted chain
//! by asking validators for their accepted frontiers, weighted by their stake, and [`sync`]
//! fetches a node far behind up to it.

pub mod blocks;
pub mod follower;
pub mod identity;
pub mod network;
pub mod proto;
pub mod sync;
