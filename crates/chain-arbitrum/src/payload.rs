//! The node's payload service: megarpc never builds Arbitrum blocks through reth (the driver
//! produces them), so it is node-core's idle one.

pub(crate) use megarpc_node_core::payload::IdlePayloadService as ArbPayloadService;
