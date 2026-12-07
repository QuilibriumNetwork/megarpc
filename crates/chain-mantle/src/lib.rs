//! Mantle for megarpc: OP's execution (op-revm and alloy-op-evm, ported to evm2) with Mantle's
//! rules from mantle-xyz/revm, mantle-xyz/mantle-v2 and mantle-xyz/reth (MIT): MNT as the gas
//! token, ETH as BVM_ETH, the token ratio, Mantle's forks.

// `reth_codecs::impl_compression_for_compact!` names `alloc::vec::Vec`.
extern crate alloc;

pub mod da;
pub mod evm;
pub mod executor;
pub mod family;
mod launch;
pub mod legacy;
pub mod node;
pub mod tx;

pub use launch::launch;
