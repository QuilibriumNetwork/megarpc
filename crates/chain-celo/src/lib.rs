//! Celo for megarpc: OP's execution (op-revm and alloy-op-evm, ported to evm2) with Celo's
//! rules from celo-kona `main` (MIT, `LICENSE-celo-kona`): fee abstraction (CIP-64), token
//! duality's transfer precompile, Celo's fees and contract size.

// (reth-codecs' compression macro names `alloc`)
extern crate alloc;

pub mod chainspec;
pub mod derive;
pub mod evm;
pub mod executor;
pub mod family;
mod launch;
pub mod legacy;
pub mod node;

pub use family::CeloFamily;
pub use launch::{Started, launch, start};
