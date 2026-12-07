//! Base for megarpc: OP's execution (op-revm and alloy-op-evm, ported to evm2) on Base's schedule,
//! with Base's own forks from Azul ported from base/base (MIT, `LICENSE-base`): Base's EVM
//! ([`evm`], [`base_time`]), Beryl's B-20 and Cobalt's native precompiles, and the node with
//! base-consensus in process.

pub mod base_time;
pub mod chainspec;
pub mod config;
pub mod consensus;
pub mod driver;
pub mod engine;
pub mod evm;
pub mod launch;
pub mod node;
pub mod spec;

pub use launch::launch;
