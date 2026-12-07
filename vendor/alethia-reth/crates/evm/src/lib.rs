#![cfg_attr(not(test), deny(missing_docs, clippy::missing_docs_in_private_items))]
#![cfg_attr(test, allow(missing_docs, clippy::missing_docs_in_private_items))]
//! Taiko EVM extensions, handlers, and fork-spec adapters.
/// Anchor and zk gas extension traits of the Taiko EVM.
pub mod alloy;
#[allow(clippy::module_inception)]
/// Taiko EVM type family and extension state over evm2.
pub mod evm;
/// Factory wiring for Taiko EVM builders.
pub mod factory;
/// Taiko-specific handler behavior for fee sharing and anchor processing.
pub mod handler;
/// Taiko hardfork spec identifiers and conversions.
pub mod spec;
/// Fork-scoped zk gas schedules for Taiko consensus.
pub mod zk_gas;
