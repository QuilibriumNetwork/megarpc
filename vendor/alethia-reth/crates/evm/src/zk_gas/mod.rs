//! Fork-scoped zk gas schedules for Taiko consensus.

use core::fmt;

use evm2::{AnyError, ExecutionError, registry::HandlerError};

/// Checked zk gas accounting for a single Unzen block execution.
pub mod meter;
/// Precompile-side zk gas metering.
pub mod precompile;
/// Interpreter-side zk gas metering and the Unzen instruction table.
pub mod runtime;
/// Shared schedule types and fork selection helpers.
pub mod schedule;
/// Unzen-specific fixed zk gas schedule data.
pub mod unzen;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// Dedicated custom error string emitted when zk gas accounting exceeds the block limit.
pub const ZK_GAS_LIMIT_ERR: &str = "zk gas limit exceeded";

/// Execution error raised when a transaction's zk gas would exceed the block budget.
///
/// The metered instructions and precompiles abort the transaction with it as an
/// [`ExecutionError::Fatal`]; [`is_zk_gas_limit_error`] recognizes it in the resulting
/// [`HandlerError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZkGasLimitError;

impl fmt::Display for ZkGasLimitError {
    /// Formats the dedicated zk gas limit error message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(ZK_GAS_LIMIT_ERR)
    }
}

impl core::error::Error for ZkGasLimitError {}

impl ZkGasLimitError {
    /// Returns the execution error that aborts the transaction.
    pub(crate) fn execution_error() -> ExecutionError {
        ExecutionError::Fatal(AnyError::new(Self))
    }
}

/// Returns `true` when `error` is the transaction abort raised by zk gas exhaustion.
pub fn is_zk_gas_limit_error(error: &HandlerError) -> bool {
    matches!(error, HandlerError::Fatal(error) if error.downcast_ref::<ZkGasLimitError>().is_some())
}
