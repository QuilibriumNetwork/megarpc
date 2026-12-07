//! Error types for OP EVM execution.

use alloy_primitives::B256;
use core::{any::Any, fmt};
use evm2::{block::InvalidTxError, registry::HandlerError};
use op_revm::OpTransactionError;
use reth_evm::{BlockExecutionError, BlockValidationError};

/// Newtype wrapper around [`OpTransactionError`] that allows implementing foreign traits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpTxError(pub OpTransactionError);

impl fmt::Display for OpTxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl core::error::Error for OpTxError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.0.source()
    }
}

impl InvalidTxError for OpTxError {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }
}

/// Maps a transaction's handler error to a block error with its hash (upstream: `map_op_err`).
///
/// OP's own transaction errors are invalid transactions, as evm2's Ethereum ones are; evm2's
/// mapping alone would classify them as node-local failures.
pub fn map_op_transaction_error(error: HandlerError, hash: B256) -> BlockExecutionError {
    if let Some(op) = error.external_ref::<OpTransactionError>() {
        return BlockValidationError::InvalidTx { hash, error: Box::new(OpTxError(op.clone())) }
            .into();
    }
    evm2::block::ethereum::execution::map_transaction_error(error, hash)
}
