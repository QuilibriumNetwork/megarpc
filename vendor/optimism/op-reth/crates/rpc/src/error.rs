//! RPC errors specific to OP.

use alloy_json_rpc::ErrorPayload;
use alloy_op_evm::OpTxError;
use alloy_primitives::Bytes;
use alloy_rpc_types_eth::{BlockError, error::EthRpcErrorCode};
use alloy_transport::{RpcError, TransportErrorKind};
use evm2::{interpreter::InstrStop, registry::HandlerError};
use jsonrpsee_types::error::{INTERNAL_ERROR_CODE, INVALID_PARAMS_CODE};
use op_alloy_consensus::PostExecPayloadValidationError;
use op_revm::OpTransactionError;
use reth_evm::{BlockExecutionError, BlockValidationError};
use reth_optimism_evm::OpBlockExecutionError;
use reth_rpc_eth_api::{AsEthApiError, EthTxEnvError, TransactionConversionError};
use reth_rpc_eth_types::{
    EthApiError, RpcInvalidTransactionError,
    error::api::{FromEvmHalt, FromRevert},
};
use reth_rpc_server_types::result::{internal_rpc_err, rpc_err};
use reth_storage_api::errors::ProviderError;
use std::{convert::Infallible, fmt::Display};

/// Optimism specific errors, that extend [`EthApiError`].
#[derive(Debug, thiserror::Error)]
pub enum OpEthApiError {
    /// L1 ethereum error.
    #[error(transparent)]
    Eth(#[from] EthApiError),
    /// EVM error originating from invalid optimism data.
    #[error(transparent)]
    Evm(#[from] OpBlockExecutionError),
    /// Thrown when calculating L1 gas fee.
    #[error("failed to calculate l1 gas fee")]
    L1BlockFeeError,
    /// Thrown when calculating L1 gas used
    #[error("failed to calculate l1 gas used")]
    L1BlockGasError,
    /// An OP-specific invalid transaction.
    #[error(transparent)]
    InvalidTransaction(#[from] OpInvalidTransactionError),
    /// Invalid post-exec payload or post-exec transaction placement.
    #[error(transparent)]
    InvalidPostExecPayload(#[from] PostExecPayloadValidationError),
    /// Sequencer client error.
    #[error(transparent)]
    Sequencer(#[from] SequencerClientError),
}

impl AsEthApiError for OpEthApiError {
    fn as_err(&self) -> Option<&EthApiError> {
        match self {
            Self::Eth(err) => Some(err),
            _ => None,
        }
    }
}

impl From<OpEthApiError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: OpEthApiError) -> Self {
        match err {
            OpEthApiError::Eth(err) => err.into(),
            OpEthApiError::InvalidTransaction(err) => err.into(),
            OpEthApiError::Evm(_)
            | OpEthApiError::L1BlockFeeError
            | OpEthApiError::L1BlockGasError
            | OpEthApiError::InvalidPostExecPayload(_) => internal_rpc_err(err.to_string()),
            OpEthApiError::Sequencer(err) => err.into(),
        }
    }
}

/// Optimism specific invalid transaction errors
#[derive(thiserror::Error, Debug)]
pub enum OpInvalidTransactionError {
    /// A deposit transaction was submitted as a system transaction post-regolith.
    #[error("no system transactions allowed after regolith")]
    DepositSystemTxPostRegolith,
    /// A deposit transaction halted post-regolith
    #[error("deposit transaction halted after regolith")]
    HaltedDepositPostRegolith,
    /// The encoded transaction was missing during evm execution.
    #[error("missing enveloped transaction bytes")]
    MissingEnvelopedTx,
    /// Transaction conditional errors.
    #[error(transparent)]
    TxConditionalErr(#[from] TxConditionalErr),
}

impl From<OpInvalidTransactionError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: OpInvalidTransactionError) -> Self {
        match err {
            OpInvalidTransactionError::DepositSystemTxPostRegolith
            | OpInvalidTransactionError::HaltedDepositPostRegolith
            | OpInvalidTransactionError::MissingEnvelopedTx => {
                rpc_err(EthRpcErrorCode::TransactionRejected.code(), err.to_string(), None)
            }
            OpInvalidTransactionError::TxConditionalErr(_) => err.into(),
        }
    }
}

/// megarpc: upstream's `OpTransactionError::Base` wraps revm's Ethereum errors, which evm2 reports
/// as handler errors instead; op-revm's own `LackOfFundForMaxFee` is upstream's
/// `Base(LackOfFundForMaxFee)`, so it is returned for reth's insufficient-funds error.
impl TryFrom<OpTxError> for OpInvalidTransactionError {
    type Error = RpcInvalidTransactionError;

    fn try_from(err: OpTxError) -> Result<Self, Self::Error> {
        match err.0 {
            OpTransactionError::DepositSystemTxPostRegolith => {
                Ok(Self::DepositSystemTxPostRegolith)
            }
            OpTransactionError::HaltedDepositPostRegolith => Ok(Self::HaltedDepositPostRegolith),
            OpTransactionError::MissingEnvelopedTx => Ok(Self::MissingEnvelopedTx),
            OpTransactionError::LackOfFundForMaxFee { fee, balance } => {
                Err(RpcInvalidTransactionError::InsufficientFunds { cost: fee, balance })
            }
        }
    }
}

/// Transaction conditional related errors.
#[derive(Debug, thiserror::Error)]
pub enum TxConditionalErr {
    /// Transaction conditional cost exceeded maximum allowed
    #[error("conditional cost exceeded maximum allowed")]
    ConditionalCostExceeded,
    /// Invalid conditional parameters
    #[error("invalid conditional parameters")]
    InvalidCondition,
    /// Internal error
    #[error("internal error: {0}")]
    Internal(String),
    /// Thrown if the conditional's storage value doesn't match the latest state's.
    #[error("storage value mismatch")]
    StorageValueMismatch,
    /// Thrown when the conditional's storage root doesn't match the latest state's root.
    #[error("storage root mismatch")]
    StorageRootMismatch,
}

impl TxConditionalErr {
    /// Creates an internal error variant
    pub fn internal<E: Display>(err: E) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<TxConditionalErr> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: TxConditionalErr) -> Self {
        let code = match &err {
            TxConditionalErr::Internal(_) => INTERNAL_ERROR_CODE,
            _ => INVALID_PARAMS_CODE,
        };

        jsonrpsee_types::error::ErrorObject::owned(code, err.to_string(), None::<String>)
    }
}

/// Error type when interacting with the Sequencer
#[derive(Debug, thiserror::Error)]
pub enum SequencerClientError {
    /// Wrapper around an [`RpcError<TransportErrorKind>`].
    #[error(transparent)]
    HttpError(#[from] RpcError<TransportErrorKind>),
}

impl From<SequencerClientError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: SequencerClientError) -> Self {
        match err {
            SequencerClientError::HttpError(RpcError::ErrorResp(ErrorPayload {
                code,
                message,
                data,
            })) => jsonrpsee_types::error::ErrorObject::owned(code as i32, message, data),
            err => jsonrpsee_types::error::ErrorObject::owned(
                INTERNAL_ERROR_CODE,
                err.to_string(),
                None::<String>,
            ),
        }
    }
}

/// Returns the OP transaction error an execution error carries: from the block executor, an
/// invalid transaction wrapping [`OpTxError`]; from a single transaction run by the RPC, evm2's
/// handler error wrapping op-revm's [`OpTransactionError`].
fn op_transaction_error(error: &BlockExecutionError) -> Option<OpTransactionError> {
    match error {
        BlockExecutionError::Validation(BlockValidationError::InvalidTx { error, .. }) => {
            error.as_any().downcast_ref::<OpTxError>().map(|error| error.0.clone())
        }
        BlockExecutionError::Validation(BlockValidationError::Other(error)) => error
            .downcast_ref::<HandlerError>()
            .and_then(HandlerError::external_ref::<OpTransactionError>)
            .cloned(),
        _ => None,
    }
}

/// megarpc: evm2 reports execution failures as reth's [`BlockExecutionError`] (upstream: revm's
/// `EVMError`), so OP's invalid transactions are recovered from it.
impl From<BlockExecutionError> for OpEthApiError {
    fn from(error: BlockExecutionError) -> Self {
        match op_transaction_error(&error)
            .map(|error| OpInvalidTransactionError::try_from(OpTxError(error)))
        {
            Some(Ok(error)) => Self::InvalidTransaction(error),
            Some(Err(error)) => Self::Eth(EthApiError::InvalidTransaction(error)),
            None => Self::Eth(error.into()),
        }
    }
}

/// megarpc: evm2's halts are its instruction stops; a failed deposit reports its halt (upstream:
/// revm's `OpHaltReason::FailedDeposit`, mapped to `HaltedDepositPostRegolith`) only through the
/// result's extension, which the RPC's halt conversion does not see.
impl FromEvmHalt<InstrStop> for OpEthApiError {
    fn from_evm_halt(halt: InstrStop, gas_limit: u64) -> Self {
        EthApiError::from_evm_halt(halt, gas_limit).into()
    }
}

impl FromRevert for OpEthApiError {
    fn from_revert(output: Bytes) -> Self {
        Self::Eth(EthApiError::from_revert(output))
    }
}

impl From<TransactionConversionError> for OpEthApiError {
    fn from(value: TransactionConversionError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<EthTxEnvError> for OpEthApiError {
    fn from(value: EthTxEnvError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<ProviderError> for OpEthApiError {
    fn from(value: ProviderError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<BlockError> for OpEthApiError {
    fn from(value: BlockError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<Infallible> for OpEthApiError {
    fn from(value: Infallible) -> Self {
        match value {}
    }
}
