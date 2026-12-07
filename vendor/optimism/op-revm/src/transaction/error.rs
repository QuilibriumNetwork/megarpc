//! Contains the `[OpTransactionError]` type.
//!
//! megarpc: on evm2 the Ethereum transaction errors are evm2's [`evm2::registry::HandlerError`]s; these are
//! the OP-specific ones, carried as [`evm2::registry::HandlerError::External`].

use alloy_primitives::U256;
use evm2::registry::HandlerError;

/// Optimism transaction validation error.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OpTransactionError {
    /// System transactions are not supported post-regolith hardfork.
    ///
    /// Before the Regolith hardfork, there was a special field in the `Deposit` transaction
    /// type that differentiated between `system` and `user` deposit transactions. This field
    /// was deprecated in the Regolith hardfork, and this error is thrown if a `Deposit`
    /// transaction is found with this field set to `true` after the hardfork activation.
    ///
    /// In addition, this error is internal, and bubbles up into an
    /// [`OpTxResultExt::failed_deposit`](crate::evm::OpTxResultExt::failed_deposit) result, as
    /// a deposit is never rejected.
    #[error("deposit system transactions post regolith hardfork are not supported")]
    DepositSystemTxPostRegolith,
    /// Deposit transaction halts bubble up to the global main return handler, wiping state and
    /// only increasing the nonce + persisting the mint value.
    ///
    /// This is a catch-all error for any deposit transaction that results in an
    /// [`evm2::InstrStop`] halt post-regolith hardfork.
    #[error(
        "deposit transaction halted post-regolith; error will be bubbled up to main return handler"
    )]
    HaltedDepositPostRegolith,
    /// Missing enveloped transaction bytes for a non-deposit transaction.
    ///
    /// Non-deposit transactions on Optimism carry the EIP-2718 encoding of the signed transaction,
    /// which the L1 data fee and the operator fee are computed from.
    #[error("missing enveloped transaction bytes for non-deposit transaction")]
    MissingEnvelopedTx,
    /// The sender can't pay the L1 data fee and operator fee on top of the maximum gas cost and
    /// the value (megarpc: revm reports this as `LackOfFundForMaxFee`).
    #[error("lack of funds ({balance}) for max fee ({fee})")]
    LackOfFundForMaxFee {
        /// Required: the L1 and operator fees, plus the maximum gas cost and the value.
        fee: U256,
        /// Balance of the sender.
        balance: U256,
    },
}

impl From<OpTransactionError> for HandlerError {
    fn from(error: OpTransactionError) -> Self {
        Self::external(error)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::string::ToString;

    #[test]
    fn test_display_op_errors() {
        assert_eq!(
            OpTransactionError::DepositSystemTxPostRegolith.to_string(),
            "deposit system transactions post regolith hardfork are not supported"
        );
        assert_eq!(
            OpTransactionError::HaltedDepositPostRegolith.to_string(),
            "deposit transaction halted post-regolith; error will be bubbled up to main return handler"
        );
        assert_eq!(
            OpTransactionError::MissingEnvelopedTx.to_string(),
            "missing enveloped transaction bytes for non-deposit transaction"
        );
    }

    #[test]
    fn op_errors_round_trip_through_handler_errors() {
        let error = HandlerError::from(OpTransactionError::MissingEnvelopedTx);
        assert_eq!(
            error.external_ref::<OpTransactionError>(),
            Some(&OpTransactionError::MissingEnvelopedTx)
        );
    }
}
