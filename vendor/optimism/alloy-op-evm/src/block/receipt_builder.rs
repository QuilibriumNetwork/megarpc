//! Abstraction over receipt building logic to allow plugging different primitive types into
//! [`super::OpBlockExecutor`].

use alloy_consensus::{Eip658Value, TransactionEnvelope, TxReceipt};
use alloy_primitives::Log;
use core::fmt::Debug;
use op_alloy::consensus::{OpDepositReceipt, OpReceiptEnvelope, OpTxEnvelope, OpTxType};
use op_revm::OpTxResult;
use reth_evm::ReceiptBuilderCtx;

/// Type that knows how to build a receipt based on execution result (megarpc: from evm2's
/// transaction result; upstream: from alloy-evm's).
#[auto_impl::auto_impl(&, Arc)]
pub trait OpReceiptBuilder: Debug {
    /// Transaction type.
    type Transaction: TransactionEnvelope<TxType: Send + 'static>;
    /// Receipt type.
    type Receipt: TxReceipt<Log = Log> + Clone;

    /// Builds a receipt given a transaction execution result.
    ///
    /// Returns the context back for a deposit transaction, whose receipt the executor builds with
    /// [`Self::build_deposit_receipt`] (it carries the depositor's nonce).
    #[allow(clippy::result_large_err)]
    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<<Self::Transaction as TransactionEnvelope>::TxType, OpTxResult>,
    ) -> Result<
        Self::Receipt,
        ReceiptBuilderCtx<<Self::Transaction as TransactionEnvelope>::TxType, OpTxResult>,
    >;

    /// Builds receipt for a deposit transaction.
    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt;

    /// Strips the deposit nonce from a deposit receipt (pre-Regolith receipts carry none).
    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt);
}

/// Receipt builder operating on op-alloy types.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct OpAlloyReceiptBuilder;

impl OpReceiptBuilder for OpAlloyReceiptBuilder {
    type Transaction = OpTxEnvelope;
    type Receipt = OpReceiptEnvelope;

    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<OpTxType, OpTxResult>,
    ) -> Result<Self::Receipt, ReceiptBuilderCtx<OpTxType, OpTxResult>> {
        match ctx.tx_type {
            OpTxType::Deposit => Err(ctx),
            ty => {
                let receipt = alloy_consensus::Receipt {
                    status: Eip658Value::Eip658(ctx.result.is_success()),
                    cumulative_gas_used: ctx.cumulative_gas_used,
                    logs: ctx.result.logs,
                }
                .with_bloom();

                Ok(match ty {
                    OpTxType::Legacy => OpReceiptEnvelope::Legacy(receipt),
                    OpTxType::Eip2930 => OpReceiptEnvelope::Eip2930(receipt),
                    OpTxType::Eip1559 => OpReceiptEnvelope::Eip1559(receipt),
                    OpTxType::Eip7702 => OpReceiptEnvelope::Eip7702(receipt),
                    OpTxType::PostExec => OpReceiptEnvelope::PostExec(receipt),
                    OpTxType::Deposit => unreachable!(),
                })
            }
        }
    }

    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt {
        OpReceiptEnvelope::Deposit(inner.with_bloom())
    }

    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt) {
        if let OpReceiptEnvelope::Deposit(d) = receipt {
            d.receipt.deposit_nonce = None;
        }
    }
}
