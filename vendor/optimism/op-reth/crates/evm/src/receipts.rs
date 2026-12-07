use alloy_consensus::{Eip658Value, Receipt};
use alloy_op_evm::{OpReceiptBuilder, OpTxResult};
use op_alloy_consensus::{OpDepositReceipt, OpTxType};
use reth_evm::ReceiptBuilderCtx;
use reth_optimism_primitives::{OpReceipt, OpTransactionSigned};

/// A builder that operates on op-reth primitive types, specifically [`OpTransactionSigned`] and
/// [`OpReceipt`].
///
/// megarpc: builds from evm2's transaction result (upstream: alloy-evm's execution result).
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct OpRethReceiptBuilder;

impl OpReceiptBuilder for OpRethReceiptBuilder {
    type Transaction = OpTransactionSigned;
    type Receipt = OpReceipt;

    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<OpTxType, OpTxResult>,
    ) -> Result<Self::Receipt, ReceiptBuilderCtx<OpTxType, OpTxResult>> {
        match ctx.tx_type {
            OpTxType::Deposit => Err(ctx),
            ty => {
                let receipt = Receipt {
                    // Success flag was added in `EIP-658: Embedding transaction status code in
                    // receipts`.
                    status: Eip658Value::Eip658(ctx.result.is_success()),
                    cumulative_gas_used: ctx.cumulative_gas_used,
                    logs: ctx.result.logs,
                };

                Ok(match ty {
                    OpTxType::Legacy => OpReceipt::Legacy(receipt),
                    OpTxType::Eip1559 => OpReceipt::Eip1559(receipt),
                    OpTxType::Eip2930 => OpReceipt::Eip2930(receipt),
                    OpTxType::Eip7702 => OpReceipt::Eip7702(receipt),
                    OpTxType::PostExec => OpReceipt::PostExec(receipt),
                    OpTxType::Deposit => unreachable!(),
                })
            }
        }
    }

    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt {
        OpReceipt::Deposit(inner)
    }

    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt) {
        if let OpReceipt::Deposit(d) = receipt {
            d.deposit_nonce = None;
        }
    }
}
