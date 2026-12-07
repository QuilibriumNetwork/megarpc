//! The node's JSON-RPC types: OP's, with Mantle's transactions (op-alloy's RPC transaction over
//! [`MantleTxEnvelope`], whose deposits carry BVM_ETH's amounts), in op-reth's eth API.
//!
//! megarpc serves its own APIs; the node's eth API is reth's engine launcher's and what the
//! in-process consensus client reads. Its receipts' L1 fee fields are op-reth's (OP's formulas),
//! not Mantle's (the token ratio's), which megarpc's indexer computes for itself
//! ([`crate::family`]).

use alloy_rpc_types_eth::{Header, Log};
use op_alloy_rpc_types::{OpTransactionReceipt, OpTransactionRequest, Transaction};
use reth_rpc_convert::RpcTypes;

use crate::tx::MantleTxEnvelope;

/// Mantle's RPC types.
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleRpcTypes;

impl RpcTypes for MantleRpcTypes {
    type Header = Header;
    type Receipt = OpTransactionReceipt;
    type Log = Log;
    type TransactionRequest = OpTransactionRequest;
    type TransactionResponse = Transaction<MantleTxEnvelope>;
}

/// op-reth's eth API over Mantle's RPC types.
pub type MantleEthApiBuilder = reth_optimism_rpc::OpEthApiBuilder<MantleRpcTypes>;

/// A transaction request built as OP's, in Mantle's envelope: a deposit takes no BVM_ETH amounts
/// (an RPC request names none), and OP's post-exec kind isn't Mantle's.
fn into_mantle(tx: op_alloy::consensus::OpTxEnvelope) -> Option<MantleTxEnvelope> {
    use op_alloy::consensus::OpTxEnvelope as Op;
    Some(match tx {
        Op::Legacy(tx) => tx.into(),
        Op::Eip2930(tx) => tx.into(),
        Op::Eip1559(tx) => tx.into(),
        Op::Eip7702(tx) => tx.into(),
        Op::Deposit(deposit) => {
            let deposit = deposit.into_inner();
            crate::tx::MantleTxDeposit {
                source_hash: deposit.source_hash,
                from: deposit.from,
                to: deposit.to,
                mint: deposit.mint,
                value: deposit.value,
                gas_limit: deposit.gas_limit,
                is_system_transaction: deposit.is_system_transaction,
                eth_value: Default::default(),
                input: deposit.input,
                eth_tx_value: None,
            }
            .into()
        }
        Op::PostExec(_) => return None,
    })
}

/// op-alloy's, for `eth_simulateV1`: the request's transaction with an empty signature.
impl reth_rpc_traits::TryIntoSimTx<MantleTxEnvelope> for OpTransactionRequest {
    fn try_into_sim_tx(self) -> Result<MantleTxEnvelope, alloy_consensus::error::ValueError<Self>> {
        let original = self.clone();
        let tx = <Self as reth_rpc_traits::TryIntoSimTx<op_alloy::consensus::OpTxEnvelope>>::try_into_sim_tx(self)?;
        into_mantle(tx).ok_or_else(|| alloy_consensus::error::ValueError::new(original, "not a Mantle transaction kind"))
    }
}

/// op-alloy's, for `eth_sendTransaction` with the node's keys: deposits aren't signed.
impl reth_rpc_traits::SignableTxRequest<MantleTxEnvelope> for OpTransactionRequest {
    async fn try_build_and_sign(
        self,
        signer: impl alloy_network::TxSigner<alloy_primitives::Signature> + Send,
    ) -> Result<MantleTxEnvelope, reth_rpc_traits::SignTxRequestError> {
        let tx =
            <Self as reth_rpc_traits::SignableTxRequest<op_alloy::consensus::OpTxEnvelope>>::try_build_and_sign(self, signer)
                .await?;
        into_mantle(tx).ok_or(reth_rpc_traits::SignTxRequestError::InvalidTransactionRequest)
    }
}
