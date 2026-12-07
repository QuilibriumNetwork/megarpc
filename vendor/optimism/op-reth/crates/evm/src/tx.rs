//! OP transaction environment types.
//!
//! megarpc: the transaction environment is op-revm's [`OpTxEnvelope`] (the transaction and its
//! EIP-2718 encoding, for the L1 data fee); upstream's is alloy-op-evm's `OpTx` wrapper of revm's
//! `OpTransaction`.

pub use alloy_op_evm::OpTxEnvelope;

/// Converter that builds an OP transaction environment ([`OpTxEnvelope`]) from an
/// [`OpTransactionRequest`](op_alloy_rpc_types::OpTransactionRequest).
///
/// Implements `TxEnvConverter` for use in `RpcConverter`, bypassing the orphan rule
/// issue with `TryIntoTxEnv` (neither `OpTransactionRequest` nor the trait is local).
#[derive(Debug, Clone, Copy, Default)]
pub struct OpTxEnvConverter;

#[cfg(feature = "rpc")]
mod rpc_impl {
    use super::*;
    use alloy_consensus::transaction::Recovered;
    use alloy_op_evm::OpEvmTypes;
    use op_alloy_rpc_types::OpTransactionRequest;
    use op_revm::OpTx;
    use reth_evm::{BlockExecutorFactory, ConfigureEvm};
    use reth_rpc_convert::{EthTxEnvError, TryIntoTxEnv, transaction::TxEnvConverter};

    impl<Evm> TxEnvConverter<OpTransactionRequest, Evm> for OpTxEnvConverter
    where
        Evm: ConfigureEvm<BlockExecutorFactory: BlockExecutorFactory<EvmTypes = OpEvmTypes>>,
    {
        type Error = EthTxEnvError;

        /// Converts the request's Ethereum transaction as reth does, then wraps it with an empty
        /// encoding, as upstream's conversion sets `enveloped_tx` to empty bytes.
        fn convert_tx_env(
            &self,
            req: OpTransactionRequest,
            evm_env: &reth_evm::EvmEnvFor<Evm>,
        ) -> Result<reth_evm::TxEnvFor<Evm>, Self::Error> {
            let tx: Recovered<evm2::ethereum::TxEnvelope> =
                req.as_ref().clone().try_into_tx_env(evm_env)?;
            let (tx, signer) = tx.into_parts();
            Ok(Recovered::new_unchecked(OpTxEnvelope::simulated(OpTx::Eth(tx)), signer))
        }
    }
}
