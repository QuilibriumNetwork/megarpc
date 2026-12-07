//! [`ArbTxEnvelope`] as reth's EVM transaction environment (blocks' transactions execute as
//! themselves), and RPC requests (`eth_call`, gas estimation) made into one.

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{Sealed, Signed, TxEip2930, TxLegacy};
use alloy_eips::eip2930::AccessList;
use alloy_primitives::Signature;
use alloy_rpc_types_eth::TransactionRequest;
use reth_evm::{EvmEnvFor, FromRecoveredTx, FromTxWithEncoded, TransactionEnvMut, TxEnvFor};
use reth_rpc_convert::transaction::{EthTxEnvError, TryIntoTxEnv, TxEnvConverter};

use crate::config::ArbEvmConfig;
use crate::tx::ArbTxEnvelope;

impl FromRecoveredTx<ArbTxEnvelope> for ArbTxEnvelope {
    fn from_recovered_tx(tx: Recovered<ArbTxEnvelope>) -> Self {
        tx.into_inner()
    }
}

impl FromTxWithEncoded<ArbTxEnvelope> for ArbTxEnvelope {}

type EthEnvelope = alloy_consensus::EthereumTxEnvelope<alloy_consensus::TxEip4844>;

impl FromRecoveredTx<EthEnvelope> for ArbTxEnvelope {
    fn from_recovered_tx(tx: Recovered<EthEnvelope>) -> Self {
        tx.into_inner().into()
    }
}

impl FromTxWithEncoded<EthEnvelope> for ArbTxEnvelope {}

fn resign<T>(signed: &mut Signed<T>, change: impl FnOnce(&mut T))
where
    T: alloy_consensus::SignableTransaction<Signature> + Clone,
{
    let mut tx = signed.tx().clone();
    change(&mut tx);
    *signed = Signed::new_unhashed(tx, *signed.signature());
}

fn reseal<T: alloy_consensus::Sealable + Clone>(sealed: &mut Sealed<T>, change: impl FnOnce(&mut T)) {
    let mut tx = sealed.inner().clone();
    change(&mut tx);
    *sealed = Sealed::new(tx);
}

impl TransactionEnvMut for ArbTxEnvelope {
    fn set_gas_limit(&mut self, gas_limit: u64) {
        match self {
            Self::Legacy(tx) => resign(tx, |t| t.gas_limit = gas_limit),
            Self::Eip2930(tx) => resign(tx, |t| t.gas_limit = gas_limit),
            Self::Eip1559(tx) => resign(tx, |t| t.gas_limit = gas_limit),
            Self::Eip4844(tx) => resign(tx, |t| t.gas_limit = gas_limit),
            Self::Eip7702(tx) => resign(tx, |t| t.gas_limit = gas_limit),
            Self::Unsigned(tx) => reseal(tx, |t| t.gas = gas_limit),
            Self::Contract(tx) => reseal(tx, |t| t.gas = gas_limit),
            Self::Retry(tx) => reseal(tx, |t| t.gas = gas_limit),
            Self::SubmitRetryable(tx) => reseal(tx, |t| t.gas = gas_limit),
            Self::Deposit(_) | Self::Internal(_) => {}
        }
    }

    fn set_access_list(&mut self, access_list: AccessList) {
        match self {
            // A legacy transaction can't carry an access list: it becomes an EIP-2930 one, as an
            // RPC request with an access list would.
            Self::Legacy(tx) => {
                let TxLegacy { chain_id, nonce, gas_price, gas_limit, to, value, input } = tx.tx().clone();
                let upgraded = TxEip2930 {
                    chain_id: chain_id.unwrap_or_default(),
                    nonce,
                    gas_price,
                    gas_limit,
                    to,
                    value,
                    access_list,
                    input,
                };
                *self = Self::Eip2930(Signed::new_unhashed(upgraded, *tx.signature()));
            }
            Self::Eip2930(tx) => resign(tx, |t| t.access_list = access_list),
            Self::Eip1559(tx) => resign(tx, |t| t.access_list = access_list),
            Self::Eip4844(tx) => resign(tx, |t| t.access_list = access_list),
            Self::Eip7702(tx) => resign(tx, |t| t.access_list = access_list),
            // ArbOS's kinds carry none.
            _ => {}
        }
    }
}

/// An unsigned request's stand-in signature (the sender comes with it).
const SIMULATED: Signature = Signature::new(
    alloy_primitives::U256::from_limbs([1, 0, 0, 0]),
    alloy_primitives::U256::from_limbs([1, 0, 0, 0]),
    false,
);

/// RPC requests made into Arbitrum transactions, through reth's Ethereum conversion.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArbTxEnvConverter;

impl TxEnvConverter<TransactionRequest, ArbEvmConfig> for ArbTxEnvConverter {
    type Error = EthTxEnvError;

    fn convert_tx_env(
        &self,
        request: TransactionRequest,
        evm_env: &EvmEnvFor<ArbEvmConfig>,
    ) -> Result<TxEnvFor<ArbEvmConfig>, EthTxEnvError> {
        use evm2::ethereum::TxEnvelope as Env;
        let recovered: Recovered<Env> = request.try_into_tx_env(evm_env)?;
        let (tx, signer) = recovered.into_parts();
        let tx = match tx {
            Env::Legacy(tx) => ArbTxEnvelope::Legacy(Signed::new_unhashed(tx, SIMULATED)),
            Env::Eip2930(tx) => ArbTxEnvelope::Eip2930(Signed::new_unhashed(tx, SIMULATED)),
            Env::Eip1559(tx) => ArbTxEnvelope::Eip1559(Signed::new_unhashed(tx, SIMULATED)),
            Env::Eip4844(tx) => ArbTxEnvelope::Eip4844(Signed::new_unhashed(tx.into(), SIMULATED)),
            // EIP-7702 arrives with ArbOS 40.
            Env::Eip7702(_) => return Err(EthTxEnvError::AuthorizationListInvalidFields),
        };
        Ok(Recovered::new_unchecked(tx, signer))
    }
}
