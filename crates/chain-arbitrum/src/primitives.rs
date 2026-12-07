//! Arbitrum's reth primitives: blocks of [`ArbTxEnvelope`] with Ethereum's header, and receipts
//! typed with its transaction types.

use alloy_consensus::crypto::RecoveryError;
use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{InMemorySize, Sealed};
use alloy_primitives::{Address, B256};

use crate::tx::{
    ARBOS_ADDRESS, ArbTxEnvelope, ArbTxType, TxContract, TxDeposit, TxInternal, TxRetry, TxSubmitRetryable, TxUnsigned,
};

pub use crate::receipt::ArbReceipt;

pub type ArbBlock = alloy_consensus::Block<ArbTxEnvelope>;
pub type ArbBlockBody = alloy_consensus::BlockBody<ArbTxEnvelope>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArbPrimitives;

impl reth_primitives_traits::NodePrimitives for ArbPrimitives {
    type Block = ArbBlock;
    type BlockHeader = alloy_consensus::Header;
    type BlockBody = ArbBlockBody;
    type SignedTx = ArbTxEnvelope;
    type Receipt = ArbReceipt;
}

impl SignerRecoverable for ArbTxEnvelope {
    /// The signer of a signed kind (EIP-2's low `s` enforced); ArbOS's kinds name theirs.
    fn recover_signer(&self) -> Result<Address, RecoveryError> {
        match self.signature_and_hash() {
            Some((signature, hash)) => alloy_consensus::crypto::secp256k1::recover_signer(&signature, hash),
            None => Ok(self.arbitrum_sender()),
        }
    }

    fn recover_signer_unchecked(&self) -> Result<Address, RecoveryError> {
        match self.signature_and_hash() {
            Some((signature, hash)) => alloy_consensus::crypto::secp256k1::recover_signer_unchecked(&signature, hash),
            None => Ok(self.arbitrum_sender()),
        }
    }
}

impl ArbTxEnvelope {
    fn signature_and_hash(&self) -> Option<(alloy_primitives::Signature, B256)> {
        Some(match self {
            Self::Legacy(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip2930(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip1559(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip4844(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip7702(tx) => (*tx.signature(), tx.signature_hash()),
            _ => return None,
        })
    }

    /// The sender an ArbOS kind names (zero for Ethereum's).
    pub fn arbitrum_sender(&self) -> Address {
        match self {
            Self::Deposit(tx) => tx.from,
            Self::Unsigned(tx) => tx.from,
            Self::Contract(tx) => tx.from,
            Self::Retry(tx) => tx.from,
            Self::SubmitRetryable(tx) => tx.from,
            Self::Internal(_) => ARBOS_ADDRESS,
            _ => Address::ZERO,
        }
    }
}

impl InMemorySize for ArbTxType {
    fn size(&self) -> usize {
        core::mem::size_of::<Self>()
    }
}

macro_rules! sized {
    ($($tx:ty => |$t:ident| $dynamic:expr),* $(,)?) => {
        $(impl InMemorySize for $tx {
            fn size(&self) -> usize {
                let $t = self;
                core::mem::size_of::<Self>() + $dynamic
            }
        })*
    };
}

sized! {
    TxDeposit => |_t| 0,
    TxUnsigned => |t| t.data.len(),
    TxContract => |t| t.data.len(),
    TxRetry => |t| t.data.len(),
    TxSubmitRetryable => |t| t.retry_data.len(),
    TxInternal => |t| t.data.len(),
}

fn sealed<T: InMemorySize>(tx: &Sealed<T>) -> usize {
    tx.inner().size() + core::mem::size_of::<B256>()
}

impl InMemorySize for ArbTxEnvelope {
    fn size(&self) -> usize {
        match self {
            Self::Legacy(tx) => tx.size(),
            Self::Eip2930(tx) => tx.size(),
            Self::Eip1559(tx) => tx.size(),
            Self::Eip4844(tx) => tx.size(),
            Self::Eip7702(tx) => tx.size(),
            Self::Deposit(tx) => sealed(tx),
            Self::Unsigned(tx) => sealed(tx),
            Self::Contract(tx) => sealed(tx),
            Self::Retry(tx) => sealed(tx),
            Self::SubmitRetryable(tx) => sealed(tx),
            Self::Internal(tx) => sealed(tx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transactions_and_receipts_are_reths() {
        fn reth_transaction<T: reth_primitives_traits::SignedTransaction>() {}
        fn reth_receipt<R: reth_primitives_traits::Receipt>() {}
        fn node_primitives<
            N: reth_primitives_traits::NodePrimitives<
                    SignedTx: reth_primitives_traits::FullSignedTx,
                    Receipt: reth_primitives_traits::FullReceipt,
                >,
        >() {
        }
        reth_transaction::<ArbTxEnvelope>();
        reth_receipt::<ArbReceipt>();
        node_primitives::<ArbPrimitives>();
    }
}
