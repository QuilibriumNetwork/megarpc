//! Mantle's transaction envelope: OP's kinds (legacy, EIP-2930, EIP-1559, EIP-7702 and deposits),
//! with Mantle's deposit (after celo-alloy's envelope, MIT, which does the same for Celo's).

use alloy_consensus::error::ValueError;
use alloy_consensus::transaction::{Recovered, SignerRecoverable, TxHashRef};
use alloy_consensus::{
    EthereumTxEnvelope, Sealed, Signed, TransactionEnvelope, TxEip1559, TxEip2930, TxEip7702, TxEnvelope, TxLegacy,
};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes};
use op_alloy::consensus::{OpPooledTransaction, OpTransaction, TxDeposit, TxPostExec};

use super::{MantleSealedDeposit, MantleTxDeposit};

/// A Mantle transaction.
#[derive(Debug, Clone, TransactionEnvelope)]
#[envelope(tx_type_name = MantleTxType, typed = MantleTypedTransaction)]
pub enum MantleTxEnvelope {
    #[envelope(ty = 0)]
    Legacy(Signed<TxLegacy>),
    #[envelope(ty = 1)]
    Eip2930(Signed<TxEip2930>),
    #[envelope(ty = 2)]
    Eip1559(Signed<TxEip1559>),
    #[envelope(ty = 4)]
    Eip7702(Signed<TxEip7702>),
    /// Mantle's deposit (type `0x7E`).
    #[envelope(ty = 126, typed = MantleTxDeposit)]
    #[serde(serialize_with = "super::deposit::serde_mantle_deposit_tx_rpc")]
    Deposit(MantleSealedDeposit),
}

impl From<Signed<TxLegacy>> for MantleTxEnvelope {
    fn from(v: Signed<TxLegacy>) -> Self {
        Self::Legacy(v)
    }
}

impl From<Signed<TxEip2930>> for MantleTxEnvelope {
    fn from(v: Signed<TxEip2930>) -> Self {
        Self::Eip2930(v)
    }
}

impl From<Signed<TxEip1559>> for MantleTxEnvelope {
    fn from(v: Signed<TxEip1559>) -> Self {
        Self::Eip1559(v)
    }
}

impl From<Signed<TxEip7702>> for MantleTxEnvelope {
    fn from(v: Signed<TxEip7702>) -> Self {
        Self::Eip7702(v)
    }
}

impl From<MantleSealedDeposit> for MantleTxEnvelope {
    fn from(v: MantleSealedDeposit) -> Self {
        Self::Deposit(v)
    }
}

impl From<MantleTxDeposit> for MantleTxEnvelope {
    fn from(v: MantleTxDeposit) -> Self {
        Self::Deposit(MantleSealedDeposit::new(v))
    }
}

impl<T> TryFrom<EthereumTxEnvelope<T>> for MantleTxEnvelope {
    type Error = EthereumTxEnvelope<T>;

    fn try_from(tx: EthereumTxEnvelope<T>) -> Result<Self, Self::Error> {
        match tx {
            EthereumTxEnvelope::Legacy(tx) => Ok(tx.into()),
            EthereumTxEnvelope::Eip2930(tx) => Ok(tx.into()),
            EthereumTxEnvelope::Eip1559(tx) => Ok(tx.into()),
            EthereumTxEnvelope::Eip7702(tx) => Ok(tx.into()),
            tx @ EthereumTxEnvelope::Eip4844(_) => Err(tx),
        }
    }
}

impl TryFrom<MantleTxEnvelope> for TxEnvelope {
    type Error = MantleTxEnvelope;

    fn try_from(tx: MantleTxEnvelope) -> Result<Self, Self::Error> {
        match tx {
            MantleTxEnvelope::Legacy(tx) => Ok(tx.into()),
            MantleTxEnvelope::Eip2930(tx) => Ok(tx.into()),
            MantleTxEnvelope::Eip1559(tx) => Ok(tx.into()),
            MantleTxEnvelope::Eip7702(tx) => Ok(tx.into()),
            tx @ MantleTxEnvelope::Deposit(_) => Err(tx),
        }
    }
}

/// OP's view: deposits as OP deposits under Mantle's hashes.
impl OpTransaction for MantleTxEnvelope {
    fn is_deposit(&self) -> bool {
        matches!(self, Self::Deposit(_))
    }

    fn as_deposit(&self) -> Option<&Sealed<TxDeposit>> {
        match self {
            Self::Deposit(tx) => Some(tx.op()),
            _ => None,
        }
    }

    fn as_post_exec(&self) -> Option<&Sealed<TxPostExec>> {
        None
    }
}

/// op-reth's payload builder's bound; Mantle schedules no post-exec (SDM) transactions, so it is
/// never called (celo-alloy's does the same).
impl From<Sealed<TxPostExec>> for MantleTxEnvelope {
    fn from(_: Sealed<TxPostExec>) -> Self {
        unreachable!("Mantle schedules no post-exec transactions")
    }
}

impl From<OpPooledTransaction> for MantleTxEnvelope {
    fn from(tx: OpPooledTransaction) -> Self {
        match tx {
            OpPooledTransaction::Legacy(tx) => Self::Legacy(tx),
            OpPooledTransaction::Eip2930(tx) => Self::Eip2930(tx),
            OpPooledTransaction::Eip1559(tx) => Self::Eip1559(tx),
            OpPooledTransaction::Eip7702(tx) => Self::Eip7702(tx),
        }
    }
}

/// Deposits are never pooled.
impl TryFrom<MantleTxEnvelope> for OpPooledTransaction {
    type Error = ValueError<MantleTxEnvelope>;

    fn try_from(tx: MantleTxEnvelope) -> Result<Self, Self::Error> {
        match tx {
            MantleTxEnvelope::Legacy(tx) => Ok(Self::Legacy(tx)),
            MantleTxEnvelope::Eip2930(tx) => Ok(Self::Eip2930(tx)),
            MantleTxEnvelope::Eip1559(tx) => Ok(Self::Eip1559(tx)),
            MantleTxEnvelope::Eip7702(tx) => Ok(Self::Eip7702(tx)),
            tx @ MantleTxEnvelope::Deposit(_) => Err(ValueError::new_static(tx, "a deposit isn't pooled")),
        }
    }
}

impl MantleTxEnvelope {
    /// The transaction's hash.
    pub fn hash(&self) -> &B256 {
        match self {
            Self::Legacy(tx) => tx.hash(),
            Self::Eip2930(tx) => tx.hash(),
            Self::Eip1559(tx) => tx.hash(),
            Self::Eip7702(tx) => tx.hash(),
            Self::Deposit(tx) => tx.hash_ref(),
        }
    }

    pub const fn is_deposit(&self) -> bool {
        matches!(self, Self::Deposit(_))
    }

    pub const fn as_deposit(&self) -> Option<&MantleSealedDeposit> {
        match self {
            Self::Deposit(tx) => Some(tx),
            _ => None,
        }
    }

    pub const fn is_system_transaction(&self) -> bool {
        match self {
            Self::Deposit(tx) => tx.mantle().is_system_transaction,
            _ => false,
        }
    }

    /// The transaction as op-revm executes it, with its encoding.
    pub fn to_evm(&self) -> op_revm::OpTxEnvelope {
        let encoded: Bytes = self.encoded_2718().into();
        let tx = match self {
            Self::Deposit(tx) => op_revm::OpTx::MantleDeposit(tx.to_evm()),
            Self::Legacy(tx) => op_revm::OpTx::Eth(EthereumTxEnvelope::<alloy_consensus::TxEip4844>::Legacy(tx.clone()).into()),
            Self::Eip2930(tx) => op_revm::OpTx::Eth(EthereumTxEnvelope::<alloy_consensus::TxEip4844>::Eip2930(tx.clone()).into()),
            Self::Eip1559(tx) => op_revm::OpTx::Eth(EthereumTxEnvelope::<alloy_consensus::TxEip4844>::Eip1559(tx.clone()).into()),
            Self::Eip7702(tx) => op_revm::OpTx::Eth(EthereumTxEnvelope::<alloy_consensus::TxEip4844>::Eip7702(tx.clone()).into()),
        };
        op_revm::OpTxEnvelope::new(tx, encoded)
    }
}

impl TxHashRef for MantleTxEnvelope {
    fn tx_hash(&self) -> &B256 {
        self.hash()
    }
}

impl SignerRecoverable for MantleTxEnvelope {
    fn recover_signer(&self) -> Result<Address, alloy_consensus::crypto::RecoveryError> {
        match self {
            Self::Legacy(tx) => SignerRecoverable::recover_signer(tx),
            Self::Eip2930(tx) => SignerRecoverable::recover_signer(tx),
            Self::Eip1559(tx) => SignerRecoverable::recover_signer(tx),
            Self::Eip7702(tx) => SignerRecoverable::recover_signer(tx),
            Self::Deposit(tx) => Ok(tx.mantle().from),
        }
    }

    fn recover_signer_unchecked(&self) -> Result<Address, alloy_consensus::crypto::RecoveryError> {
        match self {
            Self::Legacy(tx) => SignerRecoverable::recover_signer_unchecked(tx),
            Self::Eip2930(tx) => SignerRecoverable::recover_signer_unchecked(tx),
            Self::Eip1559(tx) => SignerRecoverable::recover_signer_unchecked(tx),
            Self::Eip7702(tx) => SignerRecoverable::recover_signer_unchecked(tx),
            Self::Deposit(tx) => Ok(tx.mantle().from),
        }
    }
}

impl reth_primitives_traits::InMemorySize for MantleTxEnvelope {
    fn size(&self) -> usize {
        match self {
            Self::Legacy(tx) => tx.size(),
            Self::Eip2930(tx) => tx.size(),
            Self::Eip1559(tx) => tx.size(),
            Self::Eip7702(tx) => tx.size(),
            Self::Deposit(tx) => tx.size(),
        }
    }
}

/// Stored as its EIP-2718 encoding.
impl reth_codecs::Compact for MantleTxEnvelope {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        let encoded = self.encoded_2718();
        buf.put_slice(&encoded);
        encoded.len()
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        let (mut tx, rest) = buf.split_at(len);
        let decoded = <Self as alloy_eips::eip2718::Decodable2718>::decode_2718(&mut tx)
            .expect("a stored Mantle transaction decodes");
        (decoded, rest)
    }
}

/// A recovered transaction's form as op-revm executes it.
impl reth_evm::FromRecoveredTx<MantleTxEnvelope> for op_revm::OpTxEnvelope {
    fn from_recovered_tx(tx: Recovered<MantleTxEnvelope>) -> Self {
        tx.inner().to_evm()
    }
}

/// The same, with the encoding the block already holds.
impl reth_evm::FromTxWithEncoded<MantleTxEnvelope> for op_revm::OpTxEnvelope {
    fn from_tx_with_encoded(tx: alloy_eips::eip2718::WithEncoded<Recovered<MantleTxEnvelope>>) -> Self {
        let (encoded, tx) = tx.split();
        let mut evm = tx.inner().to_evm();
        evm.encoded = Some(encoded);
        evm
    }
}

// reth's database stores Mantle's transactions by their `Compact` form.
reth_codecs::impl_compression_for_compact!(MantleTxEnvelope);
