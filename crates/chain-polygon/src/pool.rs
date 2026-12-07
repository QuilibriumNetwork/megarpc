//! Polygon transactions as reth's transaction pool and network hold them: Ethereum's pooled
//! transactions (the state-sync transaction is never gossiped or pooled). megarpc runs Polygon's
//! node with reth's no-op pool; this is the type it holds.

use alloy_consensus::error::ValueError;
use alloy_consensus::transaction::{PooledTransaction, Recovered, TxHashRef};
use alloy_consensus::{EthereumTxEnvelope, Transaction, TxEip4844, Typed2718};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip4844::BlobTransactionValidationError;
use alloy_eips::eip7594::BlobTransactionSidecarVariant;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, B256, Bytes, ChainId, TxHash, TxKind, U256};
use reth_transaction_pool::{EthBlobTransactionSidecar, EthPoolTransaction, PoolTransaction};

use crate::primitives::PolygonTxEnvelope;

impl From<PooledTransaction> for PolygonTxEnvelope {
    fn from(tx: PooledTransaction) -> Self {
        let eth: EthereumTxEnvelope<TxEip4844> = tx.into();
        eth.into()
    }
}

/// A pooled transaction from a Polygon one: any but the state-sync transaction (and blob
/// transactions, whose sidecars a block doesn't carry).
impl TryFrom<PolygonTxEnvelope> for PooledTransaction {
    type Error = ValueError<PolygonTxEnvelope>;

    fn try_from(tx: PolygonTxEnvelope) -> Result<Self, Self::Error> {
        match tx {
            PolygonTxEnvelope::Legacy(tx) => Ok(Self::Legacy(tx)),
            PolygonTxEnvelope::Eip2930(tx) => Ok(Self::Eip2930(tx)),
            PolygonTxEnvelope::Eip1559(tx) => Ok(Self::Eip1559(tx)),
            PolygonTxEnvelope::Eip7702(tx) => Ok(Self::Eip7702(tx)),
            tx @ (PolygonTxEnvelope::Eip4844(_) | PolygonTxEnvelope::StateSync(_)) => {
                Err(ValueError::new(tx, "not a pooled transaction"))
            }
        }
    }
}

/// A Polygon transaction in the pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolygonPooledTransaction {
    pub transaction: Recovered<PolygonTxEnvelope>,
    cost: U256,
    encoded_length: usize,
}

impl PolygonPooledTransaction {
    pub fn new(transaction: Recovered<PolygonTxEnvelope>, encoded_length: usize) -> Self {
        let tx = transaction.inner();
        let gas = U256::from(tx.gas_limit());
        let price = U256::from(tx.max_fee_per_gas());
        let cost = price.saturating_mul(gas).saturating_add(tx.value());
        Self { transaction, cost, encoded_length }
    }
}

impl Typed2718 for PolygonPooledTransaction {
    fn ty(&self) -> u8 {
        self.transaction.ty()
    }
}

impl alloy_consensus::InMemorySize for PolygonPooledTransaction {
    fn size(&self) -> usize {
        self.transaction.inner().size() + core::mem::size_of::<Self>()
    }
}

impl Transaction for PolygonPooledTransaction {
    fn chain_id(&self) -> Option<ChainId> {
        self.transaction.chain_id()
    }

    fn nonce(&self) -> u64 {
        self.transaction.nonce()
    }

    fn gas_limit(&self) -> u64 {
        self.transaction.gas_limit()
    }

    fn gas_price(&self) -> Option<u128> {
        self.transaction.gas_price()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.transaction.max_fee_per_gas()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.transaction.max_priority_fee_per_gas()
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.transaction.max_fee_per_blob_gas()
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.transaction.priority_fee_or_price()
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.transaction.effective_gas_price(base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        self.transaction.is_dynamic_fee()
    }

    fn kind(&self) -> TxKind {
        self.transaction.kind()
    }

    fn is_create(&self) -> bool {
        self.transaction.is_create()
    }

    fn value(&self) -> U256 {
        self.transaction.value()
    }

    fn input(&self) -> &Bytes {
        self.transaction.input()
    }

    fn access_list(&self) -> Option<&AccessList> {
        self.transaction.access_list()
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.transaction.blob_versioned_hashes()
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.transaction.authorization_list()
    }
}

impl PoolTransaction for PolygonPooledTransaction {
    type TryFromConsensusError = ValueError<PolygonTxEnvelope>;
    type Consensus = PolygonTxEnvelope;
    type Pooled = PooledTransaction;

    fn clone_into_consensus(&self) -> Recovered<PolygonTxEnvelope> {
        self.transaction.clone()
    }

    fn consensus_ref(&self) -> Recovered<&PolygonTxEnvelope> {
        self.transaction.as_recovered_ref()
    }

    fn into_consensus(self) -> Recovered<PolygonTxEnvelope> {
        self.transaction
    }

    fn from_pooled(tx: Recovered<PooledTransaction>) -> Self {
        let encoded_length = tx.encode_2718_len();
        Self::new(tx.map(Into::into), encoded_length)
    }

    fn hash(&self) -> &TxHash {
        self.transaction.tx_hash()
    }

    fn sender(&self) -> Address {
        self.transaction.signer()
    }

    fn sender_ref(&self) -> &Address {
        self.transaction.signer_ref()
    }

    fn cost(&self) -> &U256 {
        &self.cost
    }

    fn encoded_length(&self) -> usize {
        self.encoded_length
    }
}

/// Polygon has no blobs: blob transactions never enter the pool.
impl EthPoolTransaction for PolygonPooledTransaction {
    fn take_blob(&mut self) -> EthBlobTransactionSidecar {
        EthBlobTransactionSidecar::None
    }

    fn try_into_pooled_eip4844(
        self,
        _sidecar: std::sync::Arc<BlobTransactionSidecarVariant>,
    ) -> Option<Recovered<PooledTransaction>> {
        None
    }

    fn try_from_eip4844(_tx: Recovered<PolygonTxEnvelope>, _sidecar: BlobTransactionSidecarVariant) -> Option<Self> {
        None
    }

    fn validate_blob(
        &self,
        _sidecar: &BlobTransactionSidecarVariant,
        _settings: &alloy_eips::eip4844::env_settings::KzgSettings,
    ) -> Result<(), BlobTransactionValidationError> {
        Err(BlobTransactionValidationError::NotBlobTransaction(self.ty()))
    }
}
