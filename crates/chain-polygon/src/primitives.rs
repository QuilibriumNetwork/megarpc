//! Polygon's transactions and receipts: Ethereum's, and Bor's state-sync transaction
//! (`core/types/tx_state_sync.go`, type `0x7f`). From Madhugiri a sprint start that commits state
//! syncs carries them as its last transaction, whose receipt holds their logs; it has no
//! signature, sender, gas or value, and executes as Bor's state-sync system calls, not as a
//! transaction.

use alloy_consensus::crypto::RecoveryError;
use alloy_consensus::transaction::{SignerRecoverable, TxHashRef};
use alloy_consensus::{
    Sealable, Sealed, Signed, Transaction, TransactionEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
    Typed2718,
};
use alloy_eips::eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718};
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, B256, Bytes, ChainId, Signature, TxKind, U256, keccak256};
use alloy_rlp::{BufMut, Decodable, Encodable, RlpDecodable, RlpEncodable};
use serde::{Deserialize, Serialize};

/// The state-sync transaction's type.
pub const STATE_SYNC_TX_TYPE: u8 = 0x7f;

/// A state-sync record as the transaction carries it (Bor's `StateSyncData`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, RlpEncodable, RlpDecodable, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateSyncData {
    pub id: u64,
    pub contract: Address,
    pub data: Bytes,
    /// The Ethereum transaction that sent it.
    pub tx_hash: B256,
}

/// Bor's state-sync transaction: the records a block commits. Its payload is their RLP list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxStateSync {
    pub state_sync_data: Vec<StateSyncData>,
}

impl TxStateSync {
    /// The transaction's hash (`keccak(0x7f ‖ rlp(records))`).
    pub fn tx_hash(&self) -> B256 {
        keccak256(self.encoded_2718())
    }
}

impl Typed2718 for TxStateSync {
    fn ty(&self) -> u8 {
        STATE_SYNC_TX_TYPE
    }
}

impl IsTyped2718 for TxStateSync {
    fn is_type(ty: u8) -> bool {
        ty == STATE_SYNC_TX_TYPE
    }
}

/// Bor's accessors (`tx_state_sync.go`): nothing to pay, no sender, to the zero address.
impl Transaction for TxStateSync {
    fn chain_id(&self) -> Option<ChainId> {
        None
    }

    fn nonce(&self) -> u64 {
        0
    }

    fn gas_limit(&self) -> u64 {
        0
    }

    fn gas_price(&self) -> Option<u128> {
        Some(0)
    }

    fn max_fee_per_gas(&self) -> u128 {
        0
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        Some(0)
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        None
    }

    fn priority_fee_or_price(&self) -> u128 {
        0
    }

    fn effective_gas_price(&self, _: Option<u64>) -> u128 {
        0
    }

    fn is_dynamic_fee(&self) -> bool {
        false
    }

    fn kind(&self) -> TxKind {
        TxKind::Call(Address::ZERO)
    }

    fn is_create(&self) -> bool {
        false
    }

    fn value(&self) -> U256 {
        U256::ZERO
    }

    fn input(&self) -> &Bytes {
        static EMPTY: Bytes = Bytes::new();
        &EMPTY
    }

    fn access_list(&self) -> Option<&AccessList> {
        None
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        None
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        None
    }
}

impl Encodable for TxStateSync {
    fn encode(&self, out: &mut dyn BufMut) {
        self.state_sync_data.encode(out);
    }

    fn length(&self) -> usize {
        self.state_sync_data.length()
    }
}

impl Decodable for TxStateSync {
    fn decode(data: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Ok(Self { state_sync_data: Vec::decode(data)? })
    }
}

impl Encodable2718 for TxStateSync {
    fn type_flag(&self) -> Option<u8> {
        Some(STATE_SYNC_TX_TYPE)
    }

    fn encode_2718_len(&self) -> usize {
        1 + self.length()
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        out.put_u8(STATE_SYNC_TX_TYPE);
        self.encode(out);
    }
}

impl Decodable2718 for TxStateSync {
    fn typed_decode(ty: u8, data: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != STATE_SYNC_TX_TYPE {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        Ok(Self::decode(data)?)
    }

    fn fallback_decode(_data: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(STATE_SYNC_TX_TYPE))
    }
}

impl Sealable for TxStateSync {
    fn hash_slow(&self) -> B256 {
        self.tx_hash()
    }
}

/// A Polygon transaction.
#[derive(Debug, Clone, TransactionEnvelope)]
#[envelope(tx_type_name = PolygonTxType, typed = PolygonTypedTransaction, serde_cfg(all()))]
pub enum PolygonTxEnvelope {
    #[envelope(ty = 0)]
    Legacy(Signed<TxLegacy>),
    #[envelope(ty = 1)]
    Eip2930(Signed<TxEip2930>),
    #[envelope(ty = 2)]
    Eip1559(Signed<TxEip1559>),
    #[envelope(ty = 3)]
    Eip4844(Signed<TxEip4844>),
    #[envelope(ty = 4)]
    Eip7702(Signed<TxEip7702>),
    #[envelope(ty = 0x7f)]
    StateSync(Sealed<TxStateSync>),
}

impl PolygonTxEnvelope {
    /// The state-sync transaction, if it is one.
    pub fn as_state_sync(&self) -> Option<&Sealed<TxStateSync>> {
        match self {
            Self::StateSync(tx) => Some(tx),
            _ => None,
        }
    }

    pub fn tx_hash(&self) -> &B256 {
        match self {
            Self::Legacy(tx) => tx.hash(),
            Self::Eip2930(tx) => tx.hash(),
            Self::Eip1559(tx) => tx.hash(),
            Self::Eip4844(tx) => tx.hash(),
            Self::Eip7702(tx) => tx.hash(),
            Self::StateSync(tx) => tx.hash_ref(),
        }
    }
}

impl TxHashRef for PolygonTxEnvelope {
    fn tx_hash(&self) -> &B256 {
        Self::tx_hash(self)
    }
}

/// Signed transactions recover as Ethereum's; the state-sync transaction is from the zero address
/// (as Bor's RPC reports it).
impl SignerRecoverable for PolygonTxEnvelope {
    fn recover_signer(&self) -> Result<Address, RecoveryError> {
        let Some((signature, hash)) = self.signature_and_hash() else { return Ok(Address::ZERO) };
        alloy_consensus::crypto::secp256k1::recover_signer(&signature, hash)
    }

    fn recover_signer_unchecked(&self) -> Result<Address, RecoveryError> {
        let Some((signature, hash)) = self.signature_and_hash() else { return Ok(Address::ZERO) };
        alloy_consensus::crypto::secp256k1::recover_signer_unchecked(&signature, hash)
    }
}

impl PolygonTxEnvelope {
    /// A signed transaction's signature and the hash it signs.
    fn signature_and_hash(&self) -> Option<(Signature, B256)> {
        Some(match self {
            Self::Legacy(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip2930(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip1559(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip4844(tx) => (*tx.signature(), tx.signature_hash()),
            Self::Eip7702(tx) => (*tx.signature(), tx.signature_hash()),
            Self::StateSync(_) => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_sync_transactions_round_trip() {
        let tx = TxStateSync {
            state_sync_data: vec![StateSyncData {
                id: 7,
                contract: Address::repeat_byte(1),
                data: Bytes::from_static(&[1, 2, 3]),
                tx_hash: B256::repeat_byte(2),
            }],
        };
        let envelope = PolygonTxEnvelope::StateSync(Sealed::new(tx.clone()));
        let encoded = envelope.encoded_2718();
        assert_eq!(encoded[0], STATE_SYNC_TX_TYPE);
        let decoded = PolygonTxEnvelope::decode_2718(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded.as_state_sync().unwrap().inner(), &tx);
        assert_eq!(*decoded.tx_hash(), keccak256(&encoded));
        assert_eq!(decoded.recover_signer().unwrap(), Address::ZERO);
    }
}

/// A Polygon receipt: Ethereum's, with Polygon's transaction types (a state-sync transaction's
/// receipt is typed `0x7f`).
pub type PolygonReceipt = alloy_consensus::EthereumReceipt<PolygonTxType>;

/// The EVM's view of a transaction. The state-sync transaction never executes as one (it runs as
/// Bor's system calls); it maps to an empty legacy transaction.
impl From<PolygonTxEnvelope> for evm2::ethereum::TxEnvelope {
    fn from(tx: PolygonTxEnvelope) -> Self {
        use alloy_consensus::EthereumTxEnvelope;
        let eth: EthereumTxEnvelope<TxEip4844> = match tx {
            PolygonTxEnvelope::Legacy(tx) => EthereumTxEnvelope::Legacy(tx),
            PolygonTxEnvelope::Eip2930(tx) => EthereumTxEnvelope::Eip2930(tx),
            PolygonTxEnvelope::Eip1559(tx) => EthereumTxEnvelope::Eip1559(tx),
            PolygonTxEnvelope::Eip4844(tx) => EthereumTxEnvelope::Eip4844(tx),
            PolygonTxEnvelope::Eip7702(tx) => EthereumTxEnvelope::Eip7702(tx),
            PolygonTxEnvelope::StateSync(_) => return Self::Legacy(TxLegacy::default()),
        };
        eth.into()
    }
}

/// Polygon's view of an Ethereum transaction (blocks before Madhugiri hold only those).
impl From<alloy_consensus::EthereumTxEnvelope<TxEip4844>> for PolygonTxEnvelope {
    fn from(tx: alloy_consensus::EthereumTxEnvelope<TxEip4844>) -> Self {
        use alloy_consensus::EthereumTxEnvelope;
        match tx {
            EthereumTxEnvelope::Legacy(tx) => Self::Legacy(tx),
            EthereumTxEnvelope::Eip2930(tx) => Self::Eip2930(tx),
            EthereumTxEnvelope::Eip1559(tx) => Self::Eip1559(tx),
            EthereumTxEnvelope::Eip4844(tx) => Self::Eip4844(tx),
            EthereumTxEnvelope::Eip7702(tx) => Self::Eip7702(tx),
        }
    }
}

impl alloy_consensus::InMemorySize for PolygonTxType {
    fn size(&self) -> usize {
        core::mem::size_of::<Self>()
    }
}

impl alloy_consensus::InMemorySize for TxStateSync {
    fn size(&self) -> usize {
        core::mem::size_of::<Self>()
            + self.state_sync_data.iter().map(|d| core::mem::size_of::<StateSyncData>() + d.data.len()).sum::<usize>()
    }
}

impl alloy_consensus::InMemorySize for PolygonTxEnvelope {
    fn size(&self) -> usize {
        match self {
            Self::Legacy(tx) => tx.size(),
            Self::Eip2930(tx) => tx.size(),
            Self::Eip1559(tx) => tx.size(),
            Self::Eip4844(tx) => tx.size(),
            Self::Eip7702(tx) => tx.size(),
            Self::StateSync(tx) => tx.inner().size() + core::mem::size_of::<B256>(),
        }
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    /// Polygon receipts satisfy reth's receipt trait (what the replay and the node store).
    #[test]
    fn receipts_are_reths() {
        fn reth_receipt<R: reth_primitives_traits::Receipt>() {}
        reth_receipt::<PolygonReceipt>();
    }
}

/// A Polygon block: an Ethereum header (Polygon's carry no post-London fields) over Polygon's
/// transactions.
pub type PolygonBlock = alloy_consensus::Block<PolygonTxEnvelope>;
pub type PolygonBlockBody = alloy_consensus::BlockBody<PolygonTxEnvelope>;

/// Polygon's node primitives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolygonPrimitives;

impl reth_primitives_traits::NodePrimitives for PolygonPrimitives {
    type Block = PolygonBlock;
    type BlockHeader = alloy_consensus::Header;
    type BlockBody = PolygonBlockBody;
    type SignedTx = PolygonTxEnvelope;
    type Receipt = PolygonReceipt;
}
