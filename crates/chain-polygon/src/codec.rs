//! How reth stores Polygon's transactions and receipts: Ethereum's compact encodings (reth-codecs),
//! with the state-sync type stored under the extended identifier and its records as their RLP
//! (as op-alloy stores OP's deposits).

use alloy_consensus::{Signed, Typed2718};
use alloy_primitives::{Bytes, Signature, U256};
use alloy_rlp::{Decodable, Encodable};
use reth_codecs::Compact;
use reth_codecs::alloy::transaction::{CompactEnvelope, Envelope, FromTxCompact, ToTxCompact};
use reth_codecs::txtype::{
    COMPACT_EXTENDED_IDENTIFIER_FLAG, COMPACT_IDENTIFIER_EIP1559, COMPACT_IDENTIFIER_EIP2930, COMPACT_IDENTIFIER_LEGACY,
};

use crate::primitives::{PolygonTxEnvelope, PolygonTxType, STATE_SYNC_TX_TYPE, TxStateSync};

impl Compact for PolygonTxType {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        match self {
            Self::Legacy => COMPACT_IDENTIFIER_LEGACY,
            Self::Eip2930 => COMPACT_IDENTIFIER_EIP2930,
            Self::Eip1559 => COMPACT_IDENTIFIER_EIP1559,
            Self::Eip4844 => {
                buf.put_u8(alloy_consensus::constants::EIP4844_TX_TYPE_ID);
                COMPACT_EXTENDED_IDENTIFIER_FLAG
            }
            Self::Eip7702 => {
                buf.put_u8(alloy_consensus::constants::EIP7702_TX_TYPE_ID);
                COMPACT_EXTENDED_IDENTIFIER_FLAG
            }
            Self::StateSync => {
                buf.put_u8(STATE_SYNC_TX_TYPE);
                COMPACT_EXTENDED_IDENTIFIER_FLAG
            }
        }
    }

    fn from_compact(mut buf: &[u8], identifier: usize) -> (Self, &[u8]) {
        use bytes::Buf;
        let ty = match identifier {
            COMPACT_IDENTIFIER_LEGACY => Self::Legacy,
            COMPACT_IDENTIFIER_EIP2930 => Self::Eip2930,
            COMPACT_IDENTIFIER_EIP1559 => Self::Eip1559,
            COMPACT_EXTENDED_IDENTIFIER_FLAG => match buf.get_u8() {
                alloy_consensus::constants::EIP4844_TX_TYPE_ID => Self::Eip4844,
                alloy_consensus::constants::EIP7702_TX_TYPE_ID => Self::Eip7702,
                STATE_SYNC_TX_TYPE => Self::StateSync,
                other => panic!("unknown Polygon transaction type {other} in storage"),
            },
            other => panic!("unknown Polygon transaction type identifier {other} in storage"),
        };
        (ty, buf)
    }
}

/// Stored as its records' RLP.
impl Compact for TxStateSync {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        let mut rlp = Vec::with_capacity(self.length());
        self.encode(&mut rlp);
        Bytes::from(rlp).to_compact(buf)
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        let (rlp, buf) = Bytes::from_compact(buf, len);
        let tx = Self::decode(&mut rlp.as_ref()).expect("a stored state-sync transaction decodes");
        (tx, buf)
    }
}

/// The signature stored for the state-sync transaction, which has none.
const NO_SIGNATURE: Signature = Signature::new(U256::ZERO, U256::ZERO, false);

impl Envelope for PolygonTxEnvelope {
    fn signature(&self) -> &Signature {
        match self {
            Self::Legacy(tx) => tx.signature(),
            Self::Eip2930(tx) => tx.signature(),
            Self::Eip1559(tx) => tx.signature(),
            Self::Eip4844(tx) => tx.signature(),
            Self::Eip7702(tx) => tx.signature(),
            Self::StateSync(_) => &NO_SIGNATURE,
        }
    }

    fn tx_type(&self) -> PolygonTxType {
        self.ty().try_into().expect("a Polygon transaction's type")
    }
}

impl ToTxCompact for PolygonTxEnvelope {
    fn to_tx_compact(&self, buf: &mut (impl bytes::BufMut + AsMut<[u8]>)) {
        match self {
            Self::Legacy(tx) => tx.tx().to_compact(buf),
            Self::Eip2930(tx) => tx.tx().to_compact(buf),
            Self::Eip1559(tx) => tx.tx().to_compact(buf),
            Self::Eip4844(tx) => tx.tx().to_compact(buf),
            Self::Eip7702(tx) => tx.tx().to_compact(buf),
            Self::StateSync(tx) => tx.inner().to_compact(buf),
        };
    }
}

impl FromTxCompact for PolygonTxEnvelope {
    type TxType = PolygonTxType;

    fn from_tx_compact(buf: &[u8], tx_type: PolygonTxType, signature: Signature) -> (Self, &[u8]) {
        match tx_type {
            PolygonTxType::Legacy => {
                let (tx, buf) = alloy_consensus::TxLegacy::from_compact(buf, buf.len());
                (Self::Legacy(Signed::new_unhashed(tx, signature)), buf)
            }
            PolygonTxType::Eip2930 => {
                let (tx, buf) = alloy_consensus::TxEip2930::from_compact(buf, buf.len());
                (Self::Eip2930(Signed::new_unhashed(tx, signature)), buf)
            }
            PolygonTxType::Eip1559 => {
                let (tx, buf) = alloy_consensus::TxEip1559::from_compact(buf, buf.len());
                (Self::Eip1559(Signed::new_unhashed(tx, signature)), buf)
            }
            PolygonTxType::Eip4844 => {
                let (tx, buf) = alloy_consensus::TxEip4844::from_compact(buf, buf.len());
                (Self::Eip4844(Signed::new_unhashed(tx, signature)), buf)
            }
            PolygonTxType::Eip7702 => {
                let (tx, buf) = alloy_consensus::TxEip7702::from_compact(buf, buf.len());
                (Self::Eip7702(Signed::new_unhashed(tx, signature)), buf)
            }
            PolygonTxType::StateSync => {
                let (tx, buf) = TxStateSync::from_compact(buf, buf.len());
                (Self::StateSync(alloy_consensus::Sealed::new(tx)), buf)
            }
        }
    }
}

impl Compact for PolygonTxEnvelope {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        <Self as CompactEnvelope>::to_compact(self, buf)
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        <Self as CompactEnvelope>::from_compact(buf, len)
    }
}

impl reth_codecs::Compress for PolygonTxEnvelope {
    type Compressed = Vec<u8>;

    fn compress_to_buf<B: bytes::BufMut + AsMut<[u8]>>(&self, buf: &mut B) {
        let _ = Compact::to_compact(self, buf);
    }
}

impl reth_codecs::Decompress for PolygonTxEnvelope {
    fn decompress(value: &[u8]) -> Result<Self, reth_codecs::DecompressError> {
        let (tx, _) = Compact::from_compact(value, value.len());
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{Sealed, TxEip1559};
    use alloy_primitives::{Address, B256, Log, TxKind};

    use super::*;
    use crate::primitives::{PolygonReceipt, StateSyncData};

    /// Stores and loads a value as reth does (`len` is a type's identifier, or a value's length).
    fn round_trip<T: Compact + PartialEq + std::fmt::Debug>(value: &T) -> T {
        let mut buf = Vec::new();
        let len = value.to_compact(&mut buf);
        T::from_compact(&buf, len).0
    }

    #[test]
    fn transactions_and_receipts_store_and_load() {
        let sync = PolygonTxEnvelope::StateSync(Sealed::new(TxStateSync {
            state_sync_data: vec![StateSyncData {
                id: 3,
                contract: Address::repeat_byte(9),
                data: Bytes::from_static(b"deposit"),
                tx_hash: B256::repeat_byte(4),
            }],
        }));
        let mut buf = Vec::new();
        let len = Compact::to_compact(&sync, &mut buf);
        let (decoded, _) = <PolygonTxEnvelope as Compact>::from_compact(&buf, len);
        assert_eq!(decoded.tx_hash(), sync.tx_hash());

        let tx = TxEip1559 { chain_id: 137, to: TxKind::Call(Address::repeat_byte(1)), ..Default::default() };
        let signed =
            PolygonTxEnvelope::Eip1559(Signed::new_unhashed(tx, Signature::new(U256::from(1), U256::from(2), true)));
        let mut buf = Vec::new();
        let len = Compact::to_compact(&signed, &mut buf);
        let (decoded, _) = <PolygonTxEnvelope as Compact>::from_compact(&buf, len);
        assert_eq!(decoded.tx_hash(), signed.tx_hash());

        let receipt = PolygonReceipt {
            tx_type: PolygonTxType::StateSync,
            success: true,
            cumulative_gas_used: 21_000,
            logs: vec![Log::new_unchecked(Address::repeat_byte(2), vec![B256::repeat_byte(3)], Bytes::new())],
        };
        assert_eq!(round_trip(&receipt), receipt);
        for ty in [PolygonTxType::Legacy, PolygonTxType::Eip7702, PolygonTxType::StateSync] {
            assert_eq!(round_trip(&ty), ty);
        }
    }
}
