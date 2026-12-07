//! How reth stores Arbitrum's transactions and receipts (`Compact`): Ethereum's kinds as reth
//! stores them, ArbOS's as their RLP, each behind its type byte.

use alloy_consensus::{Sealed, Signed, Typed2718};
use alloy_primitives::{Bytes, Signature, U256};
use alloy_rlp::{Decodable, Encodable};
use reth_codecs::Compact;
use reth_codecs::alloy::transaction::{CompactEnvelope, Envelope, FromTxCompact, ToTxCompact};
use reth_codecs::txtype::{
    COMPACT_EXTENDED_IDENTIFIER_FLAG, COMPACT_IDENTIFIER_EIP1559, COMPACT_IDENTIFIER_EIP2930, COMPACT_IDENTIFIER_LEGACY,
};

use crate::tx::{
    ArbTxEnvelope, ArbTxType, CONTRACT_TX_TYPE, DEPOSIT_TX_TYPE, INTERNAL_TX_TYPE, RETRY_TX_TYPE,
    SUBMIT_RETRYABLE_TX_TYPE, TxContract, TxDeposit, TxInternal, TxRetry, TxSubmitRetryable, TxUnsigned,
    UNSIGNED_TX_TYPE,
};

impl Compact for ArbTxType {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        match self {
            Self::Legacy => COMPACT_IDENTIFIER_LEGACY,
            Self::Eip2930 => COMPACT_IDENTIFIER_EIP2930,
            Self::Eip1559 => COMPACT_IDENTIFIER_EIP1559,
            other => {
                buf.put_u8(other.ty());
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
            COMPACT_EXTENDED_IDENTIFIER_FLAG => {
                let byte = buf.get_u8();
                Self::try_from(byte).unwrap_or_else(|_| panic!("unknown Arbitrum transaction type {byte} in storage"))
            }
            other => panic!("unknown Arbitrum transaction type identifier {other} in storage"),
        };
        (ty, buf)
    }
}

macro_rules! rlp_compact {
    ($($tx:ty),*) => {
        $(impl Compact for $tx {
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
                let tx = Self::decode(&mut rlp.as_ref()).expect("a stored ArbOS transaction decodes");
                (tx, buf)
            }
        })*
    };
}

rlp_compact!(TxDeposit, TxUnsigned, TxContract, TxRetry, TxSubmitRetryable, TxInternal);

/// ArbOS's kinds have no signature.
const NO_SIGNATURE: Signature = Signature::new(U256::ZERO, U256::ZERO, false);

impl Envelope for ArbTxEnvelope {
    fn signature(&self) -> &Signature {
        match self {
            Self::Legacy(tx) => tx.signature(),
            Self::Eip2930(tx) => tx.signature(),
            Self::Eip1559(tx) => tx.signature(),
            Self::Eip4844(tx) => tx.signature(),
            Self::Eip7702(tx) => tx.signature(),
            _ => &NO_SIGNATURE,
        }
    }

    fn tx_type(&self) -> ArbTxType {
        self.ty().try_into().expect("an Arbitrum transaction's type")
    }
}

impl ToTxCompact for ArbTxEnvelope {
    fn to_tx_compact(&self, buf: &mut (impl bytes::BufMut + AsMut<[u8]>)) {
        match self {
            Self::Legacy(tx) => tx.tx().to_compact(buf),
            Self::Eip2930(tx) => tx.tx().to_compact(buf),
            Self::Eip1559(tx) => tx.tx().to_compact(buf),
            Self::Eip4844(tx) => tx.tx().to_compact(buf),
            Self::Eip7702(tx) => tx.tx().to_compact(buf),
            Self::Deposit(tx) => tx.inner().to_compact(buf),
            Self::Unsigned(tx) => tx.inner().to_compact(buf),
            Self::Contract(tx) => tx.inner().to_compact(buf),
            Self::Retry(tx) => tx.inner().to_compact(buf),
            Self::SubmitRetryable(tx) => tx.inner().to_compact(buf),
            Self::Internal(tx) => tx.inner().to_compact(buf),
        };
    }
}

impl FromTxCompact for ArbTxEnvelope {
    type TxType = ArbTxType;

    fn from_tx_compact(buf: &[u8], tx_type: ArbTxType, signature: Signature) -> (Self, &[u8]) {
        macro_rules! signed {
            ($variant:ident, $tx:ty) => {{
                let (tx, buf) = <$tx>::from_compact(buf, buf.len());
                (Self::$variant(Signed::new_unhashed(tx, signature)), buf)
            }};
        }
        macro_rules! sealed {
            ($variant:ident, $tx:ty) => {{
                let (tx, buf) = <$tx>::from_compact(buf, buf.len());
                (Self::$variant(Sealed::new(tx)), buf)
            }};
        }
        match tx_type {
            ArbTxType::Legacy => signed!(Legacy, alloy_consensus::TxLegacy),
            ArbTxType::Eip2930 => signed!(Eip2930, alloy_consensus::TxEip2930),
            ArbTxType::Eip1559 => signed!(Eip1559, alloy_consensus::TxEip1559),
            ArbTxType::Eip4844 => signed!(Eip4844, alloy_consensus::TxEip4844),
            ArbTxType::Eip7702 => signed!(Eip7702, alloy_consensus::TxEip7702),
            ArbTxType::Deposit => sealed!(Deposit, TxDeposit),
            ArbTxType::Unsigned => sealed!(Unsigned, TxUnsigned),
            ArbTxType::Contract => sealed!(Contract, TxContract),
            ArbTxType::Retry => sealed!(Retry, TxRetry),
            ArbTxType::SubmitRetryable => sealed!(SubmitRetryable, TxSubmitRetryable),
            ArbTxType::Internal => sealed!(Internal, TxInternal),
        }
    }
}

impl Compact for ArbTxEnvelope {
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

impl reth_codecs::Compress for ArbTxEnvelope {
    type Compressed = Vec<u8>;

    fn compress_to_buf<B: bytes::BufMut + AsMut<[u8]>>(&self, buf: &mut B) {
        let _ = Compact::to_compact(self, buf);
    }
}

impl reth_codecs::Decompress for ArbTxEnvelope {
    fn decompress(value: &[u8]) -> Result<Self, reth_codecs::DecompressError> {
        let (tx, _) = Compact::from_compact(value, value.len());
        Ok(tx)
    }
}

/// The type bytes, for checking every kind is handled.
pub const ARBOS_TYPES: [u8; 6] =
    [DEPOSIT_TX_TYPE, UNSIGNED_TX_TYPE, CONTRACT_TX_TYPE, RETRY_TX_TYPE, SUBMIT_RETRYABLE_TX_TYPE, INTERNAL_TX_TYPE];

#[cfg(test)]
mod tests {
    use alloy_consensus::TxEip1559;
    use alloy_primitives::{Address, B256, Log, TxKind};

    use super::*;
    use crate::receipt::ArbReceipt;

    fn round_trip<T: Compact + PartialEq + std::fmt::Debug>(value: &T) -> T {
        let mut buf = Vec::new();
        let len = value.to_compact(&mut buf);
        T::from_compact(&buf, len).0
    }

    #[test]
    fn transactions_and_receipts_store_and_load() {
        let retry = ArbTxEnvelope::Retry(Sealed::new(TxRetry {
            chain_id: U256::from(42161),
            nonce: 1,
            from: Address::repeat_byte(1),
            gas_fee_cap: U256::from(100_000_000),
            gas: 50_000,
            to: TxKind::Call(Address::repeat_byte(2)),
            value: U256::from(3),
            data: Bytes::from_static(b"redeem"),
            ticket_id: B256::repeat_byte(4),
            refund_to: Address::repeat_byte(5),
            max_refund: U256::from(6),
            submission_fee_refund: U256::from(7),
        }));
        let mut buf = Vec::new();
        let len = Compact::to_compact(&retry, &mut buf);
        let (decoded, _) = <ArbTxEnvelope as Compact>::from_compact(&buf, len);
        assert_eq!(decoded.hash(), retry.hash());

        let tx = TxEip1559 { chain_id: 42161, to: TxKind::Call(Address::repeat_byte(1)), ..Default::default() };
        let signed =
            ArbTxEnvelope::Eip1559(Signed::new_unhashed(tx, Signature::new(U256::from(1), U256::from(2), true)));
        let mut buf = Vec::new();
        let len = Compact::to_compact(&signed, &mut buf);
        let (decoded, _) = <ArbTxEnvelope as Compact>::from_compact(&buf, len);
        assert_eq!(decoded.hash(), signed.hash());

        let receipt = ArbReceipt {
            tx_type: ArbTxType::SubmitRetryable,
            success: true,
            cumulative_gas_used: 21_000,
            logs: vec![Log::new_unchecked(Address::repeat_byte(2), vec![B256::repeat_byte(3)], Bytes::new())],
        };
        assert_eq!(round_trip(&receipt), receipt);
        for ty in ARBOS_TYPES {
            let ty = ArbTxType::try_from(ty).unwrap();
            assert_eq!(round_trip(&ty), ty);
        }
        for ty in [ArbTxType::Legacy, ArbTxType::Eip2930, ArbTxType::Eip1559, ArbTxType::Eip7702] {
            assert_eq!(round_trip(&ty), ty);
        }
    }
}
