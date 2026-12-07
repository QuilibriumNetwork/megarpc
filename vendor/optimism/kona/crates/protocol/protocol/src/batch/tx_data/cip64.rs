//! megarpc: Celo's CIP-64 (fee currency) transaction within a span batch, ported from
//! celo-org/optimism's op-node (`op-node/rollup/derive/span_batch_tx.go`,
//! `spanBatchCeloDynamicFeeTxV2Data`, MIT): the transaction type `0x7b`, whose span-batch data is
//! `[value, maxPriorityFeePerGas, maxFeePerGas, data, accessList, feeCurrency]` (the fee currency
//! an address, or the empty string for none), and whose full encoding is op-geth's
//! `CeloDynamicFeeTxV2`: `0x7b ‖ rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to,
//! value, data, accessList, feeCurrency, yParity, r, s])`. Only Celo's chains accept it.

use crate::{SpanBatchError, SpanDecodingError};
use alloc::vec::Vec;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, Signature, TxKind, U256};
use alloy_rlp::{Bytes, Decodable, Encodable, Header};

/// The CIP-64 transaction type.
pub const CIP64_TX_TYPE: u8 = 0x7b;

/// The chains whose span batches carry CIP-64 transactions: Celo mainnet, Celo Sepolia and
/// Celo's chaos testnet.
pub const CELO_CHAIN_IDS: [u64; 3] = [42_220, 11_142_220, 11_162_320];

/// The transaction data for a CIP-64 transaction within a span batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanBatchCip64TransactionData {
    /// The value of the transaction.
    pub value: U256,
    /// Maximum priority fee per gas.
    pub max_priority_fee_per_gas: U256,
    /// Maximum fee per gas.
    pub max_fee_per_gas: U256,
    /// Transaction calldata.
    pub data: Bytes,
    /// Access list.
    pub access_list: AccessList,
    /// The fee currency, if not CELO.
    pub fee_currency: Option<Address>,
}

fn fee_currency_length(fee_currency: &Option<Address>) -> usize {
    fee_currency.as_ref().map_or(1, Encodable::length)
}

fn encode_fee_currency(fee_currency: &Option<Address>, out: &mut dyn alloy_rlp::BufMut) {
    match fee_currency {
        Some(address) => address.encode(out),
        None => out.put_u8(alloy_rlp::EMPTY_STRING_CODE),
    }
}

impl SpanBatchCip64TransactionData {
    fn fields_length(&self) -> usize {
        self.value.length()
            + self.max_priority_fee_per_gas.length()
            + self.max_fee_per_gas.length()
            + self.data.length()
            + self.access_list.length()
            + fee_currency_length(&self.fee_currency)
    }

    /// The full EIP-2718 encoding of the signed transaction (Celo chains only).
    pub fn to_full_tx_bytes(
        &self,
        nonce: u64,
        gas: u64,
        to: Option<Address>,
        chain_id: u64,
        signature: Signature,
    ) -> Result<Vec<u8>, SpanBatchError> {
        if !CELO_CHAIN_IDS.contains(&chain_id) {
            return Err(SpanBatchError::Decoding(SpanDecodingError::InvalidTransactionType));
        }
        let fee = |v: U256| {
            u128::try_from(v).map_err(|_| SpanBatchError::Decoding(SpanDecodingError::InvalidTransactionData))
        };
        let tip = fee(self.max_priority_fee_per_gas)?;
        let cap = fee(self.max_fee_per_gas)?;
        let to = to.map_or(TxKind::Create, TxKind::Call);
        let payload_length = chain_id.length()
            + nonce.length()
            + tip.length()
            + cap.length()
            + gas.length()
            + to.length()
            + self.value.length()
            + self.data.length()
            + self.access_list.length()
            + fee_currency_length(&self.fee_currency)
            + signature.rlp_rs_len()
            + signature.v().length();
        let mut out = Vec::with_capacity(1 + payload_length + 4);
        out.push(CIP64_TX_TYPE);
        Header { list: true, payload_length }.encode(&mut out);
        chain_id.encode(&mut out);
        nonce.encode(&mut out);
        tip.encode(&mut out);
        cap.encode(&mut out);
        gas.encode(&mut out);
        to.encode(&mut out);
        self.value.encode(&mut out);
        self.data.encode(&mut out);
        self.access_list.encode(&mut out);
        encode_fee_currency(&self.fee_currency, &mut out);
        signature.write_rlp_vrs(&mut out, signature.v());
        Ok(out)
    }
}

impl Encodable for SpanBatchCip64TransactionData {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        Header { list: true, payload_length: self.fields_length() }.encode(out);
        self.value.encode(out);
        self.max_priority_fee_per_gas.encode(out);
        self.max_fee_per_gas.encode(out);
        self.data.encode(out);
        self.access_list.encode(out);
        encode_fee_currency(&self.fee_currency, out);
    }

    fn length(&self) -> usize {
        let payload_length = self.fields_length();
        Header { list: true, payload_length }.length() + payload_length
    }
}

impl Decodable for SpanBatchCip64TransactionData {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let header = Header::decode(buf)?;
        if !header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let started = buf.len();
        let value = U256::decode(buf)?;
        let max_priority_fee_per_gas = U256::decode(buf)?;
        let max_fee_per_gas = U256::decode(buf)?;
        let data = Bytes::decode(buf)?;
        let access_list = AccessList::decode(buf)?;
        // (`rlp:"nil"`: the empty string is no fee currency)
        let fee_currency = if buf.first() == Some(&alloy_rlp::EMPTY_STRING_CODE) {
            *buf = &buf[1..];
            None
        } else {
            Some(Address::decode(buf)?)
        };
        if started - buf.len() != header.payload_length {
            return Err(alloy_rlp::Error::ListLengthMismatch {
                expected: header.payload_length,
                got: started - buf.len(),
            });
        }
        Ok(Self { value, max_priority_fee_per_gas, max_fee_per_gas, data, access_list, fee_currency })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    #[test]
    fn round_trips_and_is_celos_only() {
        for fee_currency in [None, Some(address!("765de816845861e75a25fca122bb6898b8b1282a"))] {
            let data = SpanBatchCip64TransactionData {
                value: U256::from(5),
                max_priority_fee_per_gas: U256::from(2),
                max_fee_per_gas: U256::from(30_000_000_000u64),
                data: Bytes::from_static(&[1, 2, 3]),
                access_list: AccessList::default(),
                fee_currency,
            };
            let mut buf = Vec::new();
            data.encode(&mut buf);
            assert_eq!(buf.len(), data.length());
            assert_eq!(SpanBatchCip64TransactionData::decode(&mut buf.as_slice()).unwrap(), data);
            let sig = Signature::new(U256::from(1), U256::from(2), true);
            let full = data.to_full_tx_bytes(7, 21_000, None, 42_220, sig).unwrap();
            assert_eq!(full[0], CIP64_TX_TYPE);
            assert!(data.to_full_tx_bytes(7, 21_000, None, 10, sig).is_err());
        }
    }
}
