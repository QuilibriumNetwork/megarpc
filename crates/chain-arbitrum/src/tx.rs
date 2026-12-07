//! Arbitrum's transaction types, from the Arbitrum geth fork (`core/types/arb_types.go`,
//! LGPL-3.0): beside Ethereum's, ArbOS creates six kinds that no key signs. Each encodes as
//! EIP-2718 (its type byte, then the RLP list of its fields in order) and hashes as Keccak of
//! that, like a typed Ethereum transaction.
//!
//! - `0x64` deposit: ETH bridged from L1 (`from` is the L1 sender, aliased).
//! - `0x65` unsigned: an L1 contract's call or an EOA's message from the delayed inbox.
//! - `0x66` contract: a call from an L1 contract (no nonce).
//! - `0x68` retry: a retryable ticket's redemption.
//! - `0x69` submit retryable: a retryable ticket's creation.
//! - `0x6a` internal: ArbOS's own (each block's "start block" first), from and to `0xa4b05`.
//!
//! (`0x78`, a Classic legacy transaction wrapped with its original hash, only appears in Classic
//! history, which is imported rather than executed.)

use alloy_consensus::{
    Sealable, Signed, Transaction, TransactionEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
};
use alloy_eips::Typed2718;
use alloy_eips::eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718};
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, B256, Bytes, ChainId, TxKind, U256, address, keccak256};
use alloy_rlp::{BufMut, Decodable, Encodable, RlpDecodable, RlpEncodable};

/// ArbOS's address, the sender and recipient of internal transactions.
pub const ARBOS_ADDRESS: Address = address!("0x00000000000000000000000000000000000a4b05");

pub const DEPOSIT_TX_TYPE: u8 = 0x64;
pub const UNSIGNED_TX_TYPE: u8 = 0x65;
pub const CONTRACT_TX_TYPE: u8 = 0x66;
pub const RETRY_TX_TYPE: u8 = 0x68;
pub const SUBMIT_RETRYABLE_TX_TYPE: u8 = 0x69;
pub const INTERNAL_TX_TYPE: u8 = 0x6a;

/// ETH deposited from L1.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Default, RlpEncodable, RlpDecodable, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct TxDeposit {
    pub chain_id: U256,
    #[serde(rename = "requestId")]
    pub l1_request_id: B256,
    pub from: Address,
    pub to: Address,
    pub value: U256,
}

/// A call from the delayed inbox by an L1 EOA's or contract's aliased address, with a nonce.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Default, RlpEncodable, RlpDecodable, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct TxUnsigned {
    pub chain_id: U256,
    pub from: Address,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    #[serde(rename = "maxFeePerGas")]
    pub gas_fee_cap: U256,
    #[serde(rename = "gas", with = "alloy_serde::quantity")]
    pub gas: u64,
    #[serde(default)]
    pub to: TxKind,
    pub value: U256,
    #[serde(rename = "input")]
    pub data: Bytes,
}

/// A call from an L1 contract, without a nonce.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Default, RlpEncodable, RlpDecodable, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct TxContract {
    pub chain_id: U256,
    pub request_id: B256,
    pub from: Address,
    #[serde(rename = "maxFeePerGas")]
    pub gas_fee_cap: U256,
    #[serde(rename = "gas", with = "alloy_serde::quantity")]
    pub gas: u64,
    #[serde(default)]
    pub to: TxKind,
    pub value: U256,
    #[serde(rename = "input")]
    pub data: Bytes,
}

/// A retryable ticket's redemption (automatic, or by `ArbRetryableTx.redeem`).
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Default, RlpEncodable, RlpDecodable, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct TxRetry {
    pub chain_id: U256,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    pub from: Address,
    #[serde(rename = "maxFeePerGas")]
    pub gas_fee_cap: U256,
    #[serde(rename = "gas", with = "alloy_serde::quantity")]
    pub gas: u64,
    #[serde(default)]
    pub to: TxKind,
    pub value: U256,
    #[serde(rename = "input")]
    pub data: Bytes,
    pub ticket_id: B256,
    pub refund_to: Address,
    /// The most refunded to `refund_to` (the rest goes to `from`).
    pub max_refund: U256,
    /// The submission fee refunded if the redemption succeeds (capped by `max_refund`).
    pub submission_fee_refund: U256,
}

/// A retryable ticket's creation, from an L1 inbox message.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Default, RlpEncodable, RlpDecodable, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct TxSubmitRetryable {
    pub chain_id: U256,
    pub request_id: B256,
    pub from: Address,
    pub l1_base_fee: U256,
    pub deposit_value: U256,
    #[serde(rename = "maxFeePerGas")]
    pub gas_fee_cap: U256,
    #[serde(rename = "gas", with = "alloy_serde::quantity")]
    pub gas: u64,
    #[serde(default)]
    pub retry_to: TxKind,
    pub retry_value: U256,
    pub beneficiary: Address,
    pub max_submission_fee: U256,
    #[serde(rename = "refundTo")]
    pub fee_refund_addr: Address,
    pub retry_data: Bytes,
}

/// ArbOS's own transaction (each block's first sets its L1 context).
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Default, RlpEncodable, RlpDecodable, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct TxInternal {
    pub chain_id: U256,
    #[serde(rename = "input")]
    pub data: Bytes,
}

fn chain_id(id: &U256) -> Option<ChainId> {
    u64::try_from(*id).ok()
}

/// What the six types share: EIP-2718 encoding (type byte, then the RLP list), hashing, and the
/// type id.
macro_rules! arbitrum_tx {
    ($tx:ty, $ty:expr) => {
        impl $tx {
            /// The EIP-2718 encoding's hash.
            pub fn tx_hash(&self) -> B256 {
                let mut buf = Vec::with_capacity(self.encode_2718_len());
                self.encode_2718(&mut buf);
                keccak256(&buf)
            }
        }

        impl Typed2718 for $tx {
            fn ty(&self) -> u8 {
                $ty
            }
        }

        impl IsTyped2718 for $tx {
            fn is_type(ty: u8) -> bool {
                ty == $ty
            }
        }

        impl Encodable2718 for $tx {
            fn type_flag(&self) -> Option<u8> {
                Some($ty)
            }

            fn encode_2718_len(&self) -> usize {
                1 + self.length()
            }

            fn encode_2718(&self, out: &mut dyn BufMut) {
                out.put_u8($ty);
                self.encode(out);
            }
        }

        impl Decodable2718 for $tx {
            fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
                if ty != $ty {
                    return Err(Eip2718Error::UnexpectedType(ty));
                }
                Ok(Self::decode(buf)?)
            }

            fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
                Err(Eip2718Error::UnexpectedType($ty))
            }
        }

        impl Sealable for $tx {
            fn hash_slow(&self) -> B256 {
                self.tx_hash()
            }
        }
    };
}

arbitrum_tx!(TxDeposit, DEPOSIT_TX_TYPE);
arbitrum_tx!(TxUnsigned, UNSIGNED_TX_TYPE);
arbitrum_tx!(TxContract, CONTRACT_TX_TYPE);
arbitrum_tx!(TxRetry, RETRY_TX_TYPE);
arbitrum_tx!(TxSubmitRetryable, SUBMIT_RETRYABLE_TX_TYPE);
arbitrum_tx!(TxInternal, INTERNAL_TX_TYPE);

/// The `Transaction` view of an unsigned type: its gas, price cap (no tip), destination, value,
/// input and nonce, as the geth fork's accessors give them.
macro_rules! arbitrum_transaction {
    ($tx:ty, nonce = |$n:ident| $nonce:expr, gas = |$g:ident| $gas:expr, fee_cap = |$f:ident| $fee_cap:expr,
     kind = |$k:ident| $kind:expr, value = |$v:ident| $value:expr, input = |$i:ident| $input:expr) => {
        impl Transaction for $tx {
            fn chain_id(&self) -> Option<ChainId> {
                chain_id(&self.chain_id)
            }

            fn nonce(&self) -> u64 {
                let $n = self;
                $nonce
            }

            fn gas_limit(&self) -> u64 {
                let $g = self;
                $gas
            }

            fn gas_price(&self) -> Option<u128> {
                None
            }

            fn max_fee_per_gas(&self) -> u128 {
                let $f = self;
                u128::try_from($fee_cap).unwrap_or(u128::MAX)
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

            fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
                base_fee.map_or_else(|| self.max_fee_per_gas(), |b| (b as u128).min(self.max_fee_per_gas()))
            }

            fn is_dynamic_fee(&self) -> bool {
                true
            }

            fn kind(&self) -> TxKind {
                let $k = self;
                $kind
            }

            fn is_create(&self) -> bool {
                self.kind().is_create()
            }

            fn value(&self) -> U256 {
                let $v = self;
                $value
            }

            fn input(&self) -> &Bytes {
                let $i = self;
                $input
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
    };
}

static EMPTY: Bytes = Bytes::new();

arbitrum_transaction!(
    TxDeposit,
    nonce = |_t| 0,
    gas = |_t| 0,
    fee_cap = |_t| U256::ZERO,
    kind = |t| TxKind::Call(t.to),
    value = |t| t.value,
    input = |_t| &EMPTY
);
arbitrum_transaction!(
    TxUnsigned,
    nonce = |t| t.nonce,
    gas = |t| t.gas,
    fee_cap = |t| t.gas_fee_cap,
    kind = |t| t.to,
    value = |t| t.value,
    input = |t| &t.data
);
arbitrum_transaction!(
    TxContract,
    nonce = |_t| 0,
    gas = |t| t.gas,
    fee_cap = |t| t.gas_fee_cap,
    kind = |t| t.to,
    value = |t| t.value,
    input = |t| &t.data
);
arbitrum_transaction!(
    TxRetry,
    nonce = |t| t.nonce,
    gas = |t| t.gas,
    fee_cap = |t| t.gas_fee_cap,
    kind = |t| t.to,
    value = |t| t.value,
    input = |t| &t.data
);
// A submission is addressed to the retryable precompile, with no value; its input is the
// synthesized `submitRetryable` call (`TxSubmitRetryable::calldata`), which ArbOS handles before
// the EVM would run it, so `input` is empty here.
arbitrum_transaction!(
    TxSubmitRetryable,
    nonce = |_t| 0,
    gas = |t| t.gas,
    fee_cap = |t| t.gas_fee_cap,
    kind = |_t| TxKind::Call(crate::precompiles::ARB_RETRYABLE_TX),
    value = |_t| U256::ZERO,
    input = |_t| &EMPTY
);

impl TxSubmitRetryable {
    /// The transaction's data as geth presents it: `submitRetryable(requestId, l1BaseFee,
    /// deposit, callvalue, gasFeeCap, gasLimit, maxSubmissionFee, feeRefundAddress, beneficiary,
    /// retryTo, retryData)` (selector `0xc9f95d32`).
    pub fn calldata(&self) -> Bytes {
        let word = |v: U256| v.to_be_bytes::<32>();
        let address = |a: Address| {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(a.as_slice());
            w
        };
        let mut data = Vec::with_capacity(4 + 32 * 13 + self.retry_data.len());
        data.extend_from_slice(&[0xc9, 0xf9, 0x5d, 0x32]);
        data.extend_from_slice(self.request_id.as_slice());
        for v in [
            self.l1_base_fee,
            self.deposit_value,
            self.retry_value,
            self.gas_fee_cap,
            U256::from(self.gas),
            self.max_submission_fee,
        ] {
            data.extend_from_slice(&word(v));
        }
        data.extend_from_slice(&address(self.fee_refund_addr));
        data.extend_from_slice(&address(self.beneficiary));
        data.extend_from_slice(&address(self.retry_to.to().copied().unwrap_or_default()));
        // The offset of the dynamic bytes: after the head, which ends here plus this word.
        data.extend_from_slice(&word(U256::from(data.len() - 4 + 32)));
        data.extend_from_slice(&word(U256::from(self.retry_data.len())));
        data.extend_from_slice(&self.retry_data);
        let extra = self.retry_data.len() % 32;
        if extra > 0 {
            data.resize(data.len() + 32 - extra, 0);
        }
        data.into()
    }
}
arbitrum_transaction!(
    TxInternal,
    nonce = |_t| 0,
    gas = |_t| 0,
    fee_cap = |_t| U256::ZERO,
    kind = |_t| TxKind::Call(ARBOS_ADDRESS),
    value = |_t| U256::ZERO,
    input = |t| &t.data
);

/// An Arbitrum transaction: Ethereum's signed kinds and ArbOS's unsigned ones.
#[derive(Debug, Clone, TransactionEnvelope)]
#[envelope(tx_type_name = ArbTxType, typed = ArbTypedTransaction, serde_cfg(all()))]
pub enum ArbTxEnvelope {
    #[envelope(ty = 0)]
    Legacy(Signed<TxLegacy>),
    #[envelope(ty = 1)]
    Eip2930(Signed<TxEip2930>),
    #[envelope(ty = 2)]
    Eip1559(Signed<TxEip1559>),
    /// Blob transactions never execute on Arbitrum; the variant lets Ethereum's envelopes convert.
    #[envelope(ty = 3)]
    Eip4844(Signed<TxEip4844>),
    #[envelope(ty = 4)]
    Eip7702(Signed<TxEip7702>),
    #[envelope(ty = 100)]
    Deposit(alloy_consensus::Sealed<TxDeposit>),
    #[envelope(ty = 101)]
    Unsigned(alloy_consensus::Sealed<TxUnsigned>),
    #[envelope(ty = 102)]
    Contract(alloy_consensus::Sealed<TxContract>),
    #[envelope(ty = 104)]
    Retry(alloy_consensus::Sealed<TxRetry>),
    #[envelope(ty = 105)]
    SubmitRetryable(alloy_consensus::Sealed<TxSubmitRetryable>),
    #[envelope(ty = 106)]
    Internal(alloy_consensus::Sealed<TxInternal>),
}

impl ArbTxEnvelope {
    /// The transaction's hash.
    pub fn hash(&self) -> B256 {
        match self {
            Self::Legacy(tx) => *tx.hash(),
            Self::Eip2930(tx) => *tx.hash(),
            Self::Eip1559(tx) => *tx.hash(),
            Self::Eip4844(tx) => *tx.hash(),
            Self::Eip7702(tx) => *tx.hash(),
            Self::Deposit(tx) => tx.hash(),
            Self::Unsigned(tx) => tx.hash(),
            Self::Contract(tx) => tx.hash(),
            Self::Retry(tx) => tx.hash(),
            Self::SubmitRetryable(tx) => tx.hash(),
            Self::Internal(tx) => tx.hash(),
        }
    }

    /// The sender: recovered from the signature for Ethereum's kinds, the `from` field for
    /// ArbOS's (`0xa4b05` for internal transactions).
    pub fn sender(&self) -> Result<Address, alloy_primitives::SignatureError> {
        match self {
            Self::Legacy(tx) => tx.recover_signer().map_err(|_| alloy_primitives::SignatureError::FromBytes("legacy")),
            Self::Eip2930(tx) => tx.recover_signer().map_err(|_| alloy_primitives::SignatureError::FromBytes("2930")),
            Self::Eip1559(tx) => tx.recover_signer().map_err(|_| alloy_primitives::SignatureError::FromBytes("1559")),
            Self::Eip4844(tx) => tx.recover_signer().map_err(|_| alloy_primitives::SignatureError::FromBytes("4844")),
            Self::Eip7702(tx) => tx.recover_signer().map_err(|_| alloy_primitives::SignatureError::FromBytes("7702")),
            Self::Deposit(tx) => Ok(tx.from),
            Self::Unsigned(tx) => Ok(tx.from),
            Self::Contract(tx) => Ok(tx.from),
            Self::Retry(tx) => Ok(tx.from),
            Self::SubmitRetryable(tx) => Ok(tx.from),
            Self::Internal(_) => Ok(ARBOS_ADDRESS),
        }
    }

    /// Whether ArbOS made the transaction (no key signed it).
    pub const fn is_arbitrum(&self) -> bool {
        !matches!(self, Self::Legacy(_) | Self::Eip2930(_) | Self::Eip1559(_) | Self::Eip4844(_) | Self::Eip7702(_))
    }
}

impl From<alloy_consensus::EthereumTxEnvelope<TxEip4844>> for ArbTxEnvelope {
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
