//! Mantle's deposit transaction: mantle-xyz/mantle-v2 v1.6.5's op-alloy `transaction/deposit.rs`
//! (MIT), renamed `MantleTxDeposit` beside OP's `MantleTxDeposit`. Its fields are OP's with BVM_ETH's
//! `eth_value` before the input and an optional `eth_tx_value` after it, which changes its
//! encoding and hash.

use op_alloy::consensus::{DepositTransaction, OpTxType};
use alloy_consensus::{Sealable, Transaction, Typed2718};
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718},
    eip2930::AccessList,
};
use alloy_primitives::{Address, B256, Bytes, ChainId, Signature, TxHash, TxKind, U256, keccak256};
use alloy_rlp::{BufMut, Decodable, Encodable, Header};
use core::mem;

/// Deposit transactions, also known as deposits are initiated on L1, and executed on L2.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MantleTxDeposit {
    /// Hash that uniquely identifies the source of the deposit.
    pub source_hash: B256,
    /// The address of the sender account.
    pub from: Address,
    /// The address of the recipient account, or the null (zero-length) address if the deposited
    /// transaction is a contract creation.
    #[serde(default, skip_serializing_if = "TxKind::is_create")]
    pub to: TxKind,
    /// The ETH value to mint on L2 (MNT on Mantle). A `uint256`, as OP's deposit holds it; it
    /// serialises as the hex quantity op-geth emits.
    #[serde(default)]
    pub mint: U256,
    ///  The ETH value to send to the recipient account.
    pub value: U256,
    /// The gas limit for the L2 transaction.
    #[serde(with = "alloy_serde::quantity", rename = "gas")]
    pub gas_limit: u64,
    /// Field indicating if this transaction is exempt from the L2 gas limit.
    #[serde(
            default,
            with = "alloy_serde::quantity",
            rename = "isSystemTx",
            skip_serializing_if = "core::ops::Not::not"
        )]
    pub is_system_transaction: bool,
    /// [MANTLE] BVM_ETH: ETH value to mint on L2 (0 = no mint). Added by the
    /// Mantle protocol; serialised between `is_system_transaction` and
    /// `input` in the RLP wire format.
    ///
    /// `U256`, not `u128`: the portal packs this as a full 32-byte ABI word and op-node reads
    /// all 32 bytes with `new(big.Int).SetBytes(...)`, so the type has to cover the same range.
    /// No `alloy_serde::quantity` wrapper — that only supports the primitive uints, and `U256`
    /// already serialises as the hex quantity op-geth emits (`*hexutil.Big`).
    #[serde(default, rename = "ethValue")]
    pub eth_value: U256,
    /// Input has two uses depending if transaction is Create or Call (if `to` field is None or
    /// Some).
    pub input: Bytes,
    /// [MANTLE] BVM_ETH: ETH value to transfer to recipient (None = no transfer).
    /// Optional trailing field — see `decode_optional_u256_from_rlp`.
    ///
    /// `U256` for the same reason as [`Self::eth_value`]. This field is a call parameter rather
    /// than `msg.value`, so the full `uint256` range is representable on the wire.
    #[serde(default, rename = "ethTxValue", skip_serializing_if = "Option::is_none")]
    pub eth_tx_value: Option<U256>,
}

impl MantleTxDeposit {
    /// Decodes the inner [`MantleTxDeposit`] fields from RLP bytes.
    ///
    /// NOTE: This assumes a RLP header has already been decoded, and _just_ decodes the following
    /// RLP fields in the following order:
    ///
    /// - `source_hash`
    /// - `from`
    /// - `to`
    /// - `mint`
    /// - `value`
    /// - `gas_limit`
    /// - `is_system_transaction`
    /// - `eth_value`        (Mantle BVM_ETH mint amount)
    /// - `input`
    /// - `eth_tx_value`     (Mantle BVM_ETH tx value, optional / trailing)
    pub fn rlp_decode_fields(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Ok(Self {
            source_hash: Decodable::decode(buf)?,
            from: Decodable::decode(buf)?,
            to: Decodable::decode(buf)?,
            mint: Decodable::decode(buf)?,
            value: Decodable::decode(buf)?,
            gas_limit: Decodable::decode(buf)?,
            is_system_transaction: Decodable::decode(buf)?,
            eth_value: Decodable::decode(buf)?,
            input: Decodable::decode(buf)?,
            eth_tx_value: Self::decode_optional_u256_from_rlp(buf)?,
        })
    }

    /// Mantle BVM_ETH: decode the optional trailing value field. Returns `None` when the buffer
    /// is empty (legacy deposit without `eth_tx_value`); otherwise decodes a `U256`.
    ///
    /// [MANTLE] Visibility restored to `pub` for ABI parity with upstream
    /// mantle-xyz/op-alloy@main — downstream crates may rely on calling this
    /// helper directly when constructing custom decoders.
    ///
    /// `U256`, not `u128`: this field carries a full 32-byte ABI word on the wire.
    pub fn decode_optional_u256_from_rlp(buf: &mut &[u8]) -> alloy_rlp::Result<Option<U256>> {
        if buf.is_empty() {
            return Ok(None);
        }
        Ok(Some(Decodable::decode(buf)?))
    }

    /// Decodes the transaction from RLP bytes.
    pub fn rlp_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let header = Header::decode(buf)?;
        if !header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        if header.payload_length > buf.len() {
            return Err(alloy_rlp::Error::InputTooShort);
        }

        // [MANTLE] Decode fields strictly within this RLP payload so trailing bytes (e.g. the
        // next tx in a stream) are never interpreted as the optional `eth_tx_value` field of
        // the current tx. Equivalent to mantle-xyz/op-alloy commit 6637567 — supports
        // stream-style decoding without rejecting trailing data.
        let (payload, rest) = buf.split_at(header.payload_length);
        let mut payload_buf = payload;
        let this = Self::rlp_decode_fields(&mut payload_buf)?;

        if !payload_buf.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        *buf = rest;

        Ok(this)
    }

    /// Outputs the length of the transaction's fields, without a RLP header or length of the
    /// eip155 fields.
    pub(crate) fn rlp_encoded_fields_length(&self) -> usize {
        self.source_hash.length() +
            self.from.length() +
            self.to.length() +
            self.mint.length() +
            self.value.length() +
            self.gas_limit.length() +
            self.is_system_transaction.length() +
            self.eth_value.length() +
            self.input.0.length() +
            self.eth_tx_value.map_or(0, |eth_tx_value| eth_tx_value.length())
    }

    /// Encodes only the transaction's fields into the desired buffer, without a RLP header.
    /// <https://github.com/ethereum-optimism/specs/blob/main/specs/protocol/deposits.md#the-deposited-transaction-type>
    pub(crate) fn rlp_encode_fields(&self, out: &mut dyn alloy_rlp::BufMut) {
        self.source_hash.encode(out);
        self.from.encode(out);
        self.to.encode(out);
        self.mint.encode(out);
        self.value.encode(out);
        self.gas_limit.encode(out);
        self.is_system_transaction.encode(out);
        self.eth_value.encode(out);
        self.input.encode(out);
        if let Some(eth_tx_value) = self.eth_tx_value {
            eth_tx_value.encode(out);
        }
    }

    /// Calculates a heuristic for the in-memory size of the [`MantleTxDeposit`] transaction.
    #[inline]
    pub fn size(&self) -> usize {
        mem::size_of::<B256>() + // source_hash
        mem::size_of::<Address>() + // from
        self.to.size() + // to
        mem::size_of::<U256>() + // mint
        mem::size_of::<U256>() + // value
        mem::size_of::<u128>() + // gas_limit
        mem::size_of::<bool>() + // is_system_transaction
        mem::size_of::<u128>() + // eth_value (Mantle BVM_ETH)
        self.input.len() + // input
        mem::size_of::<Option<u128>>() // eth_tx_value (Mantle BVM_ETH)
    }

    /// Get the transaction type
    pub(crate) const fn tx_type(&self) -> OpTxType {
        OpTxType::Deposit
    }

    /// Create an rlp header for the transaction.
    fn rlp_header(&self) -> Header {
        Header { list: true, payload_length: self.rlp_encoded_fields_length() }
    }

    /// RLP encodes the transaction.
    pub fn rlp_encode(&self, out: &mut dyn BufMut) {
        self.rlp_header().encode(out);
        self.rlp_encode_fields(out);
    }

    /// Get the length of the transaction when RLP encoded.
    pub fn rlp_encoded_length(&self) -> usize {
        self.rlp_header().length_with_payload()
    }

    /// Get the length of the transaction when EIP-2718 encoded. This is the
    /// 1 byte type flag + the length of the RLP encoded transaction.
    pub fn eip2718_encoded_length(&self) -> usize {
        self.rlp_encoded_length() + 1
    }

    fn network_header(&self) -> Header {
        Header { list: false, payload_length: self.eip2718_encoded_length() }
    }

    /// Get the length of the transaction when network encoded. This is the
    /// EIP-2718 encoded length with an outer RLP header.
    pub fn network_encoded_length(&self) -> usize {
        self.network_header().length_with_payload()
    }

    /// Network encode the transaction with the given signature.
    pub fn network_encode(&self, out: &mut dyn BufMut) {
        self.network_header().encode(out);
        self.encode_2718(out);
    }

    /// Calculate the transaction hash.
    pub fn tx_hash(&self) -> TxHash {
        let mut buf = Vec::with_capacity(self.eip2718_encoded_length());
        self.encode_2718(&mut buf);
        keccak256(&buf)
    }

    /// Returns the signature for the optimism deposit transactions, which don't include a
    /// signature.
    pub const fn signature() -> Signature {
        Signature::new(U256::ZERO, U256::ZERO, false)
    }
}

impl Typed2718 for MantleTxDeposit {
    fn ty(&self) -> u8 {
        OpTxType::Deposit as u8
    }
}

impl IsTyped2718 for MantleTxDeposit {
    fn is_type(ty: u8) -> bool {
        OpTxType::Deposit as u8 == ty
    }
}

impl Transaction for MantleTxDeposit {
    fn chain_id(&self) -> Option<ChainId> {
        None
    }

    fn nonce(&self) -> u64 {
        0u64
    }

    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    fn gas_price(&self) -> Option<u128> {
        None
    }

    fn max_fee_per_gas(&self) -> u128 {
        0
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        None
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
        self.to
    }

    fn is_create(&self) -> bool {
        self.to.is_create()
    }

    fn value(&self) -> U256 {
        self.value
    }

    fn input(&self) -> &Bytes {
        &self.input
    }

    fn access_list(&self) -> Option<&AccessList> {
        None
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        None
    }

    fn authorization_list(&self) -> Option<&[alloy_eips::eip7702::SignedAuthorization]> {
        None
    }
}

impl Encodable2718 for MantleTxDeposit {
    fn type_flag(&self) -> Option<u8> {
        Some(OpTxType::Deposit as u8)
    }

    fn encode_2718_len(&self) -> usize {
        self.eip2718_encoded_length()
    }

    fn encode_2718(&self, out: &mut dyn alloy_rlp::BufMut) {
        out.put_u8(self.tx_type() as u8);
        self.rlp_encode(out);
    }
}

impl Decodable2718 for MantleTxDeposit {
    fn typed_decode(ty: u8, data: &mut &[u8]) -> Eip2718Result<Self> {
        let ty: OpTxType = ty.try_into().map_err(|_| Eip2718Error::UnexpectedType(ty))?;
        if ty != OpTxType::Deposit as u8 {
            return Err(Eip2718Error::UnexpectedType(ty as u8));
        }
        let tx = Self::decode(data)?;
        Ok(tx)
    }

    fn fallback_decode(data: &mut &[u8]) -> Eip2718Result<Self> {
        let tx = Self::decode(data)?;
        Ok(tx)
    }
}

impl Encodable for MantleTxDeposit {
    fn encode(&self, out: &mut dyn BufMut) {
        Header { list: true, payload_length: self.rlp_encoded_fields_length() }.encode(out);
        self.rlp_encode_fields(out);
    }

    fn length(&self) -> usize {
        let payload_length = self.rlp_encoded_fields_length();
        Header { list: true, payload_length }.length() + payload_length
    }
}

impl Decodable for MantleTxDeposit {
    fn decode(data: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Self::rlp_decode(data)
    }
}

impl Sealable for MantleTxDeposit {
    fn hash_slow(&self) -> B256 {
        self.tx_hash()
    }
}

impl From<MantleTxDeposit> for alloy_rpc_types_eth::TransactionRequest {
    fn from(tx: MantleTxDeposit) -> Self {
        let MantleTxDeposit {
            source_hash: _,
            from,
            to,
            mint: _,
            value,
            gas_limit,
            is_system_transaction: _,
            input,
            // Mantle BVM_ETH fields: target is alloy_rpc_types_eth::TransactionRequest,
            // a standard Ethereum type with no BVM_ETH concept — ignore.
            eth_value: _,
            eth_tx_value: _,
        } = tx;

        Self {
            from: Some(from),
            to: Some(to),
            value: Some(value),
            gas: Some(gas_limit),
            input: input.into(),
            ..Default::default()
        }
    }
}

impl DepositTransaction for MantleTxDeposit {
    #[inline]
    fn source_hash(&self) -> Option<B256> {
        Some(self.source_hash)
    }

    #[inline]
    fn mint(&self) -> U256 {
        self.mint
    }

    #[inline]
    fn is_system_transaction(&self) -> bool {
        self.is_system_transaction
    }
}

/// Deposit transactions don't have a signature, however, we include an empty signature in the
/// response for better compatibility.
///
/// This function can be used as `serialize_with` serde attribute for the [`MantleTxDeposit`] and will
/// flatten [`MantleTxDeposit::signature`] into response.
pub fn serde_mantle_deposit_tx_rpc<T: serde::Serialize, S: serde::Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::Serialize;

    #[derive(Serialize)]
    struct SerdeHelper<'a, T> {
        #[serde(flatten)]
        value: &'a T,
        #[serde(flatten)]
        signature: Signature,
    }

    SerdeHelper { value, signature: MantleTxDeposit::signature() }.serialize(serializer)
}
