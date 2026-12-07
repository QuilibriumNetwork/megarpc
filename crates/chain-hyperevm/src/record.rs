//! HyperEVM's block records: one block each, from the S3 archive (an LZ4 frame holding a
//! MessagePack array of one record) or a hl-node's hourly files (JSON lines `[<string>,
//! <record>]`). Both encode the same keyed maps; they differ in how bytes, quantities, signatures
//! and logs are written, which the field types here accept either way.

use std::collections::HashMap;
use std::io::Read;

use alloy_consensus::{
    Header, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy, TxType,
};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{Address, B256, Bloom, Bytes, Log, LogData, Signature, TxKind, U256};
use serde::de::{self, Deserializer, Visitor};
use serde::Deserialize;

/// A record that doesn't decode.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("lz4: {0}")]
    Lz4(#[from] std::io::Error),
    #[error("messagepack: {0}")]
    MessagePack(#[from] rmp_serde::decode::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("an archive object holds {0} records, not one")]
    NotOne(usize),
    #[error("{0}")]
    Invalid(String),
}

// --- field types accepting both encodings -----------------------------------------------------

/// Bytes: MessagePack `bin`, or a `0x` hex string.
fn bytes_any<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bytes or a 0x hex string")
        }
        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }
        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
            let hex = v.strip_prefix("0x").unwrap_or(v);
            // quantities in JSON drop leading zeros, so may have an odd number of digits
            let padded = if hex.len() % 2 == 1 { format!("0{hex}") } else { hex.to_owned() };
            alloy_primitives::hex::decode(padded).map_err(E::custom)
        }
        // MessagePack libraries may hand `bin` over as a sequence of integers.
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut out = Vec::new();
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }
    }
    d.deserialize_any(V)
}

macro_rules! fixed {
    ($name:ident, $len:expr, $inner:ty) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct $name($inner);
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let b = bytes_any(d)?;
                if b.len() != $len {
                    return Err(de::Error::custom(format!("{} bytes where {} belong", b.len(), $len)));
                }
                Ok(Self(<$inner>::from_slice(&b)))
            }
        }
    };
}
fixed!(Addr, 20, Address);
fixed!(H256, 32, B256);
fixed!(BloomBytes, 256, Bloom);

/// A byte string of any length.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Bin(Bytes);
impl<'de> Deserialize<'de> for Bin {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(Bytes::from(bytes_any(d)?)))
    }
}

/// A quantity of at most `N` bytes, big-endian (`bin` of exactly `N` bytes, or JSON hex).
fn quantity<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<U256, D::Error> {
    let b = bytes_any(d)?;
    if b.len() > N {
        return Err(de::Error::custom(format!("a {}-byte quantity where at most {N} belong", b.len())));
    }
    Ok(U256::from_be_slice(&b))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Q8(u64);
impl<'de> Deserialize<'de> for Q8 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(quantity::<D, 8>(d)?.to()))
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Q16(u128);
impl<'de> Deserialize<'de> for Q16 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(quantity::<D, 16>(d)?.to()))
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Q32(U256);
impl<'de> Deserialize<'de> for Q32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(quantity::<D, 32>(d)?))
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Q1(u8);
impl<'de> Deserialize<'de> for Q1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(quantity::<D, 1>(d)?.to()))
    }
}

// --- the record schema ------------------------------------------------------------------

#[derive(Deserialize)]
struct RawRecord {
    block: RawBlockVariant,
    receipts: Vec<RawReceipt>,
    #[serde(default)]
    system_txs: Option<Vec<RawSystemTx>>,
    #[serde(default)]
    read_precompile_calls: Option<RawReadCalls>,
    #[serde(default)]
    highest_precompile_address: Option<Addr>,
}

#[derive(Deserialize)]
enum RawBlockVariant {
    Reth115(RawSealedBlock),
}

#[derive(Deserialize)]
struct RawSealedBlock {
    header: RawSealedHeader,
    body: RawBody,
}

#[derive(Deserialize)]
struct RawSealedHeader {
    hash: H256,
    header: RawHeader,
}

#[derive(Deserialize)]
struct RawBody {
    transactions: Vec<RawSignedTx>,
    #[serde(default)]
    ommers: Vec<RawHeader>,
    #[serde(default)]
    withdrawals: Option<Vec<de::IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHeader {
    parent_hash: H256,
    sha3_uncles: H256,
    miner: Addr,
    state_root: H256,
    transactions_root: H256,
    receipts_root: H256,
    logs_bloom: BloomBytes,
    difficulty: Q32,
    number: Q8,
    gas_limit: Q8,
    gas_used: Q8,
    timestamp: Q8,
    extra_data: Bin,
    mix_hash: H256,
    nonce: Bin,
    #[serde(default)]
    base_fee_per_gas: Option<Q8>,
    #[serde(default)]
    withdrawals_root: Option<H256>,
    #[serde(default)]
    blob_gas_used: Option<Q8>,
    #[serde(default)]
    excess_blob_gas: Option<Q8>,
    #[serde(default)]
    parent_beacon_block_root: Option<H256>,
    #[serde(default)]
    requests_hash: Option<H256>,
}

impl RawHeader {
    fn into_header(self) -> Result<Header, RecordError> {
        let nonce: [u8; 8] =
            self.nonce.0.as_ref().try_into().map_err(|_| RecordError::Invalid("a header nonce isn't 8 bytes".into()))?;
        Ok(Header {
            parent_hash: self.parent_hash.0,
            ommers_hash: self.sha3_uncles.0,
            beneficiary: self.miner.0,
            state_root: self.state_root.0,
            transactions_root: self.transactions_root.0,
            receipts_root: self.receipts_root.0,
            logs_bloom: self.logs_bloom.0,
            difficulty: self.difficulty.0,
            number: self.number.0,
            gas_limit: self.gas_limit.0,
            gas_used: self.gas_used.0,
            timestamp: self.timestamp.0,
            extra_data: self.extra_data.0,
            mix_hash: self.mix_hash.0,
            nonce: nonce.into(),
            base_fee_per_gas: self.base_fee_per_gas.map(|q| q.0),
            withdrawals_root: self.withdrawals_root.map(|h| h.0),
            blob_gas_used: self.blob_gas_used.map(|q| q.0),
            excess_blob_gas: self.excess_blob_gas.map(|q| q.0),
            parent_beacon_block_root: self.parent_beacon_block_root.map(|h| h.0),
            requests_hash: self.requests_hash.map(|h| h.0),
            ..Default::default()
        })
    }
}

/// A signature: `[r, s, yParity]` in MessagePack, `{r, s, yParity, v}` in JSON.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawSignature {
    Array(Q32, Q32, Q8),
    Object {
        r: Q32,
        s: Q32,
        #[serde(rename = "yParity")]
        y_parity: Q8,
    },
}

impl RawSignature {
    fn signature(&self) -> Result<Signature, RecordError> {
        let (r, s, y) = match self {
            Self::Array(r, s, y) | Self::Object { r, s, y_parity: y } => (r.0, s.0, y.0),
        };
        if y > 1 {
            return Err(RecordError::Invalid(format!("a signature's y parity is {y}")));
        }
        Ok(Signature::new(r, s, y == 1))
    }
}

#[derive(Deserialize)]
struct RawSignedTx {
    signature: RawSignature,
    transaction: RawTx,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAccessItem {
    address: Addr,
    storage_keys: Vec<H256>,
}

fn access_list(items: Vec<RawAccessItem>) -> AccessList {
    AccessList(
        items
            .into_iter()
            .map(|i| AccessListItem { address: i.address.0, storage_keys: i.storage_keys.into_iter().map(|k| k.0).collect() })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLegacy {
    #[serde(default)]
    chain_id: Option<Q8>,
    nonce: Q8,
    gas_price: Q16,
    gas: Q8,
    #[serde(default)]
    to: Option<Addr>,
    value: Q32,
    input: Bin,
}

impl RawLegacy {
    fn tx(self) -> TxLegacy {
        TxLegacy {
            chain_id: self.chain_id.map(|q| q.0),
            nonce: self.nonce.0,
            gas_price: self.gas_price.0,
            gas_limit: self.gas.0,
            to: self.to.map_or(TxKind::Create, |a| TxKind::Call(a.0)),
            value: self.value.0,
            input: self.input.0,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEip2930 {
    chain_id: Q8,
    nonce: Q8,
    gas_price: Q16,
    gas: Q8,
    #[serde(default)]
    to: Option<Addr>,
    value: Q32,
    access_list: Vec<RawAccessItem>,
    input: Bin,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEip1559 {
    chain_id: Q8,
    nonce: Q8,
    gas: Q8,
    max_fee_per_gas: Q16,
    max_priority_fee_per_gas: Q16,
    #[serde(default)]
    to: Option<Addr>,
    value: Q32,
    access_list: Vec<RawAccessItem>,
    input: Bin,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEip4844 {
    chain_id: Q8,
    nonce: Q8,
    gas: Q8,
    max_fee_per_gas: Q16,
    max_priority_fee_per_gas: Q16,
    to: Addr,
    value: Q32,
    access_list: Vec<RawAccessItem>,
    blob_versioned_hashes: Vec<H256>,
    max_fee_per_blob_gas: Q16,
    input: Bin,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuthorization {
    chain_id: Q32,
    address: Addr,
    nonce: Q8,
    y_parity: Q1,
    r: Q32,
    s: Q32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEip7702 {
    chain_id: Q8,
    nonce: Q8,
    gas: Q8,
    max_fee_per_gas: Q16,
    max_priority_fee_per_gas: Q16,
    to: Addr,
    value: Q32,
    access_list: Vec<RawAccessItem>,
    authorization_list: Vec<RawAuthorization>,
    input: Bin,
}

#[derive(Deserialize)]
enum RawTx {
    Legacy(RawLegacy),
    Eip2930(RawEip2930),
    Eip1559(RawEip1559),
    Eip4844(RawEip4844),
    Eip7702(RawEip7702),
}

impl RawSignedTx {
    fn into_envelope(self) -> Result<TxEnvelope, RecordError> {
        let signature = self.signature.signature()?;
        Ok(match self.transaction {
            RawTx::Legacy(t) => TxEnvelope::Legacy(Signed::new_unhashed(t.tx(), signature)),
            RawTx::Eip2930(t) => TxEnvelope::Eip2930(Signed::new_unhashed(
                TxEip2930 {
                    chain_id: t.chain_id.0,
                    nonce: t.nonce.0,
                    gas_price: t.gas_price.0,
                    gas_limit: t.gas.0,
                    to: t.to.map_or(TxKind::Create, |a| TxKind::Call(a.0)),
                    value: t.value.0,
                    access_list: access_list(t.access_list),
                    input: t.input.0,
                },
                signature,
            )),
            RawTx::Eip1559(t) => TxEnvelope::Eip1559(Signed::new_unhashed(
                TxEip1559 {
                    chain_id: t.chain_id.0,
                    nonce: t.nonce.0,
                    gas_limit: t.gas.0,
                    max_fee_per_gas: t.max_fee_per_gas.0,
                    max_priority_fee_per_gas: t.max_priority_fee_per_gas.0,
                    to: t.to.map_or(TxKind::Create, |a| TxKind::Call(a.0)),
                    value: t.value.0,
                    access_list: access_list(t.access_list),
                    input: t.input.0,
                },
                signature,
            )),
            RawTx::Eip4844(t) => TxEnvelope::Eip4844(Signed::new_unhashed(
                alloy_consensus::TxEip4844Variant::TxEip4844(TxEip4844 {
                    chain_id: t.chain_id.0,
                    nonce: t.nonce.0,
                    gas_limit: t.gas.0,
                    max_fee_per_gas: t.max_fee_per_gas.0,
                    max_priority_fee_per_gas: t.max_priority_fee_per_gas.0,
                    to: t.to.0,
                    value: t.value.0,
                    access_list: access_list(t.access_list),
                    blob_versioned_hashes: t.blob_versioned_hashes.into_iter().map(|h| h.0).collect(),
                    max_fee_per_blob_gas: t.max_fee_per_blob_gas.0,
                    input: t.input.0,
                }),
                signature,
            )),
            RawTx::Eip7702(t) => TxEnvelope::Eip7702(Signed::new_unhashed(
                TxEip7702 {
                    chain_id: t.chain_id.0,
                    nonce: t.nonce.0,
                    gas_limit: t.gas.0,
                    max_fee_per_gas: t.max_fee_per_gas.0,
                    max_priority_fee_per_gas: t.max_priority_fee_per_gas.0,
                    to: t.to.0,
                    value: t.value.0,
                    access_list: access_list(t.access_list),
                    authorization_list: t
                        .authorization_list
                        .into_iter()
                        .map(|a| {
                            SignedAuthorization::new_unchecked(
                                Authorization { chain_id: a.chain_id.0, address: a.address.0, nonce: a.nonce.0 },
                                a.y_parity.0,
                                a.r.0,
                                a.s.0,
                            )
                        })
                        .collect(),
                    input: t.input.0,
                },
                signature,
            )),
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawLog {
    /// MessagePack: topics and data nested under `data`.
    Nested { address: Addr, data: RawLogData },
    /// JSON: flat.
    Flat { address: Addr, topics: Vec<H256>, data: Bin },
}

#[derive(Deserialize)]
struct RawLogData {
    topics: Vec<H256>,
    data: Bin,
}

impl RawLog {
    fn log(self) -> Log {
        let (address, topics, data) = match self {
            Self::Nested { address, data } => (address, data.topics, data.data),
            Self::Flat { address, topics, data } => (address, topics, data),
        };
        Log { address: address.0, data: LogData::new_unchecked(topics.into_iter().map(|t| t.0).collect(), data.0) }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
enum RawTxType {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702,
}

impl From<RawTxType> for TxType {
    fn from(t: RawTxType) -> Self {
        match t {
            RawTxType::Legacy => Self::Legacy,
            RawTxType::Eip2930 => Self::Eip2930,
            RawTxType::Eip1559 => Self::Eip1559,
            RawTxType::Eip4844 => Self::Eip4844,
            RawTxType::Eip7702 => Self::Eip7702,
        }
    }
}

#[derive(Deserialize)]
struct RawReceipt {
    tx_type: RawTxType,
    success: bool,
    cumulative_gas_used: u64,
    logs: Vec<RawLog>,
}

impl RawReceipt {
    fn receipt(self) -> RecordReceipt {
        RecordReceipt {
            tx_type: self.tx_type.into(),
            success: self.success,
            cumulative_gas_used: self.cumulative_gas_used,
            logs: self.logs.into_iter().map(RawLog::log).collect(),
        }
    }
}

#[derive(Deserialize)]
enum RawSystemTxVariant {
    Legacy(RawLegacy),
}

#[derive(Deserialize)]
struct RawSystemTx {
    tx: RawSystemTxVariant,
    #[serde(default)]
    receipt: Option<RawReceipt>,
    #[serde(default)]
    from: Option<Addr>,
}

#[derive(Deserialize)]
struct RawCallInput {
    input: Bin,
    gas_limit: u64,
}

#[derive(Deserialize)]
enum RawCallResult {
    Ok { gas_used: u64, bytes: Bin },
    OutOfGas,
    Error,
    UnexpectedError,
}

// --- what a record holds, decoded ----------------------------------------------------------------

/// A receipt as a record keeps it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecordReceipt {
    pub tx_type: TxType,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
}

/// A system transaction entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemTx {
    pub tx: TxLegacy,
    /// The receipt hl-node recorded: `None` for an entry the EVM rejected, which isn't executed.
    pub receipt: Option<RecordReceipt>,
    /// The sender, when the record names it.
    pub from: Option<Address>,
}

/// Each read-precompile address's recorded calls: (input, gas limit) and the answer, in record
/// order.
pub type ReadCalls = HashMap<Address, Vec<((Bytes, u64), CallResult)>>;

/// A raw record's read-precompile groups.
type RawReadCalls = Vec<(Addr, Vec<(RawCallInput, RawCallResult)>)>;

/// A recorded read-precompile answer.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CallResult {
    Ok { gas_used: u64, output: Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}

/// A block record.
#[derive(Clone, Debug)]
pub struct BlockRecord {
    pub hash: B256,
    pub header: Header,
    /// The user transactions, in body order.
    pub transactions: Vec<TxEnvelope>,
    /// One per user transaction.
    pub receipts: Vec<RecordReceipt>,
    pub system_txs: Vec<SystemTx>,
    /// Each read-precompile address's recorded calls: (input, gas limit) and the answer, in record
    /// order.
    pub precompile_calls: ReadCalls,
    pub highest_precompile_address: Option<Address>,
}

impl RawRecord {
    fn decode(self) -> Result<BlockRecord, RecordError> {
        let RawBlockVariant::Reth115(block) = self.block;
        if !block.body.ommers.is_empty() {
            return Err(RecordError::Invalid("a block with ommers".into()));
        }
        if block.body.withdrawals.as_ref().is_some_and(|w| !w.is_empty()) {
            return Err(RecordError::Invalid("a block with withdrawals".into()));
        }
        let transactions =
            block.body.transactions.into_iter().map(RawSignedTx::into_envelope).collect::<Result<Vec<_>, _>>()?;
        let system_txs = self
            .system_txs
            .unwrap_or_default()
            .into_iter()
            .map(|s| {
                let RawSystemTxVariant::Legacy(tx) = s.tx;
                SystemTx { tx: tx.tx(), receipt: s.receipt.map(RawReceipt::receipt), from: s.from.map(|a| a.0) }
            })
            .collect();
        let mut precompile_calls = ReadCalls::new();
        for (address, calls) in self.read_precompile_calls.unwrap_or_default() {
            let entry = precompile_calls.entry(address.0).or_default();
            for (input, result) in calls {
                let result = match result {
                    RawCallResult::Ok { gas_used, bytes } => CallResult::Ok { gas_used, output: bytes.0 },
                    RawCallResult::OutOfGas => CallResult::OutOfGas,
                    RawCallResult::Error => CallResult::Error,
                    RawCallResult::UnexpectedError => CallResult::UnexpectedError,
                };
                entry.push(((input.input.0, input.gas_limit), result));
            }
        }
        Ok(BlockRecord {
            hash: block.header.hash.0,
            header: block.header.header.into_header()?,
            transactions,
            receipts: self.receipts.into_iter().map(RawReceipt::receipt).collect(),
            system_txs,
            precompile_calls,
            highest_precompile_address: self.highest_precompile_address.map(|a| a.0),
        })
    }
}

/// Decodes an archive object: an LZ4 frame holding a MessagePack array of one record.
pub fn decode_archive_object(object: &[u8]) -> Result<BlockRecord, RecordError> {
    let mut raw = Vec::new();
    lz4_flex::frame::FrameDecoder::new(object).read_to_end(&mut raw)?;
    decode_messagepack(&raw)
}

/// Decodes a MessagePack array of one record (an archive object, decompressed).
pub fn decode_messagepack(raw: &[u8]) -> Result<BlockRecord, RecordError> {
    let mut records: Vec<RawRecord> = rmp_serde::from_slice(raw)?;
    if records.len() != 1 {
        return Err(RecordError::NotOne(records.len()));
    }
    records.pop().expect("one record").decode()
}

/// Decodes a line of a hl-node hourly file: `[<string>, <record>]`.
pub fn decode_hourly_line(line: &str) -> Result<BlockRecord, RecordError> {
    let (_, record): (de::IgnoredAny, RawRecord) = serde_json::from_str(line)?;
    record.decode()
}

/// The archive object key of block `n`.
pub fn object_key(n: u64) -> String {
    let a = 1_000_000 * ((n - 1) / 1_000_000);
    let b = 1_000 * ((n - 1) / 1_000);
    format!("{a}/{b}/{n}.rmp.lz4")
}

/// A hl-node hourly file's path under its root, for a block at `timestamp`.
pub fn hourly_path(timestamp: u64) -> String {
    let days = timestamp / 86_400;
    let hour = (timestamp % 86_400) / 3_600;
    let (y, m, d) = civil_from_days(days as i64);
    format!("hourly/{y:04}{m:02}{d:02}/{hour}")
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (Hinnant's algorithm).
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests;
