//! L1 messages and the transactions in them (Nitro v2.0.8 `arbos/incomingmessage.go`). Each
//! message makes one L2 block: its header gives the block's poster, L1 block number, time and the
//! L1 base fee; its kind says what its payload holds — L2 transactions (signed, unsigned or
//! contract, possibly batched), an ETH deposit, a retryable ticket, or a batch posting report.

use alloy_eips::Decodable2718;
use alloy_primitives::{Address, B256, Bytes, Sealed, TxKind, U256, keccak256};
use alloy_sol_types::SolCall;
use serde::{Deserialize, Serialize};

use crate::evm::internal::{batchPostingReportCall, batchPostingReportV2Call};
use crate::tx::{ArbTxEnvelope, TxContract, TxDeposit, TxInternal, TxSubmitRetryable, TxUnsigned};

pub const L1_MESSAGE_TYPE_L2_MESSAGE: u8 = 3;
pub const L1_MESSAGE_TYPE_END_OF_BLOCK: u8 = 6;
pub const L1_MESSAGE_TYPE_L2_FUNDED_BY_L1: u8 = 7;
pub const L1_MESSAGE_TYPE_ROLLUP_EVENT: u8 = 8;
pub const L1_MESSAGE_TYPE_SUBMIT_RETRYABLE: u8 = 9;
pub const L1_MESSAGE_TYPE_BATCH_FOR_GAS_ESTIMATION: u8 = 10;
pub const L1_MESSAGE_TYPE_INITIALIZE: u8 = 11;
pub const L1_MESSAGE_TYPE_ETH_DEPOSIT: u8 = 12;
pub const L1_MESSAGE_TYPE_BATCH_POSTING_REPORT: u8 = 13;
pub const L1_MESSAGE_TYPE_INVALID: u8 = 0xff;

pub const MAX_L2_MESSAGE_SIZE: usize = 256 * 1024;

const L2_MESSAGE_KIND_UNSIGNED_USER_TX: u8 = 0;
const L2_MESSAGE_KIND_CONTRACT_TX: u8 = 1;
const L2_MESSAGE_KIND_NONMUTATING_CALL: u8 = 2;
const L2_MESSAGE_KIND_BATCH: u8 = 3;
const L2_MESSAGE_KIND_SIGNED_TX: u8 = 4;
const L2_MESSAGE_KIND_HEARTBEAT: u8 = 6;
const L2_MESSAGE_KIND_SIGNED_COMPRESSED_TX: u8 = 7;

/// Heartbeats stopped counting at Mon, 08 Aug 2022 16:00:00 GMT.
pub const HEARTBEATS_DISABLED_AT: u64 = 1_659_974_400;

/// geth's transaction-data gas, Keccak's and SSTORE's, for a batch's L1 cost.
const TX_DATA_ZERO_GAS: u64 = 4;
const TX_DATA_NON_ZERO_GAS: u64 = 16;
const KECCAK256_GAS: u64 = 30;
const KECCAK256_WORD_GAS: u64 = 6;
const SSTORE_SET_GAS_EIP2200: u64 = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct MessageError(pub String);

fn error(message: impl Into<String>) -> MessageError {
    MessageError(message.into())
}

/// A message's header (`L1IncomingMessageHeader`), as the sequencer feed serves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L1IncomingMessageHeader {
    pub kind: u8,
    #[serde(rename = "sender")]
    pub poster: Address,
    pub block_number: u64,
    pub timestamp: u64,
    pub request_id: Option<B256>,
    /// Go's `*big.Int`: a bare JSON number (or null).
    #[serde(rename = "baseFeeL1", with = "big_int")]
    pub l1_base_fee: Option<U256>,
}

mod big_int {
    use alloy_primitives::U256;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(value: &Option<U256>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => s.serialize_str(&v.to_string()),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<U256>, D::Error> {
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::Null => Ok(None),
            serde_json::Value::Number(n) => {
                n.as_u64().map(|v| Some(U256::from(v))).ok_or_else(|| serde::de::Error::custom("base fee past 64 bits"))
            }
            serde_json::Value::String(s) => s.parse::<U256>().map(Some).map_err(serde::de::Error::custom),
            other => Err(serde::de::Error::custom(format!("not a number: {other}"))),
        }
    }
}

/// A message (`L1IncomingMessage`); the payload is base64 in the feed's JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L1IncomingMessage {
    pub header: L1IncomingMessageHeader,
    #[serde(rename = "l2Msg", with = "base64_bytes")]
    pub l2_msg: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_gas_cost: Option<u64>,
    /// A batch posting report's batch's length and non-zero bytes (`batchDataTokens`; ArbOS 50's
    /// reports price batches by them).
    #[serde(rename = "batchDataTokens", default, skip_serializing_if = "Option::is_none")]
    pub batch_data_stats: Option<BatchDataStats>,
}

/// A batch's data as reports price it: its length and how many of its bytes aren't zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchDataStats {
    pub length: u64,
    pub nonzeros: u64,
}

impl BatchDataStats {
    pub fn of(data: &[u8]) -> Self {
        Self { length: data.len() as u64, nonzeros: data.iter().filter(|b| **b != 0).count() as u64 }
    }

    /// The batch's L1 gas (`batch_gas_cost`), from the counts, wrapping as ArbOS computes it.
    pub fn legacy_gas(&self) -> u64 {
        let zeros = self.length.wrapping_sub(self.nonzeros);
        TX_DATA_ZERO_GAS
            .wrapping_mul(zeros)
            .wrapping_add(TX_DATA_NON_ZERO_GAS.wrapping_mul(self.nonzeros))
            .wrapping_add(KECCAK256_GAS)
            .wrapping_add(KECCAK256_WORD_GAS.wrapping_mul(self.length.div_ceil(32)))
            .wrapping_add(2 * SSTORE_SET_GAS_EIP2200)
    }
}

mod base64_bytes {
    use alloy_primitives::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn serialize<S: Serializer>(bytes: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        s.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        let text = String::deserialize(d)?;
        decode(&text).map(Bytes::from).ok_or_else(|| serde::de::Error::custom("invalid base64"))
    }

    pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
        let text = text.trim_end_matches('=');
        let mut out = Vec::with_capacity(text.len() * 3 / 4);
        let (mut acc, mut bits) = (0u32, 0);
        for c in text.bytes() {
            let v = ALPHABET.iter().position(|a| *a == c)? as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        Some(out)
    }
}

/// A reader over a message's bytes, failing on short reads as `io.ReadFull` does.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MessageError> {
        if self.data.len() < n {
            self.data = &[];
            return Err(error("unexpected EOF"));
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, MessageError> {
        // `Read` of one byte: EOF only when nothing is left.
        Ok(self.take(1).map_err(|_| error("EOF"))?[0])
    }

    fn hash(&mut self) -> Result<B256, MessageError> {
        Ok(B256::from_slice(self.take(32)?))
    }

    fn uint(&mut self) -> Result<U256, MessageError> {
        Ok(U256::from_be_bytes(self.hash()?.0))
    }

    fn address(&mut self) -> Result<Address, MessageError> {
        Ok(Address::from_slice(self.take(20)?))
    }

    fn address_256(&mut self) -> Result<Address, MessageError> {
        Ok(Address::from_slice(&self.take(32)?[12..]))
    }

    fn u64(&mut self) -> Result<u64, MessageError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    fn bytestring(&mut self, max: usize) -> Result<&'a [u8], MessageError> {
        let size = self.u64()?;
        if size > max as u64 {
            return Err(error("size too large in ByteStringFromReader"));
        }
        self.take(size as usize)
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.data)
    }

    /// One `Read` call: as much as is left, up to `n`, zero-padded (Nitro reads a retryable's
    /// data so).
    fn read_once(&mut self, n: usize) -> Result<Vec<u8>, MessageError> {
        if self.data.is_empty() {
            return Err(error("EOF"));
        }
        let take = n.min(self.data.len());
        let mut out = self.take(take)?.to_vec();
        out.resize(n, 0);
        Ok(out)
    }
}

fn u64_of(value: U256, what: &str) -> Result<u64, MessageError> {
    u64::try_from(value).map_err(|_| error(what))
}

/// `keccak(requestId ‖ uint256(index))`: a sub-message's request id.
fn sub_request_id(request_id: &B256, index: u64) -> B256 {
    keccak256([request_id.as_slice(), &U256::from(index).to_be_bytes::<32>()].concat())
}

impl L1IncomingMessage {
    /// `ParseIncomingL1Message`: a message as the delayed inbox serializes it.
    pub fn parse(data: &[u8]) -> Result<Self, MessageError> {
        let mut rd = Reader { data };
        let kind = rd.byte()?;
        let poster = rd.address_256()?;
        let block_number = rd.u64()?;
        let timestamp = rd.u64()?;
        let request_id = rd.hash()?;
        let l1_base_fee = rd.uint()?;
        let l2_msg = Bytes::copy_from_slice(rd.rest());
        Ok(Self {
            header: L1IncomingMessageHeader {
                kind,
                poster,
                block_number,
                timestamp,
                request_id: Some(request_id),
                l1_base_fee: Some(l1_base_fee),
            },
            l2_msg,
            batch_gas_cost: None,
            batch_data_stats: None,
        })
    }

    /// The batch a batch posting report is about: its number and its data's hash.
    pub fn batch_posting_report_batch(&self) -> Result<(u64, B256), MessageError> {
        let report = BatchPostingReport::parse(&self.l2_msg)?;
        Ok((report.batch_number, report.data_hash))
    }

    /// A batch posting report's batch's counts, and its L1 gas from them; a report that has both
    /// keeps them.
    pub fn fill_in_batch_data_stats(&mut self, stats: BatchDataStats) {
        if self.header.kind != L1_MESSAGE_TYPE_BATCH_POSTING_REPORT
            || (self.batch_data_stats.is_some() && self.batch_gas_cost.is_some())
        {
            return;
        }
        let stats = *self.batch_data_stats.get_or_insert(stats);
        self.batch_gas_cost = Some(stats.legacy_gas());
    }

    /// `ParseL2Transactions` after a block of ArbOS `parent_version`. A batch posting report with
    /// neither its gas cost nor its batch's counts reads its batch's data from `batch` (by number
    /// and hash).
    pub fn parse_l2_transactions(
        &self,
        chain_id: U256,
        parent_version: u64,
        batch: &mut dyn FnMut(u64, B256) -> Vec<u8>,
    ) -> Result<Vec<ArbTxEnvelope>, MessageError> {
        if self.l2_msg.len() > MAX_L2_MESSAGE_SIZE {
            return Err(error("message too large"));
        }
        let header = &self.header;
        match header.kind {
            L1_MESSAGE_TYPE_L2_MESSAGE => parse_l2_message(
                &mut Reader { data: &self.l2_msg },
                header.poster,
                header.timestamp,
                header.request_id,
                chain_id,
                0,
            ),
            L1_MESSAGE_TYPE_INITIALIZE => Err(error(
                "ParseL2Transactions encounted initialize message (should've been handled explicitly at genesis)",
            )),
            L1_MESSAGE_TYPE_END_OF_BLOCK => Ok(Vec::new()),
            L1_MESSAGE_TYPE_L2_FUNDED_BY_L1 => {
                let Some(&kind) = self.l2_msg.first() else {
                    return Err(error("L2FundedByL1 message has no data"));
                };
                let request_id =
                    header.request_id.ok_or_else(|| error("cannot issue L2 funded by L1 tx without L1 request id"))?;
                let deposit_request_id = sub_request_id(&request_id, 0);
                let unsigned_request_id = sub_request_id(&request_id, 1);
                let tx = parse_unsigned_tx(
                    &mut Reader { data: &self.l2_msg[1..] },
                    header.poster,
                    Some(unsigned_request_id),
                    chain_id,
                    kind,
                )?;
                let deposit = TxDeposit {
                    chain_id,
                    l1_request_id: deposit_request_id,
                    // Nitro leaves the deposit's sender zero.
                    from: Address::ZERO,
                    to: header.poster,
                    value: alloy_consensus::Transaction::value(&tx),
                };
                Ok(vec![ArbTxEnvelope::Deposit(Sealed::new(deposit)), tx])
            }
            L1_MESSAGE_TYPE_SUBMIT_RETRYABLE => {
                Ok(vec![parse_submit_retryable(&mut Reader { data: &self.l2_msg }, header, chain_id)?])
            }
            L1_MESSAGE_TYPE_BATCH_FOR_GAS_ESTIMATION => {
                Err(error("L1 message type BatchForGasEstimation is unimplemented"))
            }
            L1_MESSAGE_TYPE_ETH_DEPOSIT => {
                let mut rd = Reader { data: &self.l2_msg };
                let to = rd.address()?;
                let value = rd.uint()?;
                let request_id =
                    header.request_id.ok_or_else(|| error("cannot issue deposit tx without L1 request id"))?;
                let deposit = TxDeposit { chain_id, l1_request_id: request_id, from: header.poster, to, value };
                Ok(vec![ArbTxEnvelope::Deposit(Sealed::new(deposit))])
            }
            L1_MESSAGE_TYPE_ROLLUP_EVENT => Ok(Vec::new()),
            L1_MESSAGE_TYPE_BATCH_POSTING_REPORT => {
                let report = BatchPostingReport::parse(&self.l2_msg)?;
                let stats = match (self.batch_data_stats, self.batch_gas_cost) {
                    (None, None) => Some(BatchDataStats::of(&batch(report.batch_number, report.data_hash))),
                    (stats, _) => stats,
                };
                // The parent's version picks the form.
                let data = if parent_version < 50 {
                    let batch_data_gas = stats.map_or(self.batch_gas_cost.unwrap_or_default(), |s| s.legacy_gas());
                    batchPostingReportCall {
                        batchTimestamp: report.batch_timestamp,
                        batchPosterAddress: report.batch_poster,
                        batchNumber: report.batch_number,
                        batchDataGas: batch_data_gas.saturating_add(report.extra_gas),
                        l1BaseFeeWei: report.l1_base_fee,
                    }
                    .abi_encode()
                } else {
                    let stats = stats.ok_or_else(|| error("batch posting report without its batch's data counts"))?;
                    batchPostingReportV2Call {
                        batchTimestamp: report.batch_timestamp,
                        batchPosterAddress: report.batch_poster,
                        batchNumber: report.batch_number,
                        batchCalldataLength: stats.length,
                        batchCalldataNonZeros: stats.nonzeros,
                        batchExtraGas: report.extra_gas,
                        l1BaseFeeWei: report.l1_base_fee,
                    }
                    .abi_encode()
                };
                Ok(vec![ArbTxEnvelope::Internal(Sealed::new(TxInternal { chain_id, data: data.into() }))])
            }
            L1_MESSAGE_TYPE_INVALID => Err(error("invalid message")),
            kind => Err(error(format!("invalid message type {kind}"))),
        }
    }
}

/// A batch posting report's fields.
///
/// From the Atlas upgrade of Arbitrum One's SequencerInbox (March 2024) a report has eight more
/// bytes, the extra gas: a blob batch's blob fee in the posting block's execution gas (blob gas ×
/// blob base fee ÷ base fee, rounded down), 0 for calldata and while blobs cost 1 wei. ArbOS
/// charges it on top of the batch's data gas: batch 583,707's report (ArbOS 20, L2 block
/// 194,967,319) carries 200,656 = 43,554 for its serialized data and 157,102 extra. Earlier reports
/// end after the base fee.
struct BatchPostingReport {
    batch_timestamp: U256,
    batch_poster: Address,
    data_hash: B256,
    batch_number: u64,
    l1_base_fee: U256,
    extra_gas: u64,
}

impl BatchPostingReport {
    fn parse(data: &[u8]) -> Result<Self, MessageError> {
        let mut rd = Reader { data };
        let batch_timestamp = rd.uint()?;
        let batch_poster = rd.address()?;
        let data_hash = rd.hash()?;
        let batch_number = rd.uint()?;
        let l1_base_fee = rd.uint()?;
        let extra_gas = rd.u64().unwrap_or(0);
        let batch_number =
            u64::try_from(batch_number).map_err(|_| error(format!("batch number {batch_number} is not a uint64")))?;
        Ok(Self { batch_timestamp, batch_poster, data_hash, batch_number, l1_base_fee, extra_gas })
    }
}

/// A batch's L1 gas: its calldata, hashing it, and two fresh storage slots
/// (`computeBatchGasCost`).
pub fn batch_gas_cost(data: &[u8]) -> u64 {
    let calldata: u64 = data.iter().map(|b| if *b == 0 { TX_DATA_ZERO_GAS } else { TX_DATA_NON_ZERO_GAS }).sum();
    calldata + KECCAK256_GAS + (data.len() as u64).div_ceil(32) * KECCAK256_WORD_GAS + 2 * SSTORE_SET_GAS_EIP2200
}

fn parse_l2_message(
    rd: &mut Reader<'_>,
    poster: Address,
    timestamp: u64,
    request_id: Option<B256>,
    chain_id: U256,
    depth: usize,
) -> Result<Vec<ArbTxEnvelope>, MessageError> {
    match rd.byte()? {
        kind @ (L2_MESSAGE_KIND_UNSIGNED_USER_TX | L2_MESSAGE_KIND_CONTRACT_TX) => {
            Ok(vec![parse_unsigned_tx(rd, poster, request_id, chain_id, kind)?])
        }
        L2_MESSAGE_KIND_NONMUTATING_CALL => Err(error("L2 message kind NonmutatingCall is unimplemented")),
        L2_MESSAGE_KIND_BATCH => {
            if depth >= 16 {
                return Err(error("L2 message batches have a max depth of 16"));
            }
            let mut segments = Vec::new();
            let mut index = 0;
            // The batch ends at the first segment that can't be read.
            while let Ok(next) = rd.bytestring(MAX_L2_MESSAGE_SIZE) {
                let next_request_id = request_id.map(|id| sub_request_id(&id, index));
                segments.extend(parse_l2_message(
                    &mut Reader { data: next },
                    poster,
                    timestamp,
                    next_request_id,
                    chain_id,
                    depth + 1,
                )?);
                index += 1;
            }
            Ok(segments)
        }
        L2_MESSAGE_KIND_SIGNED_TX => {
            let bytes = rd.rest();
            Ok(vec![decode_signed_tx(bytes)?])
        }
        L2_MESSAGE_KIND_HEARTBEAT => {
            if timestamp >= HEARTBEATS_DISABLED_AT {
                return Err(error("heartbeat messages have been disabled"));
            }
            Ok(Vec::new())
        }
        L2_MESSAGE_KIND_SIGNED_COMPRESSED_TX => Err(error("L2 message kind SignedCompressedTx is unimplemented")),
        kind => Err(error(format!("unkown L2 message kind {kind}"))),
    }
}

/// A signed transaction as the geth fork's `UnmarshalBinary` takes it: legacy, EIP-2930, EIP-1559,
/// blob or EIP-7702, the whole input one transaction, at every ArbOS version; a blob transaction,
/// or one of ArbOS's own kinds, then fails. Whether a set-code transaction's sender is accepted is
/// the block's business.
fn decode_signed_tx(bytes: &[u8]) -> Result<ArbTxEnvelope, MessageError> {
    match bytes.first() {
        None => return Err(error("typed transaction too short")),
        Some(&ty) if ty <= 0x7f && !matches!(ty, 1..=4) => return Err(error("transaction type not supported")),
        _ => {}
    }
    let mut buf = bytes;
    let tx = ArbTxEnvelope::decode_2718(&mut buf).map_err(|e| error(e.to_string()))?;
    if !buf.is_empty() {
        return Err(error("rlp: input contains more than one value"));
    }
    if tx.is_arbitrum() {
        return Err(error("transaction type not supported"));
    }
    if matches!(tx, ArbTxEnvelope::Eip4844(_)) {
        return Err(error("blob transactions are not supported"));
    }
    Ok(tx)
}

fn parse_unsigned_tx(
    rd: &mut Reader<'_>,
    poster: Address,
    request_id: Option<B256>,
    chain_id: U256,
    kind: u8,
) -> Result<ArbTxEnvelope, MessageError> {
    let gas = u64_of(rd.uint()?, "unsigned user tx gas limit >= 2^64")?;
    let gas_fee_cap = rd.uint()?;
    let nonce = if kind == L2_MESSAGE_KIND_UNSIGNED_USER_TX {
        u64_of(rd.uint()?, "unsigned user tx nonce >= 2^64")?
    } else {
        0
    };
    let to = rd.address_256()?;
    let to = if to == Address::ZERO { TxKind::Create } else { TxKind::Call(to) };
    let value = rd.uint()?;
    let data = Bytes::copy_from_slice(rd.rest());
    Ok(match kind {
        L2_MESSAGE_KIND_UNSIGNED_USER_TX => ArbTxEnvelope::Unsigned(Sealed::new(TxUnsigned {
            chain_id,
            from: poster,
            nonce,
            gas_fee_cap,
            gas,
            to,
            value,
            data,
        })),
        L2_MESSAGE_KIND_CONTRACT_TX => {
            let request_id = request_id.ok_or_else(|| error("cannot issue contract tx without L1 request id"))?;
            ArbTxEnvelope::Contract(Sealed::new(TxContract {
                chain_id,
                request_id,
                from: poster,
                gas_fee_cap,
                gas,
                to,
                value,
                data,
            }))
        }
        _ => return Err(error("invalid L2 tx type in parseUnsignedTx")),
    })
}

fn parse_submit_retryable(
    rd: &mut Reader<'_>,
    header: &L1IncomingMessageHeader,
    chain_id: U256,
) -> Result<ArbTxEnvelope, MessageError> {
    let retry_to = rd.address_256()?;
    let retry_to = if retry_to == Address::ZERO { TxKind::Create } else { TxKind::Call(retry_to) };
    let retry_value = rd.uint()?;
    let deposit_value = rd.uint()?;
    let max_submission_fee = rd.uint()?;
    let fee_refund_addr = rd.address_256()?;
    let beneficiary = rd.address_256()?;
    let gas = u64_of(rd.uint()?, "gas limit too large")?;
    let gas_fee_cap = rd.uint()?;
    let data_length = u64_of(rd.uint()?, "data length field too large")?;
    if data_length > MAX_L2_MESSAGE_SIZE as u64 {
        return Err(error("retryable data too large"));
    }
    let retry_data = if data_length > 0 { rd.read_once(data_length as usize)? } else { Vec::new() };
    let request_id =
        header.request_id.ok_or_else(|| error("cannot issue submit retryable tx without L1 request id"))?;
    Ok(ArbTxEnvelope::SubmitRetryable(Sealed::new(TxSubmitRetryable {
        chain_id,
        request_id,
        from: header.poster,
        l1_base_fee: header.l1_base_fee.unwrap_or_default(),
        deposit_value,
        gas_fee_cap,
        gas,
        retry_to,
        retry_value,
        beneficiary,
        max_submission_fee,
        fee_refund_addr,
        retry_data: retry_data.into(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;
    use alloy_sol_types::SolCall;

    #[test]
    fn base64_round_trips() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"abcd", &[0xff, 0x00, 0x10, 0x80, 0x7f]] {
            let json = serde_json::to_string(&L1IncomingMessage {
                header: L1IncomingMessageHeader {
                    kind: 3,
                    poster: Address::ZERO,
                    block_number: 0,
                    timestamp: 0,
                    request_id: None,
                    l1_base_fee: None,
                },
                l2_msg: Bytes::copy_from_slice(data),
                batch_gas_cost: None,
                batch_data_stats: None,
            })
            .unwrap();
            let back: L1IncomingMessage = serde_json::from_str(&json).unwrap();
            assert_eq!(back.l2_msg.as_ref(), data, "{json}");
        }
        assert_eq!(base64_bytes::decode("aGVsbG8=").unwrap(), b"hello");
    }

    #[test]
    fn batches_stop_at_the_first_unreadable_segment() {
        // A batch of one unsigned transaction and a truncated second segment.
        let mut unsigned = vec![L2_MESSAGE_KIND_UNSIGNED_USER_TX];
        unsigned.extend(U256::from(21_000).to_be_bytes::<32>());
        unsigned.extend(U256::from(1).to_be_bytes::<32>());
        unsigned.extend(U256::from(7).to_be_bytes::<32>());
        unsigned.extend([0u8; 12]);
        unsigned.extend([0x11u8; 20]);
        unsigned.extend(U256::from(5).to_be_bytes::<32>());
        let mut batch = vec![L2_MESSAGE_KIND_BATCH];
        batch.extend((unsigned.len() as u64).to_be_bytes());
        batch.extend(&unsigned);
        batch.extend(100u64.to_be_bytes());
        batch.extend([1, 2, 3]);
        let message = L1IncomingMessage {
            header: L1IncomingMessageHeader {
                kind: L1_MESSAGE_TYPE_L2_MESSAGE,
                poster: Address::repeat_byte(0x22),
                block_number: 1,
                timestamp: 2,
                request_id: Some(B256::repeat_byte(3)),
                l1_base_fee: Some(U256::ZERO),
            },
            l2_msg: batch.into(),
            batch_gas_cost: None,
            batch_data_stats: None,
        };
        let txs = message.parse_l2_transactions(U256::from(42161), 40, &mut |_, _| Vec::new()).unwrap();
        assert_eq!(txs.len(), 1);
        let ArbTxEnvelope::Unsigned(tx) = &txs[0] else { panic!("an unsigned transaction") };
        assert_eq!((tx.nonce, tx.gas, tx.from, tx.value), (7, 21_000, Address::repeat_byte(0x22), U256::from(5)));
    }

    #[test]
    fn a_reports_extra_gas_adds_to_its_batchs() {
        // Batch 583,707's report (Ethereum block 19,530,018) as ArbOS read it.
        let mut report = U256::from(0x6604_e7af_u64).to_be_bytes::<32>().to_vec();
        report.extend(hex!("c1b634853cb333d3ad8663715b08f41a3aec47cc"));
        report.extend([0x77; 32]);
        report.extend(U256::from(583_707).to_be_bytes::<32>());
        report.extend(U256::from(23_297_377_864_u64).to_be_bytes::<32>());
        let gas_of = |data: Vec<u8>| {
            let message = L1IncomingMessage {
                header: L1IncomingMessageHeader {
                    kind: L1_MESSAGE_TYPE_BATCH_POSTING_REPORT,
                    poster: Address::ZERO,
                    block_number: 19_530_018,
                    timestamp: 0x6604_e7af,
                    request_id: Some(B256::repeat_byte(1)),
                    l1_base_fee: Some(U256::ZERO),
                },
                l2_msg: data.into(),
                batch_gas_cost: Some(43_554),
                batch_data_stats: None,
            };
            let txs = message.parse_l2_transactions(U256::from(42161), 40, &mut |_, _| Vec::new()).unwrap();
            let ArbTxEnvelope::Internal(tx) = &txs[0] else { panic!("an internal transaction") };
            batchPostingReportCall::abi_decode(&tx.data).unwrap().batchDataGas
        };
        assert_eq!(gas_of(report.clone()), 43_554, "a report from before Atlas");
        report.extend(157_102_u64.to_be_bytes());
        assert_eq!(gas_of(report), 200_656);
    }

    #[test]
    fn batch_counts_price_a_batch_as_its_bytes_do() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 7) as u8).collect();
        assert_eq!(BatchDataStats::of(&data).legacy_gas(), batch_gas_cost(&data));
        // 137 bytes, 116 of them non-zero.
        assert_eq!(BatchDataStats { length: 137, nonzeros: 116 }.legacy_gas(), 42_000);
    }

    #[test]
    fn batch_gas_counts_calldata_hashing_and_two_slots() {
        assert_eq!(batch_gas_cost(&[0, 1, 2]), 4 + 16 + 16 + 30 + 6 + 40_000);
    }
}
