//! Celo mainnet's history before the Cel2 cutover: Celo L1's blocks, read from archive RPCs and
//! checked by Celo L1's own rules (celo-blockchain v1.8.9's `core/types`, LGPL-3.0, ported), for
//! node-core's legacy import.
//!
//! - A header hashes without its consensus seal: its extra data is a 32-byte vanity followed by
//!   the Istanbul extra (added validators, their BLS keys, the removed-validator bitmap, the
//!   proposer's seal, the block's aggregated seal and its parent's), and the hash is taken with
//!   the aggregated seal emptied. Before Gingerbread (block 21,616,000) a header had ten fields
//!   (no uncle hash, difficulty, gas limit, mix digest, nonce or base fee).
//! - Transactions: Ethereum's legacy (nine fields when `ethCompatible`), Celo's legacy (twelve:
//!   the fee currency, gateway fee recipient and gateway fee after the gas limit), EIP-2930,
//!   EIP-1559, CIP-42 (`0x7c`: EIP-1559's with the three Celo fields after the gas limit), CIP-64
//!   (`0x7b`: EIP-1559's with a fee currency after the access list) and CIP-66 (`0x7a`: CIP-64's
//!   with a maximum fee in the currency). Each is checked against its hash and its signature
//!   against its sender.
//! - Receipts are Ethereum's consensus receipts, typed as their transactions; a block whose
//!   system calls logged (epoch rewards, for one) has one more, named by the block's hash, whose
//!   logs the index takes as a system transaction after the block's own.

use std::sync::Arc;

use alloy_consensus::proofs::ordered_trie_root_with_encoder;
use alloy_primitives::{Address, B256, Bloom, Bytes, Log, U256, keccak256, logs_bloom};
use alloy_rlp::{BufMut, Encodable, Header as RlpHeader};
use eyre::{Result, WrapErr, bail, ensure, eyre};
use megarpc_node_core::legacy::{CheckedBlock, LegacyBlocks, LegacyChain, ReceiptEncoding, UnsignedTxHash};
use megarpc_types::{ChainId, ExecutedBlock, ExecutedTx, Header, LogEntry};
use serde_json::Value;

use crate::chainspec::CELO_MAINNET;

/// Celo L1's Gingerbread block on mainnet, from which headers carry Ethereum's full set of fields.
pub const GINGERBREAD_BLOCK: u64 = 21_616_000;

/// The Istanbul extra's vanity prefix.
const VANITY: usize = 32;

/// An empty aggregated seal: `[bitmap 0, no signature, round 0]`.
const EMPTY_AGGREGATED_SEAL: [u8; 4] = [0xc3, 0x80, 0x80, 0x80];

/// Celo L1's block rules for chain `chain_id`.
#[derive(Clone, Copy, Debug)]
pub struct CeloL1 {
    pub chain_id: u64,
}

/// Celo mainnet's history before the cutover, for node-core's legacy import.
pub fn mainnet_history() -> LegacyChain {
    let cel2 = &crate::node::cel2::CEL2_HEADER;
    LegacyChain {
        chain_id: ChainId::evm(CELO_MAINNET),
        genesis_hash: alloy_primitives::b256!("0x19ea3339d3c8cda97235bc8293240d5b9dadcdfbb5d4b0b90ee731cac1bd11c3"),
        first_state: crate::node::cel2::CEL2_BLOCK,
        first_state_hash: crate::node::cel2::CEL2_HEADER_HASH,
        first_state_parent: cel2.parent_hash,
        first_state_timestamp: cel2.timestamp,
        // token duality: CELO's ERC-20 moved native CELO
        native_token_logs: vec![crate::chainspec::CeloChain::mainnet().addresses.celo_token],
        // (unused: the chain's own rules read its blocks)
        unsigned_tx_hash: UnsignedTxHash::Encoding,
        receipts: ReceiptEncoding::Standard,
        freezer: None,
        blocks: Some(Arc::new(CeloL1 { chain_id: CELO_MAINNET })),
        first_state_in_history: false,
    }
}

fn field<'a>(json: &'a Value, name: &str) -> Result<&'a Value> {
    match json.get(name) {
        Some(Value::Null) | None => Err(eyre!("no {name}")),
        Some(value) => Ok(value),
    }
}

fn opt<'a>(json: &'a Value, name: &str) -> Option<&'a Value> {
    json.get(name).filter(|v| !v.is_null())
}

fn hex_bytes(value: &Value) -> Result<Bytes> {
    let s = value.as_str().ok_or_else(|| eyre!("{value} isn't a hex string"))?;
    Ok(alloy_primitives::hex::decode(s)?.into())
}

fn b256(json: &Value, name: &str) -> Result<B256> {
    Ok(field(json, name)?.as_str().ok_or_else(|| eyre!("{name} isn't a string"))?.parse()?)
}

fn quantity(value: &Value) -> Result<U256> {
    match value {
        Value::String(s) => {
            let digits = s.strip_prefix("0x").ok_or_else(|| eyre!("{s} isn't a hex quantity"))?;
            if digits.is_empty() {
                return Ok(U256::ZERO);
            }
            Ok(U256::from_str_radix(digits, 16)?)
        }
        Value::Number(n) => n.as_u64().map(U256::from).ok_or_else(|| eyre!("{n} isn't a quantity")),
        other => Err(eyre!("{other} isn't a quantity")),
    }
}

fn num(json: &Value, name: &str) -> Result<U256> {
    quantity(field(json, name)?).wrap_err_with(|| format!("field {name}"))
}

fn num_or_zero(json: &Value, name: &str) -> Result<U256> {
    opt(json, name).map_or(Ok(U256::ZERO), quantity).wrap_err_with(|| format!("field {name}"))
}

fn u64_field(json: &Value, name: &str) -> Result<u64> {
    num(json, name)?.try_into().map_err(|_| eyre!("{name} overflows"))
}

fn address(json: &Value, name: &str) -> Result<Option<Address>> {
    opt(json, name)
        .map(|v| v.as_str().ok_or_else(|| eyre!("{name} isn't a string"))?.parse().map_err(Into::into))
        .transpose()
}

/// RLP of an optional address: the address, or the empty string.
fn encode_address(address: Option<Address>, out: &mut Vec<u8>) {
    match address {
        Some(address) => address.encode(out),
        None => out.put_u8(alloy_rlp::EMPTY_STRING_CODE),
    }
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    RlpHeader { list: true, payload_length: payload.len() }.encode(&mut out);
    out.extend_from_slice(payload);
    out
}

/// The header's hash as Celo L1 named it (`Header.Hash`): over the header with its extra data
/// filtered of the aggregated seal, in its pre- or post-Gingerbread form.
pub fn header_hash(json: &Value) -> Result<B256> {
    Ok(keccak256(header_rlp(json, true)?))
}

/// A header's encoding in its pre- or post-Gingerbread form, its extra data as given or (for its
/// hash) filtered of the aggregated seal.
fn header_rlp(json: &Value, filter: bool) -> Result<Vec<u8>> {
    let extra = hex_bytes(field(json, "extraData")?)?;
    let filtered = if filter { filtered_extra(&extra).unwrap_or(extra) } else { extra };
    let pre_gingerbread = !post_gingerbread(json)?;
    let uncle_hash: B256 = if pre_gingerbread { B256::ZERO } else { b256(json, "sha3Uncles")? };
    let mut payload = Vec::new();
    b256(json, "parentHash")?.encode(&mut payload);
    if !pre_gingerbread {
        uncle_hash.encode(&mut payload);
    }
    address(json, "miner")?.unwrap_or_default().encode(&mut payload);
    b256(json, "stateRoot")?.encode(&mut payload);
    b256(json, "transactionsRoot")?.encode(&mut payload);
    b256(json, "receiptsRoot")?.encode(&mut payload);
    let bloom: Bloom = field(json, "logsBloom")?.as_str().ok_or_else(|| eyre!("logsBloom"))?.parse()?;
    bloom.encode(&mut payload);
    if !pre_gingerbread {
        num_or_zero(json, "difficulty")?.encode(&mut payload);
    }
    num(json, "number")?.encode(&mut payload);
    if !pre_gingerbread {
        u64_field(json, "gasLimit")?.encode(&mut payload);
    }
    u64_field(json, "gasUsed")?.encode(&mut payload);
    u64_field(json, "timestamp")?.encode(&mut payload);
    filtered.encode(&mut payload);
    if !pre_gingerbread {
        b256(json, "mixHash")?.encode(&mut payload);
        let nonce = hex_bytes(field(json, "nonce")?)?;
        ensure!(nonce.len() == 8, "a nonce of {} bytes", nonce.len());
        nonce.encode(&mut payload);
        if let Some(fee) = opt(json, "baseFeePerGas") {
            quantity(fee)?.encode(&mut payload);
        }
    }
    Ok(list(&payload))
}

/// Whether a header has Gingerbread's fields (a non-zero uncle hash), as celo-blockchain tells.
fn post_gingerbread(json: &Value) -> Result<bool> {
    let uncle_hash: Option<B256> =
        opt(json, "sha3Uncles").map(|v| v.as_str().ok_or_else(|| eyre!("sha3Uncles")).and_then(|s| Ok(s.parse()?))).transpose()?;
    Ok(uncle_hash.is_some_and(|h| !h.is_zero()))
}

/// The extra data with the Istanbul extra's aggregated seal emptied, or nothing where the extra
/// isn't an Istanbul extra (Celo L1 then hashes the header as it is).
fn filtered_extra(extra: &[u8]) -> Option<Bytes> {
    if extra.len() < VANITY {
        return None;
    }
    let mut buf = &extra[VANITY..];
    let header = RlpHeader::decode(&mut buf).ok()?;
    if !header.list || buf.len() != header.payload_length {
        return None;
    }
    let mut items = Vec::with_capacity(6);
    while !buf.is_empty() {
        let start = buf;
        let item = RlpHeader::decode(&mut buf).ok()?;
        let consumed = start.len() - buf.len();
        let end = consumed + item.payload_length;
        if start.len() < end {
            return None;
        }
        items.push(&start[..end]);
        buf = &start[end..];
    }
    if items.len() != 6 {
        return None;
    }
    let mut payload = Vec::new();
    for item in &items[..4] {
        payload.extend_from_slice(item);
    }
    payload.extend_from_slice(&EMPTY_AGGREGATED_SEAL);
    payload.extend_from_slice(items[5]);
    let mut out = extra[..VANITY].to_vec();
    out.extend_from_slice(&list(&payload));
    Some(out.into())
}

/// A transaction's encoding under its block's root and its sender, checked against its hash and
/// its RPC's sender.
pub fn transaction(chain_id: u64, json: &Value) -> Result<(Vec<u8>, Address)> {
    let hash = b256(json, "hash")?;
    let ty = opt(json, "type").map(quantity).transpose()?.unwrap_or_default();
    let ty: u8 = ty.try_into().map_err(|_| eyre!("transaction type {ty}"))?;
    let from = address(json, "from")?;
    let (encoded, signer) = match ty {
        0 => legacy(chain_id, json, hash)?,
        0x01 | 0x02 | 0x7a | 0x7b | 0x7c => typed(chain_id, ty, json)?,
        other => bail!("transaction {hash} of unknown type {other:#x}"),
    };
    ensure!(keccak256(&encoded) == hash, "transaction {hash} (type {ty:#x}) doesn't encode to its hash");
    if let Some(from) = from {
        ensure!(from == signer, "transaction {hash} is signed by {signer}, not by its sender {from}");
    }
    Ok((encoded, signer))
}

fn recover(r: U256, s: U256, odd: bool, prehash: B256) -> Result<Address> {
    Ok(alloy_primitives::Signature::new(r, s, odd).recover_address_from_prehash(&prehash)?)
}

/// A legacy transaction: Ethereum's nine fields when `ethCompatible`, Celo's twelve otherwise (an
/// RPC that doesn't say is answered by the encoding that hashes to the transaction's hash).
fn legacy(chain_id: u64, json: &Value, hash: B256) -> Result<(Vec<u8>, Address)> {
    let nonce = u64_field(json, "nonce")?;
    let gas_price = num(json, "gasPrice")?;
    let gas = u64_field(json, "gas")?;
    let fee_currency = address(json, "feeCurrency")?;
    let gateway_recipient = address(json, "gatewayFeeRecipient")?;
    let gateway_fee = num_or_zero(json, "gatewayFee")?;
    let to = address(json, "to")?;
    let value = num(json, "value")?;
    let input = hex_bytes(field(json, "input")?)?;
    let (v, r, s) = (num(json, "v")?, num(json, "r")?, num(json, "s")?);
    // the fields before the signature (nine or twelve less three), and the signature's
    let fields = |eth: bool| {
        let mut out = Vec::new();
        nonce.encode(&mut out);
        gas_price.encode(&mut out);
        gas.encode(&mut out);
        if !eth {
            encode_address(fee_currency, &mut out);
            encode_address(gateway_recipient, &mut out);
            gateway_fee.encode(&mut out);
        }
        encode_address(to, &mut out);
        value.encode(&mut out);
        input.encode(&mut out);
        out
    };
    let eth = match opt(json, "ethCompatible").and_then(Value::as_bool) {
        Some(eth) => eth,
        None => {
            let signed = |eth: bool| {
                let mut payload = fields(eth);
                v.encode(&mut payload);
                r.encode(&mut payload);
                s.encode(&mut payload);
                keccak256(list(&payload))
            };
            signed(true) == hash
        }
    };
    let mut encoded = fields(eth);
    v.encode(&mut encoded);
    r.encode(&mut encoded);
    s.encode(&mut encoded);
    let encoded = list(&encoded);
    let v: u64 = v.try_into().map_err(|_| eyre!("transaction {hash}'s v is {v}"))?;
    let (odd, protected) = match v {
        27 | 28 => (v == 28, false),
        v if v >= 35 => {
            ensure!((v - 35) / 2 == chain_id, "transaction {hash} is signed for chain {}", (v - 35) / 2);
            ((v - 35) % 2 == 1, true)
        }
        _ => bail!("transaction {hash}'s v is {v}"),
    };
    let mut unsigned = fields(eth);
    if protected {
        chain_id.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
    }
    let signer = recover(r, s, odd, keccak256(list(&unsigned)))?;
    Ok((encoded, signer))
}

/// An access list as the RPC gives it, RLP-encoded.
fn access_list(json: &Value) -> Result<Vec<u8>> {
    let list = opt(json, "accessList").and_then(Value::as_array).cloned().unwrap_or_default();
    let list: alloy_eips::eip2930::AccessList =
        serde_json::from_value(Value::Array(list)).wrap_err("the transaction's access list")?;
    let mut out = Vec::new();
    list.encode(&mut out);
    Ok(out)
}

/// A typed transaction: its fields in its type's order, then `[v, r, s]`.
fn typed(chain_id: u64, ty: u8, json: &Value) -> Result<(Vec<u8>, Address)> {
    let tx_chain = u64_field(json, "chainId")?;
    ensure!(tx_chain == chain_id, "a transaction for chain {tx_chain}");
    let mut fields = Vec::new();
    tx_chain.encode(&mut fields);
    u64_field(json, "nonce")?.encode(&mut fields);
    let to = address(json, "to")?;
    let value = num(json, "value")?;
    let input = hex_bytes(field(json, "input")?)?;
    let access = access_list(json)?;
    let fee_currency = address(json, "feeCurrency")?;
    match ty {
        0x01 => {
            num(json, "gasPrice")?.encode(&mut fields);
            u64_field(json, "gas")?.encode(&mut fields);
        }
        _ => {
            num(json, "maxPriorityFeePerGas")?.encode(&mut fields);
            num(json, "maxFeePerGas")?.encode(&mut fields);
            u64_field(json, "gas")?.encode(&mut fields);
        }
    }
    if ty == 0x7c {
        encode_address(fee_currency, &mut fields);
        encode_address(address(json, "gatewayFeeRecipient")?, &mut fields);
        num_or_zero(json, "gatewayFee")?.encode(&mut fields);
    }
    encode_address(to, &mut fields);
    value.encode(&mut fields);
    input.encode(&mut fields);
    fields.extend_from_slice(&access);
    if matches!(ty, 0x7a | 0x7b) {
        encode_address(fee_currency, &mut fields);
    }
    if ty == 0x7a {
        num_or_zero(json, "maxFeeInFeeCurrency")?.encode(&mut fields);
    }
    let parity = opt(json, "yParity").or_else(|| opt(json, "v")).map(quantity).transpose()?.unwrap_or_default();
    ensure!(parity <= U256::from(1), "a typed transaction's parity is {parity}");
    let (r, s) = (num(json, "r")?, num(json, "s")?);
    let mut unsigned = vec![ty];
    unsigned.extend_from_slice(&list(&fields));
    let signer = recover(r, s, parity == U256::from(1), keccak256(&unsigned))?;
    let mut signed_fields = fields;
    parity.encode(&mut signed_fields);
    r.encode(&mut signed_fields);
    s.encode(&mut signed_fields);
    let mut encoded = vec![ty];
    encoded.extend_from_slice(&list(&signed_fields));
    Ok((encoded, signer))
}

fn logs(json: &Value) -> Result<Vec<Log>> {
    field(json, "logs")?
        .as_array()
        .ok_or_else(|| eyre!("logs"))?
        .iter()
        .map(|log| {
            let topics = field(log, "topics")?
                .as_array()
                .ok_or_else(|| eyre!("topics"))?
                .iter()
                .map(|t| Ok(t.as_str().ok_or_else(|| eyre!("a topic"))?.parse()?))
                .collect::<Result<Vec<B256>>>()?;
            Ok(Log::new_unchecked(
                address(log, "address")?.ok_or_else(|| eyre!("a log without an address"))?,
                topics,
                hex_bytes(field(log, "data")?)?,
            ))
        })
        .collect()
}

/// A receipt's consensus encoding: `[status, cumulative gas, bloom, logs]`, typed as its
/// transaction.
fn receipt_encoding(json: &Value, logs: &[Log]) -> Result<Vec<u8>> {
    let ty: u8 = opt(json, "type").map(quantity).transpose()?.unwrap_or_default().try_into().map_err(|_| eyre!("receipt type"))?;
    let status = num(json, "status")?;
    let mut payload = Vec::new();
    if status.is_zero() {
        payload.put_u8(alloy_rlp::EMPTY_STRING_CODE);
    } else {
        payload.put_u8(0x01);
    }
    u64_field(json, "cumulativeGasUsed")?.encode(&mut payload);
    logs_bloom(logs.iter()).encode(&mut payload);
    logs.to_vec().encode(&mut payload);
    let body = list(&payload);
    Ok(if ty == 0 { body } else { [&[ty][..], &body].concat() })
}

/// The items of an RLP list, each whole (its header included).
fn rlp_items(encoded: &[u8]) -> Result<Vec<&[u8]>> {
    let mut buf = encoded;
    let header = RlpHeader::decode(&mut buf)?;
    ensure!(header.list && buf.len() >= header.payload_length, "not an RLP list");
    let mut payload = &buf[..header.payload_length];
    let mut items = Vec::new();
    while !payload.is_empty() {
        let start = payload;
        let item = RlpHeader::decode(&mut payload)?;
        let len = start.len() - payload.len() + item.payload_length;
        ensure!(start.len() >= len, "a short RLP item");
        items.push(&start[..len]);
        payload = &start[len..];
    }
    Ok(items)
}

/// An RLP string's payload.
fn rlp_bytes(item: &[u8]) -> Result<&[u8]> {
    let mut buf = item;
    let header = RlpHeader::decode(&mut buf)?;
    ensure!(!header.list, "expected an RLP string");
    Ok(&buf[..header.payload_length])
}

fn hex(bytes: &[u8]) -> Value {
    Value::String(format!("0x{}", alloy_primitives::hex::encode(bytes)))
}

/// An RLP string holding a big-endian integer, as a JSON quantity.
fn rlp_quantity(item: &[u8]) -> Result<Value> {
    let bytes = rlp_bytes(item)?;
    ensure!(bytes.len() <= 32, "an integer of {} bytes", bytes.len());
    Ok(Value::String(format!("{:#x}", U256::from_be_slice(bytes))))
}

/// An RLP string holding an address, or the empty string for none.
fn rlp_address(item: &[u8]) -> Result<Value> {
    let bytes = rlp_bytes(item)?;
    match bytes.len() {
        0 => Ok(Value::Null),
        20 => Ok(hex(bytes)),
        n => bail!("an address of {n} bytes"),
    }
}

/// A stored header as an RPC would give it (its extra data as stored).
fn frozen_header(encoded: &[u8], hash: B256) -> Result<Value> {
    let items = rlp_items(encoded)?;
    let mut header = serde_json::Map::new();
    let names: &[&str] = match items.len() {
        10 => &["parentHash", "miner", "stateRoot", "transactionsRoot", "receiptsRoot", "logsBloom", "number", "gasUsed", "timestamp", "extraData"],
        15 | 16 => &[
            "parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot", "receiptsRoot", "logsBloom", "difficulty",
            "number", "gasLimit", "gasUsed", "timestamp", "extraData", "mixHash", "nonce", "baseFeePerGas",
        ],
        n => bail!("a header of {n} fields"),
    };
    for (name, item) in names.iter().zip(&items) {
        let value = match *name {
            "miner" => rlp_address(item)?,
            "difficulty" | "number" | "gasLimit" | "gasUsed" | "timestamp" | "baseFeePerGas" => rlp_quantity(item)?,
            _ => hex(rlp_bytes(item)?),
        };
        header.insert((*name).to_owned(), value);
    }
    header.insert("hash".into(), Value::String(hash.to_string()));
    Ok(Value::Object(header))
}

/// An access list as stored, as an RPC would give it.
fn access_list_json(item: &[u8]) -> Result<Value> {
    let list = <alloy_eips::eip2930::AccessList as alloy_rlp::Decodable>::decode(&mut &item[..])?;
    Ok(serde_json::to_value(list)?)
}

/// A stored transaction (its encoding under the block's root) as an RPC would give it, less its
/// sender (which the check recovers).
fn frozen_transaction(item: &[u8]) -> Result<(Value, u8)> {
    let mut tx = serde_json::Map::new();
    let mut put = |name: &str, value: Value| {
        tx.insert(name.to_owned(), value);
    };
    let (ty, encoding, fields) = if item.first().is_some_and(|b| *b >= 0xc0) {
        (0u8, item, rlp_items(item)?)
    } else {
        let typed = rlp_bytes(item)?;
        let (&ty, rest) = typed.split_first().ok_or_else(|| eyre!("an empty typed transaction"))?;
        (ty, typed, rlp_items(rest)?)
    };
    put("hash", Value::String(keccak256(encoding).to_string()));
    put("type", Value::String(format!("{ty:#x}")));
    let names: &[&str] = match (ty, fields.len()) {
        (0, 9) => &["nonce", "gasPrice", "gas", "to", "value", "input", "v", "r", "s"],
        (0, 12) => &["nonce", "gasPrice", "gas", "feeCurrency", "gatewayFeeRecipient", "gatewayFee", "to", "value", "input", "v", "r", "s"],
        (0x01, 11) => &["chainId", "nonce", "gasPrice", "gas", "to", "value", "input", "accessList", "v", "r", "s"],
        (0x02, 12) => &["chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas", "to", "value", "input", "accessList", "v", "r", "s"],
        (0x7c, 15) => &[
            "chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas", "feeCurrency", "gatewayFeeRecipient", "gatewayFee",
            "to", "value", "input", "accessList", "v", "r", "s",
        ],
        (0x7b, 13) => &[
            "chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas", "to", "value", "input", "accessList", "feeCurrency",
            "v", "r", "s",
        ],
        (0x7a, 14) => &[
            "chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas", "to", "value", "input", "accessList", "feeCurrency",
            "maxFeeInFeeCurrency", "v", "r", "s",
        ],
        (ty, n) => bail!("a transaction of type {ty:#x} with {n} fields"),
    };
    for (name, field) in names.iter().zip(&fields) {
        let value = match *name {
            "to" | "feeCurrency" | "gatewayFeeRecipient" => rlp_address(field)?,
            "input" => hex(rlp_bytes(field)?),
            "accessList" => access_list_json(field)?,
            _ => rlp_quantity(field)?,
        };
        put(name, value);
    }
    if ty == 0 {
        put("ethCompatible", Value::Bool(fields.len() == 9));
    }
    Ok((Value::Object(tx), ty))
}

/// A stored receipt (`[status, cumulative gas, logs]`, or the older stored forms that also kept
/// the bloom, the transaction's hash, the contract and the gas) as an RPC would give it.
fn frozen_receipt(item: &[u8], tx_hash: B256, ty: u8) -> Result<Value> {
    let fields = rlp_items(item)?;
    let (status, cumulative, logs) = match fields.len() {
        3 => (fields[0], fields[1], fields[2]),
        // (v4: status, gas, tx hash, contract, logs, gas used; v3 adds the bloom after the gas)
        6 => (fields[0], fields[1], fields[4]),
        7 => (fields[0], fields[1], fields[5]),
        n => bail!("a stored receipt of {n} fields"),
    };
    let status = rlp_bytes(status)?;
    ensure!(status.len() <= 1, "a receipt with a post-state root");
    let logs = rlp_items(logs)?
        .into_iter()
        .map(|log| {
            let fields = rlp_items(log)?;
            ensure!(fields.len() >= 3, "a stored log of {} fields", fields.len());
            let topics = rlp_items(fields[1])?.into_iter().map(|t| Ok(hex(rlp_bytes(t)?))).collect::<Result<Vec<_>>>()?;
            Ok(serde_json::json!({
                "address": rlp_address(fields[0])?,
                "topics": topics,
                "data": hex(rlp_bytes(fields[2])?),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(serde_json::json!({
        "transactionHash": tx_hash.to_string(),
        "type": format!("{ty:#x}"),
        "status": if status == [1] { "0x1" } else { "0x0" },
        "cumulativeGasUsed": rlp_quantity(cumulative)?,
        "logs": logs,
    }))
}

impl LegacyBlocks for CeloL1 {
    /// celo-blockchain's freezer: headers in Celo's forms, bodies `[transactions, randomness,
    /// epoch SNARK data]`, receipts in their stored form (the block receipt last). Each is turned
    /// into what an RPC gives and checked as [`Self::rpc_block`] checks.
    fn frozen_block(
        &self,
        chain_id: ChainId,
        number: u64,
        hash: B256,
        header: &[u8],
        body: &[u8],
        receipts: &[u8],
    ) -> Result<CheckedBlock> {
        let mut block = frozen_header(header, hash)?;
        let body = rlp_items(body)?;
        let txs = body.first().map(|txs| rlp_items(txs)).transpose()?.unwrap_or_default();
        let (txs, types): (Vec<Value>, Vec<u8>) = txs.into_iter().map(frozen_transaction).collect::<Result<Vec<_>>>()?.into_iter().unzip();
        let stored = rlp_items(receipts)?;
        let mut cumulative_before = U256::ZERO;
        let mut json_receipts = Vec::with_capacity(stored.len());
        for (i, item) in stored.iter().enumerate() {
            let (tx_hash, ty) = match txs.get(i) {
                Some(tx) => (b256(tx, "hash")?, types[i]),
                None => (hash, 0),
            };
            let mut receipt = frozen_receipt(item, tx_hash, ty)?;
            let cumulative = num(&receipt, "cumulativeGasUsed")?;
            receipt["gasUsed"] = Value::String(format!("{:#x}", cumulative.saturating_sub(cumulative_before)));
            cumulative_before = cumulative;
            json_receipts.push(receipt);
        }
        block["transactions"] = Value::Array(txs);
        let checked = self.rpc_block(chain_id, &block, &json_receipts)?;
        ensure!(checked.block.header.number == number, "the freezer's block {number} is block {}", checked.block.header.number);
        Ok(checked)
    }

    fn rpc_block(&self, chain_id: ChainId, block: &Value, receipts: &[Value]) -> Result<CheckedBlock> {
        let number = u64_field(block, "number")?;
        let hash = header_hash(block)?;
        let given = b256(block, "hash")?;
        ensure!(hash == given, "block {number}'s header hashes to {hash}, not to its hash {given}");
        let parent_hash = b256(block, "parentHash")?;

        let txs = field(block, "transactions")?.as_array().ok_or_else(|| eyre!("transactions"))?;
        let mut encoded = Vec::with_capacity(txs.len());
        let mut signers = Vec::with_capacity(txs.len());
        for tx in txs {
            let (bytes, signer) = transaction(self.chain_id, tx)?;
            encoded.push(bytes);
            signers.push(signer);
        }
        let root = ordered_trie_root_with_encoder(&encoded, |tx, buf| buf.extend_from_slice(tx));
        let tx_root = b256(block, "transactionsRoot")?;
        ensure!(root == tx_root, "block {number}'s transactions hash to {root}, not to its root {tx_root}");

        // its receipts, and one more for its system calls' logs
        let system = match receipts.len().checked_sub(txs.len()) {
            Some(0) => None,
            Some(1) => {
                let last = receipts.last().expect("one more receipt");
                ensure!(b256(last, "transactionHash")? == hash, "block {number}'s extra receipt isn't its block receipt");
                Some(last)
            }
            _ => bail!("block {number} has {} transactions but {} receipts", txs.len(), receipts.len()),
        };
        let receipt_logs = receipts.iter().map(logs).collect::<Result<Vec<_>>>()?;
        let encoded = receipts
            .iter()
            .zip(&receipt_logs)
            .map(|(receipt, logs)| receipt_encoding(receipt, logs))
            .collect::<Result<Vec<_>>>()?;
        let root = ordered_trie_root_with_encoder(&encoded, |r, buf| buf.extend_from_slice(r));
        let receipts_root = b256(block, "receiptsRoot")?;
        ensure!(root == receipts_root, "block {number}'s receipts hash to {root}, not to its root {receipts_root}");

        let mut log_index = 0u32;
        let mut entries = |logs: &[Log]| -> Vec<LogEntry> {
            logs.iter()
                .map(|log| {
                    let entry =
                        LogEntry { index: log_index, address: log.address, topics: log.topics().to_vec(), data: log.data.data.clone() };
                    log_index += 1;
                    entry
                })
                .collect()
        };
        let mut executed = Vec::with_capacity(receipts.len());
        for (index, ((tx, receipt), signer)) in txs.iter().zip(receipts).zip(signers).enumerate() {
            let tx_hash = b256(tx, "hash")?;
            ensure!(b256(receipt, "transactionHash")? == tx_hash, "block {number}'s receipts are out of order");
            let success = !num(receipt, "status")?.is_zero();
            let to = address(tx, "to")?;
            executed.push(ExecutedTx {
                hash: tx_hash,
                index: index as u32,
                from: signer,
                to,
                // a successful creation's contract, at its sender's nonce
                created: (to.is_none() && success).then(|| signer.create(u64_field(tx, "nonce").unwrap_or_default())),
                value: num(tx, "value")?,
                success,
                mint: None,
                gas_used: opt(receipt, "gasUsed").map(quantity).transpose()?.unwrap_or_default().saturating_to(),
                effective_gas_price: opt(receipt, "effectiveGasPrice").or_else(|| opt(tx, "gasPrice")).map(quantity).transpose()?,
                blob_gas_used: 0,
                blob_gas_price: None,
                logs: entries(&receipt_logs[index]),
                extra_fees: Vec::new(),
            });
        }
        if system.is_some() {
            executed.push(ExecutedTx {
                hash,
                index: txs.len() as u32,
                success: true,
                logs: entries(receipt_logs.last().expect("the block receipt's logs")),
                ..ExecutedTx::default()
            });
        }
        let block = ExecutedBlock {
            chain_id,
            header: Header {
                number,
                hash,
                parent_hash,
                timestamp: u64_field(block, "timestamp")?,
                coinbase: address(block, "miner")?.unwrap_or_default(),
                // (a header's own: before Gingerbread, Celo's RPC gives the gas price minimum,
                // which no header held)
                base_fee: if post_gingerbread(block)? { opt(block, "baseFeePerGas").map(quantity).transpose()? } else { None },
                difficulty: num_or_zero(block, "difficulty")?,
                extra_data: hex_bytes(field(block, "extraData")?)?,
            },
            txs: executed,
            ..ExecutedBlock::default()
        };
        Ok(CheckedBlock { hash, parent_hash, block })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(number: u64) -> Option<Value> {
        let path = format!("{}/tests/fixtures/l1/{number}.json.zst", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(path).ok()?;
        Some(serde_json::from_slice(&zstd::decode_all(&bytes[..]).unwrap()).unwrap())
    }

    /// Celo L1 blocks as forno's Celo L1 node serves them check by Celo L1's rules: their hashes,
    /// transaction and receipt roots, and senders.
    #[test]
    fn celo_l1_blocks_check() {
        let codec = CeloL1 { chain_id: CELO_MAINNET };
        let mut checked = 0;
        for number in [0u64, 1, 10_000_000, 12_000_000, 21_000_000, 25_000_000, 25_920_000, 31_056_499] {
            let Some(json) = fixture(number) else { continue };
            let receipts = json["receipts"].as_array().cloned().unwrap_or_default();
            let block = codec.rpc_block(ChainId::evm(CELO_MAINNET), &json["block"], &receipts).unwrap_or_else(|e| panic!("block {number}: {e:#}"));
            assert_eq!(block.block.header.number, number);
            if number == 0 {
                assert_eq!(block.hash, mainnet_history().genesis_hash);
            }
            if number == crate::node::cel2::CEL2_BLOCK - 1 {
                assert_eq!(block.hash, crate::node::cel2::CEL2_HEADER.parent_hash);
            }
            checked += 1;
        }
        assert!(checked >= 6, "only {checked} fixtures");
    }

    /// The same blocks as forno's op-geth serves Celo L1's history (no `ethCompatible` on some
    /// legacy transactions, Ethereum's header fields zeroed before Gingerbread).
    #[test]
    fn op_geth_shaped_blocks_check() {
        let codec = CeloL1 { chain_id: CELO_MAINNET };
        for number in [8_000_000u64, 17_000_000, 22_000_000] {
            let path = format!("{}/tests/fixtures/l1/opgeth-{number}.json.zst", env!("CARGO_MANIFEST_DIR"));
            let json: Value = serde_json::from_slice(&zstd::decode_all(&std::fs::read(path).unwrap()[..]).unwrap()).unwrap();
            let receipts = json["receipts"].as_array().cloned().unwrap_or_default();
            codec.rpc_block(ChainId::evm(CELO_MAINNET), &json["block"], &receipts).unwrap_or_else(|e| panic!("block {number}: {e:#}"));
        }
    }

    /// A block as celo-blockchain's freezer stores it: its header unfiltered, its body
    /// `[transactions, randomness, epoch SNARK data]`, its receipts in their stored form.
    fn stored(json: &Value) -> (B256, Vec<u8>, Vec<u8>, Vec<u8>) {
        let block = &json["block"];
        let header = header_rlp(block, false).unwrap();
        let mut txs = Vec::new();
        for tx in block["transactions"].as_array().unwrap() {
            let (encoded, _) = transaction(CELO_MAINNET, tx).unwrap();
            if encoded[0] >= 0xc0 {
                txs.extend_from_slice(&encoded);
            } else {
                Bytes::from(encoded).encode(&mut txs);
            }
        }
        let mut body = list(&txs);
        body.extend_from_slice(&list(&[]));
        body.extend_from_slice(&list(&[]));
        let body = list(&body);
        let mut receipts = Vec::new();
        for receipt in json["receipts"].as_array().unwrap() {
            let mut fields = Vec::new();
            if num(receipt, "status").unwrap().is_zero() {
                fields.put_u8(alloy_rlp::EMPTY_STRING_CODE);
            } else {
                fields.put_u8(0x01);
            }
            u64_field(receipt, "cumulativeGasUsed").unwrap().encode(&mut fields);
            logs(receipt).unwrap().encode(&mut fields);
            receipts.extend_from_slice(&list(&fields));
        }
        (b256(block, "hash").unwrap(), header, body, list(&receipts))
    }

    /// Blocks read from a freezer check, and are the blocks the RPCs give.
    #[test]
    fn stored_blocks_read_back() {
        let codec = CeloL1 { chain_id: CELO_MAINNET };
        let chain = ChainId::evm(CELO_MAINNET);
        for number in [0u64, 10_000_000, 12_000_000, 21_000_000, 25_000_000, 25_920_000, 31_056_499] {
            let Some(json) = fixture(number) else { continue };
            let receipts = json["receipts"].as_array().cloned().unwrap_or_default();
            let from_rpc = codec.rpc_block(chain, &json["block"], &receipts).unwrap();
            let (hash, header, body, stored_receipts) = stored(&json);
            let from_freezer = codec
                .frozen_block(chain, number, hash, &header, &body, &stored_receipts)
                .unwrap_or_else(|e| panic!("block {number}: {e:#}"));
            assert_eq!(from_freezer.hash, from_rpc.hash);
            let (a, b) = (&from_freezer.block, &from_rpc.block);
            assert_eq!(a.header, b.header, "block {number}");
            assert_eq!(a.txs.len(), b.txs.len());
            for (x, y) in a.txs.iter().zip(&b.txs) {
                assert_eq!((x.hash, x.from, x.to, x.created, x.value, x.success, x.gas_used), (y.hash, y.from, y.to, y.created, y.value, y.success, y.gas_used));
                assert_eq!(x.logs, y.logs);
            }
        }
    }

    #[test]
    fn an_empty_aggregated_seal_is_four_bytes() {
        let mut out = Vec::new();
        let payload = {
            let mut p = Vec::new();
            U256::ZERO.encode(&mut p);
            Bytes::new().encode(&mut p);
            U256::ZERO.encode(&mut p);
            p
        };
        RlpHeader { list: true, payload_length: payload.len() }.encode(&mut out);
        out.extend_from_slice(&payload);
        assert_eq!(out, EMPTY_AGGREGATED_SEAL);
    }
}
