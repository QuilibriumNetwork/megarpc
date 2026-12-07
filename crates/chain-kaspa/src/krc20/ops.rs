//! A chain block's KRC-20 operations, prepared as Kasplex's node prepares them (its
//! `explorer/script.go`: `parseOpData`, `parsePayloadOpData`, `ParseOpDataList` and the
//! validators, under the rules in force since DAA score 408,300,500), ported from go-krc20d
//! (github.com/kasplex/go-krc20d, 6d21c86); Copyright (c) 2024 Kasplex, MIT license.
//!
//! For each accepted transaction, in order:
//! 1. Each input spending a P2SH output by its redeem script that carries a `kasplex` envelope
//!    is a candidate; so is the transaction's payload, if it is a JSON object.
//! 2. Each candidate's contract (`KRC-20_<op>`) runs `init`, which says what the operation needs:
//!    its parameters and their rules, the state keys it reads and writes, its least fee, and
//!    whether it recycles (a `send`). Only the first input's operation counts, besides recycling
//!    ones from any input; a payload operation replaces the first input's unless one recycles.
//! 3. Each operation is numbered: the block's DAA score × 10,000 plus its place.

use std::collections::BTreeMap;

use bstr::{BString, ByteSlice};

use super::address::Prefix;
use super::json::{self, Value};
use super::lua::{Contracts, Fields, Session, fields};
use super::script;
use super::state;

/// The largest amount an operation may name.
const MAX_AMOUNT: &str = "99999999999999999999999999999999";
/// Parameters whose operation is ignored if they aren't strings.
const FORCED_STRINGS: [&str; 13] =
    ["from", "to", "tick", "max", "lim", "pre", "dec", "amt", "utxo", "price", "mod", "name", "ca"];

/// The accepting chain block.
#[derive(Clone, Debug)]
pub(crate) struct BlockInfo {
    pub daa_score: u64,
    pub hash: String,
    /// Milliseconds.
    pub timestamp: u64,
}

/// An input, as Kaspa's RPC shows it with the output it spends.
#[derive(Clone, Debug)]
pub(crate) struct Input {
    pub prev_tx_id: String,
    pub prev_index: u32,
    pub signature_script: String,
    pub amount: u64,
    pub spk_version: u16,
    pub spk: String,
    pub spk_type: &'static str,
    pub address: String,
}

#[derive(Clone, Debug)]
pub(crate) struct Output {
    pub amount: u64,
    pub spk: String,
    pub spk_type: &'static str,
    pub address: String,
}

/// An accepted transaction, as Kasplex reads it.
#[derive(Clone, Debug)]
pub(crate) struct Tx {
    /// Its place among the chain block's accepted transactions.
    pub index: u32,
    pub id: String,
    pub hash: String,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub payload: Vec<u8>,
}

/// One operation, ready to run.
#[derive(Clone, Debug)]
pub(crate) struct Op {
    pub tx_index: u32,
    pub tx_id: String,
    pub block: Fields,
    pub tx: Fields,
    pub inputs: Vec<Fields>,
    pub outputs: Vec<Fields>,
    /// What `init` returned of the operation, with its score.
    pub op: Fields,
    pub scripts: Vec<Script>,
}

/// One of an operation's calls (an input's, or the payload's).
#[derive(Clone, Debug)]
pub(crate) struct Script {
    /// The input it came from (0 for the payload).
    pub index: usize,
    pub params: Fields,
    /// The state keys it reads (`r`) and writes (`w`).
    pub key_rules: Fields,
}

fn s(v: &str) -> BString {
    BString::from(v)
}

fn get<'a>(f: &'a Fields, k: &str) -> Option<&'a BString> {
    f.get(k.as_bytes())
}

/// `validateAscii`: empty, or ASCII (Go ranges over runes, so invalid UTF-8 isn't).
fn validate_ascii(v: &mut BString) -> bool {
    if v.is_ascii() {
        return true;
    }
    v.clear();
    false
}

/// `validateP`.
fn validate_p(v: &mut BString) -> bool {
    *v = BString::from(go_to_upper(v));
    if v.as_slice() != b"KRC-20" {
        v.clear();
        return false;
    }
    true
}

/// `validateOp`.
fn validate_op(v: &mut BString) -> bool {
    *v = BString::from(go_to_lower(v));
    if v.is_empty() || v.len() > 16 {
        v.clear();
        return false;
    }
    validate_ascii(v)
}

/// `validateTick`: four to six letters, upper-cased.
pub(crate) fn validate_tick(v: &mut BString) -> bool {
    *v = BString::from(go_to_upper(v));
    if !(4..=6).contains(&v.len()) || !v.iter().all(u8::is_ascii_uppercase) {
        v.clear();
        return false;
    }
    true
}

/// `validateTxId`: 64 hex digits, lower-cased.
fn validate_txid(v: &mut BString) -> bool {
    *v = BString::from(go_to_lower(v));
    if v.len() != 64 || !v.iter().all(u8::is_ascii_hexdigit) {
        v.clear();
        return false;
    }
    true
}

/// `validateTickTxId`: a transaction id if 64 bytes long, else a tick.
fn validate_tick_txid(v: &mut BString) -> bool {
    if v.len() != 64 { validate_tick(v) } else { validate_txid(v) }
}

/// `validateAmount`: a canonical decimal from 1 to [`MAX_AMOUNT`].
fn validate_amount(v: &mut BString) -> bool {
    if v.is_empty() {
        *v = s("0");
        return false;
    }
    let Some(n) = go_big_int(v) else {
        *v = s("0");
        return false;
    };
    if n.to_string().as_bytes() != v.as_slice() || n.sign() != num_bigint::Sign::Plus {
        *v = s("0");
        return false;
    }
    let max: num_bigint::BigInt = MAX_AMOUNT.parse().expect("a number");
    if n > max {
        *v = s(MAX_AMOUNT);
        return false;
    }
    true
}

/// `validateDec`: 0 to 18, canonical; 8 otherwise.
fn validate_dec(v: &mut BString) -> bool {
    let ok = std::str::from_utf8(v).ok().and_then(|t| t.parse::<i64>().ok().map(|n| (t, n))).is_some_and(|(t, n)| {
        // Go's Atoi takes a sign; a canonical number is what Itoa writes back.
        n.to_string() == t && (0..=18).contains(&n)
    });
    if !ok {
        *v = s("8");
    }
    ok
}

/// `validateAddr`.
fn validate_addr(v: &mut BString, prefix: Prefix) -> bool {
    if !validate_ascii(v) {
        return false;
    }
    if !prefix.verify(v) {
        v.clear();
        return false;
    }
    true
}

/// Go's `big.Int.SetString(s, 10)`: an optional sign, then digits (underscores between digits
/// are allowed only with a base prefix, so not here).
fn go_big_int(v: &[u8]) -> Option<num_bigint::BigInt> {
    let t = std::str::from_utf8(v).ok()?;
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse().ok()
}

/// Go's `strings.ToUpper`: Unicode-aware for valid UTF-8, bytes kept where it isn't.
fn go_to_upper(v: &[u8]) -> Vec<u8> {
    if v.is_ascii() {
        return v.to_ascii_uppercase();
    }
    v.chars().collect::<String>().to_uppercase().into_bytes()
}

fn go_to_lower(v: &[u8]) -> Vec<u8> {
    if v.is_ascii() {
        return v.to_ascii_lowercase();
    }
    v.chars().collect::<String>().to_lowercase().into_bytes()
}

/// `validateBy`: applies a check to a field if present, writing back what it leaves.
fn validate_by(f: &mut Fields, key: &str, check: impl FnOnce(&mut BString) -> bool) -> bool {
    let Some(v) = f.get_mut(key.as_bytes()) else { return false };
    check(v)
}

fn input_fields(inputs: &[Input]) -> Vec<Fields> {
    inputs
        .iter()
        .map(|i| {
            let mut f = Fields::new();
            f.insert(s("prevTxId"), s(&i.prev_tx_id));
            f.insert(s("prevIndex"), s(&i.prev_index.to_string()));
            f.insert(s("amount"), s(&i.amount.to_string()));
            f.insert(s("spk"), s(&i.spk));
            f.insert(s("type"), s(i.spk_type));
            f.insert(s("address"), s(&i.address));
            f
        })
        .collect()
}

fn output_fields(outputs: &[Output]) -> Vec<Fields> {
    outputs
        .iter()
        .map(|o| {
            fields([
                ("amount", o.amount.to_string().as_str()),
                ("spk", &o.spk),
                ("type", o.spk_type),
                ("address", &o.address),
            ])
        })
        .collect()
}

/// The parameters an operation's JSON gives, as strings: `None` if it isn't a JSON object, or
/// a field that must be a string isn't (with `strict`, the payload's rule: any field).
fn params(json_text: &[u8], strict: bool) -> Option<Fields> {
    let mut last: BTreeMap<Vec<u8>, Value> = BTreeMap::new();
    for (k, v) in json::parse_object(json_text)? {
        last.insert(k, v);
    }
    let mut out = Fields::new();
    for (k, v) in last {
        match v {
            Value::String(text) => {
                out.insert(BString::from(k), BString::from(text));
            }
            Value::Null if strict => {
                out.insert(BString::from(k), BString::default());
            }
            _ if strict => return None,
            _ if FORCED_STRINGS.iter().any(|f| f.as_bytes() == k.as_slice()) => return None,
            _ => {}
        }
    }
    Some(out)
}

/// The checks every candidate passes before its `init` runs.
fn check_params(p: &mut Fields) -> bool {
    if !validate_by(p, "p", validate_p) || !validate_by(p, "op", validate_op) {
        return false;
    }
    if get(p, "to").is_some_and(|t| !t.is_empty()) && !validate_by(p, "to", validate_ascii) {
        return false;
    }
    validate_by(p, "tick", validate_tick_txid);
    validate_by(p, "ca", validate_txid);
    true
}

/// A candidate's `init` call.
struct Call {
    session: Session,
}

/// One transaction's candidates: its inputs' reveals in order, then its payload's.
fn candidates(tx: &Tx, block: &BlockInfo, prefix: Prefix) -> (Vec<Call>, Option<Call>) {
    let inputs = input_fields(&tx.inputs);
    let outputs = output_fields(&tx.outputs);
    let amount_in: u64 = tx.inputs.iter().map(|i| i.amount).fold(0, u64::wrapping_add);
    let amount_out: u64 = tx.outputs.iter().map(|o| o.amount).fold(0, u64::wrapping_add);
    let fee = amount_in.saturating_sub(amount_out);
    let testnet = if prefix.testnet { "1" } else { "" };
    let block_fields = fields([
        ("daaScore", block.daa_score.to_string().as_str()),
        ("hash", &block.hash),
        ("timestamp", &block.timestamp.to_string()),
    ]);
    let tx_fields = fields([("id", tx.id.as_str()), ("hash", &tx.hash), ("fee", &fee.to_string())]);
    let session = |op: Fields, params: Fields| Session {
        block: block_fields.clone(),
        tx: tx_fields.clone(),
        tx_inputs: inputs.clone(),
        tx_outputs: outputs.clone(),
        op,
        op_params: params,
        ..Default::default()
    };
    let mut calls = Vec::new();
    if !tx.inputs.is_empty() {
        for (i, input) in tx.inputs.iter().enumerate() {
            if !script::bound_p2sh(&input.signature_script, input.spk_version, &input.spk) {
                continue;
            }
            let Some(revealed) = script::reveal(&input.signature_script, prefix) else { continue };
            if revealed.from.is_empty() {
                continue;
            }
            let Some(mut p) = params(&revealed.json, false) else { continue };
            p.insert(s("from"), s(&revealed.from));
            if !check_params(&mut p) {
                continue;
            }
            let spk_from = if i == 0 { revealed.check_script } else { String::new() };
            let op = fields([("index", i.to_string().as_str()), ("spkFrom", &spk_from), ("testnet", testnet)]);
            calls.push(Call { session: session(op, p) });
        }
    }
    let payload = (|| {
        if tx.payload.is_empty() || tx.inputs.is_empty() {
            return None;
        }
        let mut p = params(&tx.payload, true)?;
        let first = &tx.inputs[0];
        let spk_from = if first.spk_type == "scripthash" {
            script::signer(&first.signature_script).map(|s| s.check_script).unwrap_or_default()
        } else {
            first.spk.clone()
        };
        p.insert(s("from"), s(&first.address));
        if !check_params(&mut p) {
            return None;
        }
        let op = fields([("index", "0"), ("spkFrom", spk_from.as_str()), ("isPayload", "1"), ("testnet", testnet)]);
        Some(Call { session: session(op, p) })
    })();
    (calls, payload)
}

/// What an `init` gave, once checked: the operation's fields, its parameters, and the state
/// keys it may use.
struct Init {
    op: Fields,
    params: Fields,
    key_rules: Fields,
}

/// Runs a candidate's `init` and applies Kasplex's checks to what it returns.
fn init(call: &Call, contracts: &Contracts, prefix: Prefix) -> Option<Init> {
    let p = &call.session.op_params;
    let name = [get(p, "p")?.as_slice(), b"_", get(p, "op")?.as_slice()].concat();
    let r = contracts.get(&name)?.call("init", &call.session).ok()?;
    let mut op = r.op.unwrap_or_default();
    let session_op = &call.session.op;
    op.insert(s("spkFrom"), get(session_op, "spkFrom").cloned().unwrap_or_default());
    op.insert(s("testnet"), get(session_op, "testnet").cloned().unwrap_or_default());
    let mut fee_least = get(&op, "feeLeast").cloned().unwrap_or_default();
    validate_amount(&mut fee_least);
    op.insert(s("feeLeast"), fee_least);
    let recycles = get(&op, "isRecycle").is_some_and(|v| v == "1");
    if get(session_op, "index").is_none_or(|i| i != "0") && !recycles {
        return None;
    }
    if get(session_op, "isPayload").is_some_and(|v| v == "1") && recycles {
        return None;
    }
    // `validateStateKey`: any declared keys at all, of which the valid ones (bar statistics,
    // which only Kasplex's own counters read) are what the call may use.
    let declared = r.key_rules.unwrap_or_default();
    if declared.is_empty() {
        return None;
    }
    let key_rules: Fields = declared
        .into_iter()
        .filter(|(k, v)| state::is_declarable(k) && (v == "w" || v == "r") && state::kind(k) != state::STATS)
        .collect();
    let mut params = r.op_params.unwrap_or_default();
    for (k, rule) in r.op_rules.unwrap_or_default() {
        let rule: Vec<u8> = rule.iter().copied().filter(|&b| b != b' ').collect();
        let parts: Vec<&[u8]> = rule.split(|&b| b == b',').collect();
        let kind = parts[0];
        let required = !(parts.len() > 1 && parts[1] == b"o");
        let mut target = match params.get(&k).or_else(|| p.get(&k)) {
            Some(v) => v.clone(),
            None if required => s("_nil"),
            None => BString::default(),
        };
        let mut ignored = false;
        let pass = if target == "_nil" || (k == "tick" && !matches!(kind, b"tick" | b"txid" | b"ticktxid")) {
            false
        } else {
            match kind {
                b"tick" => validate_tick(&mut target),
                b"txid" => validate_txid(&mut target),
                b"ticktxid" => validate_tick_txid(&mut target),
                b"addr" => validate_addr(&mut target, prefix),
                b"amt" => validate_amount(&mut target),
                b"dec" => validate_dec(&mut target),
                b"ascii" => validate_ascii(&mut target),
                _ => {
                    ignored = true;
                    true
                }
            }
        };
        if !pass && required {
            return None;
        }
        if !ignored && !target.is_empty() {
            params.insert(k, target);
        } else {
            params.remove(&k);
        }
    }
    for k in ["p", "op", "from"] {
        params.insert(s(k), get(p, k).cloned().unwrap_or_default());
    }
    Some(Init { op, params, key_rules })
}

/// Where a block's operation numbering continues: the last DAA score numbered and the next
/// number (Kasplex numbers on across blocks of the same DAA score).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Numbering {
    pub daa_score: u64,
    pub next: u64,
}

/// A chain block's operations, numbered.
pub(crate) fn prepare(
    block: &BlockInfo,
    txs: &[Tx],
    contracts: &Contracts,
    prefix: Prefix,
    numbering: &mut Numbering,
) -> Vec<Op> {
    let mut ops = Vec::new();
    for tx in txs {
        let (calls, payload) = candidates(tx, block, prefix);
        let mut op: Option<Op> = None;
        for call in &calls {
            let Some(r) = init(call, contracts, prefix) else { continue };
            let index = get(&call.session.op, "index").and_then(|i| i.to_str().ok()?.parse().ok()).unwrap_or(0);
            let recycles = get(&r.op, "isRecycle").is_some_and(|v| v == "1");
            let entry = op.get_or_insert_with(|| Op {
                tx_index: tx.index,
                tx_id: tx.id.clone(),
                block: call.session.block.clone(),
                tx: call.session.tx.clone(),
                inputs: call.session.tx_inputs.clone(),
                outputs: call.session.tx_outputs.clone(),
                op: r.op.clone(),
                scripts: Vec::new(),
            });
            entry.scripts.push(Script { index, params: r.params, key_rules: r.key_rules });
            if recycles {
                entry.op.insert(s("isRecycle"), s("1"));
            }
        }
        if let Some(call) = &payload
            && let Some(r) = init(call, contracts, prefix)
            && !op.as_ref().is_some_and(|o| get(&o.op, "isRecycle").is_some_and(|v| v == "1"))
        {
            op = Some(Op {
                tx_index: tx.index,
                tx_id: tx.id.clone(),
                block: call.session.block.clone(),
                tx: call.session.tx.clone(),
                inputs: call.session.tx_inputs.clone(),
                outputs: call.session.tx_outputs.clone(),
                op: r.op,
                scripts: vec![Script { index: 0, params: r.params, key_rules: r.key_rules }],
            });
        }
        if let Some(mut op) = op {
            if numbering.daa_score != block.daa_score {
                *numbering = Numbering { daa_score: block.daa_score, next: block.daa_score * 10_000 };
            }
            op.op.insert(s("score"), s(&numbering.next.to_string()));
            numbering.next += 1;
            ops.push(op);
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_normalize_as_kasplex_does() {
        let mut v = s("nacho");
        assert!(validate_tick(&mut v));
        assert_eq!(v, "NACHO");
        let mut v = s("NACH0");
        assert!(!validate_tick(&mut v));
        assert_eq!(v, "");
        let mut v = s("0012");
        assert!(!validate_amount(&mut v));
        assert_eq!(v, "0");
        let mut v = s("100000000000000000000000000000000");
        assert!(!validate_amount(&mut v));
        assert_eq!(v, MAX_AMOUNT);
        let mut v = s("+5");
        assert!(!validate_amount(&mut v));
        let mut v = s("18");
        assert!(validate_dec(&mut v));
        let mut v = s("19");
        assert!(!validate_dec(&mut v));
        assert_eq!(v, "8");
        let mut v = s("krc-20");
        assert!(validate_p(&mut v));
        assert_eq!(v, "KRC-20");
    }

    #[test]
    fn operation_json_follows_kasplex_types() {
        let p = params(br#"{"p":"krc-20","op":"mint","tick":"KASP","extra":5}"#, false).unwrap();
        assert_eq!(p.len(), 3);
        assert!(params(br#"{"p":"krc-20","op":"mint","amt":5}"#, false).is_none());
        // The payload's JSON must be all strings (or null).
        assert!(params(br#"{"p":"krc-20","extra":5}"#, true).is_none());
        assert_eq!(params(br#"{"p":"krc-20","to":null}"#, true).unwrap().get(b"to".as_slice()).unwrap(), "");
    }
}
