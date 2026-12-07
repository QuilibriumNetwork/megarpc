//! KRC-20's state rows: Kasplex's forms of them, and megarpc's.
//!
//! Kasplex keys a row by its kind and parts (`stbalance_<address>_<tick>`, `sttoken_<tick>`, …)
//! and stores it as the JSON of its record. A contract sees a row as string fields, decoded as
//! Kasplex's `ConvStateToStringMap` does; a row written back is encoded as its
//! `ConvStateToKvRow` does, and that encoding (`key=json`) is what Kasplex's state commitment
//! hashes. Both are ported from go-krc20d (github.com/kasplex/go-krc20d, 6d21c86,
//! `storage/convert.go`); Copyright (c) 2024 Kasplex, MIT license.
//!
//! megarpc stores a balance row (the 29.7M rows that are nearly all of the state) in a compact
//! form that keeps exactly what its decoded fields are, keyed by the address's version and
//! payload, then the tick, so an account's balances are one prefix. Every other row is kept as
//! Kasplex keys and writes it.

use alloy_primitives::U256;
use bstr::{BString, ByteSlice};

use super::address::Prefix;
use super::json::{self, Field};
use super::lua::Fields;

pub(crate) const TOKEN: &[u8] = b"sttoken";
pub(crate) const BALANCE: &[u8] = b"stbalance";
pub(crate) const MARKET: &[u8] = b"stmarket";
pub(crate) const BLACKLIST: &[u8] = b"stblacklist";
pub(crate) const CONTRACT: &[u8] = b"stcontract";
pub(crate) const STATS: &[u8] = b"ststats";
const PREFIXES: [&[u8]; 6] = [TOKEN, BALANCE, MARKET, BLACKLIST, CONTRACT, STATS];

/// A key's kind: the part before its first `_`.
pub(crate) fn kind(key: &[u8]) -> &[u8] {
    &key[..key.find_byte(b'_').unwrap_or(key.len())]
}

/// Whether a key names a state row a contract may declare (a known kind and a part after it).
pub(crate) fn is_declarable(key: &[u8]) -> bool {
    key.find_byte(b'_').is_some() && PREFIXES.contains(&kind(key))
}

/// Whether a key from Kasplex's snapshot is a state row (Kasplex's `CheckKeyPrefixCF`).
pub(crate) fn is_state_row(key: &[u8]) -> bool {
    PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Go's `strconv.ParseInt(s, 10, 64)` as Kasplex ignores its error: 0 for a malformed number,
/// the nearest bound for one out of range.
pub(crate) fn go_parse_int(s: &[u8]) -> i64 {
    let (negative, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    let mut v: i128 = 0;
    for &d in digits {
        v = (v * 10 + i128::from(d - b'0')).min(i128::from(i64::MAX) + 1);
    }
    if negative { (-v).max(i128::from(i64::MIN)) as i64 } else { v.min(i128::from(i64::MAX)) as i64 }
}

/// Go's `strconv.ParseUint(s, 10, 64)` as Kasplex ignores its error.
pub(crate) fn go_parse_uint(s: &[u8]) -> u64 {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    let mut v: u128 = 0;
    for &d in s {
        v = (v * 10 + u128::from(d - b'0')).min(u128::from(u64::MAX));
    }
    v as u64
}

fn get<'a>(fields: &'a Fields, name: &str) -> &'a [u8] {
    fields.get(name.as_bytes()).map_or(&[], |v| v.as_slice())
}

fn int(fields: &Fields, name: &str) -> i64 {
    go_parse_int(get(fields, name))
}

fn uint(fields: &Fields, name: &str) -> u64 {
    go_parse_uint(get(fields, name))
}

/// `ConvStateToKvRow`: a row's JSON from its fields. `Some(empty)` is a deleted row (no fields,
/// or a balance of zero and nothing locked); `None` a key of no kind Kasplex writes.
pub(crate) fn encode(key: &[u8], fields: Option<&Fields>) -> Option<Vec<u8>> {
    let Some(f) = fields.filter(|f| !f.is_empty()) else { return Some(Vec::new()) };
    let s = |n| Field::Str(n, get(f, n));
    Some(match kind(key) {
        TOKEN => json::object(&[
            s("tick"),
            s("max"),
            s("lim"),
            s("pre"),
            Field::Int("dec", int(f, "dec")),
            s("mod"),
            s("from"),
            s("to"),
            s("minted"),
            s("burned"),
            s("name"),
            s("txid"),
            Field::Uint("opadd", uint(f, "opadd")),
            Field::Uint("opmod", uint(f, "opmod")),
            Field::Int("mtsadd", int(f, "mtsadd")),
            Field::Int("mtsmod", int(f, "mtsmod")),
        ]),
        BALANCE => {
            if get(f, "balance") == b"0" && get(f, "locked") == b"0" {
                return Some(Vec::new());
            }
            json::object(&[
                s("address"),
                s("tick"),
                Field::Int("dec", int(f, "dec")),
                s("balance"),
                s("locked"),
                Field::Uint("opmod", uint(f, "opmod")),
            ])
        }
        MARKET => json::object(&[
            s("tick"),
            s("taddr"),
            s("utxid"),
            s("uaddr"),
            s("uamt"),
            s("uscript"),
            s("tamt"),
            Field::Uint("opadd", uint(f, "opadd")),
        ]),
        BLACKLIST => json::object(&[s("tick"), s("address"), Field::Uint("opadd", uint(f, "opadd"))]),
        CONTRACT => json::object(&[
            s("ca"),
            s("op"),
            Field::Bytes("code", get(f, "code")),
            Field::Bytes("bc", get(f, "bc")),
            Field::Uint("opmod", uint(f, "opmod")),
        ]),
        STATS => get(f, "data").to_vec(),
        _ => return None,
    })
}

#[derive(Debug, thiserror::Error)]
#[error("state row {key}: {why}")]
pub struct DecodeError {
    key: BString,
    why: String,
}

/// `ConvStateToStringMap`: a row's fields from its JSON. Every field of the row's record is
/// there, at its zero value if the JSON leaves it out.
pub(crate) fn decode(key: &[u8], value: &[u8]) -> Result<Fields, DecodeError> {
    let err = |why: String| DecodeError { key: BString::from(key), why };
    let kind = kind(key);
    let schema: &[(&str, Ty)] = match kind {
        TOKEN => &[
            ("tick", Ty::Str),
            ("max", Ty::Str),
            ("lim", Ty::Str),
            ("pre", Ty::Str),
            ("dec", Ty::Int),
            ("mod", Ty::Str),
            ("from", Ty::Str),
            ("to", Ty::Str),
            ("minted", Ty::Str),
            ("burned", Ty::Str),
            ("name", Ty::Str),
            ("txid", Ty::Str),
            ("opadd", Ty::Uint),
            ("opmod", Ty::Uint),
            ("mtsadd", Ty::Int),
            ("mtsmod", Ty::Int),
        ],
        BALANCE => &[
            ("address", Ty::Str),
            ("tick", Ty::Str),
            ("dec", Ty::Int),
            ("balance", Ty::Str),
            ("locked", Ty::Str),
            ("opmod", Ty::Uint),
        ],
        MARKET => &[
            ("tick", Ty::Str),
            ("taddr", Ty::Str),
            ("utxid", Ty::Str),
            ("uaddr", Ty::Str),
            ("uamt", Ty::Str),
            ("uscript", Ty::Str),
            ("tamt", Ty::Str),
            ("opadd", Ty::Uint),
        ],
        BLACKLIST => &[("tick", Ty::Str), ("address", Ty::Str), ("opadd", Ty::Uint)],
        CONTRACT => &[("ca", Ty::Str), ("op", Ty::Str), ("code", Ty::Bytes), ("bc", Ty::Bytes), ("opmod", Ty::Uint)],
        _ => return Ok([(BString::from("data"), BString::from(value))].into_iter().collect()),
    };
    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(value).map_err(|e| err(e.to_string()))?;
    let mut out = Fields::new();
    for &(name, ty) in schema {
        // Go matches field names without case; the last match wins.
        let v = object.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v);
        let text = match (ty, v) {
            (Ty::Str, None | Some(serde_json::Value::Null)) | (Ty::Bytes, None | Some(serde_json::Value::Null)) => {
                Vec::new()
            }
            (Ty::Int | Ty::Uint, None | Some(serde_json::Value::Null)) => b"0".to_vec(),
            (Ty::Str, Some(serde_json::Value::String(s))) => s.as_bytes().to_vec(),
            (Ty::Bytes, Some(serde_json::Value::String(s))) => {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| err(format!("{name}: {e}")))?
            }
            (Ty::Int, Some(serde_json::Value::Number(n))) => {
                n.as_i64().ok_or_else(|| err(format!("{name}: {n} isn't an int")))?.to_string().into_bytes()
            }
            (Ty::Uint, Some(serde_json::Value::Number(n))) => {
                n.as_u64().ok_or_else(|| err(format!("{name}: {n} isn't a uint64")))?.to_string().into_bytes()
            }
            (_, Some(other)) => return Err(err(format!("{name}: unexpected {other}"))),
        };
        out.insert(BString::from(name), BString::from(text));
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum Ty {
    Str,
    Int,
    Uint,
    Bytes,
}

/// A row as Kasplex's state commitment hashes it: `key=json`.
pub(crate) fn commitment_element(key: &[u8], json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() + 1 + json.len());
    out.extend_from_slice(key);
    out.push(b'=');
    out.extend_from_slice(json);
    out
}

/// A canonical decimal (`0`, or digits not starting with 0) below 2^256.
pub(crate) fn decimal(s: &[u8]) -> Option<U256> {
    if s.is_empty() || (s.len() > 1 && s[0] == b'0') || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    U256::from_str_radix(std::str::from_utf8(s).ok()?, 10).ok()
}

/// What megarpc stores KRC-20 rows under, in its holdings store's chain state.
pub(crate) mod stored {
    use super::*;

    /// A balance in compact form: `kB` ‖ address version ‖ payload ‖ tick.
    pub(crate) const BALANCE_KEY: &[u8] = b"kB";
    /// Any other row as Kasplex keeps it: `kR` ‖ Kasplex's key → its JSON.
    pub(crate) const RAW_KEY: &[u8] = b"kR";
    /// The KRC-20 head (`Head`).
    pub(crate) const HEAD_KEY: &[u8] = b"kH";

    const SAME_ADDRESS: u8 = 1;
    const SAME_TICK: u8 = 2;
    const BALANCE_NUMBER: u8 = 4;
    const LOCKED_NUMBER: u8 = 8;

    /// A balance key's parts.
    struct BalanceKey<'a> {
        version: u8,
        payload: Vec<u8>,
        address: &'a [u8],
        tick: &'a [u8],
    }

    /// A balance key's address and tick, if its address is one `prefix` writes.
    fn balance_parts(prefix: Prefix, key: &[u8]) -> Option<BalanceKey<'_>> {
        let body = key.strip_prefix(b"stbalance_")?;
        let split = body.rfind_byte(b'_')?;
        let (address, tick) = (&body[..split], &body[split + 1..]);
        if tick.is_empty() {
            return None;
        }
        let (version, payload) = prefix.decode(address)?;
        Some(BalanceKey { version, payload, address, tick })
    }

    /// Where a Kasplex row is stored.
    pub(crate) fn key(prefix: Prefix, key: &[u8]) -> Vec<u8> {
        match balance_parts(prefix, key) {
            Some(b) => [BALANCE_KEY, &[b.version], &b.payload, b.tick].concat(),
            None => [RAW_KEY, key].concat(),
        }
    }

    /// The Kasplex key of a stored row.
    pub(crate) fn kasplex_key(prefix: Prefix, stored: &[u8]) -> Option<Vec<u8>> {
        if let Some(rest) = stored.strip_prefix(RAW_KEY) {
            return Some(rest.to_vec());
        }
        let rest = stored.strip_prefix(BALANCE_KEY)?;
        let (&version, rest) = rest.split_first()?;
        let len = if version == super::super::address::VERSION_ECDSA { 33 } else { 32 };
        let (payload, tick) = (rest.get(..len)?, rest.get(len..)?);
        Some([b"stbalance_", prefix.encode(version, payload).as_bytes(), b"_", tick].concat())
    }

    fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
        put_varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }

    fn put_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn take_varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    fn take_bytes<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = take_varint(b)? as usize;
        let (head, rest) = (b.get(..n)?, b.get(n..)?);
        *b = rest;
        Some(head)
    }

    fn put_amount(out: &mut Vec<u8>, s: &[u8]) -> bool {
        match decimal(s) {
            Some(v) => {
                let bytes = v.to_be_bytes_trimmed_vec();
                out.push(bytes.len() as u8);
                out.extend_from_slice(&bytes);
                true
            }
            None => {
                put_bytes(out, s);
                false
            }
        }
    }

    fn take_amount(b: &mut &[u8], number: bool) -> Option<Vec<u8>> {
        if number {
            let (&n, rest) = b.split_first()?;
            let bytes = rest.get(..n as usize)?;
            *b = &rest[n as usize..];
            Some(U256::from_be_slice(bytes).to_string().into_bytes())
        } else {
            take_bytes(b).map(<[u8]>::to_vec)
        }
    }

    /// A row's stored value from its fields (as `decode` gives them): a balance compactly, the
    /// rest as Kasplex's JSON. `None`: the row is deleted.
    pub(crate) fn value(prefix: Prefix, key: &[u8], fields: &Fields) -> Option<Vec<u8>> {
        let row = encode(key, Some(fields)).filter(|j| !j.is_empty())?;
        let Some(BalanceKey { address, tick, .. }) = balance_parts(prefix, key) else { return Some(row) };
        let mut flags = 0;
        let mut out = vec![0];
        put_varint(&mut out, int(fields, "dec") as u64);
        put_varint(&mut out, uint(fields, "opmod"));
        if put_amount(&mut out, get(fields, "balance")) {
            flags |= BALANCE_NUMBER;
        }
        if put_amount(&mut out, get(fields, "locked")) {
            flags |= LOCKED_NUMBER;
        }
        if get(fields, "address") == address {
            flags |= SAME_ADDRESS;
        } else {
            put_bytes(&mut out, get(fields, "address"));
        }
        if get(fields, "tick") == tick {
            flags |= SAME_TICK;
        } else {
            put_bytes(&mut out, get(fields, "tick"));
        }
        out[0] = flags;
        Some(out)
    }

    /// A stored row's fields.
    pub(crate) fn fields(prefix: Prefix, stored_key: &[u8], value: &[u8]) -> Result<Fields, DecodeError> {
        let corrupt = || DecodeError { key: BString::from(stored_key), why: "corrupt stored balance".to_owned() };
        let key = kasplex_key(prefix, stored_key).ok_or_else(corrupt)?;
        if stored_key.starts_with(RAW_KEY) {
            return decode(&key, value);
        }
        let BalanceKey { address, tick, .. } = balance_parts(prefix, &key).ok_or_else(corrupt)?;
        let (&flags, mut b) = value.split_first().ok_or_else(corrupt)?;
        let dec = take_varint(&mut b).ok_or_else(corrupt)? as i64;
        let opmod = take_varint(&mut b).ok_or_else(corrupt)?;
        let balance = take_amount(&mut b, flags & BALANCE_NUMBER != 0).ok_or_else(corrupt)?;
        let locked = take_amount(&mut b, flags & LOCKED_NUMBER != 0).ok_or_else(corrupt)?;
        let address =
            if flags & SAME_ADDRESS != 0 { address.to_vec() } else { take_bytes(&mut b).ok_or_else(corrupt)?.to_vec() };
        let tick =
            if flags & SAME_TICK != 0 { tick.to_vec() } else { take_bytes(&mut b).ok_or_else(corrupt)?.to_vec() };
        Ok([
            ("address", address),
            ("tick", tick),
            ("dec", dec.to_string().into_bytes()),
            ("balance", balance),
            ("locked", locked),
            ("opmod", opmod.to_string().into_bytes()),
        ]
        .into_iter()
        .map(|(k, v)| (BString::from(k), BString::from(v)))
        .collect())
    }

    /// A stored balance's amount held (its balance and what is locked in listings), from its
    /// value alone.
    pub(crate) fn held(value: &[u8]) -> Option<U256> {
        let (&flags, mut b) = value.split_first()?;
        take_varint(&mut b)?;
        take_varint(&mut b)?;
        let amount = |b: &mut &[u8], number| -> Option<U256> {
            let text = take_amount(b, number)?;
            Some(decimal(&text).unwrap_or_default())
        };
        let balance = amount(&mut b, flags & BALANCE_NUMBER != 0)?;
        let locked = amount(&mut b, flags & LOCKED_NUMBER != 0)?;
        Some(balance.saturating_add(locked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: Prefix = Prefix { testnet: false };
    const BALANCE_KEY: &[u8] = b"stbalance_kaspa:qrf5mw2ru0av3dgfmkhvh0hets8k84wxcaqqr3jv9wdf6st44h0cxql4syxt8_NACHO";
    const BALANCE_JSON: &[u8] = br#"{"address":"kaspa:qrf5mw2ru0av3dgfmkhvh0hets8k84wxcaqqr3jv9wdf6st44h0cxql4syxt8","tick":"NACHO","dec":8,"balance":"154072874698764900","locked":"0","opmod":6015327930000}"#;
    const TOKEN_KEY: &[u8] = b"sttoken_2d6fc4377f2fb2a5d051e6c99b6d784960b45edc2f6d268bfc432b5ee5dee3dc";
    const TOKEN_JSON: &[u8] = br#"{"tick":"2d6fc4377f2fb2a5d051e6c99b6d784960b45edc2f6d268bfc432b5ee5dee3dc","max":"0","lim":"0","pre":"50","mod":"issue","from":"kaspa:qpkxn24070npk7cx336vlfa6wcj8cvcgrwd482rxdeqn9qrsd6gkzkpt9sr94","to":"kaspa:qpkxn24070npk7cx336vlfa6wcj8cvcgrwd482rxdeqn9qrsd6gkzkpt9sr94","minted":"211","burned":"106","name":"MMXXVI","txid":"2d6fc4377f2fb2a5d051e6c99b6d784960b45edc2f6d268bfc432b5ee5dee3dc","opadd":2868968130000,"opmod":4188143340000,"mtsadd":1764110378305,"mtsmod":1777301090191}"#;

    #[test]
    fn rows_decode_and_encode_as_kasplex_writes_them() {
        for (key, json) in [(BALANCE_KEY, BALANCE_JSON), (TOKEN_KEY, TOKEN_JSON)] {
            let fields = decode(key, json).unwrap();
            assert_eq!(encode(key, Some(&fields)).unwrap(), json);
        }
        let token = decode(TOKEN_KEY, TOKEN_JSON).unwrap();
        // Zero values the JSON leaves out are fields all the same.
        assert_eq!(token.get(b"dec".as_slice()).unwrap(), "0");
        let mut zero = decode(BALANCE_KEY, BALANCE_JSON).unwrap();
        zero.insert("balance".into(), "0".into());
        assert_eq!(encode(BALANCE_KEY, Some(&zero)).unwrap(), b"");
        assert_eq!(encode(BALANCE_KEY, None).unwrap(), b"");
        assert_eq!(encode(b"stunknown_x", Some(&zero)), None);
    }

    #[test]
    fn balances_store_compactly_and_exactly() {
        let fields = decode(BALANCE_KEY, BALANCE_JSON).unwrap();
        let key = stored::key(MAINNET, BALANCE_KEY);
        assert!(key.starts_with(stored::BALANCE_KEY));
        assert_eq!(stored::kasplex_key(MAINNET, &key).unwrap(), BALANCE_KEY);
        let value = stored::value(MAINNET, BALANCE_KEY, &fields).unwrap();
        assert!(value.len() < 24, "{} bytes", value.len());
        assert_eq!(stored::fields(MAINNET, &key, &value).unwrap(), fields);
        assert_eq!(stored::held(&value).unwrap(), U256::from(154072874698764900u64));
        // Fields that don't repeat the key, and amounts that aren't numbers, are kept as they are.
        let mut odd = fields.clone();
        odd.insert("tick".into(), "OTHER".into());
        odd.insert("locked".into(), "007".into());
        let value = stored::value(MAINNET, BALANCE_KEY, &odd).unwrap();
        assert_eq!(stored::fields(MAINNET, &key, &value).unwrap(), odd);
        // Other rows are Kasplex's JSON.
        let token = decode(TOKEN_KEY, TOKEN_JSON).unwrap();
        let key = stored::key(MAINNET, TOKEN_KEY);
        assert_eq!(stored::value(MAINNET, TOKEN_KEY, &token).unwrap(), TOKEN_JSON);
        assert_eq!(stored::fields(MAINNET, &key, TOKEN_JSON).unwrap(), token);
    }

    #[test]
    fn go_numbers_parse_as_kasplex_reads_them() {
        assert_eq!(go_parse_int(b"-12"), -12);
        assert_eq!(go_parse_int(b"+7"), 7);
        assert_eq!(go_parse_int(b"1x"), 0);
        assert_eq!(go_parse_int(b"99999999999999999999"), i64::MAX);
        assert_eq!(go_parse_uint(b"+7"), 0);
        assert_eq!(go_parse_uint(b"99999999999999999999"), u64::MAX);
    }
}
