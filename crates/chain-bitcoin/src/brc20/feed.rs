//! What BRC-20 reads of a block's inscriptions, as OPI's journal gives it (ported from OPI
//! v4.2.0's `opi-source/src/journal/{finalize,order}.rs` and `opi-core/src/brc20.rs`,
//! Apache-2.0): each inscription's creation and its first transfer, numbered by the
//! transaction that moved it, those that stayed in it before those it paid as fees.
//!
//! OPI's journal also tracks text inscriptions BRC-20 can't read, whose first transfers only
//! shift the numbering; megarpc needs the order, not the numbers, so it keeps only what BRC-20
//! acts on: an inscription whose inscribe event awaits its first transfer (`bP`, see
//! [`super::state`]).

use alloy_primitives::B256;
use megarpc_types::InscriptionId;
use serde_json::Value;

use super::state::Pending;
use crate::ord::Movement;

/// One inscription event BRC-20 acts on (OPI's `Brc20Tx`).
#[derive(Clone, Debug)]
pub struct Record {
    pub id: InscriptionId,
    /// As ord prints it.
    pub id_string: String,
    /// A first transfer, not a creation.
    pub transfer: bool,
    /// The transaction that moved it: the reveal, or the transfer's spender.
    pub txid: B256,
    pub mover: u32,
    /// The script it landed on (empty when lost).
    pub script: Vec<u8>,
    pub sent_as_fee: bool,
    pub content: Value,
    pub body: Vec<u8>,
    pub byte_len: u32,
    pub parent: Option<InscriptionId>,
    /// A transfer's inscribe event.
    pub pending: Option<Pending>,
}

/// A block's movements in OPI's order: by the transaction that moved them, those that stayed
/// in it before those it paid as fees, each in the order ord emitted them.
pub fn ordered(movements: &[Movement]) -> Vec<&Movement> {
    let mut sorted: Vec<&Movement> = movements.iter().collect();
    sorted.sort_by_key(|m| (m.mover, m.fee));
    sorted
}

/// Whether `body` is JSON as OPI's ord fork judges it: it parses, and every number in it is a
/// finite `f64` (whether serde_json keeps numbers exactly or not).
pub fn is_json_body(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(body) else { return false };
    let mut stack = vec![&value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Number(n) => {
                if !n.as_f64().is_some_and(f64::is_finite) {
                    return false;
                }
            }
            Value::Array(items) => stack.extend(items),
            Value::Object(map) => stack.extend(map.values()),
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    true
}

/// A content's protocol is one BRC-20 reads (OPI's `operation`): `brc-20`, `brc20-prog`, or
/// `brc20-module` for module `BRC20PROG`.
fn operation(content: &Value) -> bool {
    match content.get("p").and_then(Value::as_str) {
        Some("brc-20" | "brc20-prog") => true,
        Some("brc20-module") => content.get("module").and_then(Value::as_str) == Some("BRC20PROG"),
        _ => false,
    }
}

/// The content as OPI's records carry it.
pub fn content(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

/// A creation's record, if BRC-20 can read it (OPI's `is_valid_brc20`): neither cursed nor
/// vindicated, with JSON content of a protocol BRC-20 reads. (Its content type was checked
/// when ord reported it.)
pub fn creation(m: &Movement, txids: &[B256]) -> Option<Record> {
    let created = m.created.as_ref()?;
    if created.cursed || !is_json_body(&created.body) {
        return None;
    }
    let content = content(&created.body);
    if !operation(&content) {
        return None;
    }
    Some(Record {
        id: m.id,
        id_string: super::state::id_string(&m.id),
        transfer: false,
        txid: txids.get(m.mover as usize).copied().unwrap_or(m.id.txid),
        mover: m.mover,
        script: m.script.clone(),
        sent_as_fee: m.fee,
        content,
        byte_len: created.body.len() as u32,
        body: created.body.clone(),
        parent: created.parent,
        pending: None,
    })
}

/// A first transfer's record, from its inscribe event.
pub fn transfer(m: &Movement, txids: &[B256], pending: Pending) -> Record {
    Record {
        id: m.id,
        id_string: super::state::id_string(&m.id),
        transfer: true,
        txid: txids.get(m.mover as usize).copied().unwrap_or_default(),
        mover: m.mover,
        script: m.script.clone(),
        sent_as_fee: m.fee,
        content: content(&pending.body),
        byte_len: pending.body.len() as u32,
        body: pending.body.clone(),
        parent: None,
        pending: Some(pending),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ord::Created;

    fn movement(mover: u32, fee: bool, created: bool) -> Movement {
        Movement {
            id: InscriptionId { txid: B256::with_last_byte(mover as u8), index: 0 },
            mover,
            fee,
            script: vec![0x51],
            created: created.then(|| Created {
                cursed: false,
                parent: None,
                content_type: "text/plain".into(),
                body: br#"{"p":"brc-20","op":"mint","tick":"ordi","amt":"1"}"#.to_vec(),
            }),
        }
    }

    /// OPI's numbering (its `order.rs` tests): by mover, the located ones first, then the fee
    /// bound ones, which come last in ord's emission but take their mover's place.
    #[test]
    fn records_follow_their_movers() {
        let ms =
            [movement(2, false, true), movement(1, true, false), movement(1, false, true), movement(3, true, true)];
        let order: Vec<(u32, bool)> = ordered(&ms).iter().map(|m| (m.mover, m.fee)).collect();
        assert_eq!(order, [(1, false), (1, true), (2, false), (3, true)]);
    }

    #[test]
    fn json_numbers_must_be_finite() {
        assert!(!is_json_body(br#"{"a":1e400}"#));
        assert!(!is_json_body(format!("1{}", "0".repeat(400)).as_bytes()));
        assert!(is_json_body(br#"{"a":1e-400}"#));
        assert!(is_json_body(br#"[1, 2.5, {"n": -3}]"#));
        assert!(!is_json_body(b"not json"));
    }

    /// OPI's `only_operations_that_act_on_transfer_do`, for validity.
    #[test]
    fn creations_brc20_reads() {
        for (body, valid) in [
            (r#"{"p":"brc-20","op":"transfer","tick":"ordi","amt":"1"}"#, true),
            (r#"{"p":"brc-20"}"#, true),
            (r#"{"p":"brc20-prog","op":"d","d":"0x"}"#, true),
            (r#"{"p":"brc20-module","module":"BRC20PROG","op":"withdraw"}"#, true),
            (r#"{"p":"brc20-module","module":"OTHER","op":"withdraw"}"#, false),
            (r#"{"p":"sns","op":"reg"}"#, false),
            ("not json", false),
        ] {
            let mut m = movement(1, false, true);
            m.created.as_mut().unwrap().body = body.as_bytes().to_vec();
            assert_eq!(creation(&m, &[]).is_some(), valid, "{body}");
        }
        let mut cursed = movement(1, false, true);
        cursed.created.as_mut().unwrap().cursed = true;
        assert!(creation(&cursed, &[]).is_none());
    }
}
