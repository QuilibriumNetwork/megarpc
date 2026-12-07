//! Inscription envelopes in transaction witnesses: ord's parser, ported from ord 0.29.1
//! (github.com/ordinals/ord, d2ff0a7, `src/inscriptions/{envelope,tag,inscription}.rs`;
//! CC0-1.0) with what indexing reads of an inscription.
//!
//! An envelope is `OP_FALSE OP_IF "ord" <tag> <value> ... <0> <body...> OP_ENDIF` in an input's
//! tapscript (a script-path spend's leaf script). Fields are tag/value pairs; an empty push at
//! an even position starts the body. What makes an inscription cursed (a duplicate field, a
//! field without a value, an even tag ord doesn't know, a pushnum, a stutter) is recorded for
//! the updater.

use std::collections::BTreeMap;
use std::iter::Peekable;

use bitcoin::blockdata::opcodes;
use bitcoin::blockdata::script::{
    Instruction::{self, Op, PushBytes},
    Instructions,
};
use bitcoin::{Script, Transaction, Witness};
use megarpc_types::InscriptionId;

pub const PROTOCOL_ID: [u8; 3] = *b"ord";

/// ord's field tags (`tag.rs`).
#[derive(Copy, Clone)]
#[repr(u8)]
pub enum Tag {
    ContentType = 1,
    Pointer = 2,
    Parent = 3,
    Metadata = 5,
    Metaprotocol = 7,
    ContentEncoding = 9,
    Delegate = 11,
    Rune = 13,
    Properties = 17,
    PropertyEncoding = 19,
}

impl Tag {
    /// Metadata and properties may be split over several pushes, concatenated.
    fn chunked(self) -> bool {
        matches!(self, Self::Metadata | Self::Properties)
    }

    fn bytes(self) -> [u8; 1] {
        [self as u8]
    }

    fn take(self, fields: &mut BTreeMap<&[u8], Vec<&[u8]>>) -> Option<Vec<u8>> {
        if self.chunked() {
            let value = fields.remove(self.bytes().as_slice())?;
            if value.is_empty() { None } else { Some(value.into_iter().flatten().copied().collect()) }
        } else {
            let values = fields.get_mut(self.bytes().as_slice())?;
            if values.is_empty() {
                None
            } else {
                let value = values.remove(0).to_vec();
                if values.is_empty() {
                    fields.remove(self.bytes().as_slice());
                }
                Some(value)
            }
        }
    }

    fn take_array(self, fields: &mut BTreeMap<&[u8], Vec<&[u8]>>) -> Vec<Vec<u8>> {
        fields.remove(self.bytes().as_slice()).unwrap_or_default().into_iter().map(<[u8]>::to_vec).collect()
    }
}

/// An inscription's fields as its envelope gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inscription {
    pub body: Option<Vec<u8>>,
    pub content_encoding: Option<Vec<u8>>,
    pub content_type: Option<Vec<u8>>,
    pub delegate: Option<Vec<u8>>,
    pub duplicate_field: bool,
    pub incomplete_field: bool,
    pub metadata: Option<Vec<u8>>,
    pub metaprotocol: Option<Vec<u8>>,
    pub parents: Vec<Vec<u8>>,
    pub pointer: Option<Vec<u8>>,
    pub properties: Option<Vec<u8>>,
    pub property_encoding: Option<Vec<u8>>,
    pub rune: Option<Vec<u8>>,
    pub unrecognized_even_field: bool,
}

/// An inscription id in ord's field encoding: the txid's 32 bytes, then the index's
/// little-endian bytes without trailing zeros (or all four).
pub fn id_from_value(value: &[u8]) -> Option<InscriptionId> {
    if value.len() < 32 || value.len() > 36 {
        return None;
    }
    let (txid, index) = value.split_at(32);
    if let Some(last) = index.last()
        && index.len() != 4
        && *last == 0
    {
        return None;
    }
    let mut le = [0u8; 4];
    le[..index.len()].copy_from_slice(index);
    Some(InscriptionId { txid: alloy_primitives::B256::from_slice(txid), index: u32::from_le_bytes(le) })
}

impl Inscription {
    pub fn content_length(&self) -> Option<usize> {
        self.body.as_ref().map(Vec::len)
    }

    pub fn content_type(&self) -> Option<&str> {
        std::str::from_utf8(self.content_type.as_ref()?).ok()
    }

    pub fn metaprotocol(&self) -> Option<&str> {
        std::str::from_utf8(self.metaprotocol.as_ref()?).ok()
    }

    pub fn delegate(&self) -> Option<InscriptionId> {
        id_from_value(self.delegate.as_deref()?)
    }

    pub fn parents(&self) -> Vec<InscriptionId> {
        self.parents.iter().filter_map(|p| id_from_value(p)).collect()
    }

    /// The pointer field as an offset: little-endian, up to eight significant bytes.
    pub fn pointer(&self) -> Option<u64> {
        let value = self.pointer.as_ref()?;
        if value.iter().skip(8).any(|&byte| byte != 0) {
            return None;
        }
        let mut le = [0u8; 8];
        for (i, b) in value.iter().take(8).enumerate() {
            le[i] = *b;
        }
        Some(u64::from_le_bytes(le))
    }
}

/// An envelope: where it was (the input, and its place among the input's envelopes), and
/// what makes it cursed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Envelope<T> {
    pub input: u32,
    pub offset: u32,
    pub payload: T,
    pub pushnum: bool,
    pub stutter: bool,
}

pub type RawEnvelope = Envelope<Vec<Vec<u8>>>;
pub type ParsedEnvelope = Envelope<Inscription>;

impl From<RawEnvelope> for ParsedEnvelope {
    fn from(envelope: RawEnvelope) -> Self {
        let body = envelope.payload.iter().enumerate().position(|(i, push)| i % 2 == 0 && push.is_empty());
        let mut fields: BTreeMap<&[u8], Vec<&[u8]>> = BTreeMap::new();
        let mut incomplete_field = false;
        for item in envelope.payload[..body.unwrap_or(envelope.payload.len())].chunks(2) {
            match item {
                [key, value] => fields.entry(key).or_default().push(value),
                _ => incomplete_field = true,
            }
        }
        let duplicate_field = fields.iter().any(|(_, values)| values.len() > 1);
        let content_encoding = Tag::ContentEncoding.take(&mut fields);
        let content_type = Tag::ContentType.take(&mut fields);
        let delegate = Tag::Delegate.take(&mut fields);
        let metadata = Tag::Metadata.take(&mut fields);
        let metaprotocol = Tag::Metaprotocol.take(&mut fields);
        let parents = Tag::Parent.take_array(&mut fields);
        let pointer = Tag::Pointer.take(&mut fields);
        let properties = Tag::Properties.take(&mut fields);
        let property_encoding = Tag::PropertyEncoding.take(&mut fields);
        let rune = Tag::Rune.take(&mut fields);
        let unrecognized_even_field = fields.keys().any(|tag| tag.first().is_some_and(|lsb| lsb % 2 == 0));
        Self {
            payload: Inscription {
                body: body.map(|i| envelope.payload[i + 1..].iter().flatten().copied().collect()),
                content_encoding,
                content_type,
                delegate,
                duplicate_field,
                incomplete_field,
                metadata,
                metaprotocol,
                parents,
                pointer,
                properties,
                property_encoding,
                rune,
                unrecognized_even_field,
            },
            input: envelope.input,
            offset: envelope.offset,
            pushnum: envelope.pushnum,
            stutter: envelope.stutter,
        }
    }
}

impl ParsedEnvelope {
    pub fn from_transaction(transaction: &Transaction) -> Vec<Self> {
        RawEnvelope::from_transaction(transaction).into_iter().map(Into::into).collect()
    }
}

/// A script-path spend's leaf script, as rust-bitcoin's `Witness::tapscript` finds it (the
/// element before the control block, past any annex), which ord uses.
fn tapscript(witness: &Witness) -> Option<&Script> {
    #[allow(deprecated)]
    witness.tapscript()
}

type ParseResult<T> = Result<T, bitcoin::blockdata::script::Error>;

impl RawEnvelope {
    pub fn from_transaction(transaction: &Transaction) -> Vec<Self> {
        let mut envelopes = Vec::new();
        for (i, input) in transaction.input.iter().enumerate() {
            if let Some(script) = tapscript(&input.witness)
                && let Ok(found) = Self::from_tapscript(script, i)
            {
                envelopes.extend(found);
            }
        }
        envelopes
    }

    fn from_tapscript(tapscript: &Script, input: usize) -> ParseResult<Vec<Self>> {
        let mut envelopes = Vec::new();
        let mut instructions = tapscript.instructions().peekable();
        let mut stuttered = false;
        while let Some(instruction) = instructions.next().transpose()? {
            if instruction == PushBytes((&[]).into()) {
                let (stutter, envelope) =
                    Self::from_instructions(&mut instructions, input, envelopes.len(), stuttered)?;
                match envelope {
                    Some(envelope) => envelopes.push(envelope),
                    None => stuttered = stutter,
                }
            }
        }
        Ok(envelopes)
    }

    fn accept(instructions: &mut Peekable<Instructions>, instruction: Instruction) -> ParseResult<bool> {
        if instructions.peek() == Some(&Ok(instruction)) {
            instructions.next().transpose()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn from_instructions(
        instructions: &mut Peekable<Instructions>,
        input: usize,
        offset: usize,
        stutter: bool,
    ) -> ParseResult<(bool, Option<Self>)> {
        if !Self::accept(instructions, Op(opcodes::all::OP_IF))? {
            let stutter = instructions.peek() == Some(&Ok(PushBytes((&[]).into())));
            return Ok((stutter, None));
        }
        if !Self::accept(instructions, PushBytes((&PROTOCOL_ID).into()))? {
            let stutter = instructions.peek() == Some(&Ok(PushBytes((&[]).into())));
            return Ok((stutter, None));
        }
        let mut pushnum = false;
        let mut payload = Vec::new();
        loop {
            match instructions.next().transpose()? {
                None => return Ok((false, None)),
                Some(Op(opcodes::all::OP_ENDIF)) => {
                    return Ok((
                        false,
                        Some(Envelope { input: input as u32, offset: offset as u32, payload, pushnum, stutter }),
                    ));
                }
                Some(Op(opcodes::all::OP_PUSHNUM_NEG1)) => {
                    pushnum = true;
                    payload.push(vec![0x81]);
                }
                Some(Op(op))
                    if (opcodes::all::OP_PUSHNUM_1.to_u8()..=opcodes::all::OP_PUSHNUM_16.to_u8())
                        .contains(&op.to_u8()) =>
                {
                    pushnum = true;
                    payload.push(vec![op.to_u8() - opcodes::all::OP_PUSHNUM_1.to_u8() + 1]);
                }
                Some(PushBytes(push)) => payload.push(push.as_bytes().to_vec()),
                Some(_) => return Ok((false, None)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::script;
    use bitcoin::transaction::Version;
    use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn};

    use super::*;

    fn parse(witnesses: &[Witness]) -> Vec<ParsedEnvelope> {
        ParsedEnvelope::from_transaction(&Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: witnesses
                .iter()
                .map(|w| TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: w.clone(),
                })
                .collect(),
            output: Vec::new(),
        })
    }

    /// A witness of one tapscript holding an envelope of `pushes`, and an empty control block
    /// (ord's tests' `envelope`).
    fn envelope(pushes: &[&[u8]]) -> Witness {
        let mut b = script::Builder::new().push_opcode(opcodes::OP_FALSE).push_opcode(opcodes::all::OP_IF);
        for push in pushes {
            b = b.push_slice::<&script::PushBytes>((*push).try_into().unwrap());
        }
        Witness::from_slice(&[b.push_opcode(opcodes::all::OP_ENDIF).into_script().into_bytes(), Vec::new()])
    }

    fn inscription(content_type: &str, body: &str) -> Inscription {
        Inscription { content_type: Some(content_type.into()), body: Some(body.into()), ..Default::default() }
    }

    fn bare() -> Witness {
        envelope(&[&PROTOCOL_ID])
    }

    #[test]
    fn key_path_spends_and_empty_witnesses_have_none() {
        assert_eq!(parse(&[Witness::new()]), Vec::new());
        let script = bare().nth(0).unwrap().to_vec();
        assert_eq!(parse(&[Witness::from_slice(std::slice::from_ref(&script))]), Vec::new(), "a key path spend");
        assert_eq!(parse(&[Witness::from_slice(&[script, vec![0x50]])]), Vec::new(), "with an annex");
        assert_eq!(parse(&[bare()]), vec![ParsedEnvelope::default()]);
    }

    #[test]
    fn unparsable_scripts_are_ignored() {
        let mut script = bare().nth(0).unwrap().to_vec();
        script.push(0x01);
        assert_eq!(parse(&[Witness::from_slice(&[script, Vec::new()])]), Vec::new());
    }

    #[test]
    fn fields_and_body() {
        assert_eq!(
            parse(&[envelope(&[&PROTOCOL_ID, &[1], b"text/plain;charset=utf-8", &[], b"ord"])]),
            vec![ParsedEnvelope { payload: inscription("text/plain;charset=utf-8", "ord"), ..Default::default() }]
        );
        // The body may span pushes, or be empty.
        assert_eq!(
            parse(&[envelope(&[&PROTOCOL_ID, &[1], b"text/plain;charset=utf-8", &[], b"foo", b"bar"])])[0].payload,
            inscription("text/plain;charset=utf-8", "foobar")
        );
        assert_eq!(parse(&[envelope(&[&PROTOCOL_ID, &[1], b"t", &[]])])[0].payload, inscription("t", ""));
        assert_eq!(parse(&[envelope(&[&PROTOCOL_ID, &[], b"x"])])[0].payload.body, Some(b"x".to_vec()));
    }

    #[test]
    fn what_curses_is_recorded() {
        let p = |pushes: &[&[u8]]| parse(&[envelope(pushes)])[0].payload.clone();
        assert!(p(&[&PROTOCOL_ID, &[255], &[], &[255], &[]]).duplicate_field);
        assert!(p(&[&PROTOCOL_ID, &[1]]).incomplete_field);
        assert!(p(&[&PROTOCOL_ID, &[22], &[1]]).unrecognized_even_field);
        assert!(!p(&[&PROTOCOL_ID, &[23], &[1]]).unrecognized_even_field, "unknown odd tags are ignored");
        // Two pointers: a duplicate field, and the first pointer counts.
        let two = p(&[&PROTOCOL_ID, &[2], &[1], &[2], &[2]]);
        assert!(two.duplicate_field);
        assert_eq!(two.pointer(), Some(1));
    }

    #[test]
    fn pointers_are_little_endian_and_bounded() {
        let with = |value: &[u8]| Inscription { pointer: Some(value.to_vec()), ..Default::default() }.pointer();
        assert_eq!(with(&[]), Some(0));
        assert_eq!(with(&[1, 2]), Some(0x0201));
        assert_eq!(with(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Some(1), "zero bytes past eight are fine");
        assert_eq!(with(&[1, 0, 0, 0, 0, 0, 0, 0, 1]), None);
    }

    #[test]
    fn several_envelopes_and_inputs() {
        let two = {
            let mut b = script::Builder::new();
            for body in [b"a", b"b"] {
                b = b
                    .push_opcode(opcodes::OP_FALSE)
                    .push_opcode(opcodes::all::OP_IF)
                    .push_slice(PROTOCOL_ID)
                    .push_slice([])
                    .push_slice(body)
                    .push_opcode(opcodes::all::OP_ENDIF);
            }
            Witness::from_slice(&[b.into_script().into_bytes(), Vec::new()])
        };
        let found = parse(&[Witness::new(), two]);
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].input, found[0].offset), (1, 0));
        assert_eq!((found[1].input, found[1].offset), (1, 1));
        assert_eq!(found[1].payload.body, Some(b"b".to_vec()));
    }

    #[test]
    fn pushnums_and_stutters() {
        let pushnum = Witness::from_slice(&[
            script::Builder::new()
                .push_opcode(opcodes::OP_FALSE)
                .push_opcode(opcodes::all::OP_IF)
                .push_slice(PROTOCOL_ID)
                .push_opcode(opcodes::all::OP_PUSHNUM_1)
                .push_opcode(opcodes::all::OP_PUSHNUM_NEG1)
                .push_opcode(opcodes::all::OP_ENDIF)
                .into_script()
                .into_bytes(),
            Vec::new(),
        ]);
        let e = &parse(&[pushnum])[0];
        assert!(e.pushnum);
        assert_eq!(e.payload.content_type, Some(vec![0x81]));
        // `OP_FALSE OP_FALSE OP_IF ord ...`: an envelope after a false start is a stutter.
        let stutter = Witness::from_slice(&[
            script::Builder::new()
                .push_opcode(opcodes::OP_FALSE)
                .push_opcode(opcodes::OP_FALSE)
                .push_opcode(opcodes::all::OP_IF)
                .push_slice(PROTOCOL_ID)
                .push_opcode(opcodes::all::OP_ENDIF)
                .into_script()
                .into_bytes(),
            Vec::new(),
        ]);
        assert!(parse(&[stutter])[0].stutter);
    }

    #[test]
    fn ids_in_fields() {
        let txid = [7u8; 32];
        assert_eq!(id_from_value(&txid).unwrap().index, 0);
        assert_eq!(id_from_value(&[&txid[..], &[1]].concat()).unwrap().index, 1);
        assert_eq!(id_from_value(&[&txid[..], &[1, 0, 0, 0]].concat()).unwrap().index, 1);
        assert!(id_from_value(&[&txid[..], &[1, 0]].concat()).is_none(), "trailing zeros only at full width");
        assert!(id_from_value(&txid[..31]).is_none());
    }
}
