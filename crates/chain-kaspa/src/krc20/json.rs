//! JSON as Kasplex's node (Go, with jsoniter's standard-library mode) reads and writes it.
//!
//! - Writing: object fields in a fixed order, strings escaped as Go escapes them (`<`, `>` and
//!   `&` as `\u00xx`, control characters other than `\n`, `\r` and `\t` as `\u00xx`, U+2028
//!   and U+2029 escaped, each byte of invalid UTF-8 as `�`), integers in decimal, byte
//!   slices in padded base64. Kasplex's state commitment hashes rows in this form, so it is
//!   reproduced byte for byte.
//! - Reading an operation: one object; its strings keep their bytes as given (escapes decoded,
//!   surrogates paired, a lone surrogate as U+FFFD); a key given twice keeps its last value;
//!   anything that isn't one object, or is followed by more than white space, is an error.

use base64::Engine;

/// A JSON value as an operation's fields see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    String(Vec<u8>),
    Null,
    /// A number, boolean, array or object.
    Other,
}

/// One field of a written object.
pub(crate) enum Field<'a> {
    Str(&'static str, &'a [u8]),
    Int(&'static str, i64),
    Uint(&'static str, u64),
    Bytes(&'static str, &'a [u8]),
}

/// An object, as Go's `json.Marshal` writes a struct whose fields are all `omitempty`.
pub(crate) fn object(fields: &[Field<'_>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.push(b'{');
    let mut first = true;
    let mut name = |out: &mut Vec<u8>, n: &str| {
        if !first {
            out.push(b',');
        }
        first = false;
        out.push(b'"');
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b"\":");
    };
    for f in fields {
        match *f {
            Field::Str(n, v) if !v.is_empty() => {
                name(&mut out, n);
                string(&mut out, v);
            }
            Field::Int(n, v) if v != 0 => {
                name(&mut out, n);
                out.extend_from_slice(v.to_string().as_bytes());
            }
            Field::Uint(n, v) if v != 0 => {
                name(&mut out, n);
                out.extend_from_slice(v.to_string().as_bytes());
            }
            Field::Bytes(n, v) if !v.is_empty() => {
                name(&mut out, n);
                out.push(b'"');
                out.extend_from_slice(base64::engine::general_purpose::STANDARD.encode(v).as_bytes());
                out.push(b'"');
            }
            _ => {}
        }
    }
    out.push(b'}');
    out
}

/// A string, as Go escapes it.
pub(crate) fn string(out: &mut Vec<u8>, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            match b {
                b'"' | b'\\' => out.extend_from_slice(&[b'\\', b]),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0..0x20 | b'<' | b'>' | b'&' => {
                    out.extend_from_slice(b"\\u00");
                    out.push(HEX[(b >> 4) as usize]);
                    out.push(HEX[(b & 15) as usize]);
                }
                _ => out.push(b),
            }
            i += 1;
            continue;
        }
        match decode_rune(&s[i..]) {
            Some((c, n)) => {
                if c == '\u{2028}' || c == '\u{2029}' {
                    out.extend_from_slice(if c == '\u{2028}' { b"\\u2028" } else { b"\\u2029" });
                } else {
                    out.extend_from_slice(&s[i..i + n]);
                }
                i += n;
            }
            None => {
                out.extend_from_slice(b"\\ufffd");
                i += 1;
            }
        }
    }
    out.push(b'"');
}

/// The UTF-8 character at the start of `s` and its length, if it is valid.
fn decode_rune(s: &[u8]) -> Option<(char, usize)> {
    let n = match s[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let c = std::str::from_utf8(s.get(..n)?).ok()?.chars().next()?;
    Some((c, n))
}

/// Reads one JSON object's fields, in order (a repeated key appears twice; callers keep the
/// last).
pub(crate) fn parse_object(input: &[u8]) -> Option<Vec<(Vec<u8>, Value)>> {
    let mut p = Parser { s: input, i: 0 };
    p.ws();
    let fields = p.object()?;
    p.ws();
    (p.i == input.len()).then_some(fields)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        (self.peek() == Some(c)).then(|| self.i += 1)
    }

    fn object(&mut self) -> Option<Vec<(Vec<u8>, Value)>> {
        self.eat(b'{')?;
        let mut out = Vec::new();
        self.ws();
        if self.eat(b'}').is_some() {
            return Some(out);
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            self.eat(b':')?;
            self.ws();
            let value = self.value()?;
            out.push((key, value));
            self.ws();
            if self.eat(b',').is_some() {
                continue;
            }
            self.eat(b'}')?;
            return Some(out);
        }
    }

    fn value(&mut self) -> Option<Value> {
        match self.peek()? {
            b'"' => Some(Value::String(self.string()?)),
            b'{' => self.object().map(|_| Value::Other),
            b'[' => {
                self.i += 1;
                self.ws();
                if self.eat(b']').is_none() {
                    loop {
                        self.ws();
                        self.value()?;
                        self.ws();
                        if self.eat(b',').is_some() {
                            continue;
                        }
                        self.eat(b']')?;
                        break;
                    }
                }
                Some(Value::Other)
            }
            b't' => self.literal(b"true").map(|_| Value::Other),
            b'f' => self.literal(b"false").map(|_| Value::Other),
            b'n' => self.literal(b"null").map(|_| Value::Null),
            _ => self.number().map(|_| Value::Other),
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<()> {
        self.s[self.i..].starts_with(word).then(|| self.i += word.len())
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Option<()> {
        self.eat(b'-');
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.eat(b'.').is_some() && self.digits() == 0 {
            return None;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(())
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = self.s.get(self.i..self.i + 4)?;
        let v = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
        self.i += 4;
        Some(v)
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = self.peek()?;
            self.i += 1;
            match c {
                b'"' => return Some(out),
                0..0x20 => return None,
                b'\\' => {
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xd800..0xdc00).contains(&code) {
                                // A high surrogate pairs with a following low one.
                                let save = self.i;
                                let low = (self.s.get(self.i..self.i + 2) == Some(b"\\u"))
                                    .then(|| {
                                        self.i += 2;
                                        self.hex4()
                                    })
                                    .flatten();
                                match low {
                                    Some(l) if (0xdc00..0xe000).contains(&l) => {
                                        code = 0x10000 + ((code - 0xd800) << 10) + (l - 0xdc00);
                                    }
                                    _ => {
                                        self.i = save;
                                        code = 0xfffd;
                                    }
                                }
                            } else if (0xdc00..0xe000).contains(&code) {
                                code = 0xfffd;
                            }
                            let ch = char::from_u32(code).unwrap_or('\u{fffd}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_write_as_go_writes_them() {
        let json = object(&[
            Field::Str("address", b"kaspa:q<x>&"),
            Field::Str("tick", b"NACHO"),
            Field::Int("dec", 0),
            Field::Str("balance", b"10"),
            Field::Str("locked", b""),
            Field::Uint("opmod", 6015327930000),
        ]);
        assert_eq!(
            String::from_utf8(json).unwrap(),
            concat!(
                r#"{"address":"kaspa:q"#,
                "\\u003cx\\u003e\\u0026",
                r#"","tick":"NACHO","balance":"10","opmod":6015327930000}"#
            )
        );
        let mut out = Vec::new();
        string(&mut out, b"a\x08b\"\\\n\xffz\xe2\x80\xa8\xc3\xa9");
        assert_eq!(String::from_utf8(out).unwrap(), "\"a\\u0008b\\\"\\\\\\n\\ufffdz\\u2028é\"");
        let json = object(&[Field::Bytes("code", b"hi"), Field::Bytes("bc", b"")]);
        assert_eq!(String::from_utf8(json).unwrap(), r#"{"code":"aGk="}"#);
    }

    #[test]
    fn operations_parse_as_kasplex_reads_them() {
        let input = concat!(
            r#" {"p":"krc-20","amt":1,"x":null,"y":[1,{"a":"b"}],"p":"KRC-20","s":""#,
            "\\u00e9\\ud83d\\ude00\\ud800",
            r#""} "#
        );
        let fields = parse_object(input.as_bytes()).unwrap();
        assert_eq!(fields[0], (b"p".to_vec(), Value::String(b"krc-20".to_vec())));
        assert_eq!(fields[1].1, Value::Other);
        assert_eq!(fields[2].1, Value::Null);
        assert_eq!(fields[4], (b"p".to_vec(), Value::String(b"KRC-20".to_vec())));
        assert_eq!(fields[5].1, Value::String("é😀\u{fffd}".as_bytes().to_vec()));
        // Raw bytes stay as given.
        assert_eq!(parse_object(b"{\"a\":\"\xff\"}").unwrap()[0].1, Value::String(vec![0xff]));
        for bad in [&b"[1]"[..], b"{\"a\":1} x", b"{\"a\":\"\n\"}", b"{\"a\":01}", b"{\"a\":1,}", b"{a:1}", b""] {
            assert!(parse_object(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
