//! The light clients behind BSC's bridge precompiles, the code reth-bsc runs, ported without its
//! dependencies (amino and protobuf are read and written by hand here; amino's binary form is
//! protobuf's wire format, a key's registered type adding a 4-byte prefix):
//!
//! - [`tendermint`] (`0x64`) and [`iavl`] (`0x65`), the Beacon Chain's: bnb-chain's
//!   tendermint-rs-parlia (rev 8c21ccb, Apache-2.0: `tendermint/src/lite/` and the amino types
//!   of `proto/`), ICS-23's existence proofs verified as ics23 0.6.0 (Apache-2.0) verifies them;
//! - [`cometbft`] (`0x67`), Greenfield's: reth-bsc's precompile on bnb-chain's
//!   greenfield-cometbft-rs (rev 1282547, Apache-2.0).
//!
//! Malformed input the port would panic on is an error here, which halts the call as bsc's
//! errors do.

pub mod cometbft;
pub mod iavl;
pub mod tendermint;

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];
pub type Fail = &'static str;

pub(crate) fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// Tendermint's simple Merkle tree (RFC 6962's hashing; an empty tree hashes as an empty input).
pub(crate) fn simple_hash(items: &[Vec<u8>]) -> Hash {
    match items.len() {
        0 => sha256(&[]),
        1 => {
            let mut leaf = Vec::with_capacity(items[0].len() + 1);
            leaf.push(0);
            leaf.extend_from_slice(&items[0]);
            sha256(&leaf)
        }
        n => {
            let split = if n == 2 { 1 } else { n.next_power_of_two() / 2 };
            let (left, right) = (simple_hash(&items[..split]), simple_hash(&items[split..]));
            let mut inner = Vec::with_capacity(65);
            inner.push(1);
            inner.extend_from_slice(&left);
            inner.extend_from_slice(&right);
            sha256(&inner)
        }
    }
}

pub(crate) const VARINT: u8 = 0;
pub(crate) const FIXED64: u8 = 1;
pub(crate) const BYTES: u8 = 2;
pub(crate) const FIXED32: u8 = 5;

/// Reads protobuf's wire format.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn varint(&mut self) -> Result<u64, Fail> {
        let mut value = 0u64;
        for i in 0..10 {
            let (&byte, rest) = self.buf.split_first().ok_or("buffer underflow")?;
            self.buf = rest;
            if i == 9 && byte > 1 {
                return Err("invalid varint");
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err("invalid varint")
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Fail> {
        if n > self.buf.len() {
            return Err("buffer underflow");
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    /// The next field's number and wire type (`None` at the end).
    pub(crate) fn key(&mut self) -> Result<Option<(u32, u8)>, Fail> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        if key > u64::from(u32::MAX) {
            return Err("invalid key value");
        }
        let wire = (key & 7) as u8;
        if wire > 5 {
            return Err("invalid wire type");
        }
        let field = (key >> 3) as u32;
        if field == 0 {
            return Err("invalid tag value: 0");
        }
        Ok(Some((field, wire)))
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Fail> {
        let len = self.varint()?;
        let len = usize::try_from(len).map_err(|_| "buffer underflow")?;
        self.take(len)
    }

    pub(crate) fn skip(&mut self, wire: u8) -> Result<(), Fail> {
        match wire {
            VARINT => self.varint().map(drop),
            FIXED64 => self.take(8).map(drop),
            BYTES => self.bytes().map(drop),
            FIXED32 => self.take(4).map(drop),
            // Groups.
            _ => Err("groups aren't supported"),
        }
    }

    /// A length-delimited message, its trailing bytes ignored (`decode_length_delimited`).
    pub(crate) fn length_delimited(buf: &'a [u8]) -> Result<Self, Fail> {
        let mut reader = Self::new(buf);
        Ok(Self::new(reader.bytes()?))
    }
}

/// A field's value, of the wire type its declaration expects.
pub(crate) fn expect(wire: u8, expected: u8) -> Result<(), Fail> {
    if wire == expected { Ok(()) } else { Err("invalid wire type") }
}

pub(crate) fn varint_field(r: &mut Reader<'_>, wire: u8) -> Result<u64, Fail> {
    expect(wire, VARINT)?;
    r.varint()
}

pub(crate) fn bytes_field<'a>(r: &mut Reader<'a>, wire: u8) -> Result<&'a [u8], Fail> {
    expect(wire, BYTES)?;
    r.bytes()
}

pub(crate) fn string_field(r: &mut Reader<'_>, wire: u8) -> Result<String, Fail> {
    let bytes = bytes_field(r, wire)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| "invalid string value: data is not UTF-8 encoded")
}

pub(crate) fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

pub(crate) fn put_varint(buf: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        buf.push((value as u8) | 0x80);
        value >>= 7;
    }
    buf.push(value as u8);
}

pub(crate) fn put_key(buf: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(buf, (u64::from(field) << 3) | u64::from(wire));
}

/// A varint field, left out at zero.
pub(crate) fn put_varint_field(buf: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        put_key(buf, field, VARINT);
        put_varint(buf, value);
    }
}

/// A bytes (or string) field, left out when empty.
pub(crate) fn put_bytes_field(buf: &mut Vec<u8>, field: u32, value: &[u8]) {
    if !value.is_empty() {
        put_key(buf, field, BYTES);
        put_varint(buf, value.len() as u64);
        buf.extend_from_slice(value);
    }
}

/// An embedded message field (written even when empty).
pub(crate) fn put_message_field(buf: &mut Vec<u8>, field: u32, body: &[u8]) {
    put_key(buf, field, BYTES);
    put_varint(buf, body.len() as u64);
    buf.extend_from_slice(body);
}

/// A big-endian `u64` in the last 8 bytes of a 32-byte word.
pub(crate) fn word_u64(word: &[u8]) -> u64 {
    u64::from_be_bytes(word[24..32].try_into().expect("a 32-byte word"))
}

/// Bytes with NUL bytes trimmed from both ends (bstr's `trim_with(|c| c == '\0')`).
pub(crate) fn trim_nul(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|b| *b != 0).map_or(start, |i| i + 1);
    &bytes[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for value in [0u64, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut buf = Vec::new();
            put_varint(&mut buf, value);
            assert_eq!(Reader::new(&buf).varint(), Ok(value));
        }
        assert_eq!(zigzag(-1), 1);
        assert_eq!(zigzag(1), 2);
        assert_eq!(zigzag(-2), 3);
    }

    #[test]
    fn simple_tree_splits_at_the_largest_power_of_two_below() {
        let items: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i]).collect();
        let left = simple_hash(&items[..4]);
        let right = simple_hash(&items[4..]);
        let mut inner = vec![1];
        inner.extend_from_slice(&left);
        inner.extend_from_slice(&right);
        assert_eq!(simple_hash(&items), sha256(&inner));
    }

    #[test]
    fn nul_trimming() {
        assert_eq!(trim_nul(b"\0\0ibc\0\0"), b"ibc");
        assert_eq!(trim_nul(b"\0\0\0"), b"");
    }
}
