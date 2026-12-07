//! A strict RLP reader with go-ethereum's decoder's rules: one item that consumes its input,
//! canonical byte strings (a single byte below `0x80` is written as itself), shortest length
//! prefixes, minimal integers that fit their width, `bytes32` of exactly 32 bytes, and lists with
//! exactly the expected number of items. A `uint256` has no length limit.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RlpError {
    #[error("input ends inside an item")]
    Short,
    #[error("bytes follow the item")]
    Trailing,
    #[error("a single byte below 0x80 in the two-byte form")]
    NonCanonicalByte,
    #[error("a length prefix in the long form for a short item, or with a leading zero")]
    NonCanonicalSize,
    #[error("expected a byte string")]
    ExpectedString,
    #[error("expected a list")]
    ExpectedList,
    #[error("an integer with a leading zero byte")]
    LeadingZero,
    #[error("an integer too large for its width")]
    Overflow,
    #[error("expected {expected} bytes, got {got}")]
    Length { expected: usize, got: usize },
    #[error("a list with {got} items, expected {expected}")]
    ItemCount { expected: usize, got: usize },
}

/// One RLP item: a byte string's content, or a list's payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    String(&'a [u8]),
    List(&'a [u8]),
}

fn length(bytes: &[u8]) -> Result<usize, RlpError> {
    if bytes.first() == Some(&0) {
        return Err(RlpError::NonCanonicalSize);
    }
    if bytes.len() > 8 {
        return Err(RlpError::Overflow);
    }
    Ok(bytes.iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b)))
}

/// The first item of `buf` and what follows it.
pub fn next(buf: &[u8]) -> Result<(Item<'_>, &[u8]), RlpError> {
    let (&first, rest) = buf.split_first().ok_or(RlpError::Short)?;
    fn take(rest: &[u8], n: usize) -> Result<(&[u8], &[u8]), RlpError> {
        rest.split_at_checked(n).ok_or(RlpError::Short)
    }
    match first {
        0x00..=0x7f => Ok((Item::String(&buf[..1]), rest)),
        0x80..=0xb7 => {
            let n = usize::from(first - 0x80);
            let (content, rest) = take(rest, n)?;
            if n == 1 && content[0] < 0x80 {
                return Err(RlpError::NonCanonicalByte);
            }
            Ok((Item::String(content), rest))
        }
        0xb8..=0xbf => {
            let (len, rest) = take(rest, usize::from(first - 0xb7))?;
            let n = length(len)?;
            if n < 56 {
                return Err(RlpError::NonCanonicalSize);
            }
            let (content, rest) = take(rest, n)?;
            Ok((Item::String(content), rest))
        }
        0xc0..=0xf7 => {
            let (payload, rest) = take(rest, usize::from(first - 0xc0))?;
            Ok((Item::List(payload), rest))
        }
        0xf8..=0xff => {
            let (len, rest) = take(rest, usize::from(first - 0xf7))?;
            let n = length(len)?;
            if n < 56 {
                return Err(RlpError::NonCanonicalSize);
            }
            let (payload, rest) = take(rest, n)?;
            Ok((Item::List(payload), rest))
        }
    }
}

/// The one item `buf` holds.
pub fn single(buf: &[u8]) -> Result<Item<'_>, RlpError> {
    let (item, rest) = next(buf)?;
    if !rest.is_empty() {
        return Err(RlpError::Trailing);
    }
    Ok(item)
}

impl<'a> Item<'a> {
    pub fn string(self) -> Result<&'a [u8], RlpError> {
        match self {
            Self::String(s) => Ok(s),
            Self::List(_) => Err(RlpError::ExpectedString),
        }
    }

    /// A list's items, of any number.
    pub fn items(self) -> Result<Vec<Item<'a>>, RlpError> {
        let Self::List(mut payload) = self else { return Err(RlpError::ExpectedList) };
        let mut items = Vec::new();
        while !payload.is_empty() {
            let (item, rest) = next(payload)?;
            items.push(item);
            payload = rest;
        }
        Ok(items)
    }

    /// A list of exactly `n` items.
    pub fn list<const N: usize>(self) -> Result<[Item<'a>; N], RlpError> {
        let items = self.items()?;
        let got = items.len();
        items.try_into().map_err(|_| RlpError::ItemCount { expected: N, got })
    }

    /// An unsigned integer of any size, minimal big-endian (empty for zero).
    pub fn big(self) -> Result<&'a [u8], RlpError> {
        let bytes = self.string()?;
        if bytes.first() == Some(&0) {
            return Err(RlpError::LeadingZero);
        }
        Ok(bytes)
    }

    /// An unsigned integer of at most `bits` bits.
    pub fn uint(self, bits: u32) -> Result<u64, RlpError> {
        let bytes = self.big()?;
        if bytes.len() > 8 {
            return Err(RlpError::Overflow);
        }
        let value = bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        if bits < 64 && value >> bits != 0 {
            return Err(RlpError::Overflow);
        }
        Ok(value)
    }

    pub fn u8(self) -> Result<u8, RlpError> {
        self.uint(8).map(|v| v as u8)
    }

    pub fn u16(self) -> Result<u16, RlpError> {
        self.uint(16).map(|v| v as u16)
    }

    pub fn u32(self) -> Result<u32, RlpError> {
        self.uint(32).map(|v| v as u32)
    }

    pub fn bytes32(self) -> Result<[u8; 32], RlpError> {
        let bytes = self.string()?;
        bytes.try_into().map_err(|_| RlpError::Length { expected: 32, got: bytes.len() })
    }

    pub fn u32_list(self) -> Result<Vec<u32>, RlpError> {
        self.items()?.into_iter().map(Item::u32).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictness() {
        assert_eq!(single(&[0x05]).unwrap().u32().unwrap(), 5);
        assert_eq!(single(&[0x81, 0x05]).unwrap_err(), RlpError::NonCanonicalByte);
        assert_eq!(single(&[0x80]).unwrap().u32().unwrap(), 0);
        assert_eq!(single(&[0x82, 0x00, 0x01]).unwrap().u32().unwrap_err(), RlpError::LeadingZero);
        assert_eq!(single(&[0x82, 0x01, 0x00]).unwrap().u8().unwrap_err(), RlpError::Overflow);
        assert_eq!(single(&[0x05, 0x06]).unwrap_err(), RlpError::Trailing);
        // a long-form prefix for a short string
        assert_eq!(single(&[0xb8, 0x01, 0x05]).unwrap_err(), RlpError::NonCanonicalSize);
        let list = single(&[0xc2, 0x01, 0x02]).unwrap();
        assert_eq!(list.list::<2>().unwrap().map(|i| i.u8().unwrap()), [1, 2]);
        assert!(list.list::<3>().is_err());
        // a uint256 of 33 bytes parses
        let mut big = vec![0xa1, 0x01];
        big.extend_from_slice(&[0; 32]);
        assert_eq!(single(&big).unwrap().big().unwrap().len(), 33);
    }
}
