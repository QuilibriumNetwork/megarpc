//! Reading Avalanche's linear codec (`codec/linearcodec`, `codec/reflectcodec`): big-endian
//! integers, fixed arrays as their bytes, slices and byte strings with a `u32` length, interfaces
//! as a `u32` type id followed by the value, all after a `u16` codec version. Values must use
//! every byte.

use alloy_primitives::{Address, B256};

/// Bytes that don't decode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("unexpected end of input at byte {0}")]
    Eof(usize),
    #[error("unknown codec version {0}")]
    Version(u16),
    #[error("unknown type id {0} for {1}")]
    TypeId(u32, &'static str),
    #[error("{0} trailing bytes")]
    Trailing(usize),
    #[error("{0} elements is more than the input holds")]
    Length(u32),
    #[error("{0}")]
    Invalid(&'static str),
}

/// A cursor over codec bytes.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// The position (bytes read).
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// The bytes read from `start` to here.
    pub fn since(&self, start: usize) -> &'a [u8] {
        &self.bytes[start..self.pos]
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).filter(|end| *end <= self.bytes.len()).ok_or(CodecError::Eof(self.pos))?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("two bytes")))
    }

    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("four bytes")))
    }

    pub fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    pub fn id(&mut self) -> Result<B256, CodecError> {
        Ok(B256::from_slice(self.take(32)?))
    }

    pub fn address(&mut self) -> Result<Address, CodecError> {
        Ok(Address::from_slice(self.take(20)?))
    }

    /// A `[]byte`.
    pub fn bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.u32()?;
        self.take(len as usize)
    }

    /// A slice's length, checked against the bytes left (each element takes at least `min`).
    pub fn len(&mut self, min: usize) -> Result<usize, CodecError> {
        let len = self.u32()?;
        let left = self.bytes.len() - self.pos;
        if (len as usize).saturating_mul(min.max(1)) > left {
            return Err(CodecError::Length(len));
        }
        Ok(len as usize)
    }

    /// A slice of `f`'s values.
    pub fn vec<T>(
        &mut self,
        min: usize,
        mut f: impl FnMut(&mut Self) -> Result<T, CodecError>,
    ) -> Result<Vec<T>, CodecError> {
        let len = self.len(min)?;
        (0..len).map(|_| f(self)).collect()
    }

    /// The codec version, which must be 0.
    pub fn version(&mut self) -> Result<(), CodecError> {
        match self.u16()? {
            0 => Ok(()),
            v => Err(CodecError::Version(v)),
        }
    }

    /// Checks every byte was read.
    pub fn finish(&self) -> Result<(), CodecError> {
        match self.bytes.len() - self.pos {
            0 => Ok(()),
            n => Err(CodecError::Trailing(n)),
        }
    }
}

/// Appends values in the codec's layout.
#[derive(Clone, Debug, Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32).raw(v)
    }
}
