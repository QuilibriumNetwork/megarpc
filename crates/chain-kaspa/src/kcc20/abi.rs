//! KCC-1's value ABI, as far as KCC-20 needs it (kaspanet/kccs `kcc-0001.md` Sections 3.4 and
//! 3.6): Kaspa Script data pushes, its integers, records and arrays of records, and the P2SH
//! envelope a covenant instance is locked with.

use blake2::digest::{Update, VariableOutput};

/// Kaspa Script push opcodes.
mod op {
    pub(super) const OP_0: u8 = 0x00;
    pub(super) const OP_DATA_75: u8 = 0x4b;
    pub(super) const OP_PUSHDATA1: u8 = 0x4c;
    pub(super) const OP_PUSHDATA2: u8 = 0x4d;
    pub(super) const OP_PUSHDATA4: u8 = 0x4e;
    pub(super) const OP_1NEGATE: u8 = 0x4f;
    pub(super) const OP_1: u8 = 0x51;
    pub(super) const OP_16: u8 = 0x60;
    pub(super) const OP_BLAKE2B: u8 = 0xaa;
    pub(super) const OP_DATA_32: u8 = 0x20;
    pub(super) const OP_EQUAL: u8 = 0x87;
}

/// The payloads a push-only script pushes, in order; `None` if the script isn't push-only or
/// a push runs past its end.
pub fn pushes(script: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut rest = script;
    // OP_1..OP_16 and OP_1NEGATE push these one-byte payloads.
    const SMALL: [u8; 17] = [0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    while let Some((&code, tail)) = rest.split_first() {
        rest = tail;
        let len = match code {
            op::OP_0 => 0,
            1..=op::OP_DATA_75 => usize::from(code),
            op::OP_PUSHDATA1 => {
                let (&n, tail) = rest.split_first()?;
                rest = tail;
                usize::from(n)
            }
            op::OP_PUSHDATA2 => {
                let (n, tail) = rest.split_first_chunk::<2>()?;
                rest = tail;
                usize::from(u16::from_le_bytes(*n))
            }
            op::OP_PUSHDATA4 => {
                let (n, tail) = rest.split_first_chunk::<4>()?;
                rest = tail;
                usize::try_from(u32::from_le_bytes(*n)).ok()?
            }
            op::OP_1NEGATE => {
                out.push(&SMALL[0..1]);
                continue;
            }
            op::OP_1..=op::OP_16 => {
                let i = usize::from(code - op::OP_1) + 1;
                out.push(&SMALL[i..=i]);
                continue;
            }
            _ => return None,
        };
        if rest.len() < len {
            return None;
        }
        let (data, tail) = rest.split_at(len);
        out.push(data);
        rest = tail;
    }
    Some(out)
}

/// `PushExplicit(b)`: `OP_0` for nothing, else the length-based push (Section 3.4.2).
pub fn push_explicit(payload: &[u8], out: &mut Vec<u8>) {
    match payload.len() {
        0 => out.push(op::OP_0),
        n @ 1..=75 => out.push(n as u8),
        n @ 76..=255 => out.extend_from_slice(&[op::OP_PUSHDATA1, n as u8]),
        n @ 256..=65535 => {
            out.push(op::OP_PUSHDATA2);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        n => {
            out.push(op::OP_PUSHDATA4);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
    out.extend_from_slice(payload);
}

/// The largest magnitude a KCC-1 `int` has.
pub const INT_MAX: i64 = i64::MAX;

/// An `int` state payload: eight bytes, little-endian signed magnitude (Section 3.4.3).
pub fn int8(value: i64) -> [u8; 8] {
    let magnitude = value.unsigned_abs();
    let sign = if value < 0 { 1u64 << 63 } else { 0 };
    (magnitude | sign).to_le_bytes()
}

/// An eight-byte `int` payload; `None` for `-0` written in a way no encoder makes it, and for a
/// magnitude past the range.
pub fn read_int8(bytes: &[u8]) -> Option<i64> {
    let raw = u64::from_le_bytes(bytes.try_into().ok()?);
    let magnitude = i64::try_from(raw & !(1 << 63)).ok()?;
    Some(if raw >> 63 == 1 { -magnitude } else { magnitude })
}

/// A standalone `int` argument: a minimal ScriptNum (little-endian, sign in the top bit of its
/// last byte), at most eight bytes.
pub fn read_script_num(bytes: &[u8]) -> Option<i64> {
    let Some((&last, _)) = bytes.split_last() else { return Some(0) };
    if bytes.len() > 8 {
        return None;
    }
    // Minimal: no redundant top byte.
    if last & 0x7f == 0 && (bytes.len() == 1 || bytes[bytes.len() - 2] & 0x80 == 0) {
        return None;
    }
    let mut raw = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        raw |= u64::from(*b) << (8 * i);
    }
    let sign = 0x80u64 << (8 * (bytes.len() - 1));
    let magnitude = i64::try_from(raw & !sign).ok()?;
    Some(if raw & sign != 0 { -magnitude } else { magnitude })
}

/// BLAKE2b-256, unkeyed.
pub fn blake2b(data: &[u8]) -> [u8; 32] {
    let mut hasher = blake2::Blake2bVar::new(32).expect("32 is a valid BLAKE2b length");
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize_variable(&mut out).expect("32 bytes");
    out
}

/// The script a covenant program `R` is locked with: `OP_BLAKE2B OP_DATA_32 Blake2b(R) OP_EQUAL`
/// (version 0).
pub fn p2sh(program: &[u8]) -> [u8; 35] {
    let mut out = [0u8; 35];
    out[0] = op::OP_BLAKE2B;
    out[1] = op::OP_DATA_32;
    out[2..34].copy_from_slice(&blake2b(program));
    out[34] = op::OP_EQUAL;
    out
}

/// KCC-1's hash: unkeyed BLAKE3.
pub fn hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// An entrypoint's dispatch tag: the first four bytes of `Hash(FunctionSignature)`.
pub fn dispatch_tag(signature: &str) -> [u8; 4] {
    let h = hash(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// A template's hash: `Hash(LE64(len(prefix)) || prefix || LE64(len(suffix)) || suffix)`.
pub fn template_hash(prefix: &[u8], suffix: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(16 + prefix.len() + suffix.len());
    data.extend_from_slice(&(prefix.len() as u64).to_le_bytes());
    data.extend_from_slice(prefix);
    data.extend_from_slice(&(suffix.len() as u64).to_le_bytes());
    data.extend_from_slice(suffix);
    hash(&data)
}
