//! Packing values of a fixed bit width into bytes, least significant bit first.

/// Packs each value's low `bits` bits.
pub(crate) fn pack(values: &[u64], bits: u32, out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + (values.len() * bits as usize).div_ceil(8), 0);
    let buf = &mut out[start..];
    let mut acc: u128 = 0;
    let mut filled = 0u32;
    let mut pos = 0;
    let mask = (1u128 << bits) - 1;
    for &v in values {
        acc |= (u128::from(v) & mask) << filled;
        filled += bits;
        while filled >= 8 {
            buf[pos] = acc as u8;
            pos += 1;
            acc >>= 8;
            filled -= 8;
        }
    }
    if filled > 0 {
        buf[pos] = acc as u8;
    }
}

/// Unpacks `count` values of `bits` bits from the front of `bytes`.
pub(crate) fn unpack(bytes: &[u8], bits: u32, count: usize) -> Vec<u64> {
    debug_assert!(bytes.len() * 8 >= count * bits as usize);
    let mut out = Vec::with_capacity(count);
    let mut acc: u128 = 0;
    let mut filled = 0u32;
    let mut bytes = bytes.iter();
    let mask = (1u128 << bits) - 1;
    for _ in 0..count {
        while filled < bits {
            acc |= u128::from(*bytes.next().unwrap_or(&0)) << filled;
            filled += 8;
        }
        out.push((acc & mask) as u64);
        acc >>= bits;
        filled -= bits;
    }
    out
}

/// Bytes for `count` values of `bits` bits.
pub(crate) const fn packed_len(count: usize, bits: u32) -> usize {
    (count * bits as usize).div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_round_trips() {
        for bits in [1u32, 7, 12, 15, 22, 46, 64] {
            let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
            let values: Vec<u64> = (0..333u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) & mask).collect();
            let mut out = Vec::new();
            pack(&values, bits, &mut out);
            assert_eq!(out.len(), packed_len(values.len(), bits));
            assert_eq!(unpack(&out, bits, values.len()), values, "{bits}");
        }
    }
}
