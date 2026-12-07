//! `crypt`: the hashes and the address encoding Kasplex's contracts call, as its LuaJIT provides
//! them (Kasplex's `lib_crypt.c` in its `kasplex/luajit2` fork). Ported from that binding;
//! Copyright (c) 2025 Kasplex, MIT license.
//!
//! Each hash takes a string of at most 100 KiB and returns its raw digest. `encbech32x(data, hrp)`
//! is Kaspa's address encoding of `data` under the prefix `hrp` (no version byte of its own; the
//! caller puts it in `data`), and `decbech32x(address)` its inverse, giving "" for anything that
//! isn't a valid encoding.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2b512, Digest};
use mlua::{Lua, Value, Variadic};

const MAX_HASH_INPUT: usize = 102_400;
const MAX_ENCODED: usize = 1023;
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// Each character's value from `'0'` (`-1`: not in the charset); upper case as lower.
const VALUES: [i8; 75] = [
    15, -1, 10, 17, 21, 20, 26, 30, 7, 5, -1, -1, -1, -1, -1, -1, -1, 29, -1, 24, 13, 25, 9, 8, 23, -1, 18, 22, 31, 27,
    19, -1, 1, 0, 3, 16, 11, 28, 12, 14, 6, 4, 2, -1, -1, -1, -1, -1, -1, 29, -1, 24, 13, 25, 9, 8, 23, -1, 18, 22, 31,
    27, 19, -1, 1, 0, 3, 16, 11, 28, 12, 14, 6, 4, 2,
];

fn error(message: &str) -> mlua::Error {
    mlua::Error::runtime(message.to_owned())
}

/// A string argument (numbers aren't strings here), as bytes.
fn string_arg(args: &[Value], n: usize, what: &str) -> mlua::Result<Vec<u8>> {
    match args.get(n - 1) {
        Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
        _ => Err(error(&format!("{what} wrong type"))),
    }
}

/// The bytes up to the first NUL, as a C string reads them.
fn c_str(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())]
}

fn polymod(values: &[u8]) -> u64 {
    const G: [u64; 5] = [0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470];
    let mut checksum = 1u64;
    for &v in values {
        let top = checksum >> 35;
        checksum = ((checksum & 0x07ffffffff) << 5) ^ u64::from(v);
        for (i, g) in G.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                checksum ^= g;
            }
        }
    }
    (checksum ^ 1) & 0xffffffffff
}

/// Bytes as 5-bit groups, the last padded with zeros.
pub(crate) fn to_five_bit(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// 5-bit groups as bytes; bits left over are dropped.
pub(crate) fn from_five_bit(groups: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(groups.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &g in groups {
        acc = (acc << 5) | u32::from(g);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

/// `encbech32x`: `hrp:` and the data and checksum in Kaspa's charset.
pub(crate) fn encode(data: &[u8], hrp: &[u8]) -> Option<String> {
    let hrp = c_str(hrp);
    let five = to_five_bit(data);
    if five.len() + hrp.len() + 9 > MAX_ENCODED {
        return None;
    }
    let mut values: Vec<u8> = hrp.iter().map(|c| c & 31).collect();
    values.push(0);
    values.extend_from_slice(&five);
    values.extend_from_slice(&[0; 8]);
    let checksum = polymod(&values);
    let mut out = Vec::with_capacity(hrp.len() + 1 + five.len() + 8);
    out.extend_from_slice(hrp);
    out.push(b':');
    out.extend(five.iter().map(|&v| CHARSET[v as usize]));
    out.extend((0..8).map(|i| CHARSET[((checksum >> (5 * (7 - i))) & 31) as usize]));
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// `decbech32x`: the data an encoding carries, or empty if it isn't one.
pub(crate) fn decode(text: &[u8]) -> Vec<u8> {
    let s = c_str(text);
    if s.len() > MAX_ENCODED {
        return Vec::new();
    }
    let Some(colon) = s.iter().position(|&c| c == b':').filter(|&i| i > 0) else { return Vec::new() };
    let mut values: Vec<u8> = s[..colon].iter().map(|c| c & 31).collect();
    values.push(0);
    for &c in &s[colon + 1..] {
        let i = i32::from(c) - i32::from(b'0');
        match usize::try_from(i).ok().and_then(|i| VALUES.get(i)) {
            Some(&v) if v >= 0 => values.push(v as u8),
            _ => return Vec::new(),
        }
    }
    if polymod(&values) != 0 || values.len() < colon + 1 + 8 {
        return Vec::new();
    }
    from_five_bit(&values[colon + 1..values.len() - 8])
}

/// A hash function as the library calls it.
type Hash = fn(&[u8]) -> Vec<u8>;

fn digest<D: Digest>(data: &[u8]) -> Vec<u8> {
    D::digest(data).to_vec()
}

/// Installs `crypt` as a global.
pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    let hashes: [(&str, Hash); 7] = [
        ("sha256", digest::<sha2::Sha256>),
        ("sha512", digest::<sha2::Sha512>),
        ("keccak256", digest::<sha3::Keccak256>),
        ("keccak512", digest::<sha3::Keccak512>),
        ("blake2b256", digest::<Blake2b<U32>>),
        ("blake2b512", digest::<Blake2b512>),
        ("ripemd160", digest::<ripemd::Ripemd160>),
    ];
    for (name, hash) in hashes {
        t.set(
            name,
            lua.create_function(move |lua, args: Variadic<Value>| {
                let data = string_arg(&args, 1, "_crypt_hash()")?;
                if data.len() > MAX_HASH_INPUT {
                    return Err(error("_crypt_hash() too large"));
                }
                lua.create_string(hash(&data))
            })?,
        )?;
    }
    t.set(
        "encbech32x",
        lua.create_function(|lua, args: Variadic<Value>| {
            let data = string_arg(&args, 1, "crypt_encbech32x()")?;
            let hrp = string_arg(&args, 2, "crypt_encbech32x()")?;
            let encoded = encode(&data, &hrp).ok_or_else(|| error("crypt_encbech32x() too large"))?;
            lua.create_string(encoded)
        })?,
    )?;
    t.set(
        "decbech32x",
        lua.create_function(|lua, args: Variadic<Value>| {
            let text = string_arg(&args, 1, "crypt_decbech32x()")?;
            if c_str(&text).len() > MAX_ENCODED {
                return Err(error("crypt_decbech32x() too large"));
            }
            lua.create_string(decode(&text))
        })?,
    )?;
    t.set("__index", &t)?;
    lua.globals().raw_set("crypt", t)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kaspa_addresses_round_trip() {
        // A P2SH address from the KRC-20 snapshot's market rows.
        let address = "kaspa:pp7rgr6nr0cgpka8rknsavy20n3y34qvgeq9pxmnsfgvxxpl35ms7u0p9gwxk";
        let data = decode(address.as_bytes());
        assert_eq!(data.len(), 33);
        assert_eq!(data[0], 8);
        assert_eq!(encode(&data, b"kaspa").unwrap(), address);
        assert!(decode(b"kaspa:pp7rgr6nr0cgpka8rknsavy20n3y34qvgeq9pxmnsfgvxxpl35ms7u0p9gwxj").is_empty());
        assert!(decode(b"nocolon").is_empty());
    }
}
