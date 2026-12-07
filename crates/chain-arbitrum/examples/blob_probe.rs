//! Tries layouts for how a batch's bytes sit in its EIP-4844 blobs (the right one gives a whole
//! brotli stream): blobs as a beacon API's `/eth/v1/beacon/blobs` returns them, one JSON file each,
//! in the posting transaction's order.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example blob_probe -- <blob.json>...

use std::io::Read;

use eyre::{Result, bail};
use serde_json::Value;

const ELEMENTS: usize = 4096;

fn blob(path: &str) -> Result<Vec<u8>> {
    let json: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let hex = json["data"][0].as_str().ok_or_else(|| eyre::eyre!("{path}: no blob"))?;
    let bytes = alloy_primitives::hex::decode(hex)?;
    if bytes.len() != ELEMENTS * 32 {
        bail!("{path}: {} bytes", bytes.len());
    }
    Ok(bytes)
}

/// Six-bit values packed most significant bit first.
fn pack6(values: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for v in values {
        acc = (acc << 6) | u32::from(*v & 0x3f);
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Six-bit values packed least significant bit first.
fn pack6_lsb(values: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for v in values {
        acc |= u32::from(*v & 0x3f) << bits;
        bits += 6;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    out
}

/// Four six-bit values as three bytes: each byte's low six bits one value, the fourth value's
/// bits spread over the three bytes' top two bits (most significant first).
fn pack6_spread(values: &[u8]) -> Vec<u8> {
    values
        .chunks(4)
        .flat_map(|v| {
            let d = v[3] & 0x3f;
            [(v[0] & 0x3f) | ((d >> 4) << 6), (v[1] & 0x3f) | (((d >> 2) & 3) << 6), (v[2] & 0x3f) | ((d & 3) << 6)]
        })
        .collect()
}

/// Every element's 31 low bytes in order, then the top six bits of all.
fn low_then_high(blob: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = blob.chunks(32).flat_map(|e| e[1..].to_vec()).collect();
    out.extend(pack6(&blob.chunks(32).map(|e| e[0]).collect::<Vec<_>>()));
    out
}

fn low_then_high_lsb(blob: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = blob.chunks(32).flat_map(|e| e[1..].to_vec()).collect();
    out.extend(pack6_lsb(&blob.chunks(32).map(|e| e[0]).collect::<Vec<_>>()));
    out
}

fn low_then_high_spread(blob: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = blob.chunks(32).flat_map(|e| e[1..].to_vec()).collect();
    out.extend(pack6_spread(&blob.chunks(32).map(|e| e[0]).collect::<Vec<_>>()));
    out
}

/// Groups of four elements: their low bytes, then their top bits as three bytes.
fn groups_of_four(blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for group in blob.chunks(128) {
        for e in group.chunks(32) {
            out.extend(&e[1..]);
        }
        out.extend(pack6(&group.chunks(32).map(|e| e[0]).collect::<Vec<_>>()));
    }
    out
}

/// Each element's 254 bits, most significant first, as one stream.
fn bit_stream(blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u64, 0);
    for e in blob.chunks(32) {
        for (i, byte) in e.iter().enumerate() {
            let (value, width) = if i == 0 { (u64::from(*byte & 0x3f), 6) } else { (u64::from(*byte), 8) };
            acc = (acc << width) | value;
            bits += width;
            while bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
    }
    out
}

/// An RLP string's content, if `data` starts with one.
fn rlp_string(data: &[u8]) -> Option<&[u8]> {
    let first = *data.first()?;
    let (start, len) = match first {
        0x80..=0xb7 => (1, usize::from(first - 0x80)),
        0xb8..=0xbf => {
            let n = usize::from(first - 0xb7);
            let len = data.get(1..1 + n)?.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b));
            (1 + n, len)
        }
        _ => return None,
    };
    data.get(start..start + len)
}

type Layout = fn(&[u8]) -> Vec<u8>;

fn main() -> Result<()> {
    let blobs: Vec<Vec<u8>> = std::env::args().skip(1).map(|p| blob(&p)).collect::<Result<_>>()?;
    let layouts: [(&str, Layout); 5] = [
        ("low bytes, then the top bits", low_then_high),
        ("low bytes, then the top bits least significant first", low_then_high_lsb),
        ("low bytes, then the top bits spread", low_then_high_spread),
        ("groups of four", groups_of_four),
        ("a 254-bit stream", bit_stream),
    ];
    for (name, layout) in layouts {
        let data: Vec<u8> = blobs.iter().flat_map(|b| layout(b)).collect();
        let Some(content) = rlp_string(&data) else {
            println!("{name}: no RLP string at the start ({:02x?})", &data[..8]);
            continue;
        };
        let rest =
            &data[data.len() - (data.len() - (content.as_ptr() as usize - data.as_ptr() as usize) - content.len())..];
        let padding_zero = rest.iter().all(|b| *b == 0);
        let mut out = Vec::new();
        let result = match content.first() {
            Some(0) => brotli::Decompressor::new(&content[1..], 4096).read_to_end(&mut out).map(|_| ()),
            other => {
                println!("{name}: content starts {other:02x?}");
                continue;
            }
        };
        println!(
            "{name}: RLP string of {} bytes of {}, the rest zero: {padding_zero}; brotli: {} ({} bytes out, first {:02x?})",
            content.len(),
            data.len(),
            match &result {
                Ok(()) => "whole".to_string(),
                Err(e) => format!("fails: {e}"),
            },
            out.len(),
            &out[..out.len().min(12)]
        );
    }
    Ok(())
}
