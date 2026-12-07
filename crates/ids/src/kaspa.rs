//! Kaspa addresses and the script public keys they name.
//!
//! The address encoding (a CashAddr-style bech32 variant: 5-bit groups, a 40-bit checksum over
//! the prefix) is ported from rusty-kaspa's `kaspa-addresses` crate (`crypto/addresses/src/
//! bech32.rs`), and the scripts from its `kaspa-txscript` (`standard.rs`):
//!
//! > ISC License. Copyright (c) 2022-2024 Kaspa developers. Permission to use, copy, modify,
//! > and distribute this software for any purpose with or without fee is hereby granted,
//! > provided that the above copyright notice and this permission notice appear in all copies.
//! > THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO
//! > THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT
//! > SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR
//! > ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
//! > OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE
//! > USE OR PERFORMANCE OF THIS SOFTWARE.
//!
//! An [`AccountId`](megarpc_types::AccountId) holds the script public key's version (2 bytes,
//! big-endian) and then its script. Standard scripts are version 0.

use megarpc_types::ChainId;

use crate::{IdError, err};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const OP_DATA_32: u8 = 0x20;
const OP_DATA_33: u8 = 0x21;
const OP_EQUAL: u8 = 0x87;
const OP_BLAKE2B: u8 = 0xaa;
const OP_CHECKSIG_ECDSA: u8 = 0xab;
const OP_CHECKSIG: u8 = 0xac;

/// Address versions: what the address body is.
const PUBKEY: u8 = 0;
const PUBKEY_ECDSA: u8 = 1;
const SCRIPT_HASH: u8 = 8;

/// A network's address prefix.
pub(crate) struct Prefix(&'static str);

impl Prefix {
    pub(crate) fn of(chain: ChainId) -> Option<Self> {
        match chain.reference().as_str() {
            "mainnet" => Some(Self("kaspa")),
            r if r.starts_with("testnet") => Some(Self("kaspatest")),
            r if r.starts_with("simnet") => Some(Self("kaspasim")),
            r if r.starts_with("devnet") => Some(Self("kaspadev")),
            _ => None,
        }
    }

    /// The account (script public key) an address names: `<prefix>:<payload>`, or the payload
    /// alone.
    pub(crate) fn parse(&self, address: &str) -> Result<Vec<u8>, IdError> {
        let invalid = |why: &str| err(format!("invalid Kaspa address {address:?}: {why}"));
        let payload = match address.split_once(':') {
            Some((prefix, _)) if prefix != self.0 => {
                return Err(invalid(&format!("this network's addresses start {}:", self.0)));
            }
            Some((_, payload)) => payload,
            None => address,
        };
        let five_bit: Vec<u8> = payload
            .bytes()
            .map(|b| CHARSET.iter().position(|c| *c == b).map(|i| i as u8))
            .collect::<Option<_>>()
            .ok_or_else(|| invalid("invalid character"))?;
        let split = five_bit.len().checked_sub(8).filter(|n| *n > 0).ok_or_else(|| invalid("too short"))?;
        let (body, check) = five_bit.split_at(split);
        let mut expected = [0u8; 8];
        expected[3..].copy_from_slice(&conv5to8(check));
        if checksum(body, self.0) != u64::from_be_bytes(expected) {
            return Err(invalid("bad checksum"));
        }
        let bytes = conv5to8(body);
        let (version, key) = bytes.split_first().ok_or_else(|| invalid("empty"))?;
        let script = match (*version, key.len()) {
            (PUBKEY, 32) => [&[OP_DATA_32], key, &[OP_CHECKSIG]].concat(),
            (PUBKEY_ECDSA, 33) => [&[OP_DATA_33], key, &[OP_CHECKSIG_ECDSA]].concat(),
            (SCRIPT_HASH, 32) => [&[OP_BLAKE2B, OP_DATA_32], key, &[OP_EQUAL]].concat(),
            (PUBKEY | SCRIPT_HASH, _) => return Err(invalid("the body is 32 bytes")),
            (PUBKEY_ECDSA, _) => return Err(invalid("an ECDSA key is 33 bytes")),
            (other, _) => return Err(invalid(&format!("unknown address version {other}"))),
        };
        Ok([&[0u8, 0], script.as_slice()].concat())
    }

    /// The address of a script public key, if it is a standard one.
    pub(crate) fn address(&self, account: &[u8]) -> Option<String> {
        let [0, 0, script @ ..] = account else { return None };
        let (version, key) = match script {
            [OP_DATA_32, key @ .., OP_CHECKSIG] if key.len() == 32 => (PUBKEY, key),
            [OP_DATA_33, key @ .., OP_CHECKSIG_ECDSA] if key.len() == 33 => (PUBKEY_ECDSA, key),
            [OP_BLAKE2B, OP_DATA_32, hash @ .., OP_EQUAL] if hash.len() == 32 => (SCRIPT_HASH, hash),
            _ => return None,
        };
        let body = conv8to5(&[&[version], key].concat());
        let check = checksum(&body, self.0);
        let encoded: String =
            [body, conv8to5(&check.to_be_bytes()[3..])].concat().iter().map(|c| CHARSET[*c as usize] as char).collect();
        Some(format!("{}:{encoded}", self.0))
    }
}

/// The BCH (CashAddr) polymod Kaspa's checksum uses.
fn polymod(values: impl Iterator<Item = u8>) -> u64 {
    let mut c = 1u64;
    for d in values {
        let c0 = c >> 35;
        c = ((c & 0x07_ffff_ffff) << 5) ^ u64::from(d);
        for (bit, generator) in
            [0x98_f2bc_8e61u64, 0x79_b76d_99e2, 0xf3_3e5f_b3c4, 0xae_2eab_e2a8, 0x1e_4f43_e470].into_iter().enumerate()
        {
            if c0 & (1 << bit) != 0 {
                c ^= generator;
            }
        }
    }
    c ^ 1
}

fn checksum(body: &[u8], prefix: &str) -> u64 {
    let prefix = prefix.bytes().map(|c| c & 0x1f);
    polymod(prefix.chain([0]).chain(body.iter().copied()).chain([0; 8]))
}

/// Bytes to 5-bit groups, zero-padded on the right.
fn conv8to5(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut buffer, mut bits) = (0u16, 0);
    for b in bytes {
        buffer = (buffer << 8) | u16::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push((buffer << (5 - bits)) as u8);
    }
    out
}

/// 5-bit groups to bytes, dropping the right padding.
fn conv5to8(groups: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(groups.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u16, 0);
    for g in groups {
        buffer = (buffer << 5) | u16::from(*g);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    out
}
