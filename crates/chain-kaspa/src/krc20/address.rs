//! Kaspa addresses as Kasplex's node writes and checks them (its `misc/address.go`), ported
//! from go-krc20d (github.com/kasplex/go-krc20d, 6d21c86); Copyright (c) 2024 Kasplex, MIT
//! license. Addresses are `kaspa:` (or `kaspatest:`) and the bech32 of a version byte and its
//! payload: 0 and a Schnorr key, 1 and an ECDSA key, 8 and a script hash.

use alloy_primitives::hex;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use megarpc_types::AccountId;

use super::lua::{decode_bech32, encode_bech32};

pub(crate) const VERSION_SCHNORR: u8 = 0;
pub(crate) const VERSION_ECDSA: u8 = 1;
pub(crate) const VERSION_SCRIPT_HASH: u8 = 8;

/// Mainnet or testnet addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Prefix {
    pub testnet: bool,
}

impl Prefix {
    pub(crate) fn hrp(self) -> &'static str {
        if self.testnet { "kaspatest" } else { "kaspa" }
    }

    /// An address from its version and payload.
    pub(crate) fn encode(self, version: u8, payload: &[u8]) -> String {
        let mut data = Vec::with_capacity(1 + payload.len());
        data.push(version);
        data.extend_from_slice(payload);
        encode_bech32(&data, self.hrp().as_bytes()).expect("an address fits")
    }

    /// `ConvKPubToAddr`: a public key's address (32 bytes: Schnorr, 33: ECDSA), from hex.
    pub(crate) fn key_address(self, key_hex: &str) -> String {
        let version = match key_hex.len() {
            64 => VERSION_SCHNORR,
            66 => VERSION_ECDSA,
            _ => return String::new(),
        };
        match hex::decode(key_hex) {
            Ok(key) => self.encode(version, &key),
            Err(_) => String::new(),
        }
    }

    /// `ConvKPubToP2sh`: a script hash's address, from hex.
    pub(crate) fn script_hash_address(self, hash_hex: &str) -> String {
        match (hash_hex.len(), hex::decode(hash_hex)) {
            (64, Ok(hash)) => self.encode(VERSION_SCRIPT_HASH, &hash),
            _ => String::new(),
        }
    }

    /// An address's version and payload, if it is one of the three kinds and encoded exactly as
    /// this prefix writes it (Kasplex's `VerifyAddr`).
    pub(crate) fn decode(self, address: &[u8]) -> Option<(u8, Vec<u8>)> {
        let hrp = self.hrp().as_bytes();
        let min_len = if self.testnet { 71 } else { 67 };
        if address.len() < min_len || !address.starts_with(hrp) || address.get(hrp.len()) != Some(&b':') {
            return None;
        }
        // Kasplex reads only the lower-case alphabet.
        if address[hrp.len() + 1..].iter().any(u8::is_ascii_uppercase) {
            return None;
        }
        let data = decode_bech32(address);
        let (&version, payload) = data.split_first()?;
        let canonical_len = match version {
            VERSION_SCHNORR | VERSION_SCRIPT_HASH => 32,
            VERSION_ECDSA => 33,
            _ => return None,
        };
        // Kasplex re-encodes the payload by its length (32 bytes as Schnorr unless the version
        // is 8) and compares, so only canonical encodings pass.
        if payload.len() != canonical_len || self.encode(version, payload).as_bytes() != address {
            return None;
        }
        Some((version, payload.to_vec()))
    }

    /// `VerifyAddr`.
    pub(crate) fn verify(self, address: &[u8]) -> bool {
        self.decode(address).is_some()
    }
}

/// `ConvKPubListToScriptHashMultisig`: an m-of-n multisig redeem script of the given keys (hex)
/// and its hash, both in hex; empty if the keys don't make one.
pub(crate) fn multisig_script(m: i64, keys: &[String], n: i64) -> (String, String) {
    if keys.is_empty() || keys.len() as i64 != n {
        return (String::new(), String::new());
    }
    let mut script = format!("{:x}", m + 80);
    let mut ecdsa = false;
    for k in keys {
        match k.len() {
            64 => script.push_str("20"),
            66 => {
                script.push_str("21");
                ecdsa = true;
            }
            _ => return (String::new(), String::new()),
        }
        script.push_str(k);
    }
    script.push_str(&format!("{:x}", n + 80));
    script.push_str(if ecdsa { "a9" } else { "ae" });
    let bytes = hex::decode(&script).unwrap_or_default();
    (hex::encode(Blake2b::<U32>::digest(&bytes)), script)
}

/// The script public key (version 0) an address pays to, as megarpc's account.
pub(crate) fn account(version: u8, payload: &[u8]) -> Option<AccountId> {
    let script = match (version, payload.len()) {
        (VERSION_SCHNORR, 32) => [&[0x20][..], payload, &[0xac]].concat(),
        (VERSION_ECDSA, 33) => [&[0x21][..], payload, &[0xab]].concat(),
        (VERSION_SCRIPT_HASH, 32) => [&[0xaa, 0x20][..], payload, &[0x87]].concat(),
        _ => return None,
    };
    Some(AccountId::new([&[0u8, 0][..], &script].concat()))
}

/// The address version and payload of an account that has one.
pub(crate) fn of_account(account: &AccountId) -> Option<(u8, Vec<u8>)> {
    match account.as_bytes() {
        [0, 0, 0x20, key @ .., 0xac] if key.len() == 32 => Some((VERSION_SCHNORR, key.to_vec())),
        [0, 0, 0x21, key @ .., 0xab] if key.len() == 33 => Some((VERSION_ECDSA, key.to_vec())),
        [0, 0, 0xaa, 0x20, hash @ .., 0x87] if hash.len() == 32 => Some((VERSION_SCRIPT_HASH, hash.to_vec())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: Prefix = Prefix { testnet: false };

    #[test]
    fn addresses_verify_only_when_canonical() {
        let a = b"kaspa:qqlpr3frut2d76e6zf8ejlqpkkx3feem7xp6pdd5tknzmjl85c2mqnczvmlp3";
        let (version, payload) = MAINNET.decode(a).unwrap();
        assert_eq!(version, VERSION_SCHNORR);
        assert_eq!(MAINNET.key_address(&hex::encode(&payload)).as_bytes(), a);
        assert!(!MAINNET.verify(b"kaspa:QQLPR3FRUT2D76E6ZF8EJLQPKKX3FEEM7XP6PDD5TKNZMJL85C2MQNCZVMLP3"));
        assert!(!MAINNET.verify(b"kaspatest:qqlpr3frut2d76e6zf8ejlqpkkx3feem7xp6pdd5tknzmjl85c2mqnczvmlp3"));
        assert!(!(Prefix { testnet: true }).verify(a));
        let p2sh = b"kaspa:pp7rgr6nr0cgpka8rknsavy20n3y34qvgeq9pxmnsfgvxxpl35ms7u0p9gwxk";
        let (version, payload) = MAINNET.decode(p2sh).unwrap();
        assert_eq!(version, VERSION_SCRIPT_HASH);
        let account = account(version, &payload).unwrap();
        assert_eq!(of_account(&account), Some((version, payload)));
    }

    #[test]
    fn accounts_are_the_scripts_addresses_pay() {
        // The output script of the transfer at op score 6015327930000, and its address.
        let script = hex::decode("203e11c523e2d4df6b3a124f997c01b58d14e73bf183a0b5b45da62dcbe7a615b0ac").unwrap();
        let (v, p) = MAINNET.decode(b"kaspa:qqlpr3frut2d76e6zf8ejlqpkkx3feem7xp6pdd5tknzmjl85c2mqnczvmlp3").unwrap();
        assert_eq!(account(v, &p).unwrap().as_bytes(), [&[0u8, 0][..], &script].concat());
    }
}
