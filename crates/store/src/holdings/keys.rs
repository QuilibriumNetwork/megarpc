//! The holdings store's key layout. One RocksDB per chain, so keys carry no chain id:
//!
//! | prefix | key | value |
//! |---|---|---|
//! | `0x01` balance | account ‖ asset | amount (minimal big-endian, never zero) |
//! | `0x02` owner | asset (unique items) | the owner's [`AccountId`] bytes |
//! | `0x03` UTXO | account ‖ txid ‖ index | value ‖ height ‖ coinbase |
//! | `0x05` activity | account ‖ !block ‖ !tx index ‖ asset | txid ‖ timestamp ‖ amounts |
//! | `0x06` activity by block | block ‖ account ‖ !tx index ‖ asset | (none) |
//! | `0x07` block | block | hash ‖ parent hash ‖ timestamp |
//! | `0x08` undo | block | what the block replaced |
//! | `0x09` sync state | | the hot store's encoding |
//! | `0x0A` asset info | asset | name, symbol, decimals |
//! | `0x0B` meta | `0x01` | the first block whose activity is kept |
//! | `0x0C` chain state | the protocol's own key | the protocol's own record |
//!
//! An account is 32 bytes: a Solana or Substrate public key as is, a Bitcoin or Kaspa script
//! by its SHA-256 (queries name the account, so only an item's owner needs its script kept).
//! `!n` is `n` inverted, so an account's activity iterates newest first. Numbers are big-endian.

use megarpc_types::{AccountId, AssetId, InscriptionId, Namespace, RuneId, Ticker};
use sha2::{Digest, Sha256};

use crate::{Result, StoreError};

pub(crate) const BALANCE: u8 = 0x01;
pub(crate) const OWNER: u8 = 0x02;
pub(crate) const UTXO: u8 = 0x03;
pub(crate) const ACTIVITY: u8 = 0x05;
pub(crate) const ACTIVITY_BY_BLOCK: u8 = 0x06;
pub(crate) const BLOCK: u8 = 0x07;
pub(crate) const UNDO: u8 = 0x08;
pub(crate) const SYNC_STATE: u8 = 0x09;
pub(crate) const ASSET_INFO: u8 = 0x0A;
pub(crate) const META: u8 = 0x0B;
pub(crate) const META_ACTIVITY_FLOOR: u8 = 0x01;
pub(crate) const STATE: u8 = 0x0C;

pub(crate) type AccountKey = [u8; 32];

/// The 32-byte key of an account on a chain of `namespace`.
pub(crate) fn account_key(namespace: Namespace, account: &AccountId) -> Result<AccountKey> {
    let bytes = account.as_bytes();
    match namespace {
        Namespace::Solana | Namespace::Polkadot => bytes
            .try_into()
            .map_err(|_| StoreError::Invalid(format!("a {namespace} account is 32 bytes, not {}", bytes.len()))),
        Namespace::Bip122 | Namespace::Kaspa => Ok(Sha256::digest(bytes).into()),
        Namespace::Eip155 => Err(StoreError::Invalid("EVM chains keep the EVM stores".to_owned())),
    }
}

mod tag {
    pub(super) const NATIVE: u8 = 0;
    pub(super) const ERC20: u8 = 1;
    pub(super) const ERC721: u8 = 2;
    pub(super) const ERC1155: u8 = 3;
    pub(super) const SPL_TOKEN: u8 = 4;
    pub(super) const SPL_NFT: u8 = 5;
    pub(super) const RUNE: u8 = 6;
    pub(super) const BRC20: u8 = 7;
    pub(super) const INSCRIPTION: u8 = 8;
    pub(super) const KRC20: u8 = 9;
    pub(super) const ALPHA: u8 = 10;
    pub(super) const BRC20_PROG: u8 = 11;
    pub(super) const KCC20: u8 = 12;
}

/// An asset as a self-delimiting key part: a tag, then a fixed-size body (or, for a ticker, its
/// length and bytes).
pub(crate) fn asset_key(asset: &AssetId) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    match asset {
        AssetId::Native => out.push(tag::NATIVE),
        AssetId::Erc20(a) => {
            out.push(tag::ERC20);
            out.extend_from_slice(a.as_slice());
        }
        AssetId::Erc721 { contract, id } => {
            out.push(tag::ERC721);
            out.extend_from_slice(contract.as_slice());
            out.extend_from_slice(&id.to_be_bytes::<32>());
        }
        AssetId::Erc1155 { contract, id } => {
            out.push(tag::ERC1155);
            out.extend_from_slice(contract.as_slice());
            out.extend_from_slice(&id.to_be_bytes::<32>());
        }
        AssetId::SplToken(mint) => {
            out.push(tag::SPL_TOKEN);
            out.extend_from_slice(mint.as_slice());
        }
        AssetId::SplNft(mint) => {
            out.push(tag::SPL_NFT);
            out.extend_from_slice(mint.as_slice());
        }
        AssetId::Rune(r) => {
            out.push(tag::RUNE);
            out.extend_from_slice(&r.block.to_be_bytes());
            out.extend_from_slice(&r.tx.to_be_bytes());
        }
        AssetId::Brc20(t) | AssetId::Brc20Prog(t) | AssetId::Krc20(t) => {
            out.push(match asset {
                AssetId::Brc20(_) => tag::BRC20,
                AssetId::Brc20Prog(_) => tag::BRC20_PROG,
                _ => tag::KRC20,
            });
            out.push(t.as_str().len() as u8);
            out.extend_from_slice(t.as_str().as_bytes());
        }
        AssetId::Inscription(i) => {
            out.push(tag::INSCRIPTION);
            out.extend_from_slice(i.txid.as_slice());
            out.extend_from_slice(&i.index.to_be_bytes());
        }
        AssetId::Alpha { netuid, hotkey } => {
            out.push(tag::ALPHA);
            out.extend_from_slice(&netuid.to_be_bytes());
            out.extend_from_slice(hotkey.as_slice());
        }
        AssetId::Kcc20 { covenant, extension } => {
            out.push(tag::KCC20);
            out.extend_from_slice(covenant.as_slice());
            out.extend_from_slice(extension.as_slice());
        }
    }
    out
}

/// Reads an asset from the start of `bytes`, returning it and its length.
pub(crate) fn decode_asset(bytes: &[u8]) -> Result<(AssetId, usize)> {
    let corrupt = || StoreError::Corrupt { what: "asset key", detail: alloy_primitives::hex::encode(bytes) };
    let (&t, body) = bytes.split_first().ok_or_else(corrupt)?;
    let take = |n: usize| body.get(..n).ok_or_else(corrupt);
    let b256 = |b: &[u8]| alloy_primitives::B256::from_slice(b);
    let u256 = |b: &[u8]| alloy_primitives::U256::from_be_slice(b);
    let address = |b: &[u8]| alloy_primitives::Address::from_slice(b);
    Ok(match t {
        tag::NATIVE => (AssetId::Native, 1),
        tag::ERC20 => (AssetId::Erc20(address(take(20)?)), 21),
        tag::ERC721 => {
            let b = take(52)?;
            (AssetId::Erc721 { contract: address(&b[..20]), id: u256(&b[20..]) }, 53)
        }
        tag::ERC1155 => {
            let b = take(52)?;
            (AssetId::Erc1155 { contract: address(&b[..20]), id: u256(&b[20..]) }, 53)
        }
        tag::SPL_TOKEN => (AssetId::SplToken(b256(take(32)?)), 33),
        tag::SPL_NFT => (AssetId::SplNft(b256(take(32)?)), 33),
        tag::RUNE => {
            let b = take(12)?;
            let block = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
            let tx = u32::from_be_bytes(b[8..].try_into().expect("4 bytes"));
            (AssetId::Rune(RuneId { block, tx }), 13)
        }
        tag::BRC20 | tag::BRC20_PROG | tag::KRC20 => {
            let len = *body.first().ok_or_else(corrupt)? as usize;
            let text = body.get(1..1 + len).ok_or_else(corrupt)?;
            let ticker = std::str::from_utf8(text).ok().and_then(Ticker::new).ok_or_else(corrupt)?;
            let asset = match t {
                tag::BRC20 => AssetId::Brc20(ticker),
                tag::BRC20_PROG => AssetId::Brc20Prog(ticker),
                _ => AssetId::Krc20(ticker),
            };
            (asset, 2 + len)
        }
        tag::INSCRIPTION => {
            let b = take(36)?;
            let index = u32::from_be_bytes(b[32..].try_into().expect("4 bytes"));
            (AssetId::Inscription(InscriptionId { txid: b256(&b[..32]), index }), 37)
        }
        tag::ALPHA => {
            let b = take(34)?;
            let netuid = u16::from_be_bytes(b[..2].try_into().expect("2 bytes"));
            (AssetId::Alpha { netuid, hotkey: b256(&b[2..]) }, 35)
        }
        tag::KCC20 => {
            let b = take(64)?;
            (AssetId::Kcc20 { covenant: b256(&b[..32]), extension: b256(&b[32..]) }, 65)
        }
        _ => return Err(corrupt()),
    })
}

fn key(prefix: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + parts.iter().map(|p| p.len()).sum::<usize>());
    out.push(prefix);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

pub(crate) fn balance(account: &AccountKey, asset: &[u8]) -> Vec<u8> {
    key(BALANCE, &[account, asset])
}

pub(crate) fn balances_of(account: &AccountKey) -> Vec<u8> {
    key(BALANCE, &[account])
}

pub(crate) fn owner(asset: &[u8]) -> Vec<u8> {
    key(OWNER, &[asset])
}

pub(crate) fn utxo(account: &AccountKey, txid: &[u8; 32], index: u32) -> Vec<u8> {
    key(UTXO, &[account, txid, &index.to_be_bytes()])
}

pub(crate) fn utxos_of(account: &AccountKey) -> Vec<u8> {
    key(UTXO, &[account])
}

pub(crate) fn activity(account: &AccountKey, block: u64, tx_index: u32, asset: &[u8]) -> Vec<u8> {
    key(ACTIVITY, &[account, &(!block).to_be_bytes(), &(!tx_index).to_be_bytes(), asset])
}

pub(crate) fn activity_of(account: &AccountKey) -> Vec<u8> {
    key(ACTIVITY, &[account])
}

pub(crate) fn activity_by_block(block: u64, account: &AccountKey, tx_index: u32, asset: &[u8]) -> Vec<u8> {
    key(ACTIVITY_BY_BLOCK, &[&block.to_be_bytes(), account, &(!tx_index).to_be_bytes(), asset])
}

pub(crate) fn activity_in_block(block: u64) -> Vec<u8> {
    key(ACTIVITY_BY_BLOCK, &[&block.to_be_bytes()])
}

pub(crate) fn block(number: u64) -> Vec<u8> {
    key(BLOCK, &[&number.to_be_bytes()])
}

pub(crate) fn undo(number: u64) -> Vec<u8> {
    key(UNDO, &[&number.to_be_bytes()])
}

pub(crate) fn sync_state() -> Vec<u8> {
    vec![SYNC_STATE]
}

pub(crate) fn asset_info(asset: &[u8]) -> Vec<u8> {
    key(ASSET_INFO, &[asset])
}

pub(crate) fn state(key: &[u8]) -> Vec<u8> {
    key_of(STATE, key)
}

fn key_of(prefix: u8, rest: &[u8]) -> Vec<u8> {
    key(prefix, &[rest])
}

pub(crate) fn activity_floor() -> Vec<u8> {
    vec![META, META_ACTIVITY_FLOOR]
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256};

    use super::*;

    #[test]
    fn asset_keys_round_trip_and_delimit_themselves() {
        let assets = [
            AssetId::Native,
            AssetId::Erc20(Address::repeat_byte(1)),
            AssetId::Erc721 { contract: Address::repeat_byte(2), id: U256::from(42) },
            AssetId::Erc1155 { contract: Address::repeat_byte(3), id: U256::MAX },
            AssetId::SplToken(B256::repeat_byte(4)),
            AssetId::SplNft(B256::repeat_byte(5)),
            AssetId::Rune(RuneId { block: 840_000, tx: 3 }),
            AssetId::Brc20(Ticker::new("ordi").unwrap()),
            AssetId::Brc20Prog(Ticker::new("ordi").unwrap()),
            AssetId::Inscription(InscriptionId { txid: B256::repeat_byte(6), index: 7 }),
            AssetId::Krc20(Ticker::new("nacho").unwrap()),
            AssetId::Alpha { netuid: 19, hotkey: B256::repeat_byte(8) },
            AssetId::Kcc20 { covenant: B256::repeat_byte(9), extension: B256::ZERO },
        ];
        for asset in &assets {
            let mut bytes = asset_key(asset);
            let len = bytes.len();
            bytes.extend_from_slice(b"trailing");
            assert_eq!(decode_asset(&bytes).unwrap(), (asset.clone(), len), "{asset:?}");
        }
        assert!(decode_asset(&[99]).is_err());
        assert!(decode_asset(&[tag::BRC20, 9, b'a']).is_err());
    }

    #[test]
    fn activity_iterates_newest_first() {
        let account = [1u8; 32];
        let native = asset_key(&AssetId::Native);
        assert!(activity(&account, 10, 0, &native) < activity(&account, 9, 0, &native));
        assert!(activity(&account, 10, 5, &native) < activity(&account, 10, 4, &native));
        assert!(activity(&account, 10, 0, &native).starts_with(&activity_of(&account)));
    }

    #[test]
    fn scripts_are_keyed_by_hash_and_keys_by_themselves() {
        let script = AccountId::new(vec![0x51]);
        assert_ne!(account_key(Namespace::Bip122, &script).unwrap(), [0u8; 32]);
        let key = AccountId::new(vec![9u8; 32]);
        assert_eq!(account_key(Namespace::Solana, &key).unwrap(), [9u8; 32]);
        assert!(account_key(Namespace::Solana, &script).is_err());
        assert!(account_key(Namespace::Eip155, &key).is_err());
    }
}
