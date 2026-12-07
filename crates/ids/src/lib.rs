//! Account and asset ids in each chain's own string form.
//!
//! Accounts ([`parse_account`], [`format_account`]):
//! - EVM: the address, EIP-55 checksummed (accepted in any case, with or without `0x`);
//! - Bitcoin: its address (Base58Check P2PKH and P2SH, bech32 and bech32m segwit) for the
//!   network the chain id names;
//! - Kaspa: its address, `kaspa:` (or `kaspatest:`) and Kaspa's bech32 variant;
//! - Bittensor: SS58 with prefix 42 (or the public key as `0x` and 64 hex digits);
//! - Solana: the public key in Base58.
//!
//! A Bitcoin or Kaspa output whose script has no address form is `script:<hex>`, the hex of its
//! [`AccountId`] bytes, and that form is accepted for any script.
//!
//! Assets ([`parse_asset`], [`format_asset`]) are CAIP-19 ids,
//! `<chain>/<asset namespace>:<reference>[/<token id>]`, accepted with or without the chain
//! (`erc20:0x…` on its own), and `native` for the chain's currency:
//!
//! | asset | id |
//! |---|---|
//! | native currency | `slip44:<coin type>` |
//! | ERC-20 / ERC-721 / ERC-1155 | `erc20:<address>`, `erc721:<address>/<id>`, `erc1155:<address>/<id>` |
//! | Solana token / NFT | `token:<mint>`, `nft:<mint>` (CAIP-19's Solana profile) |
//! | Runes | `rune:<block>.<tx>` (`<block>:<tx>`, ord's form, accepted) |
//! | BRC-20 / KRC-20 | `brc20:<ticker>`, `krc20:<ticker>`, lowercase, percent-encoded |
//! | KCC-20 | `kcc20:<covenant id>`, then `/<extension commitment>` when it isn't zero (hex) |
//! | BRC-20 in BRC2.0 | `brc20prog:<ticker>` (its token contract there), as `brc20` |
//! | Ordinals inscription | `inscription:<txid>i<index>` (ord's form) |
//! | Bittensor subnet stake | `alpha:<netuid>/<hotkey>` |
//!
//! The ERC, slip44 and Solana forms are CAIP-19's registered ones; the others follow their
//! protocols' own notations where CAIP-19's character set allows.

mod bitcoin;
mod kaspa;
mod ss58;

use alloy_primitives::{Address, B256, U256};
use megarpc_types::{AccountId, AssetId, ChainId, InscriptionId, Namespace, RuneId, Ticker};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct IdError(String);

fn err(message: impl Into<String>) -> IdError {
    IdError(message.into())
}

/// Parses an account in its chain's own form.
pub fn parse_account(chain: ChainId, s: &str) -> Result<AccountId, IdError> {
    if let Some(hex) = s.strip_prefix("script:") {
        return match chain.namespace() {
            Namespace::Bip122 | Namespace::Kaspa => {
                let bytes = alloy_primitives::hex::decode(hex).map_err(|_| err(format!("invalid script {s:?}")))?;
                if chain.namespace() == Namespace::Kaspa && bytes.len() < 2 {
                    return Err(err("a Kaspa script starts with its 2-byte version"));
                }
                Ok(AccountId::new(bytes))
            }
            _ => Err(err(format!("chain {chain} has no output scripts"))),
        };
    }
    match chain.namespace() {
        Namespace::Eip155 => evm_address(s).map(AccountId::evm),
        Namespace::Bip122 => bitcoin::Network::of(chain)
            .ok_or_else(|| err(format!("chain {chain} isn't a Bitcoin network megarpc knows")))?
            .script(s)
            .map(AccountId::new),
        Namespace::Kaspa => kaspa::Prefix::of(chain)
            .ok_or_else(|| err(format!("chain {chain} isn't a Kaspa network megarpc knows")))?
            .parse(s)
            .map(AccountId::new),
        Namespace::Polkadot => ss58::parse(chain, s).map(|key| AccountId::new(key.to_vec())),
        Namespace::Solana => solana_key(s).map(|key| AccountId::new(key.to_vec())),
    }
}

/// An account in its chain's own form.
pub fn format_account(chain: ChainId, account: &AccountId) -> String {
    let bytes = account.as_bytes();
    let script = || format!("script:{}", alloy_primitives::hex::encode(bytes));
    match chain.namespace() {
        Namespace::Eip155 => match account.as_evm() {
            Some(address) => address.to_checksum(None),
            None => format!("0x{}", alloy_primitives::hex::encode(bytes)),
        },
        Namespace::Bip122 => bitcoin::Network::of(chain).and_then(|n| n.address(bytes)).unwrap_or_else(script),
        Namespace::Kaspa => kaspa::Prefix::of(chain).and_then(|p| p.address(bytes)).unwrap_or_else(script),
        Namespace::Polkadot => match (ss58::prefix(chain), <[u8; 32]>::try_from(bytes)) {
            (Some(prefix), Ok(key)) => ss58::encode(prefix, &key),
            _ => format!("0x{}", alloy_primitives::hex::encode(bytes)),
        },
        Namespace::Solana => bs58::encode(bytes).into_string(),
    }
}

/// The chain's native currency's SLIP-44 coin type.
pub fn slip44(chain: ChainId) -> u32 {
    match chain.namespace() {
        Namespace::Eip155 => match chain.eip155().unwrap_or_default() {
            100 | 10200 => 700,
            56 | 97 => 714,
            137 | 80002 => 966,
            43114 | 43113 => 9000,
            42220 | 44787 | 11142220 => 52752,
            _ => 60,
        },
        // SLIP-44's "testnet (all coins)" for Bitcoin's test networks.
        Namespace::Bip122 if chain == ChainId::BITCOIN => 0,
        Namespace::Bip122 => 1,
        Namespace::Kaspa => 111111,
        Namespace::Polkadot => 1005,
        Namespace::Solana => 501,
    }
}

/// Parses a CAIP-19 asset id on `chain`: in full, without its chain, or `native`.
pub fn parse_asset(chain: ChainId, s: &str) -> Result<AssetId, IdError> {
    let relative = match s.split_once('/') {
        Some((head, rest)) if head.contains(':') => match head.parse::<ChainId>() {
            Ok(asset_chain) if asset_chain != chain => {
                return Err(err(format!("{s:?} is an asset of chain {asset_chain}, not {chain}")));
            }
            Ok(_) => rest,
            // Not a chain: the asset namespace and a token id (`erc721:0x…/42`).
            Err(_) => s,
        },
        _ => s,
    };
    if relative == "native" {
        return Ok(AssetId::Native);
    }
    let bad = |why: &str| err(format!("invalid asset {s:?}: {why}"));
    let (namespace, rest) = relative.split_once(':').ok_or_else(|| bad("expected <namespace>:<reference>"))?;
    let (reference, token_id) = match rest.split_once('/') {
        Some((reference, token_id)) => (reference, Some(token_id)),
        None => (rest, None),
    };
    let no_token_id = || match token_id {
        Some(_) => Err(bad("this asset has no token id")),
        None => Ok(()),
    };
    let decimal_id = || -> Result<U256, IdError> {
        let id = token_id.ok_or_else(|| bad("a token id is required"))?;
        U256::from_str_radix(id, 10).map_err(|_| bad("the token id is a decimal number"))
    };
    let ticker = || -> Result<Ticker, IdError> {
        no_token_id()?;
        Ticker::new(&percent_decode(reference).ok_or_else(|| bad("invalid percent-encoding"))?)
            .ok_or_else(|| bad("a ticker is 1 to 32 bytes"))
    };
    match (chain.namespace(), namespace) {
        (_, "slip44") => {
            no_token_id()?;
            let coin: u32 = reference.parse().map_err(|_| bad("a coin type is a number"))?;
            if coin != slip44(chain) {
                return Err(bad(&format!("chain {chain}'s native currency is slip44:{}", slip44(chain))));
            }
            Ok(AssetId::Native)
        }
        (Namespace::Eip155, "erc20") => {
            no_token_id()?;
            Ok(AssetId::Erc20(evm_address(reference)?))
        }
        (Namespace::Eip155, "erc721") => Ok(AssetId::Erc721 { contract: evm_address(reference)?, id: decimal_id()? }),
        (Namespace::Eip155, "erc1155") => Ok(AssetId::Erc1155 { contract: evm_address(reference)?, id: decimal_id()? }),
        (Namespace::Solana, "token") => {
            no_token_id()?;
            Ok(AssetId::SplToken(B256::from(solana_key(reference)?)))
        }
        (Namespace::Solana, "nft") => {
            no_token_id()?;
            Ok(AssetId::SplNft(B256::from(solana_key(reference)?)))
        }
        (Namespace::Bip122, "rune") => {
            // `rune:840000:3` splits at its first colon, leaving `840000:3`.
            no_token_id()?;
            let (block, tx) = reference.split_once(['.', ':']).ok_or_else(|| bad("a rune id is <block>.<tx>"))?;
            let block = block.parse().map_err(|_| bad("a rune's block is a number"))?;
            let tx = tx.parse().map_err(|_| bad("a rune's transaction index is a number"))?;
            Ok(AssetId::Rune(RuneId { block, tx }))
        }
        (Namespace::Bip122, "brc20") => Ok(AssetId::Brc20(ticker()?)),
        (Namespace::Bip122, "brc20prog") => Ok(AssetId::Brc20Prog(ticker()?)),
        (Namespace::Bip122, "inscription") => {
            no_token_id()?;
            let (txid, index) = reference.split_once('i').ok_or_else(|| bad("an inscription id is <txid>i<index>"))?;
            let txid = txid
                .parse::<B256>()
                .ok()
                .filter(|_| txid.len() == 64)
                .ok_or_else(|| bad("an inscription's txid is 64 hex digits"))?;
            let index = index.parse().map_err(|_| bad("an inscription's index is a number"))?;
            // Written in its display order; kept in Bitcoin's internal order.
            Ok(AssetId::Inscription(InscriptionId { txid: reversed(txid), index }))
        }
        (Namespace::Kaspa, "krc20") => Ok(AssetId::Krc20(ticker()?)),
        (Namespace::Kaspa, "kcc20") => {
            let hash = |s: &str, what: &str| {
                s.parse::<B256>()
                    .ok()
                    .filter(|_| s.len() == 64)
                    .ok_or_else(|| bad(&format!("a KCC-20 token's {what} is 64 hex digits")))
            };
            let covenant = hash(reference, "covenant id")?;
            let extension = token_id.map_or(Ok(B256::ZERO), |e| hash(e, "extension commitment"))?;
            Ok(AssetId::Kcc20 { covenant, extension })
        }
        (Namespace::Polkadot, "alpha") => {
            let netuid = reference.parse().map_err(|_| bad("a netuid is a number below 65536"))?;
            let hotkey = token_id.ok_or_else(|| bad("subnet stake is alpha:<netuid>/<hotkey>"))?;
            Ok(AssetId::Alpha { netuid, hotkey: B256::from(ss58::parse(chain, hotkey)?) })
        }
        _ => Err(bad(&format!("{namespace} isn't an asset namespace of chain {chain}"))),
    }
}

/// A Bitcoin hash the other way round: kept in its internal byte order, shown reversed.
fn reversed(h: B256) -> B256 {
    let mut bytes = h.0;
    bytes.reverse();
    B256::from(bytes)
}

/// An asset's full CAIP-19 id.
pub fn format_asset(chain: ChainId, asset: &AssetId) -> String {
    let relative = match asset {
        AssetId::Native => format!("slip44:{}", slip44(chain)),
        AssetId::Erc20(a) => format!("erc20:{}", a.to_checksum(None)),
        AssetId::Erc721 { contract, id } => format!("erc721:{}/{id}", contract.to_checksum(None)),
        AssetId::Erc1155 { contract, id } => format!("erc1155:{}/{id}", contract.to_checksum(None)),
        AssetId::SplToken(mint) => format!("token:{}", bs58::encode(mint).into_string()),
        AssetId::SplNft(mint) => format!("nft:{}", bs58::encode(mint).into_string()),
        AssetId::Rune(r) => format!("rune:{}.{}", r.block, r.tx),
        AssetId::Brc20(t) => format!("brc20:{}", percent_encode(t.as_str())),
        AssetId::Brc20Prog(t) => format!("brc20prog:{}", percent_encode(t.as_str())),
        AssetId::Inscription(i) => {
            format!("inscription:{}i{}", alloy_primitives::hex::encode(reversed(i.txid)), i.index)
        }
        AssetId::Krc20(t) => format!("krc20:{}", percent_encode(t.as_str())),
        // The extension commitment only when the token has one.
        AssetId::Kcc20 { covenant, extension } if extension.is_zero() => {
            format!("kcc20:{}", alloy_primitives::hex::encode(covenant))
        }
        AssetId::Kcc20 { covenant, extension } => {
            format!("kcc20:{}/{}", alloy_primitives::hex::encode(covenant), alloy_primitives::hex::encode(extension))
        }
        AssetId::Alpha { netuid, hotkey } => {
            let hotkey = match ss58::prefix(chain) {
                Some(prefix) => ss58::encode(prefix, &hotkey.0),
                None => format!("{hotkey:#x}"),
            };
            format!("alpha:{netuid}/{hotkey}")
        }
    };
    format!("{}/{relative}", chain.caip2())
}

/// An EVM address, with or without its `0x`.
fn evm_address(s: &str) -> Result<Address, IdError> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex.len() != 40 {
        return Err(err(format!("invalid address {s:?}")));
    }
    hex.parse::<Address>().map_err(|_| err(format!("invalid address {s:?}")))
}

/// A Solana public key in Base58.
fn solana_key(s: &str) -> Result<[u8; 32], IdError> {
    let bytes = bs58::decode(s).into_vec().map_err(|_| err(format!("invalid Solana address {s:?}")))?;
    bytes.try_into().map_err(|_| err(format!("{s:?} isn't a 32-byte Solana public key")))
}

/// CAIP-19 references are `[-.%a-zA-Z0-9]`: any other byte is percent-encoded.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests;
