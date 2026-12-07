//! The EVM part of megarpc's account and asset ids, in the strings megarpc's own API answers with:
//! chains as CAIP-2 (`eip155:1`, or the bare number), accounts as EIP-55 checksummed addresses,
//! assets as CAIP-19 (`eip155:1/erc20:0x…`, `erc721:0x…/<id>`, `slip44:60`, or `native`).
//!
//! The private methods answer for one EVM chain, so this is all the client needs; the server's
//! tests check it against megarpc's full implementation.

use alloy_primitives::{Address, U256};
use serde_json::Value;

/// An asset of an EVM chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asset {
    Native,
    Erc20(Address),
    Erc721 { contract: Address, id: U256 },
    Erc1155 { contract: Address, id: U256 },
}

impl Asset {
    /// The asset's kind as megarpc names it.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Erc20(_) => "erc20",
            Self::Erc721 { .. } => "erc721",
            Self::Erc1155 { .. } => "erc1155",
        }
    }
}

/// Chain namespaces megarpc runs: a chain id in any of them names a chain, if not this one.
const NAMESPACES: [&str; 5] = ["eip155", "bip122", "kaspa", "polkadot", "solana"];

/// An EVM chain id written as megarpc accepts it: a decimal number without leading zeros.
fn evm_chain(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// A CAIP-2 reference megarpc accepts: 1 to 32 of `[-_a-zA-Z0-9]`.
fn is_reference(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether a request's `chainId` (a number, `"1"` or `"eip155:1"`) is EVM chain `chain_id`.
pub fn is_chain(value: &Value, chain_id: u64) -> bool {
    match value {
        Value::Number(n) => n.as_u64() == Some(chain_id),
        Value::String(s) => match s.split_once(':') {
            Some(("eip155", reference)) => evm_chain(reference) == Some(chain_id),
            Some(_) => false,
            None => evm_chain(s) == Some(chain_id),
        },
        _ => false,
    }
}

/// An account as megarpc writes it: the EIP-55 checksummed address.
pub fn format_account(owner: Address) -> String {
    owner.to_checksum(None)
}

/// The SLIP-44 coin type of an EVM chain's native currency.
pub const fn slip44(chain_id: u64) -> u32 {
    match chain_id {
        100 | 10200 => 700,
        56 | 97 => 714,
        137 | 80002 => 966,
        43114 | 43113 => 9000,
        42220 | 44787 | 11142220 => 52752,
        _ => 60,
    }
}

/// An asset's full CAIP-19 id on EVM chain `chain_id`.
pub fn format_asset(chain_id: u64, asset: &Asset) -> String {
    let relative = match asset {
        Asset::Native => format!("slip44:{}", slip44(chain_id)),
        Asset::Erc20(a) => format!("erc20:{}", a.to_checksum(None)),
        Asset::Erc721 { contract, id } => format!("erc721:{}/{id}", contract.to_checksum(None)),
        Asset::Erc1155 { contract, id } => format!("erc1155:{}/{id}", contract.to_checksum(None)),
    };
    format!("eip155:{chain_id}/{relative}")
}

fn evm_address(s: &str) -> Result<Address, String> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex.len() != 40 {
        return Err(format!("invalid address {s:?}"));
    }
    hex.parse::<Address>().map_err(|_| format!("invalid address {s:?}"))
}

/// Parses an asset of EVM chain `chain_id`, with or without its chain (`erc20:0x…`), or
/// `native`.
pub fn parse_asset(chain_id: u64, s: &str) -> Result<Asset, String> {
    let relative = match s.split_once('/') {
        Some((head, rest)) if head.contains(':') => match head.split_once(':') {
            Some(("eip155", reference)) if evm_chain(reference).is_some() => match evm_chain(reference) {
                Some(id) if id == chain_id => rest,
                _ => return Err(format!("{s:?} is an asset of chain {reference}, not {chain_id}")),
            },
            Some((namespace, reference)) if NAMESPACES[1..].contains(&namespace) && is_reference(reference) => {
                return Err(format!("{s:?} is an asset of chain {head}, not {chain_id}"));
            }
            // not a chain: the asset namespace and a token id (`erc721:0x…/42`)
            _ => s,
        },
        _ => s,
    };
    if relative == "native" {
        return Ok(Asset::Native);
    }
    let bad = |why: &str| format!("invalid asset {s:?}: {why}");
    let (namespace, rest) = relative.split_once(':').ok_or_else(|| bad("expected <namespace>:<reference>"))?;
    let (reference, token_id) = match rest.split_once('/') {
        Some((reference, token_id)) => (reference, Some(token_id)),
        None => (rest, None),
    };
    let no_token_id = || match token_id {
        Some(_) => Err(bad("this asset has no token id")),
        None => Ok(()),
    };
    let decimal_id = || -> Result<U256, String> {
        let id = token_id.ok_or_else(|| bad("a token id is required"))?;
        U256::from_str_radix(id, 10).map_err(|_| bad("the token id is a decimal number"))
    };
    match namespace {
        "slip44" => {
            no_token_id()?;
            let coin: u32 = reference.parse().map_err(|_| bad("a coin type is a number"))?;
            if coin != slip44(chain_id) {
                return Err(bad(&format!("chain {chain_id}'s native currency is slip44:{}", slip44(chain_id))));
            }
            Ok(Asset::Native)
        }
        "erc20" => {
            no_token_id()?;
            Ok(Asset::Erc20(evm_address(reference)?))
        }
        "erc721" => Ok(Asset::Erc721 { contract: evm_address(reference)?, id: decimal_id()? }),
        "erc1155" => Ok(Asset::Erc1155 { contract: evm_address(reference)?, id: decimal_id()? }),
        _ => Err(bad(&format!("{namespace} isn't an asset namespace of chain {chain_id}"))),
    }
}
