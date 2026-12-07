//! Parsing request values and formatting response values the way the Go
//! version did: EIP-55 addresses, lowercase 0x hashes, decimal big numbers.

use alloy_primitives::{Address, B256, U256};
use megarpc_types::{AccountId, AssetId, ChainId, Namespace, OutPoint, TokenType};

use crate::ApiError;

/// An account in its chain's own form (see `megarpc_ids`).
pub(crate) fn account(chain: ChainId, s: &str) -> Result<AccountId, ApiError> {
    megarpc_ids::parse_account(chain, s).map_err(|e| ApiError::InvalidArgument(e.to_string()))
}

/// A CAIP-19 asset id, with or without its chain, or `native`.
pub(crate) fn asset(chain: ChainId, s: &str) -> Result<AssetId, ApiError> {
    megarpc_ids::parse_asset(chain, s).map_err(|e| ApiError::InvalidArgument(e.to_string()))
}

pub(crate) fn account_str(chain: ChainId, account: &AccountId) -> String {
    megarpc_ids::format_account(chain, account)
}

pub(crate) fn asset_str(chain: ChainId, asset: &AssetId) -> String {
    megarpc_ids::format_asset(chain, asset)
}

/// A Bitcoin hash's bytes reversed: Bitcoin keeps hashes (txids, block hashes) in their
/// internal byte order and shows them the other way round.
fn reversed(h: &B256) -> B256 {
    let mut bytes = h.0;
    bytes.reverse();
    B256::from(bytes)
}

/// A transaction id as the chain's explorers show it: bare hex on Bitcoin (in its display
/// order) and Kaspa, `0x` hex elsewhere.
pub(crate) fn txid(chain: ChainId, id: &B256) -> String {
    match chain.namespace() {
        Namespace::Bip122 => alloy_primitives::hex::encode(reversed(id)),
        Namespace::Kaspa => alloy_primitives::hex::encode(id),
        _ => format!("{id:#x}"),
    }
}

/// A block hash as the chain's explorers show it: as a txid on Bitcoin, `0x` hex elsewhere.
pub(crate) fn block_hash(chain: ChainId, h: &B256) -> String {
    match chain.namespace() {
        Namespace::Bip122 => alloy_primitives::hex::encode(reversed(h)),
        _ => hash(h),
    }
}

/// An outpoint as `<txid>:<index>`.
pub(crate) fn outpoint_str(chain: ChainId, o: &OutPoint) -> String {
    format!("{}:{}", txid(chain, &o.txid), o.index)
}

/// An outpoint from `<txid>:<index>`, its txid as [`txid`] prints it.
pub(crate) fn outpoint(chain: ChainId, s: &str) -> Result<OutPoint, ApiError> {
    let invalid = || ApiError::InvalidArgument(format!("invalid outpoint {s:?}: expected <txid>:<index>"));
    let (txid, index) = s.rsplit_once(':').ok_or_else(invalid)?;
    let hex = txid.strip_prefix("0x").unwrap_or(txid);
    if hex.len() != 64 {
        return Err(invalid());
    }
    let txid: B256 = hex.parse().map_err(|_| invalid())?;
    let txid = if chain.namespace() == Namespace::Bip122 { reversed(&txid) } else { txid };
    Ok(OutPoint { txid, index: index.parse().map_err(|_| invalid())? })
}

/// An activity cursor, `<block>:<tx index>`.
pub(crate) fn activity_cursor(s: &str) -> Result<(u64, u32), ApiError> {
    let invalid = || ApiError::InvalidArgument(format!("invalid cursor {s:?}: expected <block>:<tx index>"));
    let (block, tx) = s.split_once(':').ok_or_else(invalid)?;
    Ok((block.parse().map_err(|_| invalid())?, tx.parse().map_err(|_| invalid())?))
}

/// Parses an address with or without its 0x prefix.
pub(crate) fn address(s: &str) -> Result<Address, ApiError> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex.len() != 40 {
        return Err(ApiError::InvalidArgument(format!("invalid address {s:?}")));
    }
    hex.parse::<Address>().map_err(|_| ApiError::InvalidArgument(format!("invalid address {s:?}")))
}

/// Parses a token ID in base 10.
pub(crate) fn token_id(s: &str) -> Result<U256, ApiError> {
    U256::from_str_radix(s, 10).map_err(|_| ApiError::InvalidArgument("invalid token_id".to_owned()))
}

pub(crate) fn chain_id(s: &str) -> Result<ChainId, ApiError> {
    s.parse::<ChainId>().map_err(|_| ApiError::InvalidArgument(format!("invalid chain id {s:?}")))
}

/// Parses a token type filter, by name or by number.
pub(crate) fn token_type(s: &str) -> Result<TokenType, ApiError> {
    TokenType::parse(s)
        .or_else(|| s.parse::<u8>().ok().and_then(TokenType::from_u8))
        .ok_or_else(|| ApiError::InvalidArgument(format!("invalid token_type {s:?}")))
}

/// EIP-55 checksummed.
pub(crate) fn addr(a: &Address) -> String {
    a.to_checksum(None)
}

/// Lowercase 0x-prefixed.
pub(crate) fn hash(h: &B256) -> String {
    format!("{h:#x}")
}

/// Base 10.
pub(crate) fn dec(v: &U256) -> String {
    v.to_string()
}

/// 0x-prefixed minimal hex, as JSON-RPC quantities.
pub(crate) fn quantity(v: &U256) -> String {
    format!("{v:#x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_parse_with_or_without_prefix() {
        let a = address("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48").unwrap();
        assert_eq!(address("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").unwrap(), a);
        assert_eq!(addr(&a), "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
        assert!(address("0x1234").is_err());
        assert!(address("0xzz00000000000000000000000000000000000000").is_err());
    }

    #[test]
    fn numbers() {
        assert_eq!(token_id("42").unwrap(), U256::from(42));
        assert!(token_id("0x2a").is_err());
        assert_eq!(quantity(&U256::ZERO), "0x0");
        assert_eq!(quantity(&U256::from(255)), "0xff");
        assert_eq!(dec(&U256::from(10).pow(U256::from(30))), "1000000000000000000000000000000");
        assert_eq!(token_type("erc721").unwrap(), TokenType::Erc721);
        assert_eq!(token_type("3").unwrap(), TokenType::Erc1155);
        assert!(token_type("9").is_err());
        assert_eq!(hash(&B256::repeat_byte(0xab)), format!("0x{}", "ab".repeat(32)));
    }

    /// Bitcoin keeps hashes in their internal byte order and shows them reversed: genesis's
    /// coinbase is 4a5e1e4b... to explorers.
    #[test]
    fn bitcoin_hashes_show_in_display_order() {
        let internal = alloy_primitives::b256!("0x3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a");
        let shown = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
        assert_eq!(txid(ChainId::BITCOIN, &internal), shown);
        assert_eq!(outpoint(ChainId::BITCOIN, &format!("{shown}:0")).unwrap(), OutPoint { txid: internal, index: 0 });
        assert_eq!(outpoint_str(ChainId::BITCOIN, &OutPoint { txid: internal, index: 7 }), format!("{shown}:7"));
        assert_eq!(block_hash(ChainId::BITCOIN, &internal), shown);
        // Kaspa shows its hashes as they are.
        assert_eq!(txid(ChainId::KASPA, &internal), alloy_primitives::hex::encode(internal));
    }
}
