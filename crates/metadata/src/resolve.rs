//! Reading token metadata from contracts.

use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::{SolCall, sol};
use megarpc_types::{BlockRef, CallOutcome, ChainId, ContractCaller, NftMetadata, TokenMetadata, TokenType};

use crate::{Fetcher, MetadataError};

sol! {
    function name() returns (string);
    function symbol() returns (string);
    function decimals() returns (uint8);
    function totalSupply() returns (uint256);
    function tokenURI(uint256 id) returns (string);
    function uri(uint256 id) returns (string);
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Calls a view function. A revert means the contract doesn't implement it
/// (`None`); a backend failure is an error so the request is retried.
async fn call<C: SolCall>(
    caller: &dyn ContractCaller,
    to: Address,
    call: C,
    at: BlockRef,
) -> Result<Option<Bytes>, MetadataError> {
    match caller.call(to, Bytes::from(call.abi_encode()), at).await? {
        CallOutcome::Success(out) if !out.is_empty() => Ok(Some(out)),
        _ => Ok(None),
    }
}

/// Decodes a string return value. Some old tokens return `bytes32` instead;
/// those are read up to the first zero byte.
fn decode_string<C: SolCall<Return = String>>(out: &[u8]) -> Option<String> {
    if let Ok(s) = C::abi_decode_returns(out) {
        return Some(s);
    }
    if out.len() == 32 {
        let end = out.iter().position(|b| *b == 0).unwrap_or(32);
        return std::str::from_utf8(&out[..end]).ok().map(str::to_owned);
    }
    None
}

/// Resolves a token contract's name, symbol, decimals and total supply as of
/// `at`. Functions the contract doesn't implement are left empty.
pub async fn resolve_token(
    caller: &dyn ContractCaller,
    chain_id: ChainId,
    token: Address,
    token_type: TokenType,
    at: BlockRef,
) -> Result<TokenMetadata, MetadataError> {
    let mut meta = TokenMetadata { chain_id, address: token, token_type, ..Default::default() };
    if let Some(out) = call(caller, token, nameCall {}, at).await? {
        meta.name = decode_string::<nameCall>(&out).unwrap_or_default();
    }
    if let Some(out) = call(caller, token, symbolCall {}, at).await? {
        meta.symbol = decode_string::<symbolCall>(&out).unwrap_or_default();
    }
    if token_type == TokenType::Erc20
        && let Some(out) = call(caller, token, decimalsCall {}, at).await?
    {
        meta.decimals = decimalsCall::abi_decode_returns(&out).unwrap_or_default();
    }
    if let Some(out) = call(caller, token, totalSupplyCall {}, at).await? {
        meta.total_supply = totalSupplyCall::abi_decode_returns(&out).ok();
    }
    meta.resolved_at = unix_now();
    Ok(meta)
}

/// Resolves one NFT's metadata: reads its URI from the contract and fetches
/// the JSON it points to. Returns `None` when the contract has no URI for it.
pub async fn resolve_nft(
    caller: &dyn ContractCaller,
    fetcher: &Fetcher,
    chain_id: ChainId,
    token: Address,
    token_type: TokenType,
    id: U256,
    at: BlockRef,
) -> Result<Option<NftMetadata>, MetadataError> {
    let uri = match token_type {
        TokenType::Erc721 => match call(caller, token, tokenURICall { id }, at).await? {
            Some(out) => decode_string::<tokenURICall>(&out),
            None => None,
        },
        // ERC-1155 URIs may contain `{id}`: the ID as 64 lowercase hex digits.
        TokenType::Erc1155 => match call(caller, token, uriCall { id }, at).await? {
            Some(out) => decode_string::<uriCall>(&out).map(|u| u.replace("{id}", &format!("{id:064x}"))),
            None => None,
        },
        _ => None,
    };
    let Some(uri) = uri.filter(|u| !u.is_empty()) else { return Ok(None) };

    let json = fetcher.fetch_json(&uri).await?;
    let text = |key: &str| json.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_owned();
    Ok(Some(NftMetadata {
        chain_id,
        token_address: token,
        token_id: id,
        name: text("name"),
        description: text("description"),
        image_uri: if json.get("image").is_some() { text("image") } else { text("image_url") },
        external_url: text("external_url"),
        attributes_json: json.get("attributes").map(|v| v.to_string()).unwrap_or_default(),
        resolved_at: unix_now(),
    }))
}
