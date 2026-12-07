//! The links of token contracts to HyperCore spot tokens, from Hyperliquid's info API
//! (`spotMeta`): a system transaction without `from` that calls a token contract comes from that
//! token's system address.

use std::collections::HashMap;

use alloy_primitives::Address;
use serde::Deserialize;

use crate::executor::TokenLinks;
use crate::spec::Network;

/// The info API of a network.
pub fn default_info_api(network: &Network) -> &'static str {
    if network.is_mainnet() { "https://api.hyperliquid.xyz/info" } else { "https://api.hyperliquid-testnet.xyz/info" }
}

#[derive(Deserialize)]
struct SpotMeta {
    tokens: Vec<Token>,
}

#[derive(Deserialize)]
struct Token {
    index: u64,
    #[serde(default, rename = "evmContract")]
    evm_contract: Option<EvmContract>,
}

#[derive(Deserialize)]
struct EvmContract {
    address: Address,
}

/// The links in a `spotMeta` answer.
pub fn parse_spot_meta(body: &[u8]) -> Result<HashMap<Address, u64>, String> {
    let meta: SpotMeta = serde_json::from_slice(body).map_err(|e| format!("spotMeta: {e}"))?;
    Ok(meta.tokens.into_iter().filter_map(|t| Some((t.evm_contract?.address, t.index))).collect())
}

/// Fetches the network's links.
pub async fn fetch(client: &reqwest::Client, url: &str, network: &Network) -> Result<TokenLinks, String> {
    let response = client
        .post(url)
        .json(&serde_json::json!({ "type": "spotMeta" }))
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    let status = response.status();
    let body = response.bytes().await.map_err(|e| format!("{url}: {e}"))?;
    if !status.is_success() {
        return Err(format!("{url}: {status}"));
    }
    Ok(TokenLinks::for_network(network, parse_spot_meta(&body)?))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    #[test]
    fn spot_meta_links_contracts_to_indexes() {
        let body = br#"{"universe":[],"tokens":[
            {"name":"USDC","szDecimals":8,"weiDecimals":8,"index":0,"tokenId":"0x6d1e7cde53ba9467b783cb7c530ce054","isCanonical":true,"evmContract":{"address":"0x6b9e773128f453f5c2c60935ee2de2cbc5390a24","evm_extra_wei_decimals":-2},"fullName":null},
            {"name":"PURR","szDecimals":0,"weiDecimals":5,"index":1,"tokenId":"0xc1fb593aeffbeb02f85e0308e9956a90","isCanonical":true,"evmContract":null,"fullName":null},
            {"name":"X","index":299,"evmContract":{"address":"0x27ec642013bcb3d80ca3706599d3cda04f6f4452","evm_extra_wei_decimals":0}}
        ]}"#;
        let links = parse_spot_meta(body).unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!(links[&address!("27ec642013bcb3d80ca3706599d3cda04f6f4452")], 299);
        assert_eq!(links[&address!("6b9e773128f453f5c2c60935ee2de2cbc5390a24")], 0);
    }
}
