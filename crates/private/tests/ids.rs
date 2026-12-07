//! The client's EVM ids (Apache-2.0, `megarpc_private_client::ids`) are megarpc's own
//! (`megarpc-ids`) for every EVM asset and account the private methods answer with.

use alloy_primitives::{Address, U256, address};
use megarpc_private_client::ids::{self, Asset};
use megarpc_types::{AccountId, AssetId, ChainId};
use serde_json::json;

const CHAINS: [u64; 10] = [1, 10, 56, 97, 100, 137, 43114, 42220, 11142220, 31337];

fn ours(asset: &Asset) -> AssetId {
    match asset {
        Asset::Native => AssetId::Native,
        Asset::Erc20(a) => AssetId::Erc20(*a),
        Asset::Erc721 { contract, id } => AssetId::Erc721 { contract: *contract, id: *id },
        Asset::Erc1155 { contract, id } => AssetId::Erc1155 { contract: *contract, id: *id },
    }
}

#[test]
fn formats_match() {
    let token = address!("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
    let assets = [
        Asset::Native,
        Asset::Erc20(token),
        Asset::Erc721 { contract: token, id: U256::from(42) },
        Asset::Erc1155 { contract: token, id: U256::MAX },
    ];
    for chain in CHAINS {
        let c = ChainId::evm(chain);
        for asset in &assets {
            assert_eq!(ids::format_asset(chain, asset), megarpc_ids::format_asset(c, &ours(asset)));
            assert_eq!(asset.kind(), ours(asset).kind());
        }
        let owner = Address::repeat_byte(0xab);
        assert_eq!(ids::format_account(owner), megarpc_ids::format_account(c, &AccountId::evm(owner)));
    }
}

#[test]
fn parsing_matches() {
    let inputs = [
        "native",
        "slip44:60",
        "slip44:700",
        "slip44:x",
        "slip44:60/1",
        "erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "erc20:a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "erc20:0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48",
        "erc20:0xa0b8",
        "erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48/7",
        "erc721:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48/42",
        "erc721:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "erc721:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48/0x2a",
        "erc1155:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48/115792089237316195423570985008687907853269984665640564039457584007913129639935",
        "eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "eip155:10/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "eip155:01/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "eip155:1/native",
        "eip155:1/slip44:60",
        "bip122:000000000019d6689c085ae165831e93/slip44:0",
        "kaspa:mainnet/krc20:kasp",
        "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "rune:840000.3",
        "brc20:ordi",
        "unknown:thing",
        "noseparator",
        "",
    ];
    for chain in CHAINS {
        let c = ChainId::evm(chain);
        for input in inputs {
            let mine = ids::parse_asset(chain, input).map(|a| ours(&a));
            let theirs = megarpc_ids::parse_asset(c, input);
            match (&mine, &theirs) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{chain} {input:?}"),
                (Err(_), Err(_)) => {}
                _ => panic!("{chain} {input:?}: client {mine:?}, megarpc {theirs:?}"),
            }
        }
    }
}

#[test]
fn chain_ids_match() {
    let values = [
        json!(1),
        json!(10),
        json!("1"),
        json!("01"),
        json!("eip155:1"),
        json!("eip155:10"),
        json!("eip155:01"),
        json!("kaspa:mainnet"),
        json!(-1),
        json!(1.5),
        json!(null),
        json!([1]),
    ];
    for chain in CHAINS {
        for v in &values {
            let theirs = serde_json::from_value::<ChainId>(v.clone()).is_ok_and(|c| c == ChainId::evm(chain));
            assert_eq!(ids::is_chain(v, chain), theirs, "{chain} {v}");
        }
    }
}
