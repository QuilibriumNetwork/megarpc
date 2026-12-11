mod common;

use std::collections::BTreeSet;

use serde_json::json;

use common::*;

async fn query(q: &str) -> serde_json::Value {
    let f = fixture();
    let resp = megarpc_api::graphql::schema(f.svc.clone()).execute(q).await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    serde_json::to_value(resp.data).unwrap()
}

#[tokio::test]
async fn queries() {
    let data = query(
        r#"{
            portfolio(chainId: 1, address: "0x1111111111111111111111111111111111111111") {
                nativeBalance tokens { tokenAddress balance } nfts { tokenId }
            }
            nftsForOwner(chainId: 1, owner: "0x2222222222222222222222222222222222222222") { tokenId blockNumber }
            transfers(chainId: 1, address: "0x1111111111111111111111111111111111111111", tokenType: "erc721") {
                blockNumber tokenId value
            }
            tokenMetadata(chainId: 1, tokenAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48") { symbol decimals totalSupply logoUri }
            erc1155Balance(chainId: 1, owner: "0x2222222222222222222222222222222222222222",
                tokenAddress: "0x76BE3b62873462d2142405439777e971754E8E77", tokenId: "3") { balance }
            syncStatus(chainId: 1) { lastBlock isSyncing }
            chains { chainId adapter isHealthy healthDetail }
        }"#,
    )
    .await;
    assert_eq!(data["portfolio"]["nativeBalance"], "1000000000000000000");
    assert_eq!(
        data["portfolio"]["tokens"][1],
        json!({ "tokenAddress": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84", "balance": "101" })
    );
    assert_eq!(data["portfolio"]["nfts"], json!([]));
    assert_eq!(data["nftsForOwner"], json!([{ "tokenId": "7", "blockNumber": 3 }]));
    assert_eq!(
        data["transfers"],
        json!([{ "blockNumber": 3, "tokenId": "7", "value": "1" }, { "blockNumber": 2, "tokenId": "7", "value": "1" }])
    );
    assert_eq!(
        data["tokenMetadata"],
        json!({ "symbol": "USDC", "decimals": 6, "totalSupply": "1000000", "logoUri": null })
    );
    assert_eq!(data["erc1155Balance"]["balance"], "10");
    assert_eq!(data["syncStatus"], json!({ "lastBlock": 3, "isSyncing": false }));
    assert_eq!(
        data["chains"],
        json!([{ "chainId": 1, "adapter": "ethereum", "isHealthy": true, "healthDetail": "indexed 3" }])
    );
}

#[tokio::test]
async fn invalid_token_ids_are_errors() {
    let f = fixture();
    let resp = megarpc_api::graphql::schema(f.svc.clone())
        .execute(r#"{ erc721Owner(chainId: 1, tokenAddress: "0x06012c8cf97BEaD5deAe237070F9587f8E7A266d", tokenId: "x") { owner } }"#)
        .await;
    assert_eq!(resp.errors[0].message, "invalid token_id");
}

/// Every type, field and argument as a line, for comparing schemas.
fn shape(sdl: &str) -> BTreeSet<String> {
    let doc = async_graphql::parser::parse_schema(sdl).unwrap();
    let mut out = BTreeSet::new();
    for def in doc.definitions {
        let async_graphql::parser::types::TypeSystemDefinition::Type(ty) = def else { continue };
        let ty = &ty.node;
        let async_graphql::parser::types::TypeKind::Object(obj) = &ty.kind else { continue };
        for field in &obj.fields {
            let f = &field.node;
            out.insert(format!("{}.{}: {}", ty.name.node, f.name.node, f.ty.node));
            for arg in &f.arguments {
                out.insert(format!("{}.{}({}: {})", ty.name.node, f.name.node, arg.node.name.node, arg.node.ty.node));
            }
        }
    }
    out
}

#[test]
fn the_schema_is_the_go_schema_plus_documented_additions() {
    let f = fixture();
    let ours = shape(&megarpc_api::graphql::schema(f.svc.clone()).sdl());
    let go = shape(include_str!("fixtures/go-schema.graphql"));

    let missing: Vec<_> = go.difference(&ours).collect();
    assert!(missing.is_empty(), "missing from the Go schema: {missing:#?}");

    let added: BTreeSet<_> = ours.difference(&go).cloned().collect();
    let expected: BTreeSet<String> = [
        "Query.transfers(tokenAddress: String)",
        "Query.transfers(tokenType: String)",
        "Query.transfers(fromBlock: Int)",
        "Query.transfers(toBlock: Int)",
        "TokenBalance.tokenId: String",
        // The chain-neutral queries, naming chains by `chain` (a number or CAIP-2 id).
        "ChainInfo.chain: String!",
        "ChainInfo.healthDetail: String!",
        "Query.holdings(address: String!)",
        "Query.holdings(chain: String!)",
        "Query.holdings: AccountHoldings!",
        "Query.balance(address: String!)",
        "Query.balance(asset: String)",
        "Query.balance(chain: String!)",
        "Query.balance: AssetBalance!",
        "Query.utxos(address: String!)",
        "Query.utxos(after: String)",
        "Query.utxos(chain: String!)",
        "Query.utxos(limit: Int)",
        "Query.utxos: UtxoPage!",
        "Query.activity(address: String!)",
        "Query.activity(before: String)",
        "Query.activity(chain: String!)",
        "Query.activity(limit: Int)",
        "Query.activity: ActivityPage!",
        "Query.assetOwner(asset: String!)",
        "Query.assetOwner(chain: String!)",
        "Query.assetOwner: AssetOwner!",
        "Query.chainSyncStatus(chain: String!)",
        "Query.chainSyncStatus: SyncStatus",
        "AccountHoldings.address: String!",
        "AccountHoldings.blockNumber: Int!",
        "AccountHoldings.chain: String!",
        "AccountHoldings.holdings: [AssetHolding!]!",
        "AssetHolding.amount: String!",
        "AssetHolding.asset: String!",
        "AssetHolding.decimals: Int",
        "AssetHolding.kind: String!",
        "AssetHolding.name: String",
        "AssetHolding.symbol: String",
        "AssetBalance.address: String!",
        "AssetBalance.asset: String!",
        "AssetBalance.balance: String!",
        "AssetBalance.blockNumber: Int!",
        "AssetBalance.chain: String!",
        "UtxoPage.address: String!",
        "UtxoPage.blockNumber: Int!",
        "UtxoPage.chain: String!",
        "UtxoPage.next: String",
        "UtxoPage.utxos: [Utxo!]!",
        "Utxo.coinbase: Boolean!",
        "Utxo.height: Int!",
        "Utxo.index: Int!",
        "Utxo.txid: String!",
        "Utxo.value: String!",
        "ActivityPage.activity: [Activity!]!",
        "ActivityPage.address: String!",
        "ActivityPage.chain: String!",
        "ActivityPage.next: String",
        "ActivityPage.sinceBlock: Int!",
        "ActivityPage.windowSeconds: Int!",
        "Activity.asset: String!",
        "Activity.blockNumber: Int!",
        "Activity.received: String!",
        "Activity.sent: String!",
        "Activity.timestamp: Int!",
        "Activity.txIndex: Int!",
        "Activity.txid: String!",
        "AssetOwner.asset: String!",
        "AssetOwner.chain: String!",
        "AssetOwner.owner: String",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(added, expected);
}
