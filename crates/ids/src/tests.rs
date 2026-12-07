use alloy_primitives::{address, b256, hex};

use super::*;

fn account(chain: ChainId, s: &str) -> Vec<u8> {
    parse_account(chain, s).unwrap_or_else(|e| panic!("{s}: {e}")).as_bytes().to_vec()
}

fn round_trip(chain: ChainId, s: &str) {
    let parsed = parse_account(chain, s).unwrap_or_else(|e| panic!("{s}: {e}"));
    assert_eq!(format_account(chain, &parsed), s, "{s}");
}

#[test]
fn evm_addresses() {
    let usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
    assert_eq!(
        account(ChainId::ETHEREUM, "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
        hex::decode(&usdc[2..]).unwrap()
    );
    round_trip(ChainId::ETHEREUM, usdc);
    assert!(parse_account(ChainId::ETHEREUM, "0x1234").is_err());
}

/// BIP-350's valid segwit addresses and the scripts they name, then Base58Check.
#[test]
fn bitcoin_addresses_name_scripts() {
    let main = ChainId::BITCOIN;
    let test = ChainId::BITCOIN_TESTNET4;
    for (chain, address, script) in [
        (main, "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
        (
            test,
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
        ),
        (
            main,
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
            "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        (main, "BC1SW50QGDZ25J", "6002751e"),
        (main, "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"),
        (
            test,
            "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
            "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        ),
        (
            test,
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
            "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        ),
        (
            main,
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ),
        // The genesis block's coinbase address.
        (main, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"),
    ] {
        assert_eq!(hex::encode(account(chain, address)), script, "{address}");
        // Formatting gives the canonical, lowercase, form.
        let parsed = parse_account(chain, address).unwrap();
        assert_eq!(
            format_account(chain, &parsed),
            address.to_lowercase().replace("1a1zp1ep5qgefi2dmptftl5slmv7divfna", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        );
    }
    round_trip(main, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy");
    assert_eq!(account(main, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")[..2], [0xa9, 20]);
    round_trip(ChainId::BITCOIN_REGTEST, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
    round_trip(ChainId::BITCOIN_SIGNET, "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7");

    // An output with no address form: the genesis coinbase's pay-to-pubkey.
    let p2pk = "script:4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac";
    round_trip(main, p2pk);
}

/// BIP-350's invalid segwit addresses fail on either network, as do other networks' addresses.
#[test]
fn bitcoin_rejects_bad_addresses() {
    for address in [
        "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
        "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
        "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
        "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
        "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
        "bc1pw5dgrnzv",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
        "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
        "bc1gmk9yu",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
    ] {
        for chain in [ChainId::BITCOIN, ChainId::BITCOIN_TESTNET4] {
            assert!(parse_account(chain, address).is_err(), "{address} on {chain}");
        }
    }
    // A mainnet address on a test network, and the other way round.
    assert!(parse_account(ChainId::BITCOIN_TESTNET4, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_err());
    assert!(parse_account(ChainId::BITCOIN, "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7").is_err());
    assert!(parse_account(ChainId::BITCOIN, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").is_err());
}

/// rusty-kaspa's own address cases.
#[test]
fn kaspa_addresses_name_scripts() {
    let pk = hex::decode("5fff3c4da18f45adcdd499e44611e9fff148ba69db3c4ea2ddd955fc46a59522").unwrap();
    let main = account(ChainId::KASPA, "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj");
    assert_eq!(main, [&[0u8, 0, 0x20], pk.as_slice(), &[0xac]].concat());
    // The payload alone, as CAIP-10 writes it, is the same account.
    assert_eq!(account(ChainId::KASPA, "qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj"), main);
    for (chain, address) in [
        (ChainId::KASPA, "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        (ChainId::KASPA, "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj"),
        (ChainId::KASPA_TESTNET_10, "kaspatest:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhqrxplya"),
        (ChainId::KASPA_TESTNET_10, "kaspatest:qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhe837j2d"),
        (ChainId::KASPA_TESTNET_10, "kaspatest:qxaqrlzlf6wes72en3568khahq66wf27tuhfxn5nytkd8tcep2c0vrse6gdmpks"),
    ] {
        round_trip(chain, address);
    }
    let ecdsa =
        account(ChainId::KASPA_TESTNET_10, "kaspatest:qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhe837j2d");
    assert_eq!((ecdsa.len(), ecdsa[2], ecdsa[ecdsa.len() - 1]), (2 + 35, 0x21, 0xab));
    // A pay-to-script-hash address round-trips through its script.
    let p2sh = AccountId::new([&[0u8, 0, 0xaa, 0x20], [7u8; 32].as_slice(), &[0x87]].concat());
    let address = format_account(ChainId::KASPA, &p2sh);
    assert!(address.starts_with("kaspa:p"), "{address}");
    assert_eq!(parse_account(ChainId::KASPA, &address).unwrap(), p2sh);

    for bad in [
        "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4l",
        "kaspa:qqqqqqqqqqqqq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e",
        "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e",
        "kaspatest:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhqrxplya",
    ] {
        assert!(parse_account(ChainId::KASPA, bad).is_err(), "{bad}");
    }
    // A script with no address form.
    round_trip(ChainId::KASPA, "script:000051");
}

#[test]
fn bittensor_addresses_are_ss58() {
    // Substrate's well-known development key, Alice.
    let alice = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
    let key = hex::decode("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d").unwrap();
    assert_eq!(account(ChainId::BITTENSOR, alice), key);
    round_trip(ChainId::BITTENSOR, alice);
    assert_eq!(account(ChainId::BITTENSOR, &format!("0x{}", hex::encode(&key))), key);
    // A corrupted checksum, and Alice on Polkadot (prefix 0).
    for bad in ["5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQZ", "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5"]
    {
        assert!(parse_account(ChainId::BITTENSOR, bad).is_err(), "{bad}");
    }
}

#[test]
fn solana_addresses_are_base58_keys() {
    assert_eq!(account(ChainId::SOLANA, "11111111111111111111111111111111"), [0u8; 32]);
    round_trip(ChainId::SOLANA, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
    assert!(parse_account(ChainId::SOLANA, "1111").is_err());
}

#[test]
fn assets_are_caip19() {
    let cases: &[(ChainId, &str)] = &[
        (ChainId::ETHEREUM, "eip155:1/slip44:60"),
        (ChainId::GNOSIS, "eip155:100/slip44:700"),
        (ChainId::ETHEREUM, "eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        (ChainId::ETHEREUM, "eip155:1/erc721:0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/771769"),
        (ChainId::ETHEREUM, "eip155:1/erc1155:0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/7"),
        (ChainId::SOLANA, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
        (ChainId::SOLANA, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/nft:Fz6LxeUg5qjesYX3BdmtTwyyzBtMxk644XiTqU5W3w9w"),
        (ChainId::SOLANA, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/slip44:501"),
        (ChainId::BITCOIN, "bip122:000000000019d6689c085ae165831e93/slip44:0"),
        (ChainId::BITCOIN_TESTNET4, "bip122:00000000da84f2bafbbc53dee25a72ae/slip44:1"),
        (ChainId::BITCOIN, "bip122:000000000019d6689c085ae165831e93/rune:840000.3"),
        (ChainId::BITCOIN, "bip122:000000000019d6689c085ae165831e93/brc20:ordi"),
        (ChainId::BITCOIN, "bip122:000000000019d6689c085ae165831e93/brc20prog:ordi"),
        (ChainId::BITCOIN, "bip122:000000000019d6689c085ae165831e93/brc20:%F0%9F%90%B8"),
        (
            ChainId::BITCOIN,
            "bip122:000000000019d6689c085ae165831e93/inscription:6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799i0",
        ),
        (ChainId::KASPA, "kaspa:mainnet/slip44:111111"),
        (ChainId::KASPA, "kaspa:mainnet/krc20:nacho"),
        (ChainId::KASPA, "kaspa:mainnet/kcc20:9753d77b8cf60b6349786ca57a9ab89c9adf8bc980c4b4e804f3ac05c775cfe2"),
        (
            ChainId::KASPA,
            "kaspa:mainnet/kcc20:9753d77b8cf60b6349786ca57a9ab89c9adf8bc980c4b4e804f3ac05c775cfe2/1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (ChainId::BITTENSOR, "polkadot:2f0555cc76fc2840a25a6ea3b9637146/slip44:1005"),
        (
            ChainId::BITTENSOR,
            "polkadot:2f0555cc76fc2840a25a6ea3b9637146/alpha:19/5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        ),
    ];
    for (chain, id) in cases {
        let asset = parse_asset(*chain, id).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(format_asset(*chain, &asset), *id);
        // Without the chain, too.
        let relative = id.split_once('/').unwrap().1;
        assert_eq!(parse_asset(*chain, relative).unwrap(), asset, "{relative}");
    }

    assert_eq!(parse_asset(ChainId::ETHEREUM, "native").unwrap(), AssetId::Native);
    assert_eq!(
        parse_asset(ChainId::ETHEREUM, "erc20:a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48").unwrap(),
        AssetId::Erc20(address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"))
    );
    // ord's form of a rune id, and its case-free tickers.
    assert_eq!(
        parse_asset(ChainId::BITCOIN, "rune:840000:3").unwrap(),
        AssetId::Rune(RuneId { block: 840_000, tx: 3 })
    );
    assert_eq!(parse_asset(ChainId::KASPA, "krc20:NACHO").unwrap(), AssetId::Krc20(Ticker::new("nacho").unwrap()));
    assert_eq!(
        parse_asset(ChainId::BITCOIN, "inscription:6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799i0")
            .unwrap(),
        // ord's display order, kept in Bitcoin's internal order (the other way round).
        AssetId::Inscription(InscriptionId {
            txid: b256!("0x9927442e695da8d0cef7abc2a7e14a20835939841e201e7f01ecdc49ab76b96f"),
            index: 0
        })
    );

    for (chain, bad) in [
        (ChainId::ETHEREUM, "eip155:10/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        (ChainId::ETHEREUM, "slip44:0"),
        (ChainId::ETHEREUM, "token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
        (ChainId::ETHEREUM, "erc721:0x06012c8cf97BEaD5deAe237070F9587f8E7A266d"),
        (ChainId::ETHEREUM, "erc20:0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/1"),
        (ChainId::BITCOIN, "krc20:nacho"),
        (ChainId::BITCOIN, "rune:840000"),
        (ChainId::BITCOIN, "inscription:6fb976i0"),
        (ChainId::KASPA, "rune:1.2"),
        (ChainId::KASPA, "kcc20:9753d77b"),
        (ChainId::KASPA, "kcc20:9753d77b8cf60b6349786ca57a9ab89c9adf8bc980c4b4e804f3ac05c775cfe2/11"),
        (ChainId::BITCOIN, "kcc20:9753d77b8cf60b6349786ca57a9ab89c9adf8bc980c4b4e804f3ac05c775cfe2"),
        (ChainId::BITTENSOR, "alpha:19"),
        (ChainId::BITTENSOR, "alpha:70000/5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"),
        (ChainId::SOLANA, "erc20"),
    ] {
        assert!(parse_asset(chain, bad).is_err(), "{bad} on {chain}");
    }
}
