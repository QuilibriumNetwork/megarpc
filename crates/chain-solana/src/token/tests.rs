use super::*;
use base64::Engine;

#[derive(serde::Deserialize)]
struct Fixture {
    owner: String,
    slot: u64,
    data: String,
    #[serde(default)]
    expected: Option<serde_json::Value>,
    #[serde(default)]
    expected_slot: Option<u64>,
}

fn fixtures() -> std::collections::HashMap<String, Fixture> {
    serde_json::from_str(include_str!("../testdata/mainnet-accounts.json")).unwrap()
}

fn key(s: &str) -> [u8; 32] {
    bs58::decode(s).into_vec().unwrap().try_into().unwrap()
}

fn data(f: &Fixture) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(&f.data).unwrap()
}

#[test]
fn program_ids_are_the_programs() {
    assert_eq!(TOKEN_PROGRAM, key("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"));
    assert_eq!(TOKEN_2022_PROGRAM, key("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"));
    assert_eq!(METADATA_PROGRAM, key("metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s"));
}

/// Mainnet accounts (api.mainnet-beta.solana.com, 2026-11-26), against what its `jsonParsed`
/// encoding says of them: USDC's mint and a USDC token account (SPL Token), PYUSD's mint
/// (Token-2022, with its metadata extension), and JUP's Metaplex metadata.
#[test]
fn mainnet_accounts_parse_as_the_rpc_parses_them() {
    let f = fixtures();
    let same_slot = |f: &Fixture| f.expected_slot == Some(f.slot);

    let usdc = &f["usdc_mint"];
    assert_eq!(key(&usdc.owner), TOKEN_PROGRAM);
    let TokenState::Mint(mint) = parse(&TOKEN_PROGRAM, &data(usdc)) else { panic!("USDC's mint") };
    let expected = usdc.expected.as_ref().unwrap();
    assert_eq!(mint.decimals, 6);
    assert_eq!(mint.metadata, None);
    if same_slot(usdc) {
        assert_eq!(mint.supply.to_string(), expected["supply"].as_str().unwrap());
    }

    let account = &f["usdc_account"];
    let TokenState::Account(a) = parse(&TOKEN_PROGRAM, &data(account)) else { panic!("a USDC account") };
    let expected = account.expected.as_ref().unwrap();
    assert_eq!(a.mint, key(expected["mint"].as_str().unwrap()));
    assert_eq!(a.owner, key(expected["owner"].as_str().unwrap()));
    if same_slot(account) {
        assert_eq!(a.amount.to_string(), expected["amount"].as_str().unwrap());
    }

    let pyusd = &f["pyusd_mint"];
    assert_eq!(key(&pyusd.owner), TOKEN_2022_PROGRAM);
    let TokenState::Mint(mint) = parse(&TOKEN_2022_PROGRAM, &data(pyusd)) else { panic!("PYUSD's mint") };
    let expected = pyusd.expected.as_ref().unwrap();
    assert_eq!(mint.decimals, 6);
    assert_eq!(
        mint.metadata,
        Some(Names {
            name: expected["name"].as_str().unwrap().to_owned(),
            symbol: expected["symbol"].as_str().unwrap().to_owned()
        })
    );
    // The same bytes under the other token program aren't its.
    assert_eq!(parse(&TOKEN_PROGRAM, &data(pyusd)), TokenState::Other);

    let jup = &f["jup_metadata"];
    assert_eq!(key(&jup.owner), METADATA_PROGRAM);
    let md = metadata(&data(jup)).unwrap();
    assert_eq!(md.mint, key("JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"));
    assert_eq!(md.names, Names { name: "Jupiter".into(), symbol: "JUP".into() });
    assert!(!md.standard.is_some_and(Standard::is_unique));
}

fn token_account(mint: [u8; 32], owner: [u8; 32], amount: u64, state: u8) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[..32].copy_from_slice(&mint);
    d[32..64].copy_from_slice(&owner);
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = state;
    d
}

#[test]
fn token_accounts_by_layout() {
    let d = token_account([1; 32], [2; 32], 500, 1);
    assert_eq!(
        parse(&TOKEN_PROGRAM, &d),
        TokenState::Account(TokenAccount { mint: [1; 32], owner: [2; 32], amount: 500 })
    );
    // Frozen accounts still hold; uninitialized ones don't exist.
    assert!(matches!(parse(&TOKEN_PROGRAM, &token_account([1; 32], [2; 32], 5, 2)), TokenState::Account(_)));
    assert_eq!(parse(&TOKEN_PROGRAM, &token_account([1; 32], [2; 32], 5, 0)), TokenState::Other);
    // Token-2022: an account with extensions says so after its base layout.
    let mut extended = token_account([3; 32], [4; 32], 9, 1);
    extended.extend_from_slice(&[ACCOUNT_TYPE_ACCOUNT, 7, 0, 0, 0]);
    assert_eq!(
        parse(&TOKEN_2022_PROGRAM, &extended),
        TokenState::Account(TokenAccount { mint: [3; 32], owner: [4; 32], amount: 9 })
    );
    // A multisig isn't an account.
    assert_eq!(parse(&TOKEN_PROGRAM, &[0u8; 355]), TokenState::Other);
    assert_eq!(parse(&[9; 32], &d), TokenState::Other);
}
