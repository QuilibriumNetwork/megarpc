use std::time::Duration;

use megarpc_types::{ChainId, HoldingsBlock, SyncState};

use super::*;

fn token_account(mint: [u8; 32], owner: [u8; 32], amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[..32].copy_from_slice(&mint);
    d[32..64].copy_from_slice(&owner);
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    d
}

fn mint(decimals: u8, supply: u64) -> Vec<u8> {
    let mut d = vec![0u8; 82];
    d[36..44].copy_from_slice(&supply.to_le_bytes());
    d[44] = decimals;
    d[45] = 1;
    d
}

fn borsh(s: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// A Metaplex `Metadata` account: no creators, no edition nonce, then the token standard.
fn metaplex(mint: [u8; 32], name: &str, symbol: &str, standard: Option<u8>) -> Vec<u8> {
    let mut d = vec![4u8];
    d.extend_from_slice(&[0; 32]);
    d.extend_from_slice(&mint);
    borsh(name, &mut d);
    borsh(symbol, &mut d);
    borsh("https://example.org", &mut d);
    d.extend_from_slice(&[0, 0, 0, 0, 1, 0]);
    match standard {
        Some(s) => d.extend_from_slice(&[1, s]),
        None => d.push(0),
    }
    d.extend_from_slice(&[0; 8]);
    d
}

fn write(pubkey: u8, program: [u8; 32], lamports: u64, data: Vec<u8>) -> Write {
    Write { pubkey: [pubkey; 32], program, lamports, data }
}

struct Chain {
    _dir: tempfile::TempDir,
    store: HoldingsStore,
    slot: u64,
}

impl Chain {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = HoldingsStore::open(dir.path(), ChainId::SOLANA, 8, Duration::ZERO).unwrap();
        Self { _dir: dir, store, slot: 0 }
    }

    fn apply(&mut self, writes: &[Write]) {
        let mut step = Step::new(&self.store);
        let mut block =
            HoldingsBlock { number: self.slot + 1, hash: B256::repeat_byte(self.slot as u8 + 1), ..Default::default() };
        for w in writes {
            step.write(w, &mut block.state).unwrap();
        }
        self.slot += 1;
        let state =
            SyncState { chain_id: ChainId::SOLANA, last_block: self.slot, last_hash: block.hash, ..Default::default() };
        self.store.apply_blocks(&[block], &state, self.slot, 0).unwrap();
    }
}

const ALICE: [u8; 32] = [0xa1; 32];
const BOB: [u8; 32] = [0xb0; 32];
const USDC: [u8; 32] = [0x01; 32];
const PUNK: [u8; 32] = [0x02; 32];

#[test]
fn token_accounts_make_owners_holdings() {
    let mut c = Chain::new();
    c.apply(&[
        write(0x10, TOKEN_PROGRAM, 2_039_280, token_account(USDC, ALICE, 100)),
        write(0x11, TOKEN_2022_PROGRAM, 2_039_280, token_account(USDC, ALICE, 5)),
        write(USDC[0], TOKEN_PROGRAM, 1, mint(6, 1_000)),
    ]);
    assert_eq!(balance(&c.store, &ALICE, &USDC).unwrap(), U256::from(105));
    assert_eq!(
        holdings(&c.store, &ALICE).unwrap(),
        vec![Holding { asset: AssetId::SplToken(B256::from(USDC)), amount: U256::from(105) }]
    );

    // Alice sends 40 to Bob's account; then gives her second account to Bob.
    c.apply(&[
        write(0x10, TOKEN_PROGRAM, 2_039_280, token_account(USDC, ALICE, 60)),
        write(0x20, TOKEN_PROGRAM, 2_039_280, token_account(USDC, BOB, 40)),
        write(0x11, TOKEN_2022_PROGRAM, 2_039_280, token_account(USDC, BOB, 5)),
    ]);
    assert_eq!(balance(&c.store, &ALICE, &USDC).unwrap(), U256::from(60));
    assert_eq!(balance(&c.store, &BOB, &USDC).unwrap(), U256::from(45));

    // Bob empties and closes one: closed accounts are gone.
    c.apply(&[write(0x20, TOKEN_PROGRAM, 2_039_280, token_account(USDC, BOB, 0)), write(0x11, [0; 32], 0, Vec::new())]);
    assert_eq!(balance(&c.store, &BOB, &USDC).unwrap(), U256::ZERO);
    assert!(holdings(&c.store, &BOB).unwrap().is_empty());
    assert_eq!(c.store.state(&token_key(&[0x11; 32])).unwrap(), None);
}

#[test]
fn nfts_and_names() {
    let mut c = Chain::new();
    c.apply(&[
        write(PUNK[0], TOKEN_PROGRAM, 1, mint(0, 1)),
        write(0x30, TOKEN_PROGRAM, 2_039_280, token_account(PUNK, ALICE, 1)),
        write(0x31, METADATA_PROGRAM, 5_616_720, metaplex(PUNK, "Punk #1", "PUNK", Some(4))),
        write(USDC[0], TOKEN_PROGRAM, 1, mint(6, 1_000)),
        write(0x32, METADATA_PROGRAM, 5_616_720, metaplex(USDC, "USD Coin", "USDC", Some(2))),
        write(0x33, TOKEN_PROGRAM, 2_039_280, token_account(USDC, ALICE, 7)),
    ]);
    let held = holdings(&c.store, &ALICE).unwrap();
    assert!(held.contains(&Holding { asset: AssetId::SplNft(B256::from(PUNK)), amount: U256::from(1) }), "{held:?}");
    assert!(held.contains(&Holding { asset: AssetId::SplToken(B256::from(USDC)), amount: U256::from(7) }), "{held:?}");
    assert_eq!(
        asset_info(&c.store, &USDC).unwrap(),
        Some(AssetInfo { name: "USD Coin".into(), symbol: "USDC".into(), decimals: 6 })
    );
    // Metadata from before token standards: no decimals and a supply of one is unique.
    let old = [0x03; 32];
    c.apply(&[
        write(old[0], TOKEN_PROGRAM, 1, mint(0, 1)),
        write(0x34, METADATA_PROGRAM, 1, metaplex(old, "Old", "OLD", None)),
    ]);
    assert!(is_nft(&c.store, &old).unwrap());
    // Its metadata account closed: no names, no longer an NFT.
    c.apply(&[write(0x34, [0; 32], 0, Vec::new())]);
    assert!(!is_nft(&c.store, &old).unwrap());
    assert_eq!(asset_info(&c.store, &old).unwrap().map(|i| i.name), Some(String::new()));
}

#[test]
fn token_2022_metadata_names_a_mint_without_metaplex() {
    let c = Chain::new();
    let f: std::collections::HashMap<String, serde_json::Value> =
        serde_json::from_str(include_str!("../testdata/mainnet-accounts.json")).unwrap();
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD.decode(f["pyusd_mint"]["data"].as_str().unwrap()).unwrap();
    let w = Write { pubkey: [0x44; 32], program: TOKEN_2022_PROGRAM, lamports: 1, data };
    c.store.import_state(&startup_rows(&w)).unwrap();
    assert_eq!(
        asset_info(&c.store, &[0x44; 32]).unwrap(),
        Some(AssetInfo { name: "PayPal USD".into(), symbol: "PYUSD".into(), decimals: 6 })
    );
}

#[test]
fn startup_rows_match_what_writes_make() {
    let w = write(0x10, TOKEN_PROGRAM, 2_039_280, token_account(USDC, ALICE, 100));
    let mut c = Chain::new();
    c.apply(std::slice::from_ref(&w));
    let mut applied = Vec::new();
    c.store
        .scan_state(b"s", |k, v| {
            applied.push((k.to_vec(), v.to_vec()));
            Ok(true)
        })
        .unwrap();
    let mut startup = startup_rows(&w);
    startup.sort();
    assert_eq!(applied, startup);
    // An empty account starts nothing.
    assert!(startup_rows(&write(0x12, TOKEN_PROGRAM, 1, token_account(USDC, ALICE, 0))).is_empty());
    assert!(!Write::relevant(&[7; 32], 1) && Write::relevant(&[7; 32], 0) && Write::relevant(&TOKEN_PROGRAM, 5));
}
