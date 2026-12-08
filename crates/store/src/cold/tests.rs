use alloy_primitives::{Address, B256, U256, address};
use megarpc_types::{
    ChainId, IndexedBlock, NftMetadata, TokenMetadata, TokenType, Transfer, TransferDirection, TransferKind,
    TransferQuery,
};

use super::ColdStore;

const CHAIN: ChainId = ChainId::evm(1);
const ALICE: Address = address!("0xaaaa000000000000000000000000000000000001");
const BOB: Address = address!("0xbbbb000000000000000000000000000000000001");
const CAROL: Address = address!("0xcccc000000000000000000000000000000000001");
const USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const NFT: Address = address!("0xdddd000000000000000000000000000000000001");

fn store() -> (tempfile::TempDir, ColdStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ColdStore::open(dir.path().join("cold.db"), CHAIN).unwrap();
    (dir, store)
}

fn transfer(block: u64, log_index: u32, from: Address, to: Address, token_type: TokenType, value: u64) -> Transfer {
    Transfer {
        chain_id: CHAIN,
        block_number: block,
        block_hash: B256::with_last_byte(block as u8),
        tx_hash: B256::repeat_byte(log_index as u8 + 1),
        tx_index: log_index,
        kind: TransferKind::Log,
        log_index,
        from,
        to,
        token_address: if token_type == TokenType::Native { Address::ZERO } else { USDC },
        token_id: None,
        value: U256::from(value),
        token_type,
        timestamp: 1_700_000_000 + block,
        ..Default::default()
    }
}

fn block(number: u64, transfers: Vec<Transfer>) -> IndexedBlock {
    IndexedBlock {
        chain_id: CHAIN,
        number,
        hash: B256::with_last_byte(number as u8),
        parent_hash: B256::with_last_byte(number as u8 - 1),
        timestamp: 1_700_000_000 + number,
        transfers,
        deltas: vec![],
    }
}

fn write(s: &ColdStore, blocks: Vec<IndexedBlock>) {
    let last = blocks.last().unwrap();
    s.write_blocks(&blocks, (last.number, last.hash)).unwrap();
}

fn query(direction: TransferDirection) -> TransferQuery {
    TransferQuery { direction, ..Default::default() }
}

#[test]
fn inserts_and_reads_transfers_newest_first() {
    let (_d, s) = store();
    write(
        &s,
        vec![
            block(
                10,
                vec![
                    transfer(10, 0, ALICE, BOB, TokenType::Erc20, 100),
                    transfer(10, 1, BOB, CAROL, TokenType::Erc20, 40),
                ],
            ),
            block(11, vec![transfer(11, 0, CAROL, ALICE, TokenType::Native, 7)]),
        ],
    );
    let page = s.transfers(ALICE, &query(TransferDirection::Both)).unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(page.transfers.iter().map(|t| t.block_number).collect::<Vec<_>>(), vec![11, 10]);
    let t = &page.transfers[1];
    assert_eq!((t.from, t.to, t.value, t.token_type), (ALICE, BOB, U256::from(100), TokenType::Erc20));
    assert_eq!(t.tx_hash, B256::repeat_byte(1));
    assert_eq!(page.transfers[0].token_address, Address::ZERO);
}

#[test]
fn direction_filters() {
    let (_d, s) = store();
    write(
        &s,
        vec![block(
            1,
            vec![transfer(1, 0, ALICE, BOB, TokenType::Erc20, 1), transfer(1, 1, BOB, ALICE, TokenType::Erc20, 2)],
        )],
    );
    let incoming = s.transfers(ALICE, &query(TransferDirection::Incoming)).unwrap();
    assert_eq!(incoming.transfers.iter().map(|t| t.value).collect::<Vec<_>>(), vec![U256::from(2)]);
    let outgoing = s.transfers(ALICE, &query(TransferDirection::Outgoing)).unwrap();
    assert_eq!(outgoing.transfers.iter().map(|t| t.value).collect::<Vec<_>>(), vec![U256::from(1)]);
}

#[test]
fn token_type_and_block_range_filters_with_totals() {
    let (_d, s) = store();
    let blocks = (1..=6)
        .map(|n| {
            let kind = if n % 2 == 0 { TokenType::Native } else { TokenType::Erc20 };
            block(n, vec![transfer(n, 0, ALICE, BOB, kind, n)])
        })
        .collect();
    write(&s, blocks);

    let q = TransferQuery { token_type: Some(TokenType::Erc20), ..Default::default() };
    assert_eq!(s.transfers(ALICE, &q).unwrap().total, 3);
    let q = TransferQuery { token_address: Some(USDC), from_block: Some(2), to_block: Some(5), ..Default::default() };
    let page = s.transfers(BOB, &q).unwrap();
    assert_eq!(page.transfers.iter().map(|t| t.block_number).collect::<Vec<_>>(), vec![5, 3]);

    let q = TransferQuery { limit: 2, offset: 1, ..Default::default() };
    let page = s.transfers(ALICE, &q).unwrap();
    assert_eq!(page.total, 6, "total counts every match, not just the page");
    assert_eq!(page.transfers.iter().map(|t| t.block_number).collect::<Vec<_>>(), vec![5, 4]);

    // the largest numbers a caller can send mean what they say
    let q = TransferQuery { to_block: Some(u64::MAX), ..Default::default() };
    assert_eq!(s.transfers(ALICE, &q).unwrap().total, 6, "every block is at or below u64::MAX");
    let q = TransferQuery { from_block: Some(u64::MAX), ..Default::default() };
    assert_eq!(s.transfers(ALICE, &q).unwrap().total, 0);
    let q = TransferQuery { offset: u64::MAX, ..Default::default() };
    assert!(s.transfers(ALICE, &q).unwrap().transfers.is_empty(), "past the last row");
}

#[test]
fn rewriting_a_block_does_not_duplicate_it() {
    let (_d, s) = store();
    let b = block(3, vec![transfer(3, 0, ALICE, BOB, TokenType::Erc20, 5)]);
    write(&s, vec![b.clone()]);
    write(&s, vec![b]);
    assert_eq!(s.transfers(ALICE, &TransferQuery::default()).unwrap().total, 1);
}

#[test]
fn batch_entries_and_native_kinds_coexist_in_one_transaction() {
    let (_d, s) = store();
    let mut batch_a = transfer(4, 2, ALICE, BOB, TokenType::Erc1155, 1);
    batch_a.token_address = NFT;
    batch_a.token_id = Some(U256::from(1));
    let mut batch_b = batch_a.clone();
    batch_b.sub_index = 1;
    batch_b.token_id = Some(U256::from(2));
    let mut value = transfer(4, 2, ALICE, BOB, TokenType::Native, 9);
    value.kind = TransferKind::TxValue;
    value.log_index = 0;
    write(&s, vec![block(4, vec![batch_a, batch_b, value])]);
    let page = s.transfers(ALICE, &TransferQuery::default()).unwrap();
    assert_eq!(page.total, 3);
    let ids: Vec<_> = page.transfers.iter().map(|t| t.token_id).collect();
    assert!(ids.contains(&Some(U256::from(1))) && ids.contains(&Some(U256::from(2))) && ids.contains(&None));
}

#[test]
fn deletes_blocks_and_moves_the_cursor() {
    let (_d, s) = store();
    write(
        &s,
        vec![
            block(1, vec![transfer(1, 0, ALICE, BOB, TokenType::Erc20, 1)]),
            block(2, vec![transfer(2, 0, ALICE, BOB, TokenType::Erc20, 2)]),
            block(3, vec![transfer(3, 0, ALICE, BOB, TokenType::Erc20, 3)]),
        ],
    );
    assert_eq!(s.cursor().unwrap(), Some((3, B256::with_last_byte(3))));
    assert_eq!(s.indexed_block_hash(2).unwrap(), Some(B256::with_last_byte(2)));

    s.delete_blocks(&[3], (2, B256::with_last_byte(2))).unwrap();
    assert_eq!(s.transfers(ALICE, &TransferQuery::default()).unwrap().total, 2);
    assert_eq!(s.cursor().unwrap(), Some((2, B256::with_last_byte(2))));

    s.delete_above(1, (1, B256::with_last_byte(1))).unwrap();
    assert_eq!(s.transfers(ALICE, &TransferQuery::default()).unwrap().total, 1);
    assert_eq!(s.indexed_block_hash(2).unwrap(), None);
}

#[test]
fn token_metadata_round_trips() {
    let (_d, s) = store();
    assert_eq!(s.token_metadata(USDC).unwrap(), None);
    let mut meta = TokenMetadata {
        chain_id: CHAIN,
        address: USDC,
        name: "USD Coin".into(),
        symbol: "USDC".into(),
        decimals: 6,
        token_type: TokenType::Erc20,
        total_supply: Some(U256::from(1_000_000u64)),
        logo_uri: String::new(),
        resolved_at: 1_700_000_000,
    };
    s.set_token_metadata(&meta).unwrap();
    assert_eq!(s.token_metadata(USDC).unwrap(), Some(meta.clone()));
    meta.total_supply = None;
    meta.symbol = "USDC.e".into();
    s.set_token_metadata(&meta).unwrap();
    assert_eq!(s.token_metadata(USDC).unwrap(), Some(meta));
}

#[test]
fn nft_metadata_round_trips() {
    let (_d, s) = store();
    let meta = NftMetadata {
        chain_id: CHAIN,
        token_address: NFT,
        token_id: U256::from(42),
        name: "Punk #42".into(),
        description: "a punk".into(),
        image_uri: "ipfs://img".into(),
        external_url: String::new(),
        attributes_json: r#"[{"trait_type":"hat","value":"cap"}]"#.into(),
        resolved_at: 5,
    };
    s.set_nft_metadata(&meta).unwrap();
    assert_eq!(s.nft_metadata(NFT, U256::from(42)).unwrap(), Some(meta));
    assert_eq!(s.nft_metadata(NFT, U256::from(43)).unwrap(), None);
}

#[test]
fn records_reconciliation_mismatches() {
    let (_d, s) = store();
    s.record_mismatch(7, ALICE, "100", "90", "unexplained -10").unwrap();
    s.record_mismatch(7, ALICE, "100", "95", "re-recorded").unwrap();
    assert_eq!(s.mismatch_count().unwrap(), 1);
}

#[test]
fn rejects_blocks_for_another_chain() {
    let (_d, s) = store();
    let mut b = block(1, vec![]);
    b.chain_id = ChainId::evm(10);
    assert!(s.write_blocks(&[b], (1, B256::ZERO)).is_err());
}

#[test]
fn reopening_keeps_data_and_migrations_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/dir/cold.db");
    {
        let s = ColdStore::open(&path, CHAIN).unwrap();
        write(&s, vec![block(1, vec![transfer(1, 0, ALICE, BOB, TokenType::Erc20, 1)])]);
    }
    let s = ColdStore::open(&path, CHAIN).unwrap();
    assert_eq!(s.transfers(ALICE, &TransferQuery::default()).unwrap().total, 1);
}

#[test]
fn block_transfers_returns_a_range_in_chain_order() {
    let (_dir, s) = store();
    let blocks = (1..=3)
        .map(|n| {
            block(
                n,
                vec![transfer(n, 1, BOB, ALICE, TokenType::Erc20, 5), transfer(n, 0, ALICE, BOB, TokenType::Erc20, 10)],
            )
        })
        .collect();
    write(&s, blocks);
    let got: Vec<_> = s.block_transfers(2, 3).unwrap().iter().map(|t| (t.block_number, t.log_index)).collect();
    assert_eq!(got, vec![(2, 0), (2, 1), (3, 0), (3, 1)]);
}
