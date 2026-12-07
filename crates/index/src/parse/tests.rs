use std::collections::BTreeMap;

use alloy_primitives::{Address, I256, U256, keccak256};
use megarpc_types::{BalanceDelta, InternalTransfer, TokenType, Transfer, TransferKind};

use super::*;
use crate::compute_deltas;
use crate::native::tx_changes;
use crate::testutil::*;

fn parse(block: &megarpc_types::ExecutedBlock) -> Vec<Transfer> {
    transfers(block, &TransferKinds::new(), &[])
}

fn find(deltas: &[BalanceDelta], owner: Address, token: Address, token_type: TokenType) -> Option<I256> {
    deltas.iter().find(|d| d.owner == owner && d.token_address == token && d.token_type == token_type).map(|d| d.delta)
}

fn i(v: i64) -> I256 {
    I256::try_from(v).unwrap()
}

#[test]
fn event_topics_are_the_standard_signatures() {
    assert_eq!(TRANSFER_TOPIC, keccak256("Transfer(address,address,uint256)"));
    assert_eq!(TRANSFER_SINGLE_TOPIC, keccak256("TransferSingle(address,address,address,uint256,uint256)"));
    assert_eq!(TRANSFER_BATCH_TOPIC, keccak256("TransferBatch(address,address,address,uint256[],uint256[])"));
}

#[test]
fn an_empty_block_has_no_transfers() {
    let b = block(1, vec![]);
    assert!(parse(&b).is_empty());
    assert!(compute_deltas(CHAIN, 1, &[], Some(&BTreeMap::new())).is_empty());
}

#[test]
fn native_value_transfer() {
    let mut t = tx(0, ALICE, BOB);
    t.value = U256::from(1_000);
    let b = block(5, vec![t]);
    let transfers = parse(&b);
    assert_eq!(transfers.len(), 1);
    let t = &transfers[0];
    assert_eq!((t.kind, t.from, t.to, t.value), (TransferKind::TxValue, ALICE, BOB, U256::from(1_000)));
    assert_eq!((t.token_type, t.token_address, t.block_number), (TokenType::Native, Address::ZERO, 5));
}

#[test]
fn a_failed_transaction_moves_no_value_but_still_pays_gas() {
    let mut t = tx(0, ALICE, BOB);
    t.value = U256::from(1_000);
    t.success = false;
    t.gas_used = 21_000;
    t.effective_gas_price = Some(U256::from(10));
    let b = block(5, vec![t]);
    let transfers = parse(&b);
    assert!(transfers.is_empty());
    assert_eq!(tx_changes(&b, &transfers), BTreeMap::from([(ALICE, i(-210_000))]));
}

#[test]
fn erc20_transfer() {
    let mut t = tx(0, ALICE, USDC);
    t.logs = vec![erc20_log(3, USDC, ALICE, BOB, 1_000_000)];
    let b = block(5, vec![t]);
    let transfers = parse(&b);
    assert_eq!(transfers.len(), 1);
    let t = &transfers[0];
    assert_eq!((t.kind, t.log_index, t.token_type), (TransferKind::Log, 3, TokenType::Erc20));
    assert_eq!((t.from, t.to, t.value, t.token_address), (ALICE, BOB, U256::from(1_000_000), USDC));
    assert_eq!(t.tx_hash, b.txs[0].hash);
}

#[test]
fn native_transfer_logs_are_not_token_transfers() {
    // From Amsterdam (EIP-7708), a value call logs an ERC-20-shaped
    // Transfer from the system address.
    let mut t = tx(0, ALICE, BOB);
    t.value = U256::from(1_000);
    t.logs = vec![erc20_log(0, NATIVE_TRANSFER_LOG_ADDRESS, ALICE, BOB, 1_000)];
    let transfers = parse(&block(5, vec![t]));
    assert_eq!(transfers.len(), 1);
    assert_eq!((transfers[0].token_type, transfers[0].value), (TokenType::Native, U256::from(1_000)));
}

#[test]
fn erc721_transfer() {
    let mut t = tx(0, ALICE, NFT);
    t.logs = vec![erc721_log(0, NFT, ALICE, BOB, 42)];
    let transfers = parse(&block(5, vec![t]));
    let t = &transfers[0];
    assert_eq!((t.token_type, t.token_id, t.value), (TokenType::Erc721, Some(U256::from(42)), U256::from(1)));
    assert_eq!((t.from, t.to), (ALICE, BOB));
}

#[test]
fn erc1155_single_transfer() {
    let mut t = tx(0, ALICE, NFT);
    t.logs = vec![single_log(0, NFT, ALICE, BOB, 7, 25)];
    let transfers = parse(&block(5, vec![t]));
    let t = &transfers[0];
    assert_eq!((t.token_type, t.token_id, t.value), (TokenType::Erc1155, Some(U256::from(7)), U256::from(25)));
    assert_eq!((t.from, t.to), (ALICE, BOB), "from/to are topics 2 and 3; topic 1 is the operator");
}

#[test]
fn erc1155_batch_transfer() {
    let mut t = tx(0, ALICE, NFT);
    t.logs = vec![batch_log(4, NFT, ALICE, BOB, &[(1, 10), (2, 20), (3, 30)])];
    let transfers = parse(&block(5, vec![t]));
    let got: Vec<_> = transfers.iter().map(|t| (t.sub_index, t.token_id.unwrap(), t.value)).collect();
    assert_eq!(
        got,
        vec![
            (0, U256::from(1), U256::from(10)),
            (1, U256::from(2), U256::from(20)),
            (2, U256::from(3), U256::from(30))
        ]
    );
    assert!(transfers.iter().all(|t| t.log_index == 4 && t.token_type == TokenType::Erc1155));
}

#[test]
fn malformed_logs_are_ignored() {
    let mut short = erc20_log(0, USDC, ALICE, BOB, 1);
    short.data = Default::default();
    let mut batch = batch_log(1, NFT, ALICE, BOB, &[(1, 10), (2, 20)]);
    let mut data = batch.data.to_vec();
    data.truncate(data.len() - 32); // values array cut short
    batch.data = data.into();
    let other = LogEntry { index: 2, address: USDC, topics: vec![B256::repeat_byte(9)], data: Default::default() };
    let mut t = tx(0, ALICE, USDC);
    t.logs = vec![short, batch, other];
    assert!(parse(&block(5, vec![t])).is_empty());
}

#[test]
fn gas_fees_include_blob_gas() {
    let mut t = tx(0, ALICE, BOB);
    t.gas_used = 21_000;
    t.effective_gas_price = Some(U256::from(100));
    t.blob_gas_used = 131_072;
    t.blob_gas_price = Some(U256::from(3));
    let b = block(5, vec![t]);
    assert_eq!(tx_changes(&b, &[]), BTreeMap::from([(ALICE, i(-(21_000 * 100 + 131_072 * 3)))]));
}

#[test]
fn deltas_net_out_per_owner_and_asset() {
    let transfers = vec![
        Transfer { from: ALICE, to: BOB, value: U256::from(100), token_type: TokenType::Native, ..Default::default() },
        Transfer {
            from: ALICE,
            to: BOB,
            token_address: USDC,
            value: U256::from(50),
            token_type: TokenType::Erc20,
            ..Default::default()
        },
        Transfer {
            from: BOB,
            to: ALICE,
            token_address: USDC,
            value: U256::from(20),
            token_type: TokenType::Erc20,
            ..Default::default()
        },
    ];
    let native = BTreeMap::from([(ALICE, i(-10))]);
    let deltas = compute_deltas(CHAIN, 100, &transfers, Some(&native));
    assert_eq!(find(&deltas, ALICE, Address::ZERO, TokenType::Native), Some(i(-110)));
    assert_eq!(find(&deltas, BOB, Address::ZERO, TokenType::Native), Some(i(100)));
    assert_eq!(find(&deltas, ALICE, USDC, TokenType::Erc20), Some(i(-30)));
    assert_eq!(find(&deltas, BOB, USDC, TokenType::Erc20), Some(i(30)));
    assert!(deltas.iter().all(|d| d.block_number == 100 && d.chain_id == CHAIN));

    let tokens_only = compute_deltas(CHAIN, 100, &transfers, None);
    assert!(tokens_only.iter().all(|d| d.token_type == TokenType::Erc20), "native left out");
}

#[test]
fn mints_and_burns_only_change_the_other_side() {
    let mut t = tx(0, ALICE, USDC);
    t.logs = vec![erc20_log(0, USDC, Address::ZERO, BOB, 500), erc20_log(1, USDC, CAROL, Address::ZERO, 200)];
    let transfers = parse(&block(5, vec![t]));
    let deltas = compute_deltas(CHAIN, 5, &transfers, None);
    assert_eq!(deltas.len(), 2);
    assert_eq!(find(&deltas, BOB, USDC, TokenType::Erc20), Some(i(500)));
    assert_eq!(find(&deltas, CAROL, USDC, TokenType::Erc20), Some(i(-200)));
}

#[test]
fn op_deposit_mints_credit_the_sender_even_if_execution_fails() {
    let mut deposit = tx(0, ALICE, BOB);
    deposit.mint = Some(U256::from(1_000));
    deposit.value = U256::from(400);
    deposit.success = false;
    let transfers = parse(&block(5, vec![deposit.clone()]));
    assert_eq!(transfers.len(), 1);
    assert_eq!((transfers[0].kind, transfers[0].from, transfers[0].to), (TransferKind::Mint, Address::ZERO, ALICE));

    deposit.success = true;
    let transfers = parse(&block(5, vec![deposit]));
    let b = block(5, vec![]);
    assert_eq!(tx_changes(&b, &transfers), BTreeMap::from([(ALICE, i(600)), (BOB, i(400))]));
}

#[test]
fn contract_creation_value_goes_to_the_created_contract() {
    let mut create = tx(0, ALICE, BOB);
    create.to = None;
    create.created = Some(CAROL);
    create.value = U256::from(77);
    let transfers = parse(&block(5, vec![create]));
    assert_eq!((transfers[0].from, transfers[0].to, transfers[0].value), (ALICE, CAROL, U256::from(77)));
}

#[test]
fn internal_transfers_carry_their_transaction() {
    let b = block(5, vec![tx(0, ALICE, BOB), tx(1, BOB, CAROL)]);
    let internal = [
        InternalTransfer { tx_index: 1, seq: 0, from: CAROL, to: ALICE, value: U256::from(5), burn: false },
        InternalTransfer { tx_index: 1, seq: 1, from: CAROL, to: BOB, value: U256::ZERO, burn: false },
    ];
    let transfers = transfers(&b, &TransferKinds::new(), &internal);
    assert_eq!(transfers.len(), 1, "zero-value calls aren't transfers");
    let t = &transfers[0];
    assert_eq!((t.kind, t.tx_index, t.tx_hash, t.sub_index), (TransferKind::Internal, 1, b.txs[1].hash, 0));
}

#[test]
fn native_value_sent_to_the_zero_address_reaches_it_but_burns_reach_nobody() {
    let mut send = tx(0, ALICE, Address::ZERO);
    send.value = U256::from(10);
    let b = block(5, vec![send, tx(1, BOB, CAROL)]);
    let internal =
        [InternalTransfer { tx_index: 1, seq: 0, from: CAROL, to: Address::ZERO, value: U256::from(4), burn: true }];
    let transfers = transfers(&b, &TransferKinds::new(), &internal);
    assert_eq!(transfers[1].kind, TransferKind::Burn);

    let changes = tx_changes(&b, &transfers);
    assert_eq!(changes[&Address::ZERO], i(10), "a plain send credits the zero address; the burn doesn't");
    assert_eq!(changes[&CAROL], i(-4));
    let deltas = compute_deltas(CHAIN, 5, &transfers, Some(&BTreeMap::new()));
    assert_eq!(find(&deltas, Address::ZERO, Address::ZERO, TokenType::Native), Some(i(10)));
}

#[test]
fn fully_indexed_transfers_follow_their_classification() {
    let mut t = tx(0, ALICE, NFT);
    t.logs = vec![erc721_log(0, NFT, ALICE, BOB, 77)];
    let b = block(5, vec![t]);
    let nft = parse(&b);
    assert_eq!(
        (nft[0].token_type, nft[0].token_id, nft[0].value),
        (TokenType::Erc721, Some(U256::from(77)), U256::ONE)
    );

    let erc20 = transfers(&b, &TransferKinds::from([(NFT, TokenType::Erc20)]), &[]);
    assert_eq!((erc20[0].token_type, erc20[0].token_id, erc20[0].value), (TokenType::Erc20, None, U256::from(77)));
}

#[test]
fn unindexed_transfers_follow_their_classification() {
    let mut t = tx(0, ALICE, NFT);
    t.logs = vec![unindexed_log(0, NFT, ALICE, BOB, 77)];
    let b = block(5, vec![t]);
    assert!(parse(&b).is_empty(), "unclassified contracts are skipped");

    let erc20 = transfers(&b, &TransferKinds::from([(NFT, TokenType::Erc20)]), &[]);
    assert_eq!(
        (erc20[0].token_type, erc20[0].value, erc20[0].from, erc20[0].to),
        (TokenType::Erc20, U256::from(77), ALICE, BOB)
    );
    let nft = transfers(&b, &TransferKinds::from([(NFT, TokenType::Erc721)]), &[]);
    assert_eq!(
        (nft[0].token_type, nft[0].token_id, nft[0].value),
        (TokenType::Erc721, Some(U256::from(77)), U256::from(1))
    );
}
