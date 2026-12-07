use super::*;
use alloy_primitives::{address, b256};
use ethereum::{
    EIP658ReceiptData, LegacyTransaction, PartialHeader, TransactionAction, eip1559::EIP1559Transaction,
    eip2930::TransactionSignature as TypedSignature, legacy::TransactionSignature,
};

const TOKEN: H160 = H160([0x70; 20]);
const ALICE: H160 = H160([0xa1; 20]);
const BOB: H160 = H160([0xb0; 20]);

/// keccak256("Transfer(address,address,uint256)").
const TRANSFER: H256 = H256(hex_literal::hex!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"));

fn padded(a: H160) -> H256 {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(&a.0);
    H256(out)
}

fn transfer(from: H160, to: H160, amount: u64) -> ethereum::Log {
    ethereum::Log {
        address: TOKEN,
        topics: vec![TRANSFER, padded(from), padded(to)],
        data: sp_core::U256::from(amount).to_big_endian().to_vec(),
    }
}

fn legacy(nonce: u64, to: Option<H160>, value: u64) -> TransactionV3 {
    TransactionV3::Legacy(LegacyTransaction {
        nonce: nonce.into(),
        gas_price: 12_000_000_000u64.into(),
        gas_limit: 100_000.into(),
        action: to.map_or(TransactionAction::Create, TransactionAction::Call),
        value: value.into(),
        input: Vec::new(),
        signature: TransactionSignature::new(38, H256::repeat_byte(1), H256::repeat_byte(2)).unwrap(),
    })
}

fn eip1559(nonce: u64, priority: u64, max: u64) -> TransactionV3 {
    TransactionV3::EIP1559(EIP1559Transaction {
        chain_id: 964,
        nonce: nonce.into(),
        max_priority_fee_per_gas: priority.into(),
        max_fee_per_gas: max.into(),
        gas_limit: 100_000.into(),
        action: TransactionAction::Call(TOKEN),
        value: 0.into(),
        input: Vec::new(),
        access_list: Vec::new(),
        signature: TypedSignature::new(false, H256::repeat_byte(1), H256::repeat_byte(2)).unwrap(),
    })
}

fn receipt(cumulative: u64, success: bool, logs: Vec<ethereum::Log>) -> ReceiptV4 {
    ReceiptV4::Legacy(EIP658ReceiptData {
        status_code: u8::from(success),
        used_gas: cumulative.into(),
        logs_bloom: Default::default(),
        logs,
    })
}

/// A block of the EVM's, with its transactions' receipts (cumulative gas, logs) and senders.
fn block(
    number: u64,
    parent: H256,
    base_fee: u64,
    txs: Vec<(TransactionV3, H160, ReceiptV4, Option<H160>)>,
) -> EvmData {
    let statuses = txs
        .iter()
        .enumerate()
        .map(|(i, (tx, from, receipt, created))| TransactionStatus {
            transaction_hash: tx.hash(),
            transaction_index: i as u32,
            from: *from,
            to: match tx {
                TransactionV3::Legacy(t) => match t.action {
                    TransactionAction::Call(to) => Some(to),
                    TransactionAction::Create => None,
                },
                TransactionV3::EIP1559(t) => match t.action {
                    TransactionAction::Call(to) => Some(to),
                    TransactionAction::Create => None,
                },
                _ => None,
            },
            contract_address: *created,
            logs: match receipt {
                ReceiptV4::Legacy(r) => r.logs.clone(),
                _ => Vec::new(),
            },
            logs_bloom: Default::default(),
        })
        .collect();
    let header = PartialHeader {
        parent_hash: parent,
        beneficiary: H160::repeat_byte(0xcb),
        state_root: H256::zero(),
        receipts_root: H256::zero(),
        logs_bloom: Default::default(),
        difficulty: 0.into(),
        number: number.into(),
        gas_limit: 75_000_000.into(),
        gas_used: 0.into(),
        // Milliseconds, as Frontier keeps it.
        timestamp: 1_764_000_000_500,
        extra_data: Vec::new(),
        mix_hash: H256::zero(),
        nonce: Default::default(),
    };
    let receipts = txs.iter().map(|t| t.2.clone()).collect();
    let transactions = txs.into_iter().map(|t| t.0).collect();
    EvmData {
        block: ethereum::Block::new(header, transactions, Vec::new()),
        receipts,
        statuses,
        base_fee: base_fee.into(),
    }
}

#[test]
fn evm_chain_ids() {
    assert_eq!(evm_chain_id(ChainId::BITTENSOR), Some(ChainId::evm(964)));
    assert_eq!(evm_chain_id(ChainId::BITTENSOR_TESTNET), Some(ChainId::evm(945)));
    assert_eq!(evm_chain_id(ChainId::ETHEREUM), None);
}

#[test]
fn blocks_convert_as_frontiers_rpc_reports_them() {
    let data = block(
        4_345_600,
        H256::repeat_byte(0x99),
        10_000_000_000,
        vec![
            (legacy(0, None, 0), ALICE, receipt(60_000, true, Vec::new()), Some(TOKEN)),
            (
                eip1559(1, 2_000_000_000, 11_000_000_000),
                ALICE,
                receipt(81_000, true, vec![transfer(ALICE, BOB, 5)]),
                None,
            ),
            (legacy(2, Some(BOB), 7), BOB, receipt(102_000, false, Vec::new()), None),
        ],
    );
    let out = executed_block(ChainId::evm(964), &data);
    assert_eq!(out.chain_id, ChainId::evm(964));
    assert_eq!(out.header.number, 4_345_600);
    assert_eq!(out.header.hash, b256(data.block.header.hash()));
    assert_eq!(out.header.parent_hash, B256::repeat_byte(0x99));
    assert_eq!(out.header.timestamp, 1_764_000_000);
    assert_eq!(out.header.coinbase, Address::repeat_byte(0xcb));
    assert_eq!(out.header.base_fee, Some(U256::from(10_000_000_000u64)));

    let [create, call, failed] = &out.txs[..] else { panic!("three transactions") };
    assert_eq!((create.to, create.created), (None, Some(address!("7070707070707070707070707070707070707070"))));
    assert_eq!(create.gas_used, 60_000);
    assert_eq!(create.effective_gas_price, Some(U256::from(12_000_000_000u64)));
    // Base fee plus the tip, under the cap.
    assert_eq!(call.effective_gas_price, Some(U256::from(11_000_000_000u64)));
    assert_eq!(call.gas_used, 21_000);
    assert_eq!(call.hash, b256(data.statuses[1].transaction_hash));
    assert_eq!(call.logs.len(), 1);
    assert_eq!(call.logs[0].index, 0);
    assert_eq!(call.logs[0].topics[0], b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"));
    assert!(call.success);
    assert_eq!((failed.value, failed.success, failed.gas_used), (U256::from(7), false, 21_000));
    assert_eq!(failed.from, Address::from(BOB.0));
}

fn index(dir: &tempfile::TempDir) -> (EvmIndex, Arc<ChainStore>) {
    let chain = ChainId::evm(964);
    let store = Arc::new(ChainStore::open(chain, dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
    let state = Arc::new(EvmState::new(
        chain,
        HandlesCell::default(),
        store.clone(),
        Arc::new(EvmStatus::default()),
        Arc::new(Status::default()),
    ));
    (EvmIndex::new(state, 64, None).unwrap(), store)
}

#[test]
fn the_index_starts_at_the_evms_first_block() {
    let dir = tempfile::tempdir().unwrap();
    let (index, store) = index(&dir);
    let first = block(
        100,
        H256::zero(),
        1,
        vec![(
            legacy(0, Some(TOKEN), 0),
            ALICE,
            receipt(50_000, true, vec![transfer(H160::zero(), ALICE, 1_000)]),
            None,
        )],
    );
    let first_hash = first.block.header.hash();
    index.apply(vec![executed_block(ChainId::evm(964), &first)], 100).unwrap();
    let second = block(
        101,
        first_hash,
        1,
        vec![(legacy(1, Some(TOKEN), 0), ALICE, receipt(40_000, true, vec![transfer(ALICE, BOB, 400)]), None)],
    );
    let blocks = vec![executed_block(ChainId::evm(964), &second)];
    index.apply(blocks.clone(), 101).unwrap();
    // Delivered again (a restart between the EVM's store and the holdings store).
    index.apply(blocks, 101).unwrap();

    let (token, alice, bob) = (Address::from(TOKEN.0), Address::from(ALICE.0), Address::from(BOB.0));
    assert_eq!(store.hot().erc20_balance(alice, token).unwrap(), U256::from(600));
    assert_eq!(store.hot().erc20_balance(bob, token).unwrap(), U256::from(400));
    assert_eq!(index.head().unwrap(), Some(101));
    assert_eq!(store.hot().sync_state().unwrap().unwrap().start_block, 99);
    assert!(!index.skipped());
}

#[test]
fn an_index_that_would_start_late_is_left_off() {
    let dir = tempfile::tempdir().unwrap();
    let (index, store) = index(&dir);
    // The EVM was live before: this block's parent is an EVM block the store never saw.
    let late = block(
        5_000,
        H256::repeat_byte(0x42),
        1,
        vec![(legacy(0, Some(TOKEN), 0), ALICE, receipt(40_000, true, vec![transfer(ALICE, BOB, 1)]), None)],
    );
    index.apply(vec![executed_block(ChainId::evm(964), &late)], 5_000).unwrap();
    assert!(index.skipped());
    assert_eq!(index.head().unwrap(), None);
    assert!(store.hot().sync_state().unwrap().is_none());
    assert!(index.status.problem().unwrap().contains("whole history"));
}
