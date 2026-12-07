//! Builders for executed blocks in tests.

use alloy_primitives::{Address, B256, Bytes, U256, address};
use megarpc_types::{ChainId, ExecutedBlock, ExecutedTx, Header, LogEntry};

use crate::parse::{TRANSFER_BATCH_TOPIC, TRANSFER_SINGLE_TOPIC, TRANSFER_TOPIC};

pub(crate) const CHAIN: ChainId = ChainId::evm(1);
pub(crate) const ALICE: Address = address!("0x1111111111111111111111111111111111111111");
pub(crate) const BOB: Address = address!("0x2222222222222222222222222222222222222222");
pub(crate) const CAROL: Address = address!("0x3333333333333333333333333333333333333333");
pub(crate) const USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
pub(crate) const NFT: Address = address!("0x06012c8cf97BEaD5deAe237070F9587f8E7A266d");

pub(crate) fn topic(addr: Address) -> B256 {
    addr.into_word()
}

pub(crate) fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes()
}

pub(crate) fn hash(fork: u8, number: u64) -> B256 {
    let mut bytes = [0u8; 32];
    bytes[0] = fork;
    bytes[24..].copy_from_slice(&number.to_be_bytes());
    B256::from(bytes)
}

pub(crate) fn erc20_log(index: u32, token: Address, from: Address, to: Address, amount: u64) -> LogEntry {
    LogEntry {
        index,
        address: token,
        topics: vec![TRANSFER_TOPIC, topic(from), topic(to)],
        data: Bytes::copy_from_slice(&word(amount)),
    }
}

pub(crate) fn erc721_log(index: u32, token: Address, from: Address, to: Address, id: u64) -> LogEntry {
    LogEntry {
        index,
        address: token,
        topics: vec![TRANSFER_TOPIC, topic(from), topic(to), B256::from(word(id))],
        data: Bytes::new(),
    }
}

pub(crate) fn unindexed_log(index: u32, token: Address, from: Address, to: Address, amount: u64) -> LogEntry {
    let mut data = Vec::with_capacity(96);
    data.extend_from_slice(topic(from).as_slice());
    data.extend_from_slice(topic(to).as_slice());
    data.extend_from_slice(&word(amount));
    LogEntry { index, address: token, topics: vec![TRANSFER_TOPIC], data: data.into() }
}

pub(crate) fn single_log(index: u32, token: Address, from: Address, to: Address, id: u64, value: u64) -> LogEntry {
    let mut data = word(id).to_vec();
    data.extend_from_slice(&word(value));
    LogEntry {
        index,
        address: token,
        topics: vec![TRANSFER_SINGLE_TOPIC, topic(ALICE), topic(from), topic(to)],
        data: data.into(),
    }
}

pub(crate) fn batch_log(index: u32, token: Address, from: Address, to: Address, entries: &[(u64, u64)]) -> LogEntry {
    let n = entries.len() as u64;
    let mut data = Vec::new();
    data.extend_from_slice(&word(64)); // ids offset
    data.extend_from_slice(&word(64 + 32 + 32 * n)); // values offset
    data.extend_from_slice(&word(n));
    for (id, _) in entries {
        data.extend_from_slice(&word(*id));
    }
    data.extend_from_slice(&word(n));
    for (_, value) in entries {
        data.extend_from_slice(&word(*value));
    }
    LogEntry {
        index,
        address: token,
        topics: vec![TRANSFER_BATCH_TOPIC, topic(ALICE), topic(from), topic(to)],
        data: data.into(),
    }
}

/// A successful transaction with no value, fees or logs.
pub(crate) fn tx(index: u32, from: Address, to: Address) -> ExecutedTx {
    ExecutedTx {
        hash: B256::repeat_byte(index as u8 + 1),
        index,
        from,
        to: Some(to),
        success: true,
        ..Default::default()
    }
}

pub(crate) fn block(number: u64, txs: Vec<ExecutedTx>) -> ExecutedBlock {
    fork_block(number, 0, txs)
}

/// A block on fork `fork` whose parent is on fork 0.
pub(crate) fn fork_block(number: u64, fork: u8, txs: Vec<ExecutedTx>) -> ExecutedBlock {
    ExecutedBlock {
        chain_id: CHAIN,
        header: Header {
            number,
            hash: hash(fork, number),
            parent_hash: if number == 0 { B256::ZERO } else { hash(0, number - 1) },
            timestamp: 1_700_000_000 + number,
            ..Default::default()
        },
        txs,
        ..Default::default()
    }
}
