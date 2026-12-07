//! Extracting transfers from an executed block.

use std::collections::HashMap;

use alloy_primitives::{Address, B256, U256, address, b256};
use megarpc_types::{ExecutedBlock, ExecutedTx, InternalTransfer, LogEntry, TokenType, Transfer, TransferKind};

/// `Transfer(address,address,uint256)`, used by ERC-20 and ERC-721.
pub const TRANSFER_TOPIC: B256 = b256!("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
/// `TransferSingle(address,address,address,uint256,uint256)` (ERC-1155).
pub const TRANSFER_SINGLE_TOPIC: B256 = b256!("0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62");
/// `TransferBatch(address,address,address,uint256[],uint256[])` (ERC-1155).
pub const TRANSFER_BATCH_TOPIC: B256 = b256!("0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb");

/// Where EIP-7708 (from Amsterdam) logs every native transfer, as a
/// `Transfer` event with the system address as the token. No contract can
/// be deployed there, and each such value is already a native transfer
/// (the transaction's own, or an internal one from the trace), so these
/// logs are not token transfers.
pub const NATIVE_TRANSFER_LOG_ADDRESS: Address = address!("0xfffffffffffffffffffffffffffffffffffffffe");

/// Classifications for contracts whose Transfer events carry no indexed
/// parameters, keyed by contract address. [`TokenType::Native`] marks a contract whose
/// Transfer events move the native currency.
pub type TransferKinds = HashMap<Address, TokenType>;

/// Whether a log is `Transfer(address,address,uint256)` with all three
/// parameters in its data. Early ERC-20s and pre-standard ERC-721s
/// (CryptoKitties) both emit it, so only the contract can say which it is.
pub fn is_unindexed_transfer(log: &LogEntry) -> bool {
    log.topics.len() == 1 && log.topics[0] == TRANSFER_TOPIC && log.data.len() == 96
}

/// A Transfer event with all three parameters indexed: an ERC-721 transfer,
/// or a fungible token from before ERC-20 settled that indexed the amount.
pub fn is_fully_indexed_transfer(log: &LogEntry) -> bool {
    log.topics.len() == 4 && log.topics[0] == TRANSFER_TOPIC
}

/// Every transfer in a block: token events, top-level native values, OP
/// deposit mints, and (when given) internal native transfers.
pub fn transfers(block: &ExecutedBlock, kinds: &TransferKinds, internal: &[InternalTransfer]) -> Vec<Transfer> {
    let mut out = Vec::new();
    for tx in &block.txs {
        native_transfers(block, tx, &mut out);
        for log in &tx.logs {
            log_transfers(block, tx, log, kinds, &mut out);
        }
    }
    for it in internal {
        let Some(tx) = block.txs.iter().find(|t| t.index == it.tx_index) else { continue };
        if it.value.is_zero() {
            continue;
        }
        out.push(Transfer {
            kind: if it.burn { TransferKind::Burn } else { TransferKind::Internal },
            sub_index: it.seq,
            from: it.from,
            to: it.to,
            value: it.value,
            ..base(block, tx, TokenType::Native)
        });
    }
    out
}

fn base(block: &ExecutedBlock, tx: &ExecutedTx, token_type: TokenType) -> Transfer {
    Transfer {
        chain_id: block.chain_id,
        block_number: block.header.number,
        block_hash: block.header.hash,
        tx_hash: tx.hash,
        tx_index: tx.index,
        token_type,
        timestamp: block.header.timestamp,
        ..Default::default()
    }
}

fn native_transfers(block: &ExecutedBlock, tx: &ExecutedTx, out: &mut Vec<Transfer>) {
    // A deposit mints to its sender before executing, and the mint stands
    // even if execution fails.
    if let Some(mint) = tx.mint.filter(|m| !m.is_zero()) {
        out.push(Transfer {
            kind: TransferKind::Mint,
            from: Address::ZERO,
            to: tx.from,
            value: mint,
            ..base(block, tx, TokenType::Native)
        });
    }
    if tx.success
        && !tx.value.is_zero()
        && let Some(to) = tx.to.or(tx.created)
    {
        out.push(Transfer {
            kind: TransferKind::TxValue,
            from: tx.from,
            to,
            value: tx.value,
            ..base(block, tx, TokenType::Native)
        });
    }
}

fn word(data: &[u8], at: usize) -> Option<U256> {
    data.get(at..at + 32).map(U256::from_be_slice)
}

fn topic_address(topic: &B256) -> Address {
    Address::from_slice(&topic[12..])
}

fn log_transfers(
    block: &ExecutedBlock,
    tx: &ExecutedTx,
    log: &LogEntry,
    kinds: &TransferKinds,
    out: &mut Vec<Transfer>,
) {
    let Some(topic0) = log.topics.first() else { return };
    if log.address == NATIVE_TRANSFER_LOG_ADDRESS {
        return;
    }
    let token = |token_type| Transfer {
        kind: TransferKind::Log,
        log_index: log.index,
        token_address: log.address,
        ..base(block, tx, token_type)
    };
    let data = log.data.as_ref();

    if *topic0 == TRANSFER_TOPIC && kinds.get(&log.address) == Some(&TokenType::Native) {
        // A contract that keeps the native currency's balances (OP Mainnet's OVM_ETH before
        // Bedrock): its Transfer events move the native currency, minting from and burning to
        // the zero address.
        if log.topics.len() == 3 && data.len() >= 32 {
            let (from, to) = (topic_address(&log.topics[1]), topic_address(&log.topics[2]));
            let kind = if from == Address::ZERO {
                TransferKind::Mint
            } else if to == Address::ZERO {
                TransferKind::Burn
            } else {
                TransferKind::Log
            };
            out.push(Transfer {
                kind,
                log_index: log.index,
                from,
                to,
                value: word(data, 0).expect("checked length"),
                ..base(block, tx, TokenType::Native)
            });
        }
        return;
    }
    if *topic0 == TRANSFER_TOPIC {
        match log.topics.len() {
            // ERC-20: from and to indexed, amount in data.
            3 if data.len() >= 32 => out.push(Transfer {
                from: topic_address(&log.topics[1]),
                to: topic_address(&log.topics[2]),
                value: word(data, 0).expect("checked length"),
                ..token(TokenType::Erc20)
            }),
            // ERC-721: from, to and token ID indexed; unless the contract
            // was classified as a fungible token that indexes the amount.
            4 => {
                let (from, to) = (topic_address(&log.topics[1]), topic_address(&log.topics[2]));
                let word = U256::from_be_bytes(log.topics[3].0);
                out.push(match kinds.get(&log.address) {
                    Some(TokenType::Erc20) => Transfer { from, to, value: word, ..token(TokenType::Erc20) },
                    _ => Transfer { from, to, token_id: Some(word), value: U256::from(1), ..token(TokenType::Erc721) },
                });
            }
            _ if is_unindexed_transfer(log) => {
                let Some(&kind) = kinds.get(&log.address) else { return };
                let from = Address::from_slice(&data[12..32]);
                let to = Address::from_slice(&data[44..64]);
                let amount = word(data, 64).expect("checked length");
                out.push(match kind {
                    TokenType::Erc721 => {
                        Transfer { from, to, token_id: Some(amount), value: U256::from(1), ..token(TokenType::Erc721) }
                    }
                    _ => Transfer { from, to, value: amount, ..token(TokenType::Erc20) },
                });
            }
            _ => {}
        }
    } else if *topic0 == TRANSFER_SINGLE_TOPIC && log.topics.len() >= 4 && data.len() >= 64 {
        out.push(Transfer {
            from: topic_address(&log.topics[2]),
            to: topic_address(&log.topics[3]),
            token_id: word(data, 0),
            value: word(data, 32).expect("checked length"),
            ..token(TokenType::Erc1155)
        });
    } else if *topic0 == TRANSFER_BATCH_TOPIC && log.topics.len() >= 4 && data.len() >= 128 {
        let (Some(ids), Some(values)) = (abi_uint_array(data, 0), abi_uint_array(data, 32)) else { return };
        if ids.len() != values.len() {
            return;
        }
        let from = topic_address(&log.topics[2]);
        let to = topic_address(&log.topics[3]);
        for (i, (id, value)) in ids.into_iter().zip(values).enumerate() {
            out.push(Transfer {
                sub_index: i as u32,
                from,
                to,
                token_id: Some(id),
                value,
                ..token(TokenType::Erc1155)
            });
        }
    }
}

/// Decodes a `uint256[]` whose ABI offset is stored at `offset_at`.
fn abi_uint_array(data: &[u8], offset_at: usize) -> Option<Vec<U256>> {
    let offset = usize::try_from(word(data, offset_at)?).ok()?;
    let len = usize::try_from(word(data, offset)?).ok()?;
    let start = offset.checked_add(32)?;
    let end = start.checked_add(len.checked_mul(32)?)?;
    if end > data.len() {
        return None;
    }
    Some((0..len).map(|i| U256::from_be_slice(&data[start + i * 32..start + i * 32 + 32])).collect())
}

#[cfg(test)]
mod tests;
