//! reth's executed chains to megarpc's chain-neutral [`ExecutedBlock`]s.

use std::collections::HashMap;

use alloy_consensus::transaction::TxHashRef;
use alloy_consensus::{BlockHeader, Transaction, TxReceipt};
use alloy_primitives::{Address, U256};
use evm2::block::BundleState;
use evm2::block::bundle_state::{AccountInfoRevert, AccountRevert};
use megarpc_types::{AccountDiff, ExecutedBlock, ExecutedTx, Header, LogEntry, Uncle, Withdrawal};
use reth_execution_types::Chain;
use reth_primitives_traits::{BlockBody, NodePrimitives, RecoveredBlock};

use crate::family::Family;

#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    #[error("execution outcome starts at block {outcome}, chain at {chain}")]
    FirstBlock { outcome: u64, chain: u64 },
    #[error("{blocks} blocks but {what} for {got}")]
    Length { blocks: usize, what: &'static str, got: usize },
}

/// Every block of an executed chain, oldest first.
pub fn executed_blocks<F: Family>(
    family: &F,
    chain: &Chain<F::Primitives>,
) -> Result<Vec<ExecutedBlock>, ConvertError> {
    Ok(executed_block_chunks(family, chain, usize::MAX)?.flatten().collect())
}

/// An executed chain's blocks, oldest first, converted `chunk` at a time so
/// a long backfill segment isn't held twice in memory.
pub fn executed_block_chunks<'a, F: Family>(
    family: &'a F,
    chain: &'a Chain<F::Primitives>,
    chunk: usize,
) -> Result<impl Iterator<Item = Vec<ExecutedBlock>> + 'a, ConvertError> {
    let outcome = chain.execution_outcome();
    let blocks = chain.blocks();
    let first = chain.first().header().number();
    if outcome.first_block != first {
        return Err(ConvertError::FirstBlock { outcome: outcome.first_block, chain: first });
    }
    if outcome.receipts.len() != blocks.len() {
        return Err(ConvertError::Length { blocks: blocks.len(), what: "receipts", got: outcome.receipts.len() });
    }
    let mut diffs = account_diffs(&outcome.bundle, blocks.len())?.into_iter();
    let mut blocks = blocks.values().zip(&outcome.receipts).peekable();
    let chunk = chunk.max(1);
    Ok(std::iter::from_fn(move || {
        blocks.peek()?;
        Some(
            blocks
                .by_ref()
                .take(chunk)
                .zip(diffs.by_ref())
                .map(|((block, receipts), diffs)| executed_block(family, block, receipts, diffs))
                .collect(),
        )
    }))
}

/// Each block's native balance changes, from a bundle that holds the state
/// after its last block and one revert per block. Walking the reverts from
/// the newest block back gives every account's balance before and after
/// each block.
pub fn account_diffs(bundle: &BundleState, blocks: usize) -> Result<Vec<Vec<AccountDiff>>, ConvertError> {
    if bundle.reverts.len() != blocks {
        return Err(ConvertError::Length { blocks, what: "state reverts", got: bundle.reverts.len() });
    }
    let mut balances: HashMap<Address, U256> = HashMap::new();
    let mut out = vec![Vec::new(); blocks];
    for (i, reverts) in bundle.reverts.iter().enumerate().rev() {
        for (address, revert) in reverts {
            let after = *balances.entry(*address).or_insert_with(|| {
                bundle.state.get(address).and_then(|a| a.info.as_ref()).map_or(U256::ZERO, |info| info.balance)
            });
            let before = match revert {
                AccountRevert { account: AccountInfoRevert::DoNothing, .. } => continue,
                AccountRevert { account: AccountInfoRevert::DeleteIt, .. } => U256::ZERO,
                AccountRevert { account: AccountInfoRevert::RevertTo(info), .. } => info.balance,
            };
            balances.insert(*address, before);
            if before != after {
                out[i].push(AccountDiff { address: *address, before, after });
            }
        }
        out[i].sort_by_key(|d| d.address);
    }
    Ok(out)
}

/// One block with its receipts and balance changes.
pub fn executed_block<F: Family>(
    family: &F,
    block: &RecoveredBlock<<F::Primitives as NodePrimitives>::Block>,
    receipts: &[<F::Primitives as NodePrimitives>::Receipt],
    account_diffs: Vec<AccountDiff>,
) -> ExecutedBlock {
    let header = block.header();
    let base_fee = family.base_fee(header);
    let blob_price = family.blob_params(header.timestamp()).and_then(|params| header.blob_fee(params));

    let mut extra_fees = family.extra_fees(block, receipts).into_iter();
    let mut cumulative_before = 0;
    let mut log_index = 0u32;
    let txs = block
        .transactions_recovered()
        .zip(receipts)
        .enumerate()
        .map(|(index, (tx, receipt))| {
            let cumulative = receipt.cumulative_gas_used();
            let gas_used = cumulative.saturating_sub(cumulative_before);
            cumulative_before = cumulative;
            let logs = receipt
                .logs()
                .iter()
                .map(|log| {
                    let mut entry = LogEntry {
                        index: log_index,
                        address: log.address,
                        topics: log.topics().to_vec(),
                        data: log.data.data.clone(),
                    };
                    family.map_log(&mut entry);
                    log_index += 1;
                    entry
                })
                .collect();
            let from = tx.signer();
            let success = receipt.status();
            let blob_gas_used = tx.blob_gas_used().unwrap_or(0);
            ExecutedTx {
                hash: *tx.tx_hash(),
                index: index as u32,
                from,
                to: tx.to(),
                created: (tx.is_create() && success).then(|| from.create(tx.nonce())),
                value: tx.value(),
                success,
                mint: family.mint(tx.inner()),
                gas_used,
                effective_gas_price: family
                    .pays_gas(index, from, tx.inner())
                    .then(|| U256::from(tx.effective_gas_price(base_fee))),
                blob_gas_used,
                blob_gas_price: (blob_gas_used > 0).then_some(blob_price).flatten().map(U256::from),
                logs,
                extra_fees: extra_fees.next().unwrap_or_default(),
            }
        })
        .collect::<Vec<_>>();
    // The chain's system transactions outside the block's body, after its transactions.
    let mut txs = txs;
    for mut system in family.system_txs(block) {
        system.index = txs.len() as u32;
        for log in &mut system.logs {
            log.index = log_index;
            log_index += 1;
        }
        txs.push(system);
    }

    let body = block.body();
    ExecutedBlock {
        chain_id: family.chain_id(),
        header: Header {
            number: header.number(),
            hash: block.hash(),
            parent_hash: header.parent_hash(),
            timestamp: header.timestamp(),
            coinbase: family.fee_recipient(header),
            base_fee: base_fee.map(U256::from),
            difficulty: header.difficulty(),
            extra_data: header.extra_data().clone(),
        },
        txs,
        withdrawals: body
            .withdrawals()
            .map(|ws| {
                ws.iter()
                    .map(|w| Withdrawal {
                        index: w.index,
                        validator: w.validator_index,
                        address: w.address,
                        amount_gwei: w.amount,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        uncles: body
            .ommers()
            .map(|uncles| uncles.iter().map(|u| Uncle { number: u.number(), coinbase: u.beneficiary() }).collect())
            .unwrap_or_default(),
        account_diffs,
        system_credits: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
