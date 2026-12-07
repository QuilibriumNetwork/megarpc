//! A message made into a block (Nitro v2.0.8 `arbos/block_processor.go`, `ProduceBlockAdvanced`):
//! the header from the parent and the message's L1 info, ArbOS's start-block transaction first,
//! then the message's transactions with each one's scheduled redeems right after it. A
//! transaction that can't be applied is left out, costing the block 21,000 of its gas budget; a
//! user transaction past the budget is left out too, unless it's the first. The header carries
//! the delayed messages read (its nonce) and ArbOS's send root, send count, next L1 block number
//! and version (its extra data and mix hash).

use std::borrow::Cow;

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, Header, Transaction as _, TxReceipt};
use alloy_eips::{Encodable2718, Typed2718};
use alloy_primitives::{Address, B64, B256, Bloom, Bytes, Sealed, U256};
use alloy_sol_types::{SolCall, SolEvent};
use evm2::block::ethereum::{EthBlockExecutionCtx, EthBlockExecutor, EthBlockRules};
use evm2::block::{BlockExecutionOutput, BlockExecutor as _};
use evm2::evm::DynDatabase;
use reth_evm_ethereum::EvmFactory as _;

use crate::arbos::pricing::GETH_BLOCK_GAS_LIMIT;
use crate::arbos::{ArbosState, Ctx};
use crate::evm::internal::startBlockCall;
use crate::evm::transition::RedeemScheduled;
use crate::evm::{ArbEvmFactory, ArbEvmTypes, ArbSpecId, precompile_table, tx_registry, version_of};
use crate::executor::{ArbReceiptBuilder, block_env};
use crate::message::L1IncomingMessage;
use crate::precompiles::ARB_RETRYABLE_TX;
use crate::receipt::ArbReceipt;
use crate::tx::{ArbTxEnvelope, TxInternal};

const TX_GAS: u64 = 21_000;

#[derive(Debug, thiserror::Error)]
pub enum ProduceError {
    #[error("ArbOS: {0}")]
    ArbOs(String),
    #[error("failed to apply internal transaction: {0}")]
    InternalTx(String),
    #[error("execution: {0}")]
    Execution(String),
}

fn arbos(e: impl std::fmt::Display) -> ProduceError {
    ProduceError::ArbOs(e.to_string())
}

/// A produced block: its header (all but the state root), transactions with their senders, and
/// its execution's receipts and state changes.
#[derive(Debug)]
pub struct ProducedBlock {
    pub header: Header,
    pub transactions: Vec<(ArbTxEnvelope, Address)>,
    pub output: BlockExecutionOutput<ArbReceipt>,
    /// Each transaction's L1 gas (`gasUsedForL1`).
    pub l1_gas: Vec<u64>,
    /// Each left-out transaction's hash and why.
    pub skipped: Vec<(B256, String)>,
}

/// A transaction's sender under the signer ArbOS `version` picks for `chain_id` (London's, and
/// Prague's from ArbOS 40): a signed transaction's must be for the chain (unprotected legacy ones
/// are any chain's) with a low `s`; ArbOS's kinds name theirs.
pub fn sender_for_chain(tx: &ArbTxEnvelope, chain_id: u64, version: u64) -> Result<Address, String> {
    if version < 40 && matches!(tx, ArbTxEnvelope::Eip4844(_) | ArbTxEnvelope::Eip7702(_)) {
        return Err("transaction type not supported".into());
    }
    let chain = match tx {
        ArbTxEnvelope::Legacy(t) => t.tx().chain_id,
        ArbTxEnvelope::Eip2930(t) => Some(t.tx().chain_id),
        ArbTxEnvelope::Eip1559(t) => Some(t.tx().chain_id),
        ArbTxEnvelope::Eip4844(t) => Some(t.tx().chain_id),
        ArbTxEnvelope::Eip7702(t) => Some(t.tx().chain_id),
        _ => return tx.sender().map_err(|e| e.to_string()),
    };
    if chain.is_some_and(|id| id != chain_id) {
        return Err("invalid chain id for signer".into());
    }
    let recovered = match tx {
        ArbTxEnvelope::Legacy(t) => t.recover_signer(),
        ArbTxEnvelope::Eip2930(t) => t.recover_signer(),
        ArbTxEnvelope::Eip1559(t) => t.recover_signer(),
        ArbTxEnvelope::Eip4844(t) => t.recover_signer(),
        ArbTxEnvelope::Eip7702(t) => t.recover_signer(),
        _ => unreachable!("ArbOS's kinds returned above"),
    };
    recovered.map_err(|_| "invalid transaction v, r, s values".into())
}

/// `ProduceBlock`: `message` made into the block after `parent`, on `db` (the parent's state).
/// Its transactions failing to parse leaves the block with only ArbOS's.
#[allow(clippy::too_many_arguments)]
pub fn produce_block<'a>(
    db: impl DynDatabase + 'a,
    chain_id: u64,
    parent: &Header,
    message: &L1IncomingMessage,
    delayed_messages_read: u64,
    batch: &mut dyn FnMut(u64, B256) -> Vec<u8>,
) -> Result<ProducedBlock, ProduceError> {
    let chain = U256::from(chain_id);
    let parent_version = crate::executor::arbos_version_of(parent);
    let txs = match message.parse_l2_transactions(chain, parent_version, batch) {
        Ok(txs) => txs,
        Err(e) => {
            tracing::warn!(error = %e, "error parsing incoming message");
            Vec::new()
        }
    };
    produce_block_advanced(db, chain_id, parent, message, txs, delayed_messages_read)
}

/// `ProduceBlockAdvanced` with no sequencing hooks.
pub fn produce_block_advanced<'a>(
    db: impl DynDatabase + 'a,
    chain_id: u64,
    parent: &Header,
    message: &L1IncomingMessage,
    txs: Vec<ArbTxEnvelope>,
    delayed_messages_read: u64,
) -> Result<ProducedBlock, ProduceError> {
    let l1 = &message.header;
    // The EVM is built on the parent's environment to read ArbOS's state before the block.
    let parent_version = crate::executor::arbos_version_of(parent);
    let spec = ArbSpecId::of(parent_version);
    let factory = ArbEvmFactory;
    let mut evm = evm2::Evm::new_with_execution_config(
        factory.execution_config(spec, version_of(chain_id, spec)),
        spec,
        block_env(parent, parent_version),
        tx_registry(),
        db,
        precompile_table(spec),
    );
    crate::evm::configure(&mut evm);
    let (version, base_fee, mut block_gas_left) = {
        let mut ctx = Ctx::system(&mut evm);
        let state = ArbosState::open(&mut ctx).map_err(arbos)?;
        let base_fee = state.l2_pricing().base_fee(&mut ctx).map_err(arbos)?;
        let gas_left = state.l2_pricing().per_block_gas_limit(&mut ctx).map_err(arbos)?;
        (state.version, base_fee, gas_left)
    };
    let initial_block_gas_left = block_gas_left;

    // createNewHeader.
    let mut header = Header {
        parent_hash: parent.hash_slow(),
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        beneficiary: l1.poster,
        difficulty: U256::from(1),
        number: parent.number + 1,
        gas_limit: GETH_BLOCK_GAS_LIMIT,
        gas_used: 0,
        timestamp: l1.timestamp.max(parent.timestamp),
        extra_data: Bytes::new(),
        base_fee_per_gas: Some(u64::try_from(base_fee).map_err(|_| arbos("base fee past 64 bits"))?),
        ..Default::default()
    };
    evm.set_block(block_env(&header, version));
    crate::evm::switch_spec(&mut evm, chain_id, version);

    let start = startBlockCall {
        l1BaseFee: l1.l1_base_fee.unwrap_or_default(),
        l1BlockNumber: l1.block_number,
        l2BlockNumber: header.number,
        timePassed: header.timestamp - parent.timestamp,
    };
    let start_tx = ArbTxEnvelope::Internal(Sealed::new(TxInternal {
        chain_id: U256::from(chain_id),
        data: start.abi_encode().into(),
    }));
    let mut queue = std::collections::VecDeque::from(txs);
    queue.push_front(start_tx);

    let ctx = EthBlockExecutionCtx {
        tx_count_hint: Some(queue.len()),
        parent_hash: header.parent_hash,
        parent_beacon_block_root: None,
        ommers: Cow::Borrowed(&[]),
        withdrawals: None,
    };
    let rules = EthBlockRules {
        base_block_reward: None,
        dao_fork_transition: false,
        deposit_contract_address: None,
        max_blob_gas_per_block: None,
    };
    let mut executor: EthBlockExecutor<'_, ArbEvmTypes, ArbReceiptBuilder> =
        EthBlockExecutor::new(evm, ctx, rules, ArbReceiptBuilder);

    let time = header.timestamp;
    let mut redeems: std::collections::VecDeque<ArbTxEnvelope> = Default::default();
    let mut complete = Vec::new();
    let mut skipped = Vec::new();
    let mut l1_gas = Vec::new();
    let mut user_txs_processed = 0usize;
    // Redeems first; a message's transaction is a user's unless it's ArbOS's.
    while let Some((tx, is_user_tx)) = match redeems.pop_front() {
        Some(redeem) => Some((redeem, false)),
        None => queue.pop_front().map(|tx| {
            let is_user = !matches!(tx, ArbTxEnvelope::Internal(_));
            (tx, is_user)
        }),
    } {
        // A redeem whose ticket is gone (redeemed or expired) is dropped silently.
        if let ArbTxEnvelope::Retry(retry) = &tx {
            let mut ctx = Ctx::system(&mut executor.evm);
            let state = ArbosState::open(&mut ctx).map_err(arbos)?;
            if state.retryables().open_ticket(&mut ctx, retry.ticket_id, time).map_err(arbos)?.is_none() {
                continue;
            }
        }
        let version_before = executor.evm.ext().arbos_version;
        let applied = apply(
            &mut executor,
            &tx,
            chain_id,
            base_fee,
            block_gas_left,
            is_user_tx,
            user_txs_processed,
            initial_block_gas_left,
        );
        let (sender, mut data_gas) = match applied {
            Ok(applied) => {
                l1_gas.push(executor.evm.ext().poster_gas);
                applied
            }
            Err(reason) => {
                tracing::debug!(tx = %tx.hash(), %reason, "error applying transaction");
                skipped.push((tx.hash(), reason));
                block_gas_left = block_gas_left.saturating_sub(TX_GAS);
                if is_user_tx {
                    user_txs_processed += 1;
                }
                continue;
            }
        };
        let receipt = executor.receipts.last().expect("a receipt for the applied transaction");
        if matches!(tx, ArbTxEnvelope::Internal(_)) && !receipt.success {
            return Err(ProduceError::InternalTx(format!("{}", tx.hash())));
        }
        // The start-block transaction may have upgraded ArbOS: the rest of the block runs on it.
        if executor.receipts.len() == 1 {
            let mut ctx = Ctx::system(&mut executor.evm);
            let upgraded = ArbosState::open(&mut ctx).map_err(arbos)?.version;
            drop(ctx);
            crate::evm::switch_spec(&mut executor.evm, chain_id, upgraded);
        }
        // From ArbOS 60 the block's budget counts the poster gas the receipt has, not the estimate.
        if version_before >= 60 {
            data_gas = *l1_gas.last().expect("pushed above");
        }
        let receipt = executor.receipts.last().expect("a receipt for the applied transaction");
        let previous = executor.receipts.iter().rev().nth(1).map_or(0, |r| r.cumulative_gas_used);
        let tx_gas_used = receipt.cumulative_gas_used - previous;
        let compute_used = if tx_gas_used < data_gas {
            tracing::error!(delta = data_gas - tx_gas_used, "ApplyTransaction() used less gas than it should have");
            TX_GAS
        } else {
            (tx_gas_used - data_gas).max(TX_GAS)
        };
        if tx_gas_used > tx.gas_limit() {
            return Err(ProduceError::Execution(format!(
                "ApplyTransaction() used {} more gas than it should have",
                tx_gas_used - tx.gas_limit()
            )));
        }
        // ScheduledTxes: the redeems this transaction's RedeemScheduled events name.
        let logs = receipt.logs.clone();
        for log in logs.iter().filter(|l| l.address == ARB_RETRYABLE_TX) {
            if log.topics().first() != Some(&RedeemScheduled::SIGNATURE_HASH) {
                continue;
            }
            let Ok(event) = RedeemScheduled::decode_log_data(&log.data) else {
                tracing::error!("failed to parse RedeemScheduled log");
                continue;
            };
            let mut ctx = Ctx::system(&mut executor.evm);
            let state = ArbosState::open(&mut ctx).map_err(arbos)?;
            let Some(ticket) = state.retryables().open_ticket(&mut ctx, event.ticketId, time).map_err(arbos)? else {
                continue;
            };
            let retry = ticket
                .make_tx(
                    &mut ctx,
                    U256::from(chain_id),
                    event.sequenceNum,
                    base_fee,
                    event.donatedGas,
                    event.gasDonor,
                    event.maxRefund,
                    event.submissionFeeRefund,
                )
                .map_err(arbos)?;
            redeems.push_back(ArbTxEnvelope::Retry(Sealed::new(retry)));
        }
        block_gas_left = block_gas_left.saturating_sub(compute_used);
        complete.push((tx, sender));
        if is_user_tx {
            user_txs_processed += 1;
        }
    }

    // FinalizeBlock: ArbOS's view of the block, in its header.
    let (send_root, send_count, next_l1_block, final_version, collects_tips) = {
        let mut ctx = Ctx::system(&mut executor.evm);
        let state = ArbosState::open(&mut ctx).map_err(arbos)?;
        let merkle = state.send_merkle();
        // ArbOS 60's header flag: whether the block collects tips as it ends.
        let collects_tips = state.version >= 60 && state.collects_tips(&mut ctx, header.beneficiary).map_err(arbos)?;
        (
            merkle.root(&mut ctx).map_err(arbos)?,
            merkle.size(&mut ctx).map_err(arbos)?,
            state.blockhashes().l1_block_number(&mut ctx).map_err(arbos)?,
            state.version,
            collects_tips,
        )
    };
    let output = executor.finish().map_err(|e| ProduceError::Execution(e.to_string()))?;
    header.nonce = B64::from(delayed_messages_read.to_be_bytes());
    let mut mix = [0u8; 32];
    mix[..8].copy_from_slice(&send_count.to_be_bytes());
    mix[8..16].copy_from_slice(&next_l1_block.to_be_bytes());
    mix[16..24].copy_from_slice(&final_version.to_be_bytes());
    mix[25] = u8::from(collects_tips);
    header.mix_hash = B256::from(mix);
    header.extra_data = Bytes::copy_from_slice(send_root.as_slice());
    header.gas_used = output.result.gas_used;
    let with_bloom: Vec<_> = output.result.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
    header.receipts_root = alloy_consensus::proofs::calculate_receipt_root(&with_bloom);
    header.logs_bloom = output.result.receipts.iter().fold(Bloom::ZERO, |b, r| b | r.bloom());
    header.transactions_root =
        alloy_consensus::proofs::ordered_trie_root_with_encoder(&complete, |(tx, _), buf| tx.encode_2718(buf));
    Ok(ProducedBlock { header, transactions: complete, output, l1_gas, skipped })
}

/// One transaction's attempt (the closure in `ProduceBlockAdvanced`): its sender and the L2 gas
/// its L1 data costs, or why it's left out.
#[allow(clippy::too_many_arguments)]
fn apply(
    executor: &mut EthBlockExecutor<'_, ArbEvmTypes, ArbReceiptBuilder>,
    tx: &ArbTxEnvelope,
    chain_id: u64,
    base_fee: U256,
    block_gas_left: u64,
    is_user_tx: bool,
    user_txs_processed: usize,
    initial_block_gas_left: u64,
) -> Result<(Address, u64), String> {
    if block_gas_left < TX_GAS && is_user_tx {
        return Err("gas limit reached".into());
    }
    let version = executor.evm.ext().arbos_version;
    let sender = sender_for_chain(tx, chain_id, version)?;
    let mut data_gas = 0;
    if !base_fee.is_zero() {
        let poster = executor.evm.block().beneficiary;
        let encoded = tx.encoded_2718();
        let mut ctx = Ctx::system(&mut executor.evm);
        let state = ArbosState::open(&mut ctx).map_err(|e| e.to_string())?;
        let level = state.brotli_compression_level(&mut ctx).map_err(|e| e.to_string())?;
        let (poster_cost, _) =
            state.l1_pricing().poster_info(&mut ctx, &encoded, tx.ty(), poster, level).map_err(|e| e.to_string())?;
        data_gas = u64::try_from(poster_cost / base_fee).unwrap_or(u64::MAX);
    }
    data_gas = data_gas.min(tx.gas_limit());
    let compute_gas = (tx.gas_limit() - data_gas).max(TX_GAS);
    // From ArbOS 50 the block's last transaction may take it past its limit.
    if version < 50 && compute_gas > block_gas_left && is_user_tx && user_txs_processed > 0 {
        return Err(
            if compute_gas > initial_block_gas_left { "max gas limit reached" } else { "gas limit reached" }.into()
        );
    }
    executor.execute_transaction((Recovered::new_unchecked(tx.clone(), sender), tx)).map_err(|e| e.to_string())?;
    Ok((sender, data_gas))
}
