//! Produces Arbitrum One blocks from messages and checks them against the chain: each block's
//! message is rebuilt from the block (the start-block transaction's L1 info, the sequencer's
//! signed transactions in one batch, or the delayed message a deposit, retryable or batch
//! posting report came from), made into a block on the parent's state from an archive RPC, and
//! the result must be the chain's block: the same header (its state root aside, taken from the
//! chain's), transactions — the scheduled redeems among them — receipts and state changes.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example produce -- <archive-rpc> <block>...

mod common;

use alloy_consensus::{Block, Header};
use alloy_eips::Encodable2718;
use alloy_primitives::{B256, Bytes, TxKind, U256};
use alloy_sol_types::SolCall;
use common::{Chain, chain_id, compare_receipts, kinds};
use eyre::{Result, bail, eyre};
use megarpc_chain_arbitrum::evm::internal::{batchPostingReportCall, batchPostingReportV2Call, startBlockCall};
use megarpc_chain_arbitrum::message::{
    L1_MESSAGE_TYPE_BATCH_POSTING_REPORT, L1_MESSAGE_TYPE_END_OF_BLOCK, L1_MESSAGE_TYPE_ETH_DEPOSIT,
    L1_MESSAGE_TYPE_L2_MESSAGE, L1_MESSAGE_TYPE_SUBMIT_RETRYABLE, L1IncomingMessage, L1IncomingMessageHeader,
};
use megarpc_chain_arbitrum::produce::produce_block;
use megarpc_chain_arbitrum::tx::ArbTxEnvelope;
use megarpc_node_core::replay::RpcState;

fn word(v: U256) -> [u8; 32] {
    v.to_be_bytes()
}

fn address_word(a: alloy_primitives::Address) -> [u8; 32] {
    a.into_word().0
}

/// The message the block was made from, as far as the block shows it.
fn message_of(block: &Block<ArbTxEnvelope>) -> Result<L1IncomingMessage> {
    let header = &block.header;
    let txs = &block.body.transactions;
    let Some(ArbTxEnvelope::Internal(start)) = txs.first() else { bail!("no start-block transaction") };
    let start = startBlockCall::abi_decode(&start.data)?;
    let rest: Vec<&ArbTxEnvelope> = txs[1..].iter().filter(|tx| !matches!(tx, ArbTxEnvelope::Retry(_))).collect();
    let mut message = L1IncomingMessage {
        header: L1IncomingMessageHeader {
            kind: L1_MESSAGE_TYPE_L2_MESSAGE,
            poster: header.beneficiary,
            block_number: start.l1BlockNumber,
            timestamp: header.timestamp,
            request_id: None,
            l1_base_fee: Some(start.l1BaseFee),
        },
        l2_msg: Bytes::new(),
        batch_gas_cost: None,
        batch_data_stats: None,
    };
    let mut l2 = Vec::new();
    match rest.as_slice() {
        [] => message.header.kind = L1_MESSAGE_TYPE_END_OF_BLOCK,
        [ArbTxEnvelope::Deposit(deposit)] => {
            message.header.kind = L1_MESSAGE_TYPE_ETH_DEPOSIT;
            message.header.request_id = Some(deposit.l1_request_id);
            l2.extend(deposit.to.as_slice());
            l2.extend(word(deposit.value));
        }
        [ArbTxEnvelope::SubmitRetryable(submit)] => {
            message.header.kind = L1_MESSAGE_TYPE_SUBMIT_RETRYABLE;
            message.header.request_id = Some(submit.request_id);
            message.header.l1_base_fee = Some(submit.l1_base_fee);
            let retry_to = match submit.retry_to {
                TxKind::Call(to) => to,
                TxKind::Create => alloy_primitives::Address::ZERO,
            };
            l2.extend(address_word(retry_to));
            l2.extend(word(submit.retry_value));
            l2.extend(word(submit.deposit_value));
            l2.extend(word(submit.max_submission_fee));
            l2.extend(address_word(submit.fee_refund_addr));
            l2.extend(address_word(submit.beneficiary));
            l2.extend(word(U256::from(submit.gas)));
            l2.extend(word(submit.gas_fee_cap));
            l2.extend(word(U256::from(submit.retry_data.len())));
            l2.extend(&submit.retry_data);
        }
        // ArbOS 50's form: the batch's counts and the extra gas.
        [ArbTxEnvelope::Internal(report)] if report.data.starts_with(&batchPostingReportV2Call::SELECTOR) => {
            let report = batchPostingReportV2Call::abi_decode(&report.data)?;
            message.header.kind = L1_MESSAGE_TYPE_BATCH_POSTING_REPORT;
            message.header.request_id = Some(B256::ZERO);
            message.batch_data_stats = Some(megarpc_chain_arbitrum::message::BatchDataStats {
                length: report.batchCalldataLength,
                nonzeros: report.batchCalldataNonZeros,
            });
            l2.extend(word(report.batchTimestamp));
            l2.extend(report.batchPosterAddress.as_slice());
            l2.extend([0u8; 32]);
            l2.extend(word(U256::from(report.batchNumber)));
            l2.extend(word(report.l1BaseFeeWei));
            l2.extend(report.batchExtraGas.to_be_bytes());
        }
        [ArbTxEnvelope::Internal(report)] => {
            let report = batchPostingReportCall::abi_decode(&report.data)?;
            message.header.kind = L1_MESSAGE_TYPE_BATCH_POSTING_REPORT;
            message.header.request_id = Some(B256::ZERO);
            message.batch_gas_cost = Some(report.batchDataGas);
            l2.extend(word(report.batchTimestamp));
            l2.extend(report.batchPosterAddress.as_slice());
            l2.extend([0u8; 32]);
            l2.extend(word(U256::from(report.batchNumber)));
            l2.extend(word(report.l1BaseFeeWei));
        }
        signed if signed.iter().all(|tx| !tx.is_arbitrum()) => {
            // The sequencer's transactions: one batch of signed transactions.
            l2.push(3);
            for tx in signed {
                let mut segment = vec![4];
                segment.extend(tx.encoded_2718());
                l2.extend((segment.len() as u64).to_be_bytes());
                l2.extend(segment);
            }
        }
        other => bail!(
            "can't rebuild a message for transactions [{}]",
            other.iter().map(|tx| format!("{:#x}", alloy_eips::Typed2718::ty(*tx))).collect::<Vec<_>>().join(" ")
        ),
    }
    message.l2_msg = l2.into();
    Ok(message)
}

fn header_differences(ours: &Header, chain: &Header) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |name: &str, a: String, b: String| {
        if a != b {
            out.push(format!("header {name} {a} (chain {b})"));
        }
    };
    check("parent", ours.parent_hash.to_string(), chain.parent_hash.to_string());
    check("coinbase", ours.beneficiary.to_string(), chain.beneficiary.to_string());
    check("number", ours.number.to_string(), chain.number.to_string());
    check("timestamp", ours.timestamp.to_string(), chain.timestamp.to_string());
    check("base fee", format!("{:?}", ours.base_fee_per_gas), format!("{:?}", chain.base_fee_per_gas));
    check("gas used", ours.gas_used.to_string(), chain.gas_used.to_string());
    check("gas limit", ours.gas_limit.to_string(), chain.gas_limit.to_string());
    check("nonce", ours.nonce.to_string(), chain.nonce.to_string());
    check("mix hash", ours.mix_hash.to_string(), chain.mix_hash.to_string());
    check("extra", ours.extra_data.to_string(), chain.extra_data.to_string());
    check("tx root", ours.transactions_root.to_string(), chain.transactions_root.to_string());
    check("receipts root", ours.receipts_root.to_string(), chain.receipts_root.to_string());
    check("difficulty", ours.difficulty.to_string(), chain.difficulty.to_string());
    check("ommers", ours.ommers_hash.to_string(), chain.ommers_hash.to_string());
    out
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let chain = Chain::new(args.next().ok_or_else(|| eyre!("usage: produce <archive-rpc> <block>..."))?)?;
    let mut failed = 0;
    for number in args {
        let number: u64 = number.parse()?;
        let block = chain.block(number)?;
        let parent = chain.header(number - 1)?;
        let message = message_of(&block)?;
        let delayed_messages_read = u64::from_be_bytes(block.header.nonce.0);
        let receipts = chain.receipts(number, &block.body.transactions)?;

        let state = RpcState::new(chain.rpc.clone(), chain.runtime.handle().clone(), number - 1);
        let started = std::time::Instant::now();
        let produced = produce_block(
            evm2::evm::Db::new(state),
            chain_id(),
            &parent,
            &message,
            delayed_messages_read,
            &mut |_, _| Vec::new(),
        )
        .map_err(|e| eyre!("block {number}: {e}"))?;
        let elapsed = started.elapsed();

        let mut mismatches = Vec::new();
        let mut header = produced.header.clone();
        header.state_root = block.header.state_root;
        if header.hash_slow() != block.header.hash_slow() {
            mismatches.push(format!("header hash {} (chain {})", header.hash_slow(), block.header.hash_slow()));
            mismatches.extend(header_differences(&header, &block.header));
        }
        let ours: Vec<B256> = produced.transactions.iter().map(|(tx, _)| tx.hash()).collect();
        let theirs: Vec<B256> = block.body.transactions.iter().map(ArbTxEnvelope::hash).collect();
        if ours != theirs {
            mismatches.push(format!("transactions {ours:?} (chain {theirs:?})"));
        }
        for (hash, reason) in &produced.skipped {
            mismatches.push(format!("left out {hash}: {reason}"));
        }
        compare_receipts(
            &block.header,
            &produced.output.result.receipts,
            &produced.l1_gas,
            produced.output.result.gas_used,
            &receipts,
            &mut mismatches,
        );
        let (accounts, slots) = chain.compare_state(number, &produced.output.state, &mut mismatches)?;
        println!(
            "block {number} (message kind {}, {} txs [{}], {accounts} accounts, {slots} slots, {elapsed:.1?}): {}",
            message.header.kind,
            block.body.transactions.len(),
            kinds(&block.body.transactions),
            if mismatches.is_empty() { "ok".to_string() } else { format!("{} mismatches", mismatches.len()) }
        );
        for m in &mismatches {
            println!("  {m}");
        }
        failed += usize::from(!mismatches.is_empty());
    }
    if failed > 0 {
        return Err(eyre!("{failed} blocks differ"));
    }
    Ok(())
}
