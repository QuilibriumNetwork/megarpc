//! Arbitrum blocks from an RPC's JSON (`eth_getBlockByNumber` with transactions): the header
//! (Ethereum's, the extra L1 fields ignored) and each transaction in its type, checked against the
//! hash the RPC gives it.

use alloy_consensus::{Block, BlockBody, Header, Sealed, TxEnvelope};
use alloy_primitives::B256;
use eyre::{WrapErr, eyre};
use serde_json::Value;

use crate::tx::{
    ArbTxEnvelope, CONTRACT_TX_TYPE, DEPOSIT_TX_TYPE, INTERNAL_TX_TYPE, RETRY_TX_TYPE, SUBMIT_RETRYABLE_TX_TYPE,
    TxContract, TxDeposit, TxInternal, TxRetry, TxSubmitRetryable, TxUnsigned, UNSIGNED_TX_TYPE,
};

/// One transaction from its RPC JSON.
pub fn transaction(json: &Value) -> eyre::Result<ArbTxEnvelope> {
    let ty = json["type"].as_str().ok_or_else(|| eyre!("a transaction without a type"))?;
    let ty = u8::from_str_radix(ty.trim_start_matches("0x"), 16).wrap_err("transaction type")?;
    fn sealed<T: serde::de::DeserializeOwned + alloy_consensus::Sealable>(json: &Value) -> eyre::Result<Sealed<T>> {
        Ok(Sealed::new(serde_json::from_value::<T>(json.clone())?))
    }
    let tx = match ty {
        DEPOSIT_TX_TYPE => ArbTxEnvelope::Deposit(sealed::<TxDeposit>(json)?),
        UNSIGNED_TX_TYPE => ArbTxEnvelope::Unsigned(sealed::<TxUnsigned>(json)?),
        CONTRACT_TX_TYPE => ArbTxEnvelope::Contract(sealed::<TxContract>(json)?),
        RETRY_TX_TYPE => ArbTxEnvelope::Retry(sealed::<TxRetry>(json)?),
        SUBMIT_RETRYABLE_TX_TYPE => ArbTxEnvelope::SubmitRetryable(sealed::<TxSubmitRetryable>(json)?),
        INTERNAL_TX_TYPE => ArbTxEnvelope::Internal(sealed::<TxInternal>(json)?),
        _ => match serde_json::from_value::<TxEnvelope>(json.clone()).wrap_err("an Ethereum transaction")? {
            TxEnvelope::Legacy(tx) => ArbTxEnvelope::Legacy(tx),
            TxEnvelope::Eip2930(tx) => ArbTxEnvelope::Eip2930(tx),
            TxEnvelope::Eip1559(tx) => ArbTxEnvelope::Eip1559(tx),
            TxEnvelope::Eip7702(tx) => ArbTxEnvelope::Eip7702(tx),
            TxEnvelope::Eip4844(_) => return Err(eyre!("Arbitrum has no blob transactions")),
        },
    };
    if let Some(expected) = json["hash"].as_str() {
        let expected: B256 = expected.parse()?;
        if tx.hash() != expected {
            return Err(eyre!("transaction of type {ty:#x} hashes to {} locally, {expected} on the RPC", tx.hash()));
        }
    }
    Ok(tx)
}

/// A block from its RPC JSON, its header's hash checked against the RPC's.
pub fn block(json: &Value) -> eyre::Result<Block<ArbTxEnvelope>> {
    let header: Header = serde_json::from_value(json.clone()).wrap_err("block header")?;
    if let Some(expected) = json["hash"].as_str() {
        let expected: B256 = expected.parse()?;
        if header.hash_slow() != expected {
            return Err(eyre!(
                "block {} hashes to {} locally, {expected} on the RPC",
                header.number,
                header.hash_slow()
            ));
        }
    }
    let transactions = json["transactions"]
        .as_array()
        .ok_or_else(|| eyre!("block {} without full transactions", header.number))?
        .iter()
        .map(transaction)
        .collect::<eyre::Result<Vec<_>>>()?;
    let root = alloy_consensus::proofs::calculate_transaction_root(&transactions);
    if root != header.transactions_root {
        return Err(eyre!(
            "block {}'s transactions root is {root} locally, {} in its header",
            header.number,
            header.transactions_root
        ));
    }
    Ok(Block { header, body: BlockBody { transactions, ommers: Vec::new(), withdrawals: None } })
}
