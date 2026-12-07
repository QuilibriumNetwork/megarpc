//! Arbitrum's receipts: Ethereum's consensus fields, typed with the transaction's type byte
//! (legacy ones untyped). The L1 gas each transaction paid for its posting (`gasUsedForL1`) isn't
//! committed to; the executors return it beside the receipts.

use crate::tx::ArbTxType;

pub type ArbReceipt = alloy_consensus::EthereumReceipt<ArbTxType>;
