//! Celo's node primitives (celo-reth's `primitives.rs`, celo-kona `main`, MIT): blocks of
//! celo-alloy's transactions (OP's kinds and CIP-64) with Ethereum headers, and celo-reth's
//! bloomless receipts.

use celo_alloy_consensus::{CeloPooledTransaction, CeloTxEnvelope};

pub use super::receipt::CeloReceipt;

/// A Celo block.
pub type CeloBlock = alloy_consensus::Block<CeloTxEnvelope>;

/// A Celo block's body.
pub type CeloBlockBody = alloy_consensus::BlockBody<CeloTxEnvelope>;

/// The primitives of a Celo node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CeloPrimitives;

impl reth_primitives_traits::NodePrimitives for CeloPrimitives {
    type Block = CeloBlock;
    type BlockHeader = alloy_consensus::Header;
    type BlockBody = CeloBlockBody;
    type SignedTx = CeloTxEnvelope;
    type Receipt = CeloReceipt;
}

/// A transaction as the node's pool and network hold it: op-reth's pooled transaction over Celo's
/// kinds. megarpc runs the node with reth's no-op pool, so nothing is ever pooled.
pub type CeloPoolTransaction = reth_optimism_txpool::OpPooledTransaction<CeloTxEnvelope, CeloPooledTransaction>;
