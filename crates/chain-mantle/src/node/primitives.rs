//! Mantle's node primitives (mantle-xyz/reth's `MantlePrimitives`): blocks of Mantle's transactions
//! (OP's kinds, with Mantle's deposit) with Ethereum headers, and op-reth's receipts.

use crate::tx::MantleTxEnvelope;

pub use reth_optimism_primitives::OpReceipt;

/// A Mantle block.
pub type MantleBlock = alloy_consensus::Block<MantleTxEnvelope>;

/// A Mantle block's body.
pub type MantleBlockBody = alloy_consensus::BlockBody<MantleTxEnvelope>;

/// The primitives of a Mantle node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MantlePrimitives;

impl reth_primitives_traits::NodePrimitives for MantlePrimitives {
    type Block = MantleBlock;
    type BlockHeader = alloy_consensus::Header;
    type BlockBody = MantleBlockBody;
    type SignedTx = MantleTxEnvelope;
    type Receipt = OpReceipt;
}
