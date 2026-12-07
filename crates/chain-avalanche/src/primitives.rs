//! The C-Chain's node primitives: Ethereum's transactions and receipts in blocks with
//! [`AvalancheHeader`]s (which carry the block's ext data).

use reth_ethereum_primitives::{Receipt, TransactionSigned};
use reth_primitives_traits::NodePrimitives;

use crate::header::AvalancheHeader;

pub type AvalancheBlock = alloy_consensus::Block<TransactionSigned, AvalancheHeader>;
pub type AvalancheBlockBody = alloy_consensus::BlockBody<TransactionSigned, AvalancheHeader>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvalanchePrimitives;

impl NodePrimitives for AvalanchePrimitives {
    type Block = AvalancheBlock;
    type BlockHeader = AvalancheHeader;
    type BlockBody = AvalancheBlockBody;
    type SignedTx = TransactionSigned;
    type Receipt = Receipt;
}
