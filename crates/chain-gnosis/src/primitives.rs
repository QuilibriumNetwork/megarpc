//! Gnosis's node primitives: Ethereum's transactions and receipts in blocks
//! with [`GnosisHeader`]s.

use reth_ethereum_primitives::{Receipt, TransactionSigned};
use reth_primitives_traits::NodePrimitives;

use crate::GnosisHeader;

pub type GnosisBlock = alloy_consensus::Block<TransactionSigned, GnosisHeader>;
pub type GnosisBlockBody = alloy_consensus::BlockBody<TransactionSigned, GnosisHeader>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GnosisPrimitives;

impl NodePrimitives for GnosisPrimitives {
    type Block = GnosisBlock;
    type BlockHeader = GnosisHeader;
    type BlockBody = GnosisBlockBody;
    type SignedTx = TransactionSigned;
    type Receipt = Receipt;
}
