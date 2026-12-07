//! megarpc: L2 blocks with transactions OP's types can't hold (Celo's CIP-64, `0x7b`; Mantle's
//! deposits, read as OP's without their `BVM_ETH` amounts), as OP blocks: their original header, and
//! every transaction but those (or as OP's). Header and L1-info reads (an
//! [`L2BlockInfo`](crate::L2BlockInfo), a system config) see the block as it is; a reader of the
//! full transaction list must check that none was left out (the header's transactions root covers
//! them all: [`is_complete`]).

use alloc::vec::Vec;
use alloy_consensus::{Block, proofs::calculate_transaction_root};
use alloy_eips::eip2718::{Decodable2718, Eip2718Error};
use alloy_primitives::Bytes;
use op_alloy_consensus::{OpBlock, OpTxEnvelope};

/// Transaction types the OP block of an L2 block leaves out.
pub const FOREIGN_TX_TYPES: [u8; 1] = [crate::CIP64_TX_TYPE];

/// The OP block of a block with raw transactions, and whether any were left out.
pub fn op_block_lossy(raw: Block<Bytes>) -> Result<(OpBlock, bool), Eip2718Error> {
    let mut lossy = false;
    let mut transactions = Vec::with_capacity(raw.body.transactions.len());
    for tx in &raw.body.transactions {
        if tx.first().is_some_and(|ty| FOREIGN_TX_TYPES.contains(ty)) {
            lossy = true;
            continue;
        }
        match OpTxEnvelope::decode_2718_exact(tx.as_ref()) {
            Ok(decoded) => transactions.push(decoded),
            // a Mantle deposit (`BVM_ETH`'s amounts besides OP's fields): read as OP's
            Err(error) => match crate::mantle::decode_mantle_deposit(tx.as_ref()) {
                Ok((deposit, _, _)) => {
                    lossy = true;
                    transactions.push(OpTxEnvelope::Deposit(alloy_primitives::Sealed::new(deposit)));
                }
                Err(_) => return Err(error),
            },
        }
    }
    let block = Block {
        header: raw.header,
        body: alloy_consensus::BlockBody {
            transactions,
            ommers: raw.body.ommers,
            withdrawals: raw.body.withdrawals,
        },
    };
    Ok((block, lossy))
}

/// Whether an OP block holds every transaction its header commits to.
pub fn is_complete(block: &OpBlock) -> bool {
    calculate_transaction_root(&block.body.transactions) == block.header.transactions_root
}
