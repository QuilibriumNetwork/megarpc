//! Bitcoin's blocks as megarpc's holdings: a connected block, with the outputs its
//! transactions spent (from the kernel's undo data), as the block's [`HoldingsBlock`].

use std::collections::BTreeMap;

use alloy_primitives::{B256, U256};
use bitcoin::hashes::Hash;
use megarpc_types::{AccountId, Activity, AssetId, HoldingsBlock, OutPoint, Utxo};

use crate::kernel::ConnectedBlock;

/// Core's `MAX_SCRIPT_SIZE`: a longer output script can never be spent.
const MAX_SCRIPT_SIZE: usize = 10_000;
const OP_RETURN: u8 = 0x6a;

/// Whether Core keeps an output out of its UTXO set (`CScript::IsUnspendable`).
pub fn unspendable(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN) || script.len() > MAX_SCRIPT_SIZE
}

pub fn txid(tx: &bitcoin::Transaction) -> B256 {
    B256::from(tx.compute_txid().to_byte_array())
}

pub fn block_hash(header: &bitcoin::block::Header) -> B256 {
    B256::from(header.block_hash().to_byte_array())
}

/// A connected block's holdings changes, numbered by height: the outputs it creates (but those
/// Core leaves out of its UTXO set) and spends, and each transaction's movements per account.
pub fn holdings_block(connected: &ConnectedBlock) -> HoldingsBlock {
    let header = &connected.block.header;
    let height = connected.height;
    let mut out = HoldingsBlock {
        number: height,
        hash: block_hash(header),
        parent_hash: B256::from(header.prev_blockhash.to_byte_array()),
        timestamp: u64::from(header.time),
        ..Default::default()
    };
    for (index, tx) in connected.block.txdata.iter().enumerate() {
        let id = txid(tx);
        let mut moved: BTreeMap<AccountId, (U256, U256)> = BTreeMap::new();
        if index > 0 {
            for (input, coin) in tx.input.iter().zip(&connected.spent[index - 1]) {
                let spent = Utxo {
                    outpoint: OutPoint {
                        txid: B256::from(input.previous_output.txid.to_byte_array()),
                        index: input.previous_output.vout,
                    },
                    account: AccountId::new(coin.script.clone()),
                    value: coin.value,
                    height: coin.height,
                    coinbase: coin.coinbase,
                    covenant: None,
                };
                moved.entry(spent.account.clone()).or_default().1 += U256::from(spent.value);
                out.spent.push(spent);
            }
        }
        for (vout, output) in tx.output.iter().enumerate() {
            let script = output.script_pubkey.as_bytes();
            if unspendable(script) {
                continue;
            }
            let created = Utxo {
                outpoint: OutPoint { txid: id, index: vout as u32 },
                account: AccountId::new(script.to_vec()),
                value: output.value.to_sat(),
                height,
                coinbase: index == 0,
                covenant: None,
            };
            moved.entry(created.account.clone()).or_default().0 += U256::from(created.value);
            out.created.push(created);
        }
        out.activity.extend(moved.into_iter().map(|(account, (received, sent))| Activity {
            txid: id,
            tx_index: index as u32,
            account,
            asset: AssetId::Native,
            received,
            sent,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_leaves_unspendable_outputs_out() {
        assert!(unspendable(&[OP_RETURN, 0x04, 1, 2, 3, 4]));
        assert!(unspendable(&vec![0x51; MAX_SCRIPT_SIZE + 1]));
        assert!(!unspendable(&vec![0x51; MAX_SCRIPT_SIZE]));
        assert!(!unspendable(&[]));
        assert!(!unspendable(&[0x00, 0x14, 0xab]));
    }
}
