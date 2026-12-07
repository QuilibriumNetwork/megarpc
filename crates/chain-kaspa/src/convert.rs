//! Kaspa's types as megarpc's: a chain block's accepted transactions as the block's
//! [`HoldingsBlock`], its outputs and spends as [`Utxo`]s.

use std::collections::BTreeMap;

use alloy_primitives::{B256, U256};
use kaspa_consensus_core::header::Header;
use kaspa_consensus_core::tx::{ScriptPublicKey, SignableTransaction, TransactionOutpoint, UtxoEntry};
use kaspa_hashes::Hash;
use megarpc_types::{AccountId, Activity, AssetId, HoldingsBlock, OutPoint, Utxo};

pub(crate) fn b256(hash: Hash) -> B256 {
    B256::from(hash.as_bytes())
}

pub(crate) fn hash(b: B256) -> Hash {
    Hash::from_bytes(b.0)
}

/// A script public key as an account: its version (2 bytes, big-endian), then its script.
pub fn account(spk: &ScriptPublicKey) -> AccountId {
    AccountId::new([spk.version().to_be_bytes().as_slice(), spk.script()].concat())
}

/// The script public key an account is.
pub fn script_public_key(account: &AccountId) -> Option<ScriptPublicKey> {
    let [hi, lo, script @ ..] = account.as_bytes() else { return None };
    Some(ScriptPublicKey::from_vec(u16::from_be_bytes([*hi, *lo]), script.to_vec()))
}

pub(crate) fn outpoint(o: &TransactionOutpoint) -> OutPoint {
    OutPoint { txid: b256(o.transaction_id), index: o.index }
}

pub(crate) fn utxo(o: &TransactionOutpoint, entry: &UtxoEntry) -> Utxo {
    Utxo {
        outpoint: outpoint(o),
        account: account(&entry.script_public_key),
        value: entry.amount,
        height: entry.block_daa_score,
        coinbase: entry.is_coinbase,
        covenant: entry.covenant_id.map(b256),
    }
}

/// A stored output as Kaspa's UTXO entry, as its UTXO set commitment hashes it.
pub(crate) fn entry(u: &Utxo) -> Option<(TransactionOutpoint, UtxoEntry)> {
    let outpoint = TransactionOutpoint::new(hash(u.outpoint.txid), u.outpoint.index);
    let spk = script_public_key(&u.account)?;
    Some((outpoint, UtxoEntry::new(u.value, spk, u.height, u.coinbase, u.covenant.map(hash))))
}

#[derive(Debug, thiserror::Error)]
#[error("chain block {block}: transaction {tx} input {input} came without the output it spends")]
pub struct MissingEntry {
    block: Hash,
    tx: Hash,
    input: usize,
}

/// A chain block's holdings changes, numbered by blue score: the outputs its accepted
/// transactions create (at its DAA score, as Kaspa's UTXO entries record) and spend, and each transaction's native movements per account. `txs` are the block's
/// accepted transactions, populated with the outputs they spend, in acceptance order.
pub(crate) fn chain_block(
    header: &Header,
    txs: &[SignableTransaction],
    parent: B256,
) -> Result<HoldingsBlock, MissingEntry> {
    let mut block = HoldingsBlock {
        // Blue score, which every chain block raises (its selected parent is blue); a DAA score
        // can repeat (genesis's child has genesis's).
        number: header.blue_score,
        hash: b256(header.hash),
        parent_hash: parent,
        // Kaspa's timestamps are milliseconds.
        timestamp: header.timestamp / 1000,
        ..Default::default()
    };
    for (tx_index, populated) in txs.iter().enumerate() {
        let tx = &populated.tx;
        let id = tx.id();
        let mut moved: BTreeMap<AccountId, (U256, U256)> = BTreeMap::new();
        for (input_index, (input, entry)) in tx.inputs.iter().zip(&populated.entries).enumerate() {
            let entry = entry.as_ref().ok_or(MissingEntry { block: header.hash, tx: id, input: input_index })?;
            let spent = utxo(&input.previous_outpoint, entry);
            moved.entry(spent.account.clone()).or_default().1 += U256::from(spent.value);
            block.spent.push(spent);
        }
        for (index, output) in tx.outputs.iter().enumerate() {
            let created = Utxo {
                outpoint: OutPoint { txid: b256(id), index: index as u32 },
                account: account(&output.script_public_key),
                value: output.value,
                height: header.daa_score,
                coinbase: tx.is_coinbase(),
                covenant: output.covenant.map(|c| b256(c.covenant_id)),
            };
            moved.entry(created.account.clone()).or_default().0 += U256::from(created.value);
            block.created.push(created);
        }
        block.activity.extend(moved.into_iter().map(|(account, (received, sent))| Activity {
            txid: b256(id),
            tx_index: tx_index as u32,
            account,
            asset: AssetId::Native,
            received,
            sent,
        }));
    }
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_are_versioned_scripts() {
        let spk = ScriptPublicKey::from_vec(0, vec![0x20, 1, 2, 0xac]);
        let a = account(&spk);
        assert_eq!(a.as_bytes(), [0, 0, 0x20, 1, 2, 0xac]);
        assert_eq!(script_public_key(&a), Some(spk));
        assert_eq!(script_public_key(&AccountId::new(vec![0])), None);
    }

    #[test]
    fn hashes_round_trip() {
        let h = Hash::from_bytes([7; 32]);
        assert_eq!(hash(b256(h)), h);
    }
}
