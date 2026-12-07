//! A regtest chain built in the test: blocks with real proof of work (regtest's), coinbases
//! that follow Core's rules (BIP-34 heights, regtest's subsidy), and spends of anyone-can-spend
//! outputs; plus a model of the UTXO set they leave, as Core keeps it.

#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::blockdata::script::Builder;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

pub const SUBSIDY: u64 = 50 * 100_000_000;

/// Scripts anyone can spend with an empty script signature: `OP_1`, `OP_2`, ...
pub fn script(n: u8) -> ScriptBuf {
    assert!((1..=16).contains(&n));
    ScriptBuf::from_bytes(vec![0x50 + n])
}

pub fn op_return() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef])
}

pub fn out(script: ScriptBuf, sats: u64) -> TxOut {
    TxOut { value: Amount::from_sat(sats), script_pubkey: script }
}

/// A transaction spending `inputs` to `outputs`.
pub fn spend(inputs: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|o| TxIn {
                previous_output: *o,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    }
}

fn coinbase(height: u32, tag: u8, outputs: Vec<TxOut>) -> Transaction {
    let script_sig = Builder::new().push_int(i64::from(height)).push_slice([tag, 0xc0, 0xff, 0xee]).into_script();
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

/// Mines a block on `parent` at `height`: a coinbase paying `coinbase_outputs`, then `txs`.
/// `tag` tells otherwise identical coinbases on different branches apart.
pub fn mine(parent: &Header, height: u32, tag: u8, coinbase_outputs: Vec<TxOut>, txs: Vec<Transaction>) -> Block {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
    // A minute apart, ending around now: within Core's two hours of the future, and above the
    // median of the eleven before.
    let time = (now - 3 * 3600 + height * 60).max(parent.time + 1);
    let mut txdata = vec![coinbase(height, tag, coinbase_outputs)];
    txdata.extend(txs);
    let mut block = Block {
        header: Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: parent.block_hash(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata,
    };
    // BIP-141: a block with witness data commits to it in its coinbase.
    if block.txdata.iter().skip(1).any(|tx| tx.input.iter().any(|i| !i.witness.is_empty())) {
        let reserved = [0u8; 32];
        block.txdata[0].input[0].witness = Witness::from_slice(&[reserved]);
        let root = block.witness_root().expect("transactions");
        let commitment = Block::compute_witness_commitment(&root, &reserved);
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend_from_slice(commitment.as_byte_array());
        block.txdata[0].output.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(script) });
    }
    block.header.merkle_root = block.compute_merkle_root().expect("transactions");
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    block
}

pub fn regtest_genesis() -> Block {
    genesis_block(bitcoin::Network::Regtest)
}

/// An unspent output as Core keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub script: Vec<u8>,
    pub value: u64,
    pub height: u64,
    pub coinbase: bool,
}

/// The UTXO set a chain of blocks leaves, by Core's rules: genesis's coinbase and unspendable
/// outputs are never added.
#[derive(Clone, Debug, Default)]
pub struct Model {
    pub utxos: BTreeMap<([u8; 32], u32), Coin>,
}

impl Model {
    pub fn apply(&mut self, block: &Block, height: u64) {
        for (i, tx) in block.txdata.iter().enumerate() {
            if i > 0 {
                for input in &tx.input {
                    let key = (input.previous_output.txid.to_byte_array(), input.previous_output.vout);
                    assert!(self.utxos.remove(&key).is_some(), "the model spends {key:?}, which it doesn't have");
                }
            }
            let txid = tx.compute_txid().to_byte_array();
            for (vout, o) in tx.output.iter().enumerate() {
                if o.script_pubkey.as_bytes().first() == Some(&0x6a) {
                    continue;
                }
                self.utxos.insert(
                    (txid, vout as u32),
                    Coin { script: o.script_pubkey.to_bytes(), value: o.value.to_sat(), height, coinbase: i == 0 },
                );
            }
        }
    }

    pub fn balance(&self, script: &ScriptBuf) -> u64 {
        self.utxos.values().filter(|c| c.script == script.as_bytes()).map(|c| c.value).sum()
    }

    /// Core's HASH_SERIALIZED of the set, worked out here from scratch.
    pub fn hash_serialized(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for ((txid, vout), c) in &self.utxos {
            h.update(txid);
            h.update(vout.to_le_bytes());
            h.update((((c.height as u32) << 1) | u32::from(c.coinbase)).to_le_bytes());
            h.update(c.value.to_le_bytes());
            h.update([c.script.len() as u8]);
            h.update(&c.script);
        }
        let mut d: [u8; 32] = Sha256::digest(h.finalize()).into();
        d.reverse();
        alloy_primitives::hex::encode(d)
    }
}
