//! megarpc's Ordinals against ord itself. A regtest chain is mined here with inscriptions of
//! every kind ord's rules treat differently (blessed and cursed for each curse, before and
//! after the jubilee; reinscriptions, pointers, unbound, carried in fees to the coinbase, lost,
//! burned, with parents, moved within their block), validated by Core's kernel and indexed by
//! megarpc. Then ord 0.29.1 indexes the same blocks, served to it by a bitcoind JSON-RPC
//! stand-in, and every inscription megarpc has is compared with ord's (number, location,
//! charms, fee, content, parents), as are the counts.
//!
//! The comparison needs ord's binary: `ORD=<path to ord 0.29.1> cargo test -p
//! megarpc-chain-bitcoin --test ord -- --ignored`. Without it the chain is still mined, indexed
//! and checked for what holds regardless (every inscription on a spendable output is held by
//! its script).

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{B256, U256};
use bitcoin::blockdata::{opcodes, script};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{Block, OutPoint, ScriptBuf, Transaction, TxOut, Witness};
use common::*;
use megarpc_chain_bitcoin::kernel::{Kernel, KernelSettings, Processed};
use megarpc_chain_bitcoin::ord::{Entry, SatPoint};
use megarpc_chain_bitcoin::{Follower, Network};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{AccountId, AssetId, ChainId, InscriptionId};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const BTC: u64 = 100_000_000;

/// An envelope's bytes in a tapscript: `OP_FALSE OP_IF "ord" <pushes...> OP_ENDIF`.
fn envelope(pushes: &[&[u8]]) -> Vec<u8> {
    let mut b =
        script::Builder::new().push_opcode(opcodes::OP_FALSE).push_opcode(opcodes::all::OP_IF).push_slice(b"ord");
    for p in pushes {
        b = b.push_slice::<&script::PushBytes>((*p).try_into().unwrap());
    }
    b.push_opcode(opcodes::all::OP_ENDIF).into_script().into_bytes()
}

fn text(body: &str) -> Vec<u8> {
    envelope(&[&[1], b"text/plain;charset=utf-8", &[], body.as_bytes()])
}

/// A leaf script of envelopes (and whatever raw bytes are given), then `OP_TRUE`: anyone can
/// spend it by revealing it.
fn leaf(parts: &[Vec<u8>]) -> ScriptBuf {
    leaf_ending(parts, &[0x51])
}

/// A leaf script of `parts` then `tail`, which must leave exactly one true element (witness
/// scripts must, as consensus has it).
fn leaf_ending(parts: &[Vec<u8>], tail: &[u8]) -> ScriptBuf {
    let mut bytes: Vec<u8> = parts.concat();
    bytes.extend_from_slice(tail);
    ScriptBuf::from_bytes(bytes)
}

struct Taproot {
    script_pubkey: ScriptBuf,
    witness: Witness,
}

fn taproot(leaf: &ScriptBuf) -> Taproot {
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7; 32]).unwrap());
    let (internal, _) = key.x_only_public_key();
    let info = TaprootBuilder::new().add_leaf(0, leaf.clone()).unwrap().finalize(&secp, internal).unwrap();
    let control = info.control_block(&(leaf.clone(), LeafVersion::TapScript)).unwrap();
    Taproot {
        script_pubkey: ScriptBuf::new_p2tr(&secp, internal, info.merkle_root()),
        witness: Witness::from_slice(&[leaf.to_bytes(), control.serialize()]),
    }
}

/// An unspent output the builder can spend: where, how much, and the witness that spends it.
#[derive(Clone)]
struct Coin {
    outpoint: OutPoint,
    value: u64,
    witness: Witness,
}

struct Builder {
    chain: Vec<Block>,
    /// Funding outputs paying `OP_1`.
    funds: Vec<Coin>,
    txs: Vec<Transaction>,
    fees: u64,
    /// What the next coinbase claims short of its reward (sats that are lost).
    forgo: u64,
}

const MINER: u8 = 4;

impl Builder {
    fn tip(&self) -> &Block {
        self.chain.last().unwrap()
    }

    fn height(&self) -> u32 {
        self.chain.len() as u32 - 1
    }

    fn fund(&mut self) -> Coin {
        self.funds.pop().expect("funds")
    }

    /// Adds a transaction spending `inputs` to `outputs`, the rest of the inputs' value its fee.
    fn tx(&mut self, inputs: &[Coin], outputs: Vec<TxOut>) -> Transaction {
        let mut tx = spend(&inputs.iter().map(|c| c.outpoint).collect::<Vec<_>>(), outputs);
        for (i, c) in inputs.iter().enumerate() {
            tx.input[i].witness = c.witness.clone();
        }
        let input: u64 = inputs.iter().map(|c| c.value).sum();
        let output: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        self.fees += input - output;
        self.txs.push(tx.clone());
        tx
    }

    /// Commits to `leaf` (an output paying to it, `value` sats) from a funding output.
    fn commit(&mut self, leaf: &ScriptBuf, value: u64) -> Coin {
        let t = taproot(leaf);
        let fund = self.fund();
        let tx = self.tx(
            std::slice::from_ref(&fund),
            vec![out(t.script_pubkey, value), out(script(1), fund.value - value - 1000)],
        );
        self.funds.push(Coin {
            outpoint: OutPoint { txid: tx.compute_txid(), vout: 1 },
            value: fund.value - value - 1000,
            witness: Witness::new(),
        });
        Coin { outpoint: OutPoint { txid: tx.compute_txid(), vout: 0 }, value, witness: t.witness }
    }

    fn coin(tx: &Transaction, vout: u32) -> Coin {
        Coin {
            outpoint: OutPoint { txid: tx.compute_txid(), vout },
            value: tx.output[vout as usize].value.to_sat(),
            witness: Witness::new(),
        }
    }

    fn mine(&mut self) {
        let height = self.height() + 1;
        let claim = SUBSIDY + self.fees - self.forgo;
        let txs = std::mem::take(&mut self.txs);
        let block = mine(&self.tip().header, height, 0, vec![out(script(MINER), claim)], txs);
        self.fees = 0;
        self.forgo = 0;
        self.chain.push(block);
    }
}

/// The chain: 101 blocks of funding, then the inscriptions.
fn build() -> Vec<Block> {
    let mut b = Builder { chain: vec![regtest_genesis()], funds: Vec::new(), txs: Vec::new(), fees: 0, forgo: 0 };
    for _ in 1..=100 {
        let h = b.height() + 1;
        let block = mine(&b.tip().header, h, 0, vec![out(script(1), SUBSIDY)], vec![]);
        b.chain.push(block);
    }
    // Block 101: block 1's coinbase split into funding outputs.
    let coinbase = Coin {
        outpoint: OutPoint { txid: b.chain[1].txdata[0].compute_txid(), vout: 0 },
        value: SUBSIDY,
        witness: Witness::new(),
    };
    let split = b.tx(&[coinbase], (0..40).map(|_| out(script(1), BTC)).collect());
    b.funds = (0..40).map(|v| Builder::coin(&split, v)).collect();
    b.mine();

    // Block 102 (before the jubilee at 110): a plain inscription and one of each curse.
    let plain = b.commit(&leaf(&[text("hello")]), 20_000);
    let plain_reveal = b.tx(&[plain], vec![out(script(2), 10_000)]);
    let two = b.commit(&leaf(&[text("first"), text("second")]), 20_000);
    b.tx(&[two], vec![out(script(2), 10_000)]);
    let pointer = b.commit(&leaf(&[envelope(&[&[2], &[0x10, 0x27], &[], b"pointed"])]), 30_000);
    b.tx(&[pointer], vec![out(script(2), 10_000), out(script(3), 10_000)]);
    let even = b.commit(&leaf(&[envelope(&[&[22], &[1], &[], b"even"])]), 20_000);
    b.tx(&[even], vec![out(script(2), 10_000)]);
    let pushnum = b.commit(
        &leaf(&[{
            let mut s = envelope(&[]);
            // `OP_1 <value>` as the content type tag: a pushnum.
            s.truncate(s.len() - 1);
            s.extend_from_slice(&[0x51, 0x01, b'x', 0x68]);
            s
        }]),
        20_000,
    );
    b.tx(&[pushnum], vec![out(script(2), 10_000)]);
    // `OP_FALSE` before an envelope: its empty element stays, so `OP_TRUE OP_NIP` ends it.
    let stutter = b.commit(&leaf_ending(&[vec![0x00], text("stutter")], &[0x51, 0x77]), 20_000);
    b.tx(&[stutter], vec![out(script(2), 10_000)]);
    let duplicate = b.commit(&leaf(&[envelope(&[&[1], b"a", &[1], b"b"])]), 20_000);
    b.tx(&[duplicate], vec![out(script(2), 10_000)]);
    let incomplete = b.commit(&leaf(&[envelope(&[&[1]])]), 20_000);
    b.tx(&[incomplete], vec![out(script(2), 10_000)]);
    let second_input = b.commit(&leaf(&[text("second input")]), 20_000);
    let f = b.fund();
    let change = f.value + 20_000 - 50_000 - 10_000;
    b.tx(&[f, second_input], vec![out(script(2), 50_000), out(script(1), change)]);
    b.mine();

    // Block 103: the plain inscription moves, then is reinscribed in the same block.
    let moved = b.tx(&[Builder::coin(&plain_reveal, 0)], vec![out(script(3), 9_000)]);
    let re = b.commit(&leaf(&[text("again")]), 20_000);
    let mut re_moved = Builder::coin(&moved, 0);
    re_moved.witness = Witness::new();
    // The reveal's first input is the inscribed output: its envelope comes in the second input.
    b.tx(&[re_moved, re], vec![out(script(2), 8_000), out(script(1), 15_000)]);
    // A reinscription: the first reveal pays to an output that the second reveal spends by
    // revealing another envelope, on the same sat.
    let second = leaf(&[text("reinscription")]);
    let t2 = taproot(&second);
    let first = b.commit(&leaf(&[text("on the same sat")]), 20_000);
    let first_reveal = b.tx(&[first], vec![out(t2.script_pubkey.clone(), 10_000)]);
    let mut on_sat = Builder::coin(&first_reveal, 0);
    on_sat.witness = t2.witness.clone();
    b.tx(&[on_sat], vec![out(script(2), 9_000)]);
    b.mine();

    // Block 104: an inscription carried in fees to the coinbase.
    let fee_carried = b.commit(&leaf(&[text("to the miner")]), 10 * BTC / 100);
    let f = b.fund();
    b.tx(&[f, fee_carried], vec![out(script(1), BTC / 2)]);
    b.mine();

    // Block 105: the same, with the coinbase not claiming it: lost.
    let lost = b.commit(&leaf(&[text("lost")]), 10 * BTC / 100);
    let f = b.fund();
    b.tx(&[f, lost], vec![out(script(1), BTC / 2)]);
    b.forgo = BTC / 2 + 10 * BTC / 100 + 1000;
    b.mine();

    // Block 106: one burned in an OP_RETURN, and a zero-value inscription (unbound).
    let burn = b.commit(&leaf(&[text("burn me")]), 20_000);
    let burnt = b.tx(&[burn], vec![out(script(2), 10_000)]);
    b.tx(&[Builder::coin(&burnt, 0)], vec![out(op_return(), 5_000)]);
    let zero = b.commit(&leaf(&[text("zero")]), 0);
    let f = b.fund();
    b.tx(&[zero, f], vec![out(script(1), BTC / 2)]);
    b.mine();

    // Block 107: a parent and its child, the parent spent in the child's reveal.
    let parent = b.commit(&leaf(&[text("parent")]), 20_000);
    let parent_reveal = b.tx(&[parent], vec![out(script(2), 10_000)]);
    b.mine();
    let parent_id = [parent_reveal.compute_txid().to_byte_array().as_slice()].concat();
    let child = b.commit(&leaf(&[envelope(&[&[3], &parent_id, &[1], b"text/plain", &[], b"child"])]), 20_000);
    b.tx(&[child, Builder::coin(&parent_reveal, 0)], vec![out(script(2), 20_000), out(script(3), 10_000)]);
    b.mine();

    // Blocks 109 to 112: the jubilee is at 110. Curses again, vindicated from 110 on.
    while b.height() < 109 {
        b.mine();
    }
    for _ in 0..3 {
        let two = b.commit(&leaf(&[text("one"), text("two")]), 20_000);
        b.tx(&[two], vec![out(script(2), 10_000)]);
        let pointer = b.commit(&leaf(&[envelope(&[&[2], &[0x10, 0x27], &[], b"p"])]), 30_000);
        b.tx(&[pointer], vec![out(script(2), 10_000), out(script(3), 10_000)]);
        let even = b.commit(&leaf(&[envelope(&[&[22], &[1], &[], b"even"])]), 20_000);
        b.tx(&[even], vec![out(script(2), 10_000)]);
        let many = b.commit(&leaf(&[text("a"), text("b"), text("c")]), 30_000);
        let many_reveal = b.tx(&[many], vec![out(script(2), 10_000), out(script(3), 10_000)]);
        // Moved on within the block, two outputs into one.
        b.tx(&[Builder::coin(&many_reveal, 0), Builder::coin(&many_reveal, 1)], vec![out(script(5), 19_000)]);
        // A reinscription after the jubilee.
        let second = leaf(&[text("again")]);
        let t2 = taproot(&second);
        let first = b.commit(&leaf(&[text("sat")]), 20_000);
        let first_reveal = b.tx(&[first], vec![out(t2.script_pubkey.clone(), 10_000)]);
        let mut on_sat = Builder::coin(&first_reveal, 0);
        on_sat.witness = t2.witness.clone();
        b.tx(&[on_sat], vec![out(script(2), 9_000)]);
        b.mine();
    }
    b.chain
}

struct Indexed {
    _dir: tempfile::TempDir,
    store: Arc<HoldingsStore>,
    kernel: Arc<Kernel>,
}

fn index(chain: &[Block]) -> Indexed {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(
        Kernel::open(&KernelSettings {
            network: Network::Regtest,
            datadir: dir.path().join("node"),
            prune_bytes: 550 << 20,
            dbcache_bytes: 16 << 20,
            worker_threads: 0,
        })
        .unwrap(),
    );
    for block in &chain[1..] {
        let raw = bitcoin::consensus::serialize(block);
        assert_eq!(kernel.process_block(&raw).unwrap(), Processed::New, "block {}", block.block_hash());
    }
    assert_eq!(kernel.tip().0 as usize, chain.len() - 1, "Core connected every block");
    let store = Arc::new(
        HoldingsStore::open(dir.path().join("store"), ChainId::BITCOIN_REGTEST, 8, Duration::from_secs(30 * 86_400))
            .unwrap(),
    );
    let follower = Follower::new(
        HoldingsPipeline::new(HoldingsConfig::new(ChainId::BITCOIN_REGTEST), store.clone()),
        kernel.clone(),
        dir.path().join("scratch"),
    )
    .with_ordinals();
    follower.start().unwrap();
    while follower.step().unwrap().applied > 0 {}
    Indexed { _dir: dir, store, kernel }
}

fn entries(store: &HoldingsStore) -> BTreeMap<InscriptionId, (Entry, SatPoint)> {
    let mut out = BTreeMap::new();
    store
        .scan_state(b"oE", |key, value| {
            let id = InscriptionId {
                txid: B256::from_slice(&key[2..34]),
                index: u32::from_be_bytes(key[34..38].try_into().unwrap()),
            };
            let entry: Entry = postcard::from_bytes(value).unwrap();
            out.insert(id, (entry, SatPoint::default()));
            Ok(true)
        })
        .unwrap();
    for (id, (_, sp)) in out.iter_mut() {
        let key = [b"oS".as_slice(), id.txid.as_slice(), &id.index.to_be_bytes()].concat();
        *sp = postcard::from_bytes(&store.state(&key).unwrap().unwrap()).unwrap();
    }
    out
}

/// A txid as Core and ord print it.
fn display(txid: &B256) -> String {
    let mut b = txid.0;
    b.reverse();
    alloy_primitives::hex::encode(b)
}

fn charm_names(charms: u16) -> Vec<String> {
    let mut names: Vec<String> =
        ordinals::Charm::charms(charms).into_iter().map(|c| c.to_string().to_lowercase()).collect();
    names.sort();
    names
}

#[test]
fn inscriptions_are_held_by_their_outputs_scripts() {
    let chain = build();
    let indexed = index(&chain);
    let all = entries(&indexed.store);
    assert!(all.len() >= 30, "{} inscriptions", all.len());
    assert!(all.values().any(|(e, _)| e.number < 0), "some are cursed");
    assert!(all.values().any(|(e, _)| ordinals::Charm::Vindicated.is_set(e.charms)), "some are vindicated");
    // Every inscription on an output that can be spent is held by that output's script.
    let outputs: BTreeMap<(B256, u32), ScriptBuf> = chain
        .iter()
        .flat_map(|b| b.txdata.iter())
        .flat_map(|tx| {
            let txid = B256::from(tx.compute_txid().to_byte_array());
            tx.output.iter().enumerate().map(move |(i, o)| ((txid, i as u32), o.script_pubkey.clone()))
        })
        .collect();
    for (id, (_, sp)) in &all {
        let owner = indexed.store.owner(&AssetId::Inscription(*id)).unwrap();
        match outputs.get(&(sp.txid, sp.vout)) {
            Some(script) if !script.is_op_return() && !sp.is_unbound() => {
                assert_eq!(owner, Some(AccountId::new(script.to_bytes())), "{}i{}", display(&id.txid), id.index);
                let held =
                    indexed.store.balance(&AccountId::new(script.to_bytes()), &AssetId::Inscription(*id)).unwrap();
                assert_eq!(held, U256::from(1));
            }
            _ => assert_eq!(owner, None, "{}i{} is nobody's", display(&id.txid), id.index),
        }
    }
    // Every inscription's content is served from its reveal's block, as inscribed.
    let blocks = megarpc_chain_bitcoin::blocks::Blocks::new(indexed.kernel.clone(), Default::default());
    let source = megarpc_chain_bitcoin::content::ContentSource::new(indexed.store.clone(), blocks);
    for (id, (entry, _)) in &all {
        let content = source.inscription(id).unwrap().expect("indexed");
        assert_eq!(content.content_type, entry.content_type, "{}i{}", display(&id.txid), id.index);
        assert_eq!(content.body.len() as u64, entry.content_length.unwrap_or(0), "{}i{}", display(&id.txid), id.index);
    }
    let unknown = InscriptionId { txid: B256::repeat_byte(1), index: 0 };
    assert!(source.inscription(&unknown).unwrap().is_none());
}

// --- ord, served the chain over a bitcoind stand-in ------------------------------------------

fn header_hex(b: &Block) -> String {
    alloy_primitives::hex::encode(bitcoin::consensus::serialize(&b.header))
}

fn rpc(chain: &[Block], method: &str, params: &[Value]) -> Result<Value, String> {
    let tip = chain.len() - 1;
    let by_hash = |v: &Value| -> Result<usize, String> {
        let h = v.as_str().ok_or("hash")?;
        chain.iter().position(|b| b.block_hash().to_string() == h).ok_or_else(|| format!("no block {h}"))
    };
    Ok(match method {
        "getblockchaininfo" => json!({
            "chain": "regtest", "blocks": tip, "headers": tip,
            "bestblockhash": chain[tip].block_hash().to_string(),
            "difficulty": 4.656542373906925e-10, "time": chain[tip].header.time, "mediantime": chain[tip].header.time,
            "verificationprogress": 1.0, "initialblockdownload": false,
            "chainwork": format!("{:064x}", tip * 2 + 2), "size_on_disk": 1000, "pruned": false, "warnings": ""
        }),
        "getnetworkinfo" => json!({
            "version": 320100, "subversion": "/Satoshi:32.1.0/", "protocolversion": 70016, "localservices": "0000000000000409",
            "localrelay": true, "timeoffset": 0, "connections": 0, "networkactive": true, "networks": [],
            "relayfee": 0.00001, "incrementalfee": 0.00001, "localaddresses": [], "warnings": ""
        }),
        "getblockcount" => json!(tip),
        "getbestblockhash" => json!(chain[tip].block_hash().to_string()),
        "getblockhash" => {
            let h = params.first().and_then(Value::as_u64).ok_or("height")? as usize;
            json!(chain.get(h).ok_or("Block height out of range")?.block_hash().to_string())
        }
        "getblock" => {
            let i = by_hash(&params[0])?;
            json!(alloy_primitives::hex::encode(bitcoin::consensus::serialize(&chain[i])))
        }
        "getblockheader" => {
            let i = by_hash(&params[0])?;
            if params.get(1).and_then(Value::as_bool) == Some(false) {
                json!(header_hex(&chain[i]))
            } else {
                let h = &chain[i].header;
                json!({
                    "hash": h.block_hash().to_string(), "confirmations": tip - i + 1, "height": i,
                    "version": h.version.to_consensus(), "versionHex": format!("{:08x}", h.version.to_consensus()),
                    "merkleroot": h.merkle_root.to_string(), "time": h.time, "mediantime": h.time, "nonce": h.nonce,
                    "bits": format!("{:08x}", h.bits.to_consensus()), "difficulty": 4.656542373906925e-10,
                    "chainwork": format!("{:064x}", i * 2 + 2), "nTx": chain[i].txdata.len(),
                    "previousblockhash": (i > 0).then(|| h.prev_blockhash.to_string()),
                    "nextblockhash": chain.get(i + 1).map(|b| b.block_hash().to_string()),
                })
            }
        }
        "getrawtransaction" => {
            let txid = params.first().and_then(Value::as_str).ok_or("txid")?;
            let (height, tx) = chain
                .iter()
                .enumerate()
                .flat_map(|(h, b)| b.txdata.iter().map(move |tx| (h, tx)))
                .find(|(_, tx)| tx.compute_txid().to_string() == txid)
                .ok_or_else(|| format!("No such mempool or blockchain transaction {txid}"))?;
            let hex = alloy_primitives::hex::encode(bitcoin::consensus::serialize(tx));
            if params.get(1).and_then(Value::as_bool) == Some(true) {
                json!({"hex": hex, "txid": txid, "blockhash": chain[height].block_hash().to_string(), "confirmations": tip - height + 1})
            } else {
                json!(hex)
            }
        }
        "gettxout" => {
            let txid = params.first().and_then(Value::as_str).ok_or("txid")?;
            let vout = params.get(1).and_then(Value::as_u64).ok_or("vout")? as u32;
            let spent = chain
                .iter()
                .flat_map(|b| b.txdata.iter())
                .flat_map(|tx| tx.input.iter())
                .any(|i| i.previous_output.txid.to_string() == txid && i.previous_output.vout == vout);
            let found = chain
                .iter()
                .enumerate()
                .flat_map(|(h, b)| b.txdata.iter().map(move |tx| (h, tx)))
                .find(|(_, tx)| tx.compute_txid().to_string() == txid);
            match found.and_then(|(h, tx)| tx.output.get(vout as usize).map(|o| (h, o))) {
                Some((h, o)) if !spent => json!({
                    "bestblock": chain[tip].block_hash().to_string(),
                    "confirmations": tip - h + 1,
                    "value": o.value.to_btc(),
                    "scriptPubKey": {"hex": alloy_primitives::hex::encode(o.script_pubkey.as_bytes())},
                    "coinbase": false,
                }),
                _ => Value::Null,
            }
        }
        other => return Err(format!("method {other} isn't served")),
    })
}

async fn serve_rpc(stream: tokio::net::TcpStream, chain: Arc<Vec<Block>>) {
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    loop {
        let mut len = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            if line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; len];
        if r.read_exact(&mut body).await.is_err() {
            return;
        }
        let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let answer = |req: &Value| {
            let params = req["params"].as_array().cloned().unwrap_or_default();
            match rpc(&chain, req["method"].as_str().unwrap_or(""), &params) {
                Ok(result) => json!({"result": result, "error": null, "id": req["id"]}),
                Err(e) => json!({"result": null, "error": {"code": -8, "message": e}, "id": req["id"]}),
            }
        };
        let response = match &request {
            Value::Array(batch) => Value::Array(batch.iter().map(answer).collect()),
            req => answer(req),
        };
        let body = response.to_string();
        let head =
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
        if w.write_all(head.as_bytes()).await.is_err() || w.write_all(body.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// ord's server, indexing `chain` through the bitcoind stand-in until it reaches the tip;
/// stopped when dropped.
struct OrdServer {
    child: std::process::Child,
    port: u16,
    _rt: tokio::runtime::Runtime,
    _data: tempfile::TempDir,
}

impl Drop for OrdServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl OrdServer {
    fn start(chain: Arc<Vec<Block>>, runes: bool) -> Self {
        let ord = std::env::var("ORD").expect("ORD: the path to ord 0.29.1's binary");
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let rpc_port = listener.local_addr().unwrap().port();
        {
            let chain = chain.clone();
            rt.spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    tokio::spawn(serve_rpc(s, chain.clone()));
                }
            });
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let data = tempfile::tempdir().unwrap();
        let mut args = vec![
            "--regtest".to_owned(),
            "--bitcoin-rpc-url".to_owned(),
            format!("127.0.0.1:{rpc_port}"),
            "--bitcoin-rpc-username".to_owned(),
            "megarpc".to_owned(),
            "--bitcoin-rpc-password".to_owned(),
            "test".to_owned(),
            "--data-dir".to_owned(),
            data.path().to_string_lossy().into_owned(),
        ];
        if runes {
            args.push("--index-runes".to_owned());
        }
        args.extend(["server", "--address", "127.0.0.1", "--http-port"].map(str::to_owned));
        args.push(port.to_string());
        let child = std::process::Command::new(&ord)
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let server = Self { child, port, _rt: rt, _data: data };
        let tip = chain.len() as u64 - 1;
        let started = Instant::now();
        while get(port, "/blockheight").and_then(|v| v.as_u64()) != Some(tip) {
            assert!(started.elapsed() < Duration::from_secs(120), "ord didn't index the chain");
            std::thread::sleep(Duration::from_millis(250));
        }
        server
    }
}

fn get(port: u16, path: &str) -> Option<Value> {
    let out = std::process::Command::new("curl")
        .args(["-s", "-m", "10", "-H", "Accept: application/json", &format!("http://127.0.0.1:{port}{path}")])
        .output()
        .ok()?;
    serde_json::from_slice(&out.stdout).ok()
}

#[test]
#[ignore = "needs ord's binary: ORD=<path to ord 0.29.1>"]
fn inscriptions_are_ords() {
    let chain = Arc::new(build());
    let indexed = index(&chain);
    let ours = entries(&indexed.store);

    let ord = OrdServer::start(chain.clone(), false);
    let http_port = ord.port;
    let status = get(http_port, "/status").expect("ord's status");
    if let Ok(secs) = std::env::var("ORD_PAUSE") {
        eprintln!("ord serving on port {http_port}");
        std::thread::sleep(Duration::from_secs(secs.parse().unwrap()));
    }
    let mismatches: Vec<String> = ours
        .iter()
        .filter_map(|(id, (e, sp))| {
            let key = format!("{}i{}", display(&id.txid), id.index);
            let Some(theirs) = get(http_port, &format!("/inscription/{key}")) else {
                return Some(format!("{key}: ord doesn't have it"));
            };
            if theirs.get("number").is_none() {
                return Some(format!("{key}: ord answered {theirs}"));
            }
            let strings = |v: &Value| -> Vec<String> {
                v.as_array()
                    .map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_owned)).collect())
                    .unwrap_or_default()
            };
            let mut charms = strings(&theirs["charms"]);
            charms.sort();
            let parents: Vec<String> = e.parents.iter().map(|p| format!("{}i{}", display(&p.txid), p.index)).collect();
            let theirs_parents = strings(&theirs["parents"]);
            let satpoint = format!("{}:{}:{}", display(&sp.txid), sp.vout, sp.offset);
            let checks = [
                ("number", json!(e.number), theirs["number"].clone()),
                ("satpoint", json!(satpoint), theirs["satpoint"].clone()),
                ("charms", json!(charm_names(e.charms)), json!(charms)),
                ("fee", json!(e.fee), theirs["fee"].clone()),
                ("height", json!(e.height), theirs["height"].clone()),
                ("content_type", json!(e.content_type), theirs["content_type"].clone()),
                ("content_length", json!(e.content_length), theirs["content_length"].clone()),
                ("parents", json!(parents), json!(theirs_parents)),
            ];
            let wrong: Vec<String> = checks
                .into_iter()
                .filter(|(_, a, b)| a != b)
                .map(|(what, a, b)| format!("{what}: ours {a}, ord's {b}"))
                .collect();
            (!wrong.is_empty()).then(|| format!("{key}: {}", wrong.join("; ")))
        })
        .collect();
    let blessed = ours.values().filter(|(e, _)| e.number >= 0).count() as u64;
    let cursed = ours.len() as u64 - blessed;
    eprintln!("{} inscriptions ({blessed} blessed, {cursed} cursed) compared with ord", ours.len());
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for (e, sp) in ours.values() {
        let mut k = charm_names(e.charms).join("+");
        if sp.is_null() {
            k.push_str(" @null");
        }
        *kinds.entry(k).or_default() += 1;
    }
    eprintln!("by charms: {kinds:?}");
    assert!(mismatches.is_empty(), "{} differ from ord:\n{}", mismatches.len(), mismatches.join("\n"));
    assert_eq!(status["blessed_inscriptions"].as_u64(), Some(blessed), "{status}");
    assert_eq!(status["cursed_inscriptions"].as_u64(), Some(cursed), "{status}");
    assert_eq!(status["inscriptions"].as_u64(), Some(ours.len() as u64));
    let counters: megarpc_chain_bitcoin::ord::Counters =
        postcard::from_bytes(&indexed.store.state(b"oH").unwrap().unwrap()).unwrap();
    assert_eq!(status["lost_sats"].as_u64(), Some(counters.lost_sats), "{status}");
    assert!(counters.lost_sats > 0, "the chain loses sats");
}

// --- Runes -----------------------------------------------------------------------------------

use ordinals::{Edict, Etching, Rune, RuneId as OrdRuneId, Runestone, Terms};

fn runestone(r: Runestone) -> TxOut {
    out(r.encipher(), 0)
}

/// A leaf committing to `rune` (`<commitment> OP_DROP OP_TRUE`).
fn commitment(rune: Rune) -> ScriptBuf {
    let c = rune.commitment();
    let mut bytes = script::Builder::new()
        .push_slice::<&script::PushBytes>(c.as_slice().try_into().unwrap())
        .into_script()
        .into_bytes();
    bytes.extend_from_slice(&[0x75, 0x51]);
    ScriptBuf::from_bytes(bytes)
}

fn rune(name: &str) -> Rune {
    name.parse().unwrap()
}

/// A chain that etches, mints, moves and burns runes in every way ord distinguishes.
fn build_runes() -> Vec<Block> {
    let mut b = Builder { chain: vec![regtest_genesis()], funds: Vec::new(), txs: Vec::new(), fees: 0, forgo: 0 };
    for _ in 1..=100 {
        let h = b.height() + 1;
        let block = mine(&b.tip().header, h, 0, vec![out(script(1), SUBSIDY)], vec![]);
        b.chain.push(block);
    }
    let coinbase = Coin {
        outpoint: OutPoint { txid: b.chain[1].txdata[0].compute_txid(), vout: 0 },
        value: SUBSIDY,
        witness: Witness::new(),
    };
    let split = b.tx(&[coinbase], (0..40).map(|_| out(script(1), BTC)).collect());
    b.funds = (0..40).map(|v| Builder::coin(&split, v)).collect();
    b.mine();

    // Block 102: commitments to three names.
    let (ra, rb, rc, rd) =
        (rune("AAAAAAAAAAAAAB"), rune("BBBBBBBBBBBBBC"), rune("CCCCCCCCCCCCCD"), rune("DDDDDDDDDDDDDE"));
    let ca = b.commit(&commitment(ra), 10_000);
    let cb = b.commit(&commitment(rb), 10_000);
    let cd = b.commit(&commitment(rd), 10_000);
    b.mine();
    // Block 103: a name committed to a block ago: too soon, nothing is etched.
    let cc = b.commit(&commitment(rc), 10_000);
    b.mine();
    let etch = |rune: Rune, premine: u128, terms: Option<Terms>| Etching {
        divisibility: Some(2),
        premine: Some(premine),
        rune: Some(rune),
        spacers: Some(0b101),
        symbol: Some('$'),
        terms,
        turbo: true,
    };
    let early = Runestone { etching: Some(etch(rc, 77, None)), ..Default::default() };
    b.tx(&[cc], vec![out(script(2), 9_000), runestone(early)]);
    while b.height() < 106 {
        b.mine();
    }
    // Block 107: six confirmations on: etch A (premine, mintable 3 times), B (edicts to
    // itself, the rest to its pointer), D (mintable from height 200), and a reserved rune.
    let terms = Terms { amount: Some(100), cap: Some(3), height: (None, None), offset: (None, None) };
    let a_tx = b.tx(
        &[ca],
        vec![
            out(script(2), 9_000),
            runestone(Runestone { etching: Some(etch(ra, 1_000, Some(terms))), ..Default::default() }),
        ],
    );
    let a_id = OrdRuneId { block: 107, tx: 1 };
    let b_tx = b.tx(
        &[cb],
        vec![
            out(script(3), 4_000),
            out(script(5), 4_000),
            runestone(Runestone {
                etching: Some(etch(rb, 500, None)),
                edicts: vec![Edict { id: OrdRuneId::default(), amount: 200, output: 0 }],
                pointer: Some(1),
                ..Default::default()
            }),
        ],
    );
    let late = Terms { amount: Some(5), cap: Some(10), height: (Some(200), None), offset: (None, None) };
    b.tx(
        &[cd],
        vec![
            out(script(2), 9_000),
            runestone(Runestone { etching: Some(etch(rd, 0, Some(late))), ..Default::default() }),
        ],
    );
    let f = b.fund();
    let reserved = Etching { premine: Some(42), ..Default::default() };
    b.tx(
        std::slice::from_ref(&f),
        vec![out(script(6), f.value - 1_000), runestone(Runestone { etching: Some(reserved), ..Default::default() })],
    );
    b.funds.push(Builder::coin(b.txs.last().unwrap(), 0));
    b.funds.last_mut().unwrap().witness = Witness::new();
    b.mine();
    assert_eq!(
        b.chain[107].txdata[1].compute_txid(),
        a_tx.compute_txid(),
        "A's etching is block 107's first transaction"
    );
    let d_id = OrdRuneId { block: 107, tx: 3 };

    // Block 108: four mints of A (the cap is three), one of D (before its start), and A's
    // premine split between three outputs.
    let mut mints = Vec::new();
    for _ in 0..4 {
        let f = b.fund();
        let tx = b.tx(
            std::slice::from_ref(&f),
            vec![out(script(4), f.value - 1_000), runestone(Runestone { mint: Some(a_id), ..Default::default() })],
        );
        mints.push(tx);
    }
    let f = b.fund();
    b.tx(
        std::slice::from_ref(&f),
        vec![out(script(4), f.value - 1_000), runestone(Runestone { mint: Some(d_id), ..Default::default() })],
    );
    let split = b.tx(
        &[Builder::coin(&a_tx, 0)],
        vec![
            out(script(2), 2_000),
            out(script(3), 2_000),
            out(script(5), 2_000),
            runestone(Runestone { edicts: vec![Edict { id: a_id, amount: 0, output: 4 }], ..Default::default() }),
        ],
    );
    b.mine();

    // Block 109: 100 of A burned by an edict to the OP_RETURN, B burned by a cenotaph (an edict
    // to an output that doesn't exist), and a mint's runes pointed at the OP_RETURN (burned).
    b.tx(
        &[Builder::coin(&split, 0)],
        vec![
            out(script(2), 1_500),
            runestone(Runestone { edicts: vec![Edict { id: a_id, amount: 100, output: 1 }], ..Default::default() }),
        ],
    );
    b.tx(
        &[Builder::coin(&b_tx, 0)],
        vec![
            out(script(3), 3_500),
            runestone(Runestone {
                edicts: vec![Edict { id: OrdRuneId { block: 107, tx: 2 }, amount: 1, output: 9 }],
                ..Default::default()
            }),
        ],
    );
    b.tx(
        &[Builder::coin(&mints[0], 0)],
        vec![out(script(4), BTC / 2), runestone(Runestone { pointer: Some(1), ..Default::default() })],
    );
    b.mine();

    // Block 110: runes moved twice within the block, and two outputs' runes merged with an
    // edict for part of one rune to a second output.
    let hop = b.tx(&[Builder::coin(&split, 1)], vec![out(script(6), 1_500)]);
    b.tx(&[Builder::coin(&hop, 0)], vec![out(script(7), 1_000)]);
    b.tx(
        &[Builder::coin(&split, 2), Builder::coin(&b_tx, 1)],
        vec![
            out(script(8), 1_500),
            out(script(9), 1_500),
            runestone(Runestone { edicts: vec![Edict { id: a_id, amount: 50, output: 1 }], ..Default::default() }),
        ],
    );
    b.mine();
    b.chain
}

fn index_runes(chain: &[Block]) -> Indexed {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(
        Kernel::open(&KernelSettings {
            network: Network::Regtest,
            datadir: dir.path().join("node"),
            prune_bytes: 550 << 20,
            dbcache_bytes: 16 << 20,
            worker_threads: 0,
        })
        .unwrap(),
    );
    for block in &chain[1..] {
        assert_eq!(kernel.process_block(&bitcoin::consensus::serialize(block)).unwrap(), Processed::New);
    }
    assert_eq!(kernel.tip().0 as usize, chain.len() - 1, "Core connected every block");
    let store = Arc::new(
        HoldingsStore::open(dir.path().join("store"), ChainId::BITCOIN_REGTEST, 8, Duration::from_secs(30 * 86_400))
            .unwrap(),
    );
    let follower = Follower::new(
        HoldingsPipeline::new(HoldingsConfig::new(ChainId::BITCOIN_REGTEST), store.clone()),
        kernel.clone(),
        dir.path().join("scratch"),
    )
    .with_runes();
    follower.start().unwrap();
    while follower.step().unwrap().applied > 0 {}
    Indexed { _dir: dir, store, kernel }
}

type RuneBalances = BTreeMap<(B256, u32), Vec<(megarpc_types::RuneId, u128)>>;

fn rune_state(
    store: &HoldingsStore,
) -> (BTreeMap<megarpc_types::RuneId, megarpc_chain_bitcoin::runes::RuneEntry>, RuneBalances) {
    let mut entries = BTreeMap::new();
    store
        .scan_state(b"rE", |key, value| {
            let id = megarpc_types::RuneId {
                block: u64::from_be_bytes(key[2..10].try_into().unwrap()),
                tx: u32::from_be_bytes(key[10..14].try_into().unwrap()),
            };
            entries.insert(id, postcard::from_bytes(value).unwrap());
            Ok(true)
        })
        .unwrap();
    let mut balances = BTreeMap::new();
    store
        .scan_state(b"rB", |key, value| {
            let outpoint = (B256::from_slice(&key[2..34]), u32::from_be_bytes(key[34..38].try_into().unwrap()));
            balances.insert(outpoint, postcard::from_bytes(value).unwrap());
            Ok(true)
        })
        .unwrap();
    (entries, balances)
}

#[test]
fn rune_balances_are_held_by_their_outputs_scripts() {
    let chain = build_runes();
    let indexed = index_runes(&chain);
    let (entries, balances) = rune_state(&indexed.store);
    assert_eq!(entries.len(), 4, "A, B, D and the reserved rune; C came too soon");
    let a = entries.values().find(|e| e.spaced().rune.to_string() == "AAAAAAAAAAAAAB").unwrap();
    assert_eq!(a.mints, 3, "the fourth mint is over the cap");
    assert_eq!(a.burned, 100 + 100, "an edict to the OP_RETURN, and a mint pointed at it");
    let b = entries.values().find(|e| e.spaced().rune.to_string() == "BBBBBBBBBBBBBC").unwrap();
    assert_eq!(b.burned, 200, "the cenotaph burned what its input held");
    // Each script's balance of each rune is what its outputs hold.
    let scripts: BTreeMap<(B256, u32), ScriptBuf> = chain
        .iter()
        .flat_map(|b| b.txdata.iter())
        .flat_map(|tx| {
            let txid = B256::from(tx.compute_txid().to_byte_array());
            tx.output.iter().enumerate().map(move |(i, o)| ((txid, i as u32), o.script_pubkey.clone()))
        })
        .collect();
    let mut held: BTreeMap<(Vec<u8>, megarpc_types::RuneId), u128> = BTreeMap::new();
    for (outpoint, list) in &balances {
        for (id, amount) in list {
            *held.entry((scripts[outpoint].to_bytes(), *id)).or_default() += amount;
        }
    }
    for ((script, id), amount) in held {
        let balance = indexed.store.balance(&AccountId::new(script.clone()), &AssetId::Rune(id)).unwrap();
        assert_eq!(balance, U256::from(amount), "{id:?} held by {}", ScriptBuf::from(script));
    }
}

#[test]
#[ignore = "needs ord's binary: ORD=<path to ord 0.29.1>"]
fn runes_are_ords() {
    let chain = Arc::new(build_runes());
    let indexed = index_runes(&chain);
    let (entries, balances) = rune_state(&indexed.store);
    let ord = OrdServer::start(chain.clone(), true);
    let mut wrong = Vec::new();
    for (id, e) in &entries {
        let Some(theirs) = get(ord.port, &format!("/rune/{}:{}", id.block, id.tx)) else {
            wrong.push(format!("rune {id:?}: ord doesn't have it"));
            continue;
        };
        let t = &theirs["entry"];
        let terms = e.terms.map(|t| json!({"amount": t.amount, "cap": t.cap, "height": [t.height.0, t.height.1], "offset": [t.offset.0, t.offset.1]}));
        let checks = [
            ("block", json!(e.block), t["block"].clone()),
            ("burned", json!(e.burned), t["burned"].clone()),
            ("divisibility", json!(e.divisibility), t["divisibility"].clone()),
            ("etching", json!(display(&e.etching)), t["etching"].clone()),
            ("mints", json!(e.mints), t["mints"].clone()),
            ("number", json!(e.number), t["number"].clone()),
            ("premine", json!(e.premine), t["premine"].clone()),
            ("spaced_rune", json!(e.spaced().to_string()), t["spaced_rune"].clone()),
            ("symbol", json!(e.symbol.map(String::from)), t["symbol"].clone()),
            ("terms", json!(terms), t["terms"].clone()),
            ("timestamp", json!(e.timestamp), t["timestamp"].clone()),
            ("turbo", json!(e.turbo), t["turbo"].clone()),
        ];
        for (what, ours, theirs) in checks {
            if ours != theirs {
                wrong.push(format!("rune {id:?} {what}: ours {ours}, ord's {theirs}"));
            }
        }
    }
    // Every output of the chain past its funding: ord's runes on it, against ours.
    let names: BTreeMap<megarpc_types::RuneId, String> =
        entries.iter().map(|(id, e)| (*id, e.spaced().to_string())).collect();
    let mut outputs = 0;
    for block in &chain[101..] {
        for tx in &block.txdata {
            let txid = B256::from(tx.compute_txid().to_byte_array());
            for vout in 0..tx.output.len() as u32 {
                outputs += 1;
                let theirs = get(ord.port, &format!("/output/{}:{vout}", display(&txid))).unwrap_or_default();
                let mut theirs_runes: BTreeMap<String, u128> = BTreeMap::new();
                if let Some(map) = theirs["runes"].as_object() {
                    for (name, pile) in map {
                        theirs_runes.insert(name.clone(), pile["amount"].as_u64().map(u128::from).unwrap_or_default());
                    }
                }
                let ours: BTreeMap<String, u128> = balances
                    .get(&(txid, vout))
                    .map(|l| l.iter().map(|(id, a)| (names[id].clone(), *a)).collect())
                    .unwrap_or_default();
                // ord drops an output's runes once it is spent; so do we.
                if ours != theirs_runes {
                    wrong.push(format!("{}:{vout}: ours {ours:?}, ord's {theirs_runes:?}", display(&txid)));
                }
            }
        }
    }
    let status = get(ord.port, "/status").unwrap();
    eprintln!("{} runes and {outputs} outputs compared with ord", entries.len());
    assert!(wrong.is_empty(), "{} differ from ord:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(status["runes"].as_u64(), Some(entries.len() as u64), "{status}");
}

/// BRC-20 on the same kind of chain, with BRC2.0's engine itself: a ticker is deployed and
/// minted, a transfer inscription is sent to BRC2.0's script (a deposit into the engine's
/// controller), and a withdraw is inscribed and sent on (the engine burns it and the
/// recipient's script receives it).
fn build_brc20() -> Vec<Block> {
    let mut b = Builder { chain: vec![regtest_genesis()], funds: Vec::new(), txs: Vec::new(), fees: 0, forgo: 0 };
    for _ in 1..=100 {
        let h = b.height() + 1;
        let block = mine(&b.tip().header, h, 0, vec![out(script(1), SUBSIDY)], vec![]);
        b.chain.push(block);
    }
    let coinbase = Coin {
        outpoint: OutPoint { txid: b.chain[1].txdata[0].compute_txid(), vout: 0 },
        value: SUBSIDY,
        witness: Witness::new(),
    };
    let split = b.tx(&[coinbase], (0..20).map(|_| out(script(1), BTC)).collect());
    b.funds = (0..20).map(|v| Builder::coin(&split, v)).collect();
    b.mine();
    let inscribe = |b: &mut Builder, json: &str| {
        let c = b.commit(&leaf(&[text(json)]), 20_000);
        let reveal = b.tx(&[c], vec![out(script(2), 10_000)]);
        Builder::coin(&reveal, 0)
    };
    // 102, 103: deploy and mint.
    inscribe(&mut b, r#"{"p":"brc-20","op":"deploy","tick":"test","max":"1000","dec":"0"}"#);
    b.mine();
    inscribe(&mut b, r#"{"p":"brc-20","op":"mint","tick":"TEST","amt":"500"}"#);
    b.mine();
    // 104, 105: a transfer of 100, then sent to BRC2.0.
    let transfer = inscribe(&mut b, r#"{"p":"brc-20","op":"transfer","tick":"test","amt":"100"}"#);
    b.mine();
    b.tx(&[transfer], vec![out(ScriptBuf::from_bytes(megarpc_chain_bitcoin::brc20::PROG_SCRIPT.to_vec()), 9_000)]);
    b.mine();
    // 106, 107: a withdraw of 40, then sent to script 3.
    let withdraw =
        inscribe(&mut b, r#"{"p":"brc20-module","op":"withdraw","tick":"test","amt":"40","module":"BRC20PROG"}"#);
    b.mine();
    b.tx(&[withdraw], vec![out(script(3), 9_000)]);
    b.mine();
    b.chain
}

#[test]
fn brc20_deposits_reach_brc2_and_withdraws_come_back() {
    use megarpc_chain_bitcoin::brc20::{self, Brc20Heights, prog::Prog};
    use megarpc_chain_bitcoin::{Brc20Setup, txindex::TxIndex};

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_test_writer()
        .try_init();
    let chain = build_brc20();
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(
        Kernel::open(&KernelSettings {
            network: Network::Regtest,
            datadir: dir.path().join("node"),
            prune_bytes: 550 << 20,
            dbcache_bytes: 16 << 20,
            worker_threads: 0,
        })
        .unwrap(),
    );
    for block in &chain[1..] {
        assert_eq!(kernel.process_block(&bitcoin::consensus::serialize(block)).unwrap(), Processed::New);
    }
    let store = Arc::new(
        HoldingsStore::open(dir.path().join("store"), ChainId::BITCOIN_REGTEST, 8, Duration::from_secs(30 * 86_400))
            .unwrap(),
    );
    store.set_state_holdings(brc20::holdings::Brc20Holdings::new());
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let txindex = TxIndex::new(store.clone(), megarpc_chain_bitcoin::blocks::Blocks::new(kernel.clone(), stop));
    let prog = Prog::open(&dir.path().join("prog"), Network::Regtest, txindex.clone()).unwrap();
    let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = heads.clone();
    let follower = Follower::new(
        HoldingsPipeline::new(HoldingsConfig::new(ChainId::BITCOIN_REGTEST), store.clone()),
        kernel.clone(),
        dir.path().join("scratch"),
    )
    .with_brc20(Brc20Setup {
        heights: Brc20Heights::of(Network::Regtest),
        prog: std::sync::Mutex::new(prog),
        txindex,
        observer: Some(Box::new(move |h: &brc20::Head| seen.lock().unwrap().push(h.clone()))),
    });
    follower.start().unwrap();
    while follower.step().unwrap().applied > 0 {}

    let ticker = |t: &str| AssetId::Brc20(megarpc_types::Ticker::new(t).unwrap());
    let e18 = U256::from(10u64).pow(U256::from(18u64));
    let balance = |s: ScriptBuf| store.balance(&AccountId::new(s.to_bytes()), &ticker("test")).unwrap();
    assert_eq!(balance(script(2)), U256::from(400) * e18, "minted 500, deposited 100");
    assert_eq!(balance(script(3)), U256::from(40) * e18, "withdrawn from BRC2.0");
    assert_eq!(
        balance(ScriptBuf::from_bytes(megarpc_chain_bitcoin::brc20::PROG_SCRIPT.to_vec())),
        U256::from(60) * e18
    );
    // Inside BRC2.0, script 2's address holds what it deposited less what it withdrew.
    let prog = AssetId::Brc20Prog(megarpc_types::Ticker::new("test").unwrap());
    let in_prog = store.balance(&AccountId::new(script(2).to_bytes()), &prog).unwrap();
    assert_eq!(in_prog, U256::from(60) * e18, "BRC2.0's token contract holds it");
    assert!(store.holdings(&AccountId::new(script(2).to_bytes())).unwrap().iter().any(|h| h.asset == prog));
    let last = heads.lock().unwrap().last().cloned().unwrap();

    // The node stopped between the store's commit and the engine's: the engine is three blocks
    // behind. The next step takes the store back to it and indexes those blocks again, to the
    // same hashes and balances.
    {
        let prog = follower.prog().unwrap();
        let height = prog.height().unwrap();
        prog.reorg(height - 3).unwrap();
        assert_eq!(prog.height().unwrap(), height - 3);
    }
    while follower.step().unwrap().applied > 0 {}
    assert_eq!(heads.lock().unwrap().last(), Some(&last), "the same hashes again");
    assert_eq!(balance(script(3)), U256::from(40) * e18);
    assert_eq!(store.balance(&AccountId::new(script(2).to_bytes()), &prog).unwrap(), U256::from(60) * e18);

    let heads = heads.lock().unwrap();
    let heads: Vec<_> = heads.iter().take(chain.len() - 1).cloned().collect();
    assert_eq!(heads.len(), chain.len() - 1, "a head for every block");
    assert!(heads.iter().all(|h| !h.block_traces.is_empty()), "BRC2.0 runs from regtest's first block");
    let events: usize = heads.iter().filter(|h| h.block_events != heads[0].block_events).count();
    assert_eq!(events, 6, "six blocks have events");
}
