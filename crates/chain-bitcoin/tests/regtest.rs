//! megarpc's Bitcoin chain against Bitcoin Core's own validation, on regtest: blocks mined
//! here are validated and connected by Core's kernel, and the store follows its active chain.
//! After every step the store holds exactly the UTXO set Core's rules leave (checked against a
//! model of it, and by Core's UTXO set hash worked out from that model), with each account's
//! balance the sum of its outputs.

mod common;

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, U256};
use bitcoin::hashes::Hash;
use bitcoin::{Block, OutPoint, ScriptBuf};
use common::*;
use megarpc_chain_bitcoin::kernel::{Kernel, KernelSettings, Processed};
use megarpc_chain_bitcoin::{Follower, Network, utxo_hash};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{AccountId, AssetId, ChainId};

struct Chain {
    _dir: tempfile::TempDir,
    kernel: Arc<Kernel>,
    store: Arc<HoldingsStore>,
    follower: Follower,
    scratch: std::path::PathBuf,
}

fn chain() -> Chain {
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
    let store = Arc::new(
        HoldingsStore::open(dir.path().join("store"), ChainId::BITCOIN_REGTEST, 8, Duration::from_secs(30 * 86_400))
            .unwrap(),
    );
    let pipeline = HoldingsPipeline::new(
        HoldingsConfig { finality_depth: 100, ..HoldingsConfig::new(ChainId::BITCOIN_REGTEST) },
        store.clone(),
    );
    let scratch = dir.path().join("scratch");
    let follower = Follower::new(pipeline, kernel.clone(), scratch.clone());
    follower.start().unwrap();
    Chain { _dir: dir, kernel, store, follower, scratch }
}

impl Chain {
    fn submit(&self, block: &Block) {
        let raw = bitcoin::consensus::serialize(block);
        assert_eq!(self.kernel.process_block(&raw).unwrap(), Processed::New, "block {}", block.block_hash());
    }

    fn follow(&self) {
        loop {
            let r = self.follower.step().unwrap();
            if r.applied + r.reverted == 0 {
                break;
            }
        }
    }

    /// The store's state against the model's.
    fn check(&self, model: &Model, scripts: &[ScriptBuf]) {
        for s in scripts {
            let account = AccountId::new(s.to_bytes());
            let balance = self.store.balance(&account, &AssetId::Native).unwrap();
            assert_eq!(balance, U256::from(model.balance(s)), "balance of {s}");
            let utxos = self.store.utxos(&account, None, 10_000).unwrap();
            let expected: Vec<_> = model.utxos.iter().filter(|(_, c)| c.script == s.as_bytes()).collect();
            assert_eq!(utxos.len(), expected.len(), "outputs of {s}");
            for u in utxos {
                let c = &model.utxos[&(u.outpoint.txid.0, u.outpoint.index)];
                assert_eq!((u.value, u.height, u.coinbase), (c.value, c.height, c.coinbase));
            }
        }
        let (hash, count) = utxo_hash::hash_serialized(&self.store, &self.scratch).unwrap();
        assert_eq!(count as usize, model.utxos.len());
        assert_eq!(hash, model.hash_serialized());
        let (tip, tip_hash) = self.kernel.tip();
        let head = self.store.sync_state().unwrap().unwrap();
        assert_eq!((head.last_block, head.last_hash), (tip, tip_hash));
    }
}

fn outpoint(block: &Block, tx: usize, vout: u32) -> OutPoint {
    OutPoint { txid: block.txdata[tx].compute_txid(), vout }
}

#[test]
fn the_store_follows_cores_chain_through_spends_and_a_reorganization() {
    let c = chain();
    let (a, b, d, e) = (script(1), script(2), script(3), script(4));
    let scripts = [a.clone(), b.clone(), d.clone(), e.clone(), op_return()];
    let mut model = Model::default();
    let mut blocks: Vec<Block> = vec![regtest_genesis()];
    // 101 blocks paying their coinbases to `a` and `b` in turn: block 1's matures at 101.
    for height in 1..=101u32 {
        let pay = if height % 2 == 1 { a.clone() } else { b.clone() };
        let block = mine(&blocks.last().unwrap().header, height, 0, vec![out(pay, SUBSIDY)], vec![]);
        c.submit(&block);
        model.apply(&block, u64::from(height));
        blocks.push(block);
    }
    c.follow();
    c.check(&model, &scripts);
    let before_spend = model.clone();

    // Block 102 spends block 1's coinbase (to `d`, back to `a`, and an OP_RETURN), then spends
    // the `d` output in the same block; the fees go to its coinbase.
    let tx1 = spend(
        &[outpoint(&blocks[1], 0, 0)],
        vec![out(d.clone(), 30 * 100_000_000), out(a.clone(), 19 * 100_000_000), out(op_return(), 0)],
    );
    let tx2 = spend(&[OutPoint { txid: tx1.compute_txid(), vout: 0 }], vec![out(e.clone(), 29 * 100_000_000)]);
    let fees = 100_000_000 + 100_000_000;
    let block102 =
        mine(&blocks[101].header, 102, 0, vec![out(b.clone(), SUBSIDY + fees)], vec![tx1.clone(), tx2.clone()]);
    c.submit(&block102);
    model.apply(&block102, 102);
    c.follow();
    c.check(&model, &scripts);
    assert_eq!(model.balance(&d), 0, "spent in its own block");
    let activity = c.store.activity(&AccountId::new(e.to_bytes()), None, 10).unwrap();
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0].activity.received, U256::from(29u64 * 100_000_000));
    assert_eq!(activity[0].activity.txid, B256::from(tx2.compute_txid().to_byte_array()));
    let a_activity = c.store.activity(&AccountId::new(a.to_bytes()), None, 1).unwrap();
    assert_eq!(a_activity[0].block, 102, "the newest first");
    assert_eq!(a_activity[0].activity.sent, U256::from(SUBSIDY));
    assert_eq!(a_activity[0].activity.received, U256::from(19u64 * 100_000_000));

    // A heavier branch from block 101 without the spend replaces block 102.
    let mut model = before_spend;
    let mut parent = blocks[101].header;
    for height in 102..=103u32 {
        let block = mine(&parent, height, 1, vec![out(e.clone(), SUBSIDY)], vec![]);
        c.submit(&block);
        model.apply(&block, u64::from(height));
        parent = block.header;
    }
    assert_eq!(c.kernel.tip().1, B256::from(parent.block_hash().to_byte_array()), "Core took the heavier branch");
    c.follow();
    c.check(&model, &scripts);
    assert_eq!(model.balance(&d), 0);
    assert!(
        c.store.activity(&AccountId::new(d.to_bytes()), None, 10).unwrap().is_empty(),
        "the reverted block's activity is gone"
    );
}

#[test]
fn core_rejects_what_its_rules_reject_and_the_store_never_sees_it() {
    let c = chain();
    let a = script(1);
    let mut parent = regtest_genesis().header;
    for height in 1..=3u32 {
        let block = mine(&parent, height, 0, vec![out(a.clone(), SUBSIDY)], vec![]);
        c.submit(&block);
        parent = block.header;
    }
    // A coinbase claiming more than the subsidy.
    let greedy = mine(&parent, 4, 0, vec![out(a.clone(), SUBSIDY + 1)], vec![]);
    assert_eq!(c.kernel.process_block(&bitcoin::consensus::serialize(&greedy)).unwrap(), Processed::New);
    assert_eq!(c.kernel.tip().0, 3, "the block is stored but never connected");
    // Spending an output that doesn't exist.
    let early = mine(
        &parent,
        4,
        1,
        vec![out(a.clone(), SUBSIDY)],
        vec![spend(&[OutPoint { txid: Hash::all_zeros(), vout: 0 }], vec![])],
    );
    let _ = c.kernel.process_block(&bitcoin::consensus::serialize(&early)).unwrap();
    assert_eq!(c.kernel.tip().0, 3);
    c.follow();
    let head = c.store.sync_state().unwrap().unwrap();
    assert_eq!(head.last_block, 3);
    assert_eq!(c.store.balance(&AccountId::new(a.to_bytes()), &AssetId::Native).unwrap(), U256::from(3 * SUBSIDY));
}
