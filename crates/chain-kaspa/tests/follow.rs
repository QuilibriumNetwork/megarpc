//! The follower against Kaspa's own consensus (rusty-kaspa's TestConsensus, mainnet rules without
//! proof of work): after every step, the holdings store's UTXO set hashes to the commitment in
//! the header of the chain block it stands at, and the native balances are its outputs' sums.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::U256;
use futures::executor::block_on;
use kaspa_consensus::consensus::test_consensus::TestConsensus;
use kaspa_consensus_core::api::ConsensusApi;
use kaspa_consensus_core::coinbase::MinerData;
use kaspa_consensus_core::config::ConfigBuilder;
use kaspa_consensus_core::config::params::MAINNET_PARAMS;
use kaspa_consensus_core::tx::Transaction;
use kaspa_hashes::Hash;
use kaspa_txscript::test_helpers::{create_transaction, op_true_script};
use megarpc_chain_kaspa::Follower;
use megarpc_chain_kaspa::convert::account;
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{AssetId, ChainId};

struct Harness {
    tc: TestConsensus,
    handles: Vec<std::thread::JoinHandle<()>>,
    follower: Follower,
    miner: MinerData,
    _dir: tempfile::TempDir,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.tc.shutdown(std::mem::take(&mut self.handles));
    }
}

impl Harness {
    fn new() -> Self {
        let config = ConfigBuilder::new(MAINNET_PARAMS)
            .skip_proof_of_work()
            .edit_consensus_params(|p| p.blockrate.coinbase_maturity = 2)
            .build();
        let tc = TestConsensus::new(&config);
        let handles = tc.init();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(HoldingsStore::open(dir.path(), ChainId::KASPA, 8, Duration::from_secs(86_400)).unwrap());
        let pipeline = HoldingsPipeline::new(
            HoldingsConfig { finality_depth: 10_000, ..HoldingsConfig::new(ChainId::KASPA) },
            store,
        );
        let (spk, _) = op_true_script();
        Self { tc, handles, follower: Follower::new(pipeline, 7), miner: MinerData::new(spk, vec![]), _dir: dir }
    }

    fn mine(&self, hash: u64, parents: &[u64], txs: Vec<Transaction>) -> Hash {
        let hash = Hash::from_u64_word(hash);
        let parents =
            parents.iter().map(|&p| if p == 0 { self.tc.params().genesis.hash } else { Hash::from_u64_word(p) });
        let block = self.tc.build_utxo_valid_block_with_parents(hash, parents.collect(), self.miner.clone(), txs);
        block_on(self.tc.validate_and_insert_block(block.to_immutable()).virtual_state_task).unwrap();
        hash
    }

    /// Steps until caught up, then checks the store against the commitment of the block it is at.
    fn follow(&self) -> u64 {
        let mut moved = 0;
        loop {
            let report = self.follower.step(self.tc.consensus_clone().as_ref()).unwrap();
            if report.applied + report.reverted == 0 {
                break;
            }
            moved += report.applied + report.reverted;
        }
        let head = self.follower.store().sync_state().unwrap().unwrap();
        let header = self.tc.get_header(Hash::from_bytes(head.last_hash.0)).unwrap();
        self.follower.check_commitment(&header).unwrap();
        assert_eq!(head.last_block, header.blue_score);
        moved
    }

    fn native(&self) -> U256 {
        self.follower.store().balance(&account(&self.miner.script_public_key), &AssetId::Native).unwrap()
    }

    /// The sum of the miner's unspent outputs in the store.
    fn outputs_sum(&self) -> U256 {
        let utxos = self.follower.store().utxos(&account(&self.miner.script_public_key), None, usize::MAX).unwrap();
        utxos.iter().map(|u| U256::from(u.value)).sum()
    }
}

#[test]
fn the_store_follows_the_chain_and_its_commitments() {
    let h = Harness::new();
    // Genesis is the pruning point: its (empty) UTXO set is the start, checked against its commitment.
    assert_eq!(h.follower.import(h.tc.consensus_clone().as_ref()).unwrap(), 0);
    assert!(h.follower.started().unwrap());

    // A chain of 12 blocks, every coinbase paying the anyone-can-spend script.
    let mut tip = 0;
    for n in 1..=12 {
        h.mine(n, &[tip], vec![]);
        tip = n;
    }
    // Each block's coinbase is accepted by the next chain block, so the tip's isn't in yet.
    assert!(h.follow() >= 11);
    assert!(h.native() > U256::ZERO);
    assert_eq!(h.native(), h.outputs_sum());

    // Spend two matured coinbases (block 2's and 3's, as accepted by 3 and 4), one paying a fee.
    let coinbase = |n: u64| h.tc.get_block(Hash::from_u64_word(n)).unwrap().transactions[0].clone();
    let spends = vec![create_transaction(&coinbase(3), 0), create_transaction(&coinbase(4), 1_000)];
    let before = h.native();
    h.mine(13, &[12], spends.clone());
    h.mine(14, &[13], vec![]);
    h.follow();
    assert_eq!(h.native(), h.outputs_sum());
    // The spends' activity: each moved the miner's coins to itself (less the fee).
    let activity = h.follower.store().activity(&account(&h.miner.script_public_key), None, 100).unwrap();
    let spend_ids: Vec<_> = spends.iter().map(|t| alloy_primitives::B256::from(t.id().as_bytes())).collect();
    for (id, fee) in spend_ids.iter().zip([0u64, 1_000]) {
        let entry = activity.iter().find(|e| e.activity.txid == *id).expect("the spend's activity");
        assert_eq!(entry.activity.sent - entry.activity.received, U256::from(fee));
    }
    assert!(h.native() > before, "more coinbases arrived than the fee took");
}

#[test]
fn a_heavier_branch_reverts_what_it_replaces() {
    let h = Harness::new();
    h.follower.import(h.tc.consensus_clone().as_ref()).unwrap();
    for n in 1..=4 {
        h.mine(n, &[n - 1], vec![]);
    }
    h.follow();
    let at_four = h.follower.store().sync_state().unwrap().unwrap().last_hash;

    // A competing branch from block 2, longer, so it becomes the selected chain.
    h.mine(105, &[2], vec![]);
    h.mine(106, &[105], vec![]);
    h.mine(107, &[106], vec![]);
    h.mine(108, &[107], vec![]);
    let moved = h.follow();
    assert!(moved > 2, "the old branch reverted and the new one applied ({moved})");
    let head = h.follower.store().sync_state().unwrap().unwrap();
    assert_ne!(head.last_hash, at_four);
    assert!(h.tc.is_chain_block(Hash::from_bytes(head.last_hash.0)).unwrap());
    assert!(
        h.follower
            .store()
            .block(h.tc.get_header(Hash::from_u64_word(4)).unwrap().blue_score)
            .unwrap()
            .is_none_or(|(hash, ..)| hash.0 != Hash::from_u64_word(4).as_bytes())
    );
    assert_eq!(h.native(), h.outputs_sum());
}
