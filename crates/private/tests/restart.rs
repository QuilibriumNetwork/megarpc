//! The private tables across restarts: opened as they were and caught up from the store's change
//! log (never built again when they can catch up), across a reorg made while down; a build cut
//! short resumes where it stopped; a failed update is retried, not rebuilt.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use async_trait::async_trait;
use megarpc_private::table::Table;
use megarpc_private::testing::FakeNode;
use megarpc_private::{ChainTables, ServerKeys, TableSettings};
use megarpc_private_client::proto::signed::Signer;
use megarpc_private_client::proto::tables::{AccountRecord, HoldingsPage, TableKind, account_key, holdings_key};
use megarpc_store::ChainStore;
use megarpc_types::{
    AccountSource, BackendError, BalanceDelta, BlockRef, CallOutcome, ChainId, ContractCaller, IndexedBlock, SyncState,
    TokenType,
};
use tokio::sync::watch;

const CHAIN: u64 = 31337;

struct NoCalls;

#[async_trait]
impl ContractCaller for NoCalls {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Ok(CallOutcome::Revert(Bytes::new()))
    }
}

/// A store and a node that outlive the runs of megarpc over them.
struct World {
    dir: tempfile::TempDir,
    store: Arc<ChainStore>,
    node: Arc<FakeNode>,
    signer: Arc<Signer>,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(ChainStore::open(ChainId::evm(CHAIN), dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
    let keys = ServerKeys::load_or_create(&dir.path().join("keys"), 86_400, 1).unwrap();
    World { store, node: Arc::new(FakeNode::default()), signer: keys.signer, dir }
}

fn hash(number: u64, fork: u8) -> B256 {
    let mut h = [fork; 32];
    h[..8].copy_from_slice(&number.to_be_bytes());
    B256::from(h)
}

fn state(number: u64, fork: u8) -> SyncState {
    SyncState {
        chain_id: ChainId::evm(CHAIN),
        last_block: number,
        last_hash: hash(number, fork),
        last_update: 1_000 + number,
        start_block: 0,
        target_block: number,
        is_syncing: false,
    }
}

/// Applies block `number` (of fork `fork`): accounts set on the node, ERC-20 amounts credited.
fn apply(
    w: &World,
    number: u64,
    fork: u8,
    accounts: &[(Address, u64, u64)],
    erc20: &[(Address, Address, i64)],
) -> B256 {
    for (a, balance, nonce) in accounts {
        w.node.set(number, *a, *balance, *nonce);
    }
    let deltas = erc20
        .iter()
        .map(|(owner, token, amount)| BalanceDelta {
            chain_id: ChainId::evm(CHAIN),
            owner: *owner,
            token_address: *token,
            token_id: None,
            token_type: TokenType::Erc20,
            delta: I256::try_from(*amount).unwrap(),
            block_number: number,
        })
        .collect();
    let block = IndexedBlock {
        chain_id: ChainId::evm(CHAIN),
        number,
        hash: hash(number, fork),
        parent_hash: hash(number.saturating_sub(1), 0),
        timestamp: 1_000 + number,
        transfers: Vec::new(),
        deltas,
    };
    w.store.apply(std::slice::from_ref(&block), &state(number, fork), 0).unwrap();
    block.hash
}

/// megarpc's private tables, running.
struct Running {
    tables: Arc<ChainTables>,
    stop: Arc<watch::Sender<bool>>,
    task: tokio::task::JoinHandle<()>,
}

fn run_with(w: &World, checkpoint_every: usize, stop: Arc<watch::Sender<bool>>, rx: watch::Receiver<bool>) -> Running {
    let tables = Arc::new(ChainTables::new(
        CHAIN,
        TableSettings {
            accounts: true,
            holdings: true,
            max_bins_log2: 5,
            stash_bytes: 4096,
            dir: w.dir.path().join("tables"),
            checkpoint_every,
        },
        w.store.clone(),
        Some(w.node.clone() as Arc<dyn AccountSource>),
        Arc::new(NoCalls),
        w.signer.clone(),
    ));
    let task = tokio::spawn(tables.clone().run(rx));
    Running { tables, stop, task }
}

fn run(w: &World) -> Running {
    let (tx, rx) = watch::channel(false);
    run_with(w, megarpc_private::chain::CHECKPOINT_EVERY, Arc::new(tx), rx)
}

impl Running {
    async fn stop(self) {
        let _ = self.stop.send(true);
        self.task.await.unwrap();
    }

    /// The table, once it's at block `number` with `hash`.
    async fn at(&self, kind: TableKind, number: u64, hash: B256) -> Arc<Table> {
        for _ in 0..600 {
            if let Some(t) = self.tables.table(kind)
                && t.block() == (number, hash.0)
            {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the {} table never got to block {number}", kind.as_str());
    }
}

fn account(t: &Table, a: Address) -> Option<(u64, u64)> {
    let record = AccountRecord::decode(&t.get(&account_key(&a.0.0)).unwrap()?).unwrap();
    Some((U256::from_be_slice(&record.balance).to::<u64>(), record.nonce))
}

fn holding(t: &Table, owner: Address, token: Address) -> Option<u64> {
    let page = HoldingsPage::decode(&t.get(&holdings_key(&owner.0.0, 0)).unwrap()?).unwrap();
    page.holdings.iter().find(|h| h.token == token.0.0).map(|h| U256::from_be_slice(&h.amount).to::<u64>())
}

#[tokio::test(flavor = "multi_thread")]
async fn tables_reopen_and_catch_up_after_restarts() {
    let w = world();
    let people: Vec<Address> = (1..=30u8).map(Address::repeat_byte).collect();
    let token = Address::repeat_byte(0xa0);
    let accounts: Vec<_> = people.iter().enumerate().map(|(i, p)| (*p, 1_000 + i as u64, i as u64)).collect();
    let h1 = apply(&w, 1, 0, &accounts, &[(people[0], token, 500)]);

    let r = run(&w);
    let (accounts_table, holdings_table) =
        (r.at(TableKind::Accounts, 1, h1).await, r.at(TableKind::Holdings, 1, h1).await);
    let epochs = (accounts_table.epoch, holdings_table.epoch);
    assert_eq!(account(&accounts_table, people[3]), Some((1_003, 3)));
    assert_eq!(holding(&holdings_table, people[0], token), Some(500));
    r.stop().await;

    // while it's down, a block moves a balance and a token
    let h2 = apply(&w, 2, 0, &[(people[3], 5, 9)], &[(people[0], token, -100), (people[1], token, 100)]);
    let r = run(&w);
    let (accounts_table, holdings_table) =
        (r.at(TableKind::Accounts, 2, h2).await, r.at(TableKind::Holdings, 2, h2).await);
    assert_eq!((accounts_table.epoch, holdings_table.epoch), epochs, "opened as they were, not built again");
    assert_eq!(account(&accounts_table, people[3]), Some((5, 9)));
    assert_eq!(holding(&holdings_table, people[0], token), Some(400));
    assert_eq!(holding(&holdings_table, people[1], token), Some(100));
    r.stop().await;

    // while it's down again, block 2 is reverted and another block 2 applied
    w.node.set(2, people[3], 1_003, 3);
    w.store.revert(&[2], &state(1, 0)).unwrap();
    let h2b = apply(&w, 2, 1, &[(people[5], 77, 1)], &[]);
    let r = run(&w);
    let (accounts_table, holdings_table) =
        (r.at(TableKind::Accounts, 2, h2b).await, r.at(TableKind::Holdings, 2, h2b).await);
    assert_eq!((accounts_table.epoch, holdings_table.epoch), epochs, "a reorg while down needs no rebuild");
    assert_eq!(account(&accounts_table, people[3]), Some((1_003, 3)), "the reverted block's change is gone");
    assert_eq!(account(&accounts_table, people[5]), Some((77, 1)));
    assert_eq!(holding(&holdings_table, people[0], token), Some(500));
    assert_eq!(holding(&holdings_table, people[1], token), None);

    // and it goes on following
    let h3 = apply(&w, 3, 0, &[(people[7], 1, 1)], &[(people[7], token, 3)]);
    assert_eq!(account(&*r.at(TableKind::Accounts, 3, h3).await, people[7]), Some((1, 1)));
    assert_eq!(holding(&*r.at(TableKind::Holdings, 3, h3).await, people[7], token), Some(3));
    r.stop().await;
    // one directory per table, nothing left of builds
    let mut left: Vec<String> = std::fs::read_dir(w.dir.path().join("tables"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| !n.starts_with("touched") && n != "state-owners")
        .collect();
    left.sort();
    assert_eq!(left, vec![format!("accounts-{}", epochs.0), format!("holdings-{}", epochs.1)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_cut_short_resumes_where_it_stopped() {
    let w = world();
    let people: Vec<Address> = (1..=200u32).map(|i| Address::left_padding_from(&i.to_be_bytes())).collect();
    let accounts: Vec<_> = people.iter().enumerate().map(|(i, p)| (*p, 10 + i as u64, 1)).collect();
    apply(&w, 1, 0, &accounts, &[]);

    // megarpc stops 100 accounts into the scan
    let (tx, rx) = watch::channel(false);
    let tx = Arc::new(tx);
    let (stop, mut seen) = (tx.clone(), 0);
    *w.node.on_visit.lock().unwrap() = Some(Box::new(move || {
        seen += 1;
        if seen == 100 {
            stop.send(true).unwrap();
        }
    }));
    let r = run_with(&w, 7, tx, rx);
    r.task.await.unwrap();
    assert!(r.tables.table(TableKind::Accounts).is_none(), "never finished");
    assert!(w.dir.path().join("tables/build-accounts/state").exists(), "its progress is saved");
    *w.node.on_visit.lock().unwrap() = None;

    // a block lands while it's down, changing accounts on both sides of where the scan stopped
    let h2 = apply(&w, 2, 0, &[(people[10], 1, 2), (people[150], 3, 4)], &[]);
    let r = run(&w);
    let table = r.at(TableKind::Accounts, 2, h2).await;
    let scans = w.node.scans.lock().unwrap().clone();
    assert_eq!(scans.len(), 2, "one scan cut short, one resumed");
    assert!(scans[0].is_none() && scans[1].is_some(), "the second picked up after a key: {scans:?}");
    assert_eq!(table.len(), 200, "every account once");
    for (i, p) in people.iter().enumerate() {
        let expected = match i {
            10 => (1, 2),
            150 => (3, 4),
            _ => (10 + i as u64, 1),
        };
        assert_eq!(account(&table, *p), Some(expected), "account {i}");
    }
    assert!(!w.dir.path().join("tables/build-accounts").exists(), "the build's gone once it's taken up");
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_update_is_retried_not_rebuilt() {
    let w = world();
    let people: Vec<Address> = (1..=20u8).map(Address::repeat_byte).collect();
    let accounts: Vec<_> = people.iter().map(|p| (*p, 100, 1)).collect();
    let h1 = apply(&w, 1, 0, &accounts, &[]);
    let r = run(&w);
    let epoch = r.at(TableKind::Accounts, 1, h1).await.epoch;

    // the node fails the next reads; the update is retried until they work
    *w.node.failing_reads.lock().unwrap() = 2;
    let h2 = apply(&w, 2, 0, &[(people[2], 7, 8)], &[]);
    let table = r.at(TableKind::Accounts, 2, h2).await;
    assert_eq!(table.epoch, epoch, "retried, not built again");
    assert_eq!(account(&table, people[2]), Some((7, 8)));
    assert_eq!(*w.node.failing_reads.lock().unwrap(), 0);
    r.stop().await;
}
