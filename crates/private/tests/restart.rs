//! The private tables across restarts: opened as they were and caught up from the store's change
//! log (never built again when they can catch up), across a reorg made while down; a build cut
//! short resumes where it stopped; a failed update is retried, not rebuilt. A build that outlasts
//! the change log still catches up, and a token switching to state reads has its holders read
//! again rather than the table built again.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use alloy_sol_types::SolValue;
use async_trait::async_trait;
use megarpc_private::table::{LayoutSpec, Table, TableBuilder};
use megarpc_private::testing::FakeNode;
use megarpc_private::{ChainTables, ServerKeys, TableSettings};
use megarpc_private_client::proto::signed::Signer;
use megarpc_private_client::proto::tables::{
    AccountRecord, HoldingKind, HoldingsPage, Placement, TableKind, account_key, holdings_key,
};
use megarpc_store::{BalanceSource, ChainStore};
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

/// Answers `balanceOf` with `balance` once `open` is; counts the calls that waited for it.
struct Gated {
    open: watch::Receiver<bool>,
    waited: AtomicUsize,
    balance: u64,
}

impl Gated {
    fn new(open: watch::Receiver<bool>, balance: u64) -> Arc<Self> {
        Arc::new(Self { open, waited: AtomicUsize::new(0), balance })
    }
}

#[async_trait]
impl ContractCaller for Gated {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        let mut open = self.open.clone();
        if !*open.borrow() {
            self.waited.fetch_add(1, Ordering::SeqCst);
            let _ = open.wait_for(|open| *open).await;
        }
        Ok(CallOutcome::Success(U256::from(self.balance).to_be_bytes::<32>().to_vec().into()))
    }
}

/// Answers ERC-721 `tokenURI(id)` with a URI for the id, counting the calls; reverts the rest.
#[derive(Default)]
struct Uris {
    calls: AtomicUsize,
}

#[async_trait]
impl ContractCaller for Uris {
    async fn call(&self, _to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        if data.get(..4) != Some(&[0xc8, 0x7b, 0x56, 0xdd]) {
            return Ok(CallOutcome::Revert(Bytes::new()));
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        let id = U256::from_be_slice(&data[4..36]);
        Ok(CallOutcome::Success((format!("ipfs://QmUris/{id}"),).abi_encode_params().into()))
    }
}

/// A store and a node that outlive the runs of megarpc over them.
struct World {
    dir: tempfile::TempDir,
    store: Arc<ChainStore>,
    node: Arc<FakeNode>,
    signer: Arc<Signer>,
    caller: Arc<dyn ContractCaller>,
}

fn world() -> World {
    world_with_log(None)
}

/// A world whose store keeps only the newest `capacity` change-log events.
fn world_with_log(capacity: Option<u64>) -> World {
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        ChainStore::open(ChainId::evm(CHAIN), dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap();
    if let Some(capacity) = capacity {
        store.set_log_capacity(capacity);
    }
    let keys = ServerKeys::load_or_create(&dir.path().join("keys"), 86_400, 1).unwrap();
    World {
        store: Arc::new(store),
        node: Arc::new(FakeNode::default()),
        signer: keys.signer,
        caller: Arc::new(NoCalls),
        dir,
    }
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
        w.caller.clone(),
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
    let page = HoldingsPage::decode(&t.get(&holdings_key(&owner.0.0, 0)).unwrap()?, t.records).unwrap();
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
async fn an_nfts_uri_is_read_once_when_it_comes_to_its_owner() {
    let uris = Arc::new(Uris::default());
    let w = World { caller: uris.clone(), ..world() };
    let (owner, collection, token) = (Address::repeat_byte(1), Address::repeat_byte(0xc0), Address::repeat_byte(0xa0));
    let delta = |token, token_type, id: Option<u64>, amount: i64, number| BalanceDelta {
        chain_id: ChainId::evm(CHAIN),
        owner,
        token_address: token,
        token_id: id.map(U256::from),
        token_type,
        delta: I256::try_from(amount).unwrap(),
        block_number: number,
    };
    let apply_deltas = |number: u64, deltas: Vec<BalanceDelta>| {
        let block = IndexedBlock {
            chain_id: ChainId::evm(CHAIN),
            number,
            hash: hash(number, 0),
            parent_hash: hash(number - 1, 0),
            timestamp: 1_000 + number,
            transfers: Vec::new(),
            deltas,
        };
        w.store.apply(std::slice::from_ref(&block), &state(number, 0), 0).unwrap();
        block.hash
    };
    let uris_of = |t: &Table| -> Vec<(u64, Option<String>)> {
        let page = HoldingsPage::decode(&t.get(&holdings_key(&owner.0.0, 0)).unwrap().unwrap(), t.records).unwrap();
        page.holdings
            .iter()
            .filter(|h| h.kind == HoldingKind::Erc721)
            .map(|h| (U256::from_be_slice(&h.id).to::<u64>(), h.uri.clone()))
            .collect()
    };

    let h1 = apply_deltas(
        1,
        vec![delta(collection, TokenType::Erc721, Some(5), 1, 1), delta(token, TokenType::Erc20, None, 100, 1)],
    );
    let r = run(&w);
    let t = r.at(TableKind::Holdings, 1, h1).await;
    assert_eq!(uris_of(&t), vec![(5, Some("ipfs://QmUris/5".to_owned()))]);
    assert_eq!(uris.calls.load(Ordering::SeqCst), 1);

    // the owner's pages are written again for an ERC-20: the item's URI is the one they had
    let h2 = apply_deltas(2, vec![delta(token, TokenType::Erc20, None, 1, 2)]);
    let t = r.at(TableKind::Holdings, 2, h2).await;
    assert_eq!(uris_of(&t), vec![(5, Some("ipfs://QmUris/5".to_owned()))]);
    assert_eq!(uris.calls.load(Ordering::SeqCst), 1, "not read again");

    // a new item's is read when it comes
    let h3 = apply_deltas(3, vec![delta(collection, TokenType::Erc721, Some(6), 1, 3)]);
    let t = r.at(TableKind::Holdings, 3, h3).await;
    assert_eq!(uris_of(&t), vec![(5, Some("ipfs://QmUris/5".to_owned())), (6, Some("ipfs://QmUris/6".to_owned()))]);
    assert_eq!(uris.calls.load(Ordering::SeqCst), 2);
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_holdings_table_laid_out_before_is_built_again() {
    let w = world();
    let (owner, token) = (Address::repeat_byte(1), Address::repeat_byte(0xa0));
    let h1 = apply(&w, 1, 0, &[(owner, 10, 1)], &[(owner, token, 500)]);
    let r = run(&w);
    let (accounts_table, holdings_table) =
        (r.at(TableKind::Accounts, 1, h1).await, r.at(TableKind::Holdings, 1, h1).await);
    let epochs = (accounts_table.epoch, holdings_table.epoch);
    let dirs = (accounts_table.dir().to_owned(), holdings_table.dir().to_owned());
    drop((accounts_table, holdings_table));
    r.stop().await;

    // the accounts table as tables were before they recorded their records' layout, and the
    // holdings table as one laid out in bins then
    megarpc_private::table::write_manifest_as_before(&dirs.0).unwrap();
    std::fs::remove_dir_all(&dirs.1).unwrap();
    let tables_dir = dirs.1.parent().unwrap();
    let work = tables_dir.join("old-build");
    let mut old = TableBuilder::create(&work, tables_dir, TableKind::Holdings, CHAIN).unwrap();
    old.push(holdings_key(&owner.0.0, 0), &[1, 0, 0]).unwrap();
    let spec = LayoutSpec {
        epoch: epochs.1,
        max_bins_log2: 5,
        growth: 1,
        stash_bytes: 4096,
        block: (1, h1.0),
        placement: Placement::Bins,
        nest_with: 0,
    };
    let old = old.finish(&spec, b"", &|| false).unwrap().unwrap();
    TableBuilder::discard(&work);
    megarpc_private::table::write_manifest_as_before(old.dir()).unwrap();
    drop(old);

    let r = run(&w);
    let mut rebuilt = None;
    for _ in 0..600 {
        if let Some(t) = r.tables.table(TableKind::Holdings) {
            // never served meanwhile: holdings in bins showed which owner had several pages
            assert_eq!(t.shape().placement, Placement::Rows, "a table laid out in bins was served");
            rebuilt = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let holdings_table = rebuilt.expect("the holdings table built again");
    assert_ne!(holdings_table.epoch, epochs.1);
    assert_eq!(holdings_table.records, TableKind::Holdings.records());
    assert_eq!(holding(&holdings_table, owner, token), Some(500));
    // accounts are laid out as they were: that table is kept
    let accounts_table = r.at(TableKind::Accounts, 1, h1).await;
    assert_eq!((accounts_table.epoch, accounts_table.records), (epochs.0, TableKind::Accounts.records()));
    // the holdings table's owners' buckets nest with the accounts table's
    let (owners, accounts) = (holdings_table.owner_buckets(), accounts_table.shape().buckets);
    assert!(owners.is_multiple_of(accounts) || accounts.is_multiple_of(owners), "{owners} and {accounts}");
    r.stop().await;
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

#[tokio::test(flavor = "multi_thread")]
async fn a_build_outlasting_the_change_log_catches_up() {
    // the store keeps 4 change-log events; three times as many blocks land while the tables build
    let (open, gate) = watch::channel(false);
    let gated = Gated::new(gate, 9);
    let w = World { caller: gated.clone(), ..world_with_log(Some(4)) };
    let people: Vec<Address> = (1..=40u8).map(Address::repeat_byte).collect();
    let (token, rebasing) = (Address::repeat_byte(0xa0), Address::repeat_byte(0xa1));
    let accounts: Vec<_> = people.iter().map(|p| (*p, 100, 1)).collect();
    let credits: Vec<_> = people.iter().map(|p| (*p, token, 100)).chain([(people[20], rebasing, 1)]).collect();
    apply(&w, 1, 0, &accounts, &credits);
    // read from state: the holdings build waits at people[20] (half way) until the gate opens
    w.store.hot().set_balance_source(rebasing, BalanceSource::StateQuery).unwrap();
    // and the accounts build waits half way through its scan
    let (paused, accounts_paused) = std::sync::mpsc::channel();
    let (resume, resumed) = std::sync::mpsc::channel::<()>();
    let mut seen = 0;
    *w.node.on_visit.lock().unwrap() = Some(Box::new(move || {
        seen += 1;
        if seen == 20 {
            paused.send(()).unwrap();
            resumed.recv().unwrap();
        }
    }));

    let before = w.store.hot().change_seq();
    let r = run(&w);
    tokio::task::spawn_blocking(move || accounts_paused.recv().unwrap()).await.unwrap();
    while gated.waited.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // accounts and holdings change on both sides of where the builds wait, three blocks at a time
    // (within the log's length) with time between for the builds to read the log
    for n in 2..=13u64 {
        let i = n as usize;
        apply(
            &w,
            n,
            0,
            &[(people[i], 1_000 + n, 2), (people[39 - i], 2_000 + n, 3)],
            &[(people[i], token, -(n as i64)), (people[39 - i], token, n as i64)],
        );
        if n % 3 == 1 {
            tokio::time::sleep(Duration::from_millis(2_500)).await;
        }
    }
    assert!(w.store.hot().changes_since(before, 0).unwrap().is_none(), "the log no longer reaches the builds' start");
    resume.send(()).unwrap();
    open.send(true).unwrap();

    let h13 = hash(13, 0);
    let (accounts_table, holdings_table) =
        (r.at(TableKind::Accounts, 13, h13).await, r.at(TableKind::Holdings, 13, h13).await);
    for n in 2..=13u64 {
        let i = n as usize;
        assert_eq!(account(&accounts_table, people[i]), Some((1_000 + n, 2)), "account {i}");
        assert_eq!(account(&accounts_table, people[39 - i]), Some((2_000 + n, 3)), "account {}", 39 - i);
        assert_eq!(holding(&holdings_table, people[i], token), Some(100 - n), "holder {i}");
        assert_eq!(holding(&holdings_table, people[39 - i], token), Some(100 + n), "holder {}", 39 - i);
    }
    assert_eq!(account(&accounts_table, people[0]), Some((100, 1)));
    assert_eq!(holding(&holdings_table, people[20], rebasing), Some(9), "as the state has it");
    assert_eq!(w.node.scans.lock().unwrap().len(), 1, "scanned once: not built again");

    // and they follow on
    let h14 = apply(&w, 14, 0, &[(people[0], 7, 7)], &[(people[0], token, 1)]);
    let table = r.at(TableKind::Accounts, 14, h14).await;
    assert_eq!((table.epoch, account(&table, people[0])), (accounts_table.epoch, Some((7, 7))));
    let table = r.at(TableKind::Holdings, 14, h14).await;
    assert_eq!((table.epoch, holding(&table, people[0], token)), (holdings_table.epoch, Some(101)));
    r.stop().await;
    for kind in ["accounts", "holdings"] {
        assert!(!w.dir.path().join(format!("tables/build-{kind}")).exists(), "the {kind} build's gone");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_switching_to_state_reads_has_its_holders_read_again() {
    let (_open, gate) = watch::channel(true);
    let w = World { caller: Gated::new(gate, 42), ..world() };
    let people: Vec<Address> = (1..=10u8).map(Address::repeat_byte).collect();
    let (token, other) = (Address::repeat_byte(0xa0), Address::repeat_byte(0xa2));
    let h1 = apply(
        &w,
        1,
        0,
        &[(people[0], 1, 1)],
        &[(people[0], token, 100), (people[1], token, 50), (people[2], other, 5)],
    );
    let r = run(&w);
    let table = r.at(TableKind::Holdings, 1, h1).await;
    let epoch = table.epoch;
    assert_eq!(holding(&table, people[0], token), Some(100));

    // people[5] sends some it never received: the token moves balances without events, so it's
    // read from state from now on
    let h2 = apply(&w, 2, 0, &[], &[(people[5], token, -10)]);
    let table = r.at(TableKind::Holdings, 2, h2).await;
    assert_eq!(table.epoch, epoch, "its holders read again, not the table built again");
    assert_eq!(holding(&table, people[0], token), Some(42));
    assert_eq!(holding(&table, people[1], token), Some(42));
    assert_eq!(holding(&table, people[5], token), None);
    assert_eq!(holding(&table, people[2], other), Some(5), "other tokens as they were");
    r.stop().await;
}
