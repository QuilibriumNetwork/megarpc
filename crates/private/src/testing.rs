//! A private endpoint for other crates' tests (feature `testing`): a real store and service over
//! a simulated node whose accounts the test sets, serving on a loopback port.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use async_trait::async_trait;
use megarpc_config::PrivateConfig;
use megarpc_store::ChainStore;
use megarpc_types::{
    AccountSource, AccountView, BackendError, BalanceDelta, BlockRef, CallOutcome, ChainId, ContractCaller,
    IndexedBlock, ScanEnd, SyncState, TokenType,
};

use crate::{ChainTables, PrivateService, RpcHandler, ServerKeys, TableSettings};

/// Called for each account a scan visits.
pub type VisitHook = Box<dyn FnMut() + Send>;

/// A node whose state the test sets block by block.
#[derive(Default)]
pub struct FakeNode {
    accounts: Mutex<HashMap<Address, AccountView>>,
    changed: Mutex<BTreeMap<u64, Vec<Address>>>,
    /// Where each scan started (`None`: from the beginning).
    pub scans: Mutex<Vec<Option<B256>>>,
    /// Called for each account a scan visits (a test stops a build part way with it).
    pub on_visit: Mutex<Option<VisitHook>>,
    /// Account reads that fail before reads work again.
    pub failing_reads: Mutex<u32>,
}

impl FakeNode {
    pub fn set(&self, block: u64, address: Address, balance: u64, nonce: u64) {
        let view = AccountView { nonce, balance: U256::from(balance), code_hash: None };
        self.accounts.lock().expect("lock").insert(address, view);
        self.changed.lock().expect("lock").entry(block).or_default().push(address);
    }
}

impl AccountSource for FakeNode {
    fn scan(
        &self,
        after: Option<B256>,
        visit: &mut dyn FnMut(B256, AccountView) -> bool,
    ) -> Result<ScanEnd, BackendError> {
        let first_block = self.changed.lock().expect("lock").keys().last().copied().unwrap_or(0);
        self.scans.lock().expect("lock").push(after);
        // in key order, as a node's hashed state is
        let mut all: Vec<(B256, AccountView)> = self
            .accounts
            .lock()
            .expect("lock")
            .iter()
            .map(|(a, v)| (alloy_primitives::keccak256(a), v.clone()))
            .collect();
        all.sort_by_key(|(k, _)| *k);
        for (key, view) in all {
            if after.is_some_and(|after| key <= after) {
                continue;
            }
            if let Some(hook) = self.on_visit.lock().expect("lock").as_mut() {
                hook();
            }
            if !visit(key, view) {
                return Ok(ScanEnd { first_block, finished: false });
            }
        }
        Ok(ScanEnd { first_block, finished: true })
    }

    fn state_block(&self) -> Result<u64, BackendError> {
        Ok(self.changed.lock().expect("lock").keys().last().copied().unwrap_or(0))
    }

    fn changed(&self, number: u64) -> Result<Option<Vec<Address>>, BackendError> {
        Ok(Some(self.changed.lock().expect("lock").get(&number).cloned().unwrap_or_default()))
    }

    fn account(&self, address: Address, _at: B256) -> Result<Option<AccountView>, BackendError> {
        let mut failing = self.failing_reads.lock().expect("lock");
        if *failing > 0 {
            *failing -= 1;
            return Err(BackendError::Unavailable("the node is busy".into()));
        }
        drop(failing);
        Ok(self.accounts.lock().expect("lock").get(&address).cloned())
    }
}

struct NoCalls;

#[async_trait]
impl ContractCaller for NoCalls {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Ok(CallOutcome::Revert(Bytes::new()))
    }
}

/// Answers visible requests with the chain and method it was asked, to show they arrived.
struct Echo;

#[async_trait]
impl RpcHandler for Echo {
    async fn handle(&self, chain_id: u64, body: String) -> String {
        let req: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        serde_json::json!({ "jsonrpc": "2.0", "id": req["id"], "result": { "chain": chain_id, "method": req["method"] } })
            .to_string()
    }
}

/// A running private endpoint.
pub struct TestEndpoint {
    pub dir: tempfile::TempDir,
    pub chain_id: u64,
    pub store: Arc<ChainStore>,
    pub node: Arc<FakeNode>,
    pub tables: Arc<ChainTables>,
    pub service: Arc<PrivateService>,
    pub url: String,
    pub verifying_key: Vec<u8>,
    pub api_key: String,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl TestEndpoint {
    /// An endpoint for `chain_id` on a free loopback port, its issuance epochs closed by hand
    /// ([`Self::close_issuance`]).
    pub async fn start(chain_id: u64) -> Self {
        Self::start_on(chain_id, "127.0.0.1:0").await
    }

    /// [`Self::start`], listening on `address`.
    pub async fn start_on(chain_id: u64, address: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(
            ChainStore::open(ChainId::evm(chain_id), dir.path().join("hot"), dir.path().join("cold.db"), 8)
                .expect("store"),
        );
        let node = Arc::new(FakeNode::default());
        let api_key = "test-key".to_owned();
        let mut cfg = PrivateConfig { enabled: true, data_dir: dir.path().join("private"), ..Default::default() };
        cfg.issuance.api_keys = vec![api_key.clone()];
        cfg.issuance.batch = 8;
        let keys = ServerKeys::load_or_create(&cfg.data_dir.join("keys"), 86_400, now()).expect("keys");
        let tables = Arc::new(ChainTables::new(
            chain_id,
            TableSettings {
                accounts: true,
                holdings: true,
                max_bins_log2: 5,
                stash_bytes: 4096,
                dir: dir.path().join("tables"),
                checkpoint_every: crate::chain::CHECKPOINT_EVERY,
            },
            store.clone(),
            Some(node.clone() as Arc<dyn AccountSource>),
            Arc::new(NoCalls),
            keys.signer.clone(),
        ));
        let service =
            Arc::new(PrivateService::open(&cfg, keys, vec![tables.clone()], Some(Arc::new(Echo))).expect("service"));
        let verifying_key = service.verifying_key();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let (addr, _task) = crate::serve(address, service.clone(), rx).await.expect("serve");
        Self {
            dir,
            chain_id,
            store,
            node,
            tables,
            service,
            url: format!("http://{addr}"),
            verifying_key,
            api_key,
            _shutdown: tx,
        }
    }

    /// Applies a block that sets each `(address, balance, nonce)` and credits each
    /// `(owner, token, amount)` ERC-20, then has the tables follow it.
    pub async fn block(&self, number: u64, accounts: &[(Address, u64, u64)], erc20: &[(Address, Address, i64)]) {
        for (a, balance, nonce) in accounts {
            self.node.set(number, *a, *balance, *nonce);
        }
        let deltas = erc20
            .iter()
            .map(|(owner, token, amount)| BalanceDelta {
                chain_id: ChainId::evm(self.chain_id),
                owner: *owner,
                token_address: *token,
                token_id: None,
                token_type: TokenType::Erc20,
                delta: I256::try_from(*amount).expect("amount"),
                block_number: number,
            })
            .collect();
        let block = IndexedBlock {
            chain_id: ChainId::evm(self.chain_id),
            number,
            hash: B256::repeat_byte(number as u8),
            parent_hash: B256::repeat_byte(number.wrapping_sub(1) as u8),
            timestamp: 1_000 + number,
            transfers: Vec::new(),
            deltas,
        };
        let state = SyncState {
            chain_id: ChainId::evm(self.chain_id),
            last_block: number,
            last_hash: block.hash,
            last_update: block.timestamp,
            start_block: 0,
            target_block: number,
            is_syncing: false,
        };
        let seq = self.store.hot().change_seq();
        self.store.apply(std::slice::from_ref(&block), &state, 0).expect("apply");
        if self.tables.table(megarpc_private_proto::tables::TableKind::Accounts).is_none() {
            self.tables.build_all().await.expect("build");
        } else {
            let (events, next) = self.store.hot().changes_since(seq, usize::MAX).expect("log").expect("in the log");
            assert!(self.tables.apply(events, next).await.expect("follow"));
        }
    }

    /// Closes the open issuance epoch, so issued tokens can be proved.
    pub fn close_issuance(&self) {
        self.service.tokens().close_now(now()).expect("close");
    }
}
