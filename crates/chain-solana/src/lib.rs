//! Solana for megarpc: Agave's validator in process, non-voting ([`node`]), with megarpc's Geyser
//! plugin in it ([`plugin`]) indexing token holdings into the chain's holdings store ([`index`]:
//! SPL Token, Token-2022, mints and Metaplex metadata). SOL is read from the node's root bank when
//! asked; Solana keeps no history or activity.

pub mod cnft;
pub mod index;
pub mod node;
pub mod plugin;
pub mod token;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use alloy_primitives::U256;
use async_trait::async_trait;
use eyre::{WrapErr, eyre};
use futures::future::BoxFuture;
use megarpc_config::{ChainConfig, HeadSourceKind, SolanaSection};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::{HoldingsStore, StateHoldings};
use megarpc_types::{
    AccountId, Address, AssetId, AssetInfo, BackendError, BalanceAt, BlockRef, Bytes, CallOutcome, ChainBackend,
    ChainHealth, ChainId, ContractCaller, Holding,
};
use solana_core::validator::Validator;
use solana_runtime::bank_forks::BankForks;

pub use node::{Cluster, NodeSettings};
use plugin::{Indexer, Progress};

/// Where the running node's banks are, once it is up.
#[derive(Clone, Default)]
pub struct Banks(Arc<RwLock<Option<Arc<RwLock<BankForks>>>>>);

impl Banks {
    fn set(&self, forks: Option<Arc<RwLock<BankForks>>>) {
        *self.0.write().expect("banks") = forks;
    }

    /// An account's lamports at the node's root.
    pub fn lamports(&self, key: &[u8; 32]) -> Option<u64> {
        let forks = self.0.read().expect("banks").clone()?;
        let root = forks.read().expect("bank forks").root_bank();
        Some(root.get_balance(&solana_pubkey::Pubkey::new_from_array(*key)))
    }
}

/// Serves a Solana chain's holdings: SOL from the node's root bank, tokens from the index's rows.
pub struct SolanaHoldings {
    banks: Banks,
}

impl SolanaHoldings {
    pub fn new(banks: Banks) -> Arc<Self> {
        Arc::new(Self { banks })
    }
}

impl StateHoldings for SolanaHoldings {
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> megarpc_store::Result<Vec<Holding>> {
        let Some(key) = index::key_of(account) else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        if let Some(lamports) = self.banks.lamports(&key).filter(|l| *l > 0) {
            out.push(Holding { asset: AssetId::Native, amount: U256::from(lamports) });
        }
        out.extend(index::holdings(store, &key)?);
        Ok(out)
    }

    fn balance(
        &self,
        store: &HoldingsStore,
        account: &AccountId,
        asset: &AssetId,
    ) -> megarpc_store::Result<Option<U256>> {
        let Some(key) = index::key_of(account) else { return Ok(Some(U256::ZERO)) };
        Ok(match asset {
            AssetId::Native => Some(U256::from(self.banks.lamports(&key).unwrap_or(0))),
            AssetId::SplToken(mint) | AssetId::SplNft(mint) => Some(index::balance(store, &key, &mint.0)?),
            _ => None,
        })
    }

    fn asset_info(&self, store: &HoldingsStore, asset: &AssetId) -> megarpc_store::Result<Option<AssetInfo>> {
        match asset {
            AssetId::SplToken(mint) | AssetId::SplNft(mint) => index::asset_info(store, &mint.0),
            _ => Ok(None),
        }
    }
}

/// The chain's health, as the API reads it.
#[derive(Default)]
pub struct Status {
    /// Why the node didn't start, if it didn't.
    failed: Mutex<Option<String>>,
    /// Whether the validator is up (its banks readable).
    running: AtomicBool,
}

struct Backend {
    chain: ChainId,
    status: Arc<Status>,
    progress: Arc<Progress>,
}

#[async_trait]
impl ContractCaller for Backend {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Err(BackendError::Unavailable(format!("chain {} has no EVM", self.chain)))
    }
}

#[async_trait]
impl ChainBackend for Backend {
    async fn native_balance(&self, _owner: Address, _at: BlockRef) -> Result<BalanceAt, BackendError> {
        Err(BackendError::Unavailable(format!("chain {}'s balances are in its holdings", self.chain)))
    }

    fn health(&self) -> ChainHealth {
        let unhealthy = |detail: String| ChainHealth { healthy: false, detail };
        if let Some(why) = self.status.failed.lock().expect("status").clone() {
            return unhealthy(why);
        }
        if let Some(why) = self.progress.failed.lock().expect("progress").clone() {
            return unhealthy(why);
        }
        if !self.progress.started.load(Ordering::Relaxed) || !self.status.running.load(Ordering::Relaxed) {
            return unhealthy("the node is starting (its snapshot downloads and loads first)".to_owned());
        }
        ChainHealth { healthy: true, detail: String::new() }
    }
}

/// A running Solana chain: its node, started on a thread of its own.
pub struct Launched {
    pub backend: Arc<dyn ChainBackend>,
    /// Resolves when the node fails to start or the index stops.
    pub exit: BoxFuture<'static, eyre::Result<()>>,
    stopping: Arc<AtomicBool>,
    validator: Arc<Mutex<Option<Validator>>>,
    starter: Option<JoinHandle<()>>,
}

impl Launched {
    /// Stops the node. A start still downloading or loading its snapshot isn't waited for
    /// (it can take hours): its thread closes the node if it gets there, or ends with the
    /// process.
    pub fn shutdown(mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        if let Some(starter) = self.starter.take()
            && starter.is_finished()
        {
            let _ = starter.join();
        }
        if let Some(validator) = self.validator.lock().expect("validator").take() {
            validator.close();
        }
    }
}

/// The node's settings from the chain's `execution`, `bootnodes` and `solana` sections.
pub fn settings(chain: &ChainConfig) -> eyre::Result<NodeSettings> {
    let exec = chain.execution.as_ref().ok_or_else(|| eyre!("chain {} has no execution section", chain.chain_id))?;
    if exec.head.source != HeadSourceKind::Native {
        eyre::bail!("chain {}: a Solana node follows its own cluster (head.source native)", chain.chain_id);
    }
    let section = chain.solana.clone().unwrap_or_default();
    let cluster = Cluster::of(chain.chain_id);
    let entrypoints = if chain.bootnodes.is_empty() {
        cluster.as_ref().map(|c| c.entrypoints.clone()).unwrap_or_default()
    } else {
        chain.bootnodes.clone()
    };
    if entrypoints.is_empty() {
        eyre::bail!("chain {}: megarpc knows no entrypoints for this cluster; set bootnodes", chain.chain_id);
    }
    Ok(NodeSettings {
        datadir: exec.datadir.clone(),
        entrypoints,
        known_validators: section
            .known_validators
            .clone()
            .or_else(|| cluster.as_ref().map(|c| c.known_validators.clone()))
            .unwrap_or_default(),
        expected_genesis_hash: section.expected_genesis_hash.clone().or_else(|| cluster.map(|c| c.genesis_hash)),
        gossip_port: Some(exec.p2p_port.unwrap_or(SolanaSection::DEFAULT_GOSSIP_PORT)),
        rpc_port: section.rpc_port(),
        dynamic_port_range: section.dynamic_port_range.clone(),
        limit_ledger_size: section.limit_ledger_size.unwrap_or(node::MIN_LEDGER_SHREDS),
        extra_args: section.extra_args.clone().unwrap_or_default(),
    })
}

/// Starts the chain's node (on a thread: a mainnet snapshot takes a while to download and load)
/// with megarpc's plugin in it.
pub fn launch(chain: &ChainConfig, store: Arc<HoldingsStore>) -> eyre::Result<Launched> {
    let settings = settings(chain)?;
    let banks = Banks::default();
    store.set_state_holdings(SolanaHoldings::new(banks.clone()));
    let progress = Arc::new(Progress::default());
    let pipeline = HoldingsPipeline::new(HoldingsConfig::new(chain.chain_id), store.clone());
    let indexer = Indexer::new(store, pipeline, progress.clone()).wrap_err("starting the Solana index")?;
    solana_geyser_plugin_manager::geyser_plugin_manager::register_in_process_plugin(Box::new(indexer));

    let status = Arc::new(Status::default());
    let validator = Arc::new(Mutex::new(None));
    let stopping = Arc::new(AtomicBool::new(false));
    let starter = {
        let (status, validator, stopping) = (status.clone(), validator.clone(), stopping.clone());
        std::thread::Builder::new()
            .name("solana-node".to_owned())
            .spawn(move || match node::start(&settings) {
                Ok(v) => {
                    banks.set(Some(v.bank_forks.clone()));
                    status.running.store(true, Ordering::Relaxed);
                    tracing::info!("the Solana node is running");
                    if stopping.load(Ordering::Relaxed) {
                        v.close();
                    } else {
                        *validator.lock().expect("validator") = Some(v);
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "the Solana node didn't start");
                    *status.failed.lock().expect("status") = Some(e.to_string());
                }
            })
            .wrap_err("starting the Solana node's thread")?
    };
    let exit = {
        let (status, progress) = (status.clone(), progress.clone());
        Box::pin(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Some(why) = status.failed.lock().expect("status").clone() {
                    return Err(eyre!("the Solana node didn't start: {why}"));
                }
                if let Some(why) = progress.failed.lock().expect("progress").clone() {
                    return Err(eyre!("the Solana index stopped: {why}"));
                }
            }
        }) as BoxFuture<'static, eyre::Result<()>>
    };
    Ok(Launched {
        backend: Arc::new(Backend { chain: chain.chain_id, status, progress }),
        exit,
        stopping,
        validator,
        starter: Some(starter),
    })
}
