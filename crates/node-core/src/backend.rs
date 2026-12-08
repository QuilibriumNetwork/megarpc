//! A chain's state, read from its embedded node: native balances and
//! read-only contract calls at any block the node still has state for.

use std::sync::Arc;

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{BlockHeader, EthereumTxEnvelope, Signed, TxEip4844, TxLegacy};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256};
use async_trait::async_trait;
use evm2::EvmFeatures;
use megarpc_store::ChainStore;
use megarpc_types::{BackendError, BalanceAt, BlockRef, CallOutcome, ChainBackend, ChainHealth, ContractCaller};
use reth_evm::database::StateProviderDatabase;
use reth_evm::{ConfigureEvm, Evm, EvmEnv, FromRecoveredTx, TxEnvFor};
use reth_primitives_traits::NodePrimitives;
use reth_storage_api::errors::provider::ProviderError;
use reth_storage_api::{
    BlockHashReader, BlockIdReader, BlockNumReader, ChangeSetReader, DatabaseProviderFactory, HeaderProvider,
    StageCheckpointReader, StateProvider, StateProviderBox, StateProviderFactory,
};

use crate::history::{Frontiers, StateAt};
use crate::status::ChainStatus;

/// How far the index may trail the node's executed head and still count as
/// current.
const MAX_LAG: u64 = 64;

/// The most gas a read-only call may use, below its block's gas limit: a header's limit isn't
/// always one (Arbitrum's is a 2^50 placeholder).
const CALL_GAS: u64 = 30_000_000;

/// The transaction a read-only call runs as: a signed Ethereum transaction,
/// which every family's EVM takes.
pub type CallTx = EthereumTxEnvelope<TxEip4844>;

/// Reads state through the node's provider and runs calls in the node's own
/// EVM configuration, so every chain family gets its own rules.
pub struct RethBackend<P, E> {
    provider: P,
    evm_config: E,
    store: Arc<ChainStore>,
    status: Arc<ChainStatus>,
    /// Read the latest state when a past block's state isn't exact yet.
    latest_when_pending: bool,
    /// The first block whose state the node holds (a chain started from a state); its history
    /// before it is imported, without state.
    first_state: u64,
}

impl<P, E> RethBackend<P, E> {
    /// A backend for the API: a past block whose state the node can't yet
    /// read exactly (mid staged sync) is reported unavailable.
    pub fn new(provider: P, evm_config: E, store: Arc<ChainStore>, status: Arc<ChainStatus>) -> Self {
        Self { provider, evm_config, store, status, latest_when_pending: false, first_state: 0 }
    }

    /// A backend for the indexer's own contract calls (ERC-165
    /// classification and metadata), which depend on contract code and
    /// would otherwise stall a staged sync: when a past block's state isn't
    /// exact yet, they run against the latest state.
    pub fn for_indexing(provider: P, evm_config: E, store: Arc<ChainStore>, status: Arc<ChainStatus>) -> Self {
        Self { provider, evm_config, store, status, latest_when_pending: true, first_state: 0 }
    }

    /// For a chain whose node starts from a state at block `first`: blocks before it have no
    /// state to read (their history is imported).
    pub fn with_first_state(mut self, first: u64) -> Self {
        self.first_state = first;
        self
    }
}

fn internal(e: impl std::fmt::Display) -> BackendError {
    BackendError::Internal(e.to_string())
}

impl<P, E> RethBackend<P, E>
where
    P: StateProviderFactory
        + BlockHashReader
        + BlockNumReader
        + BlockIdReader
        + StageCheckpointReader
        + Clone
        + Send
        + Sync
        + 'static,
{
    /// The block a reference means, as (number, hash).
    fn resolve(&self, at: BlockRef) -> Result<(u64, B256), BackendError> {
        match at {
            BlockRef::IndexedHead => {
                let state = self.store.hot().sync_state().map_err(internal)?;
                match state {
                    Some(s) if s.last_hash != B256::ZERO => Ok((s.last_block, s.last_hash)),
                    _ => Err(BackendError::Unavailable("no blocks indexed yet".to_owned())),
                }
            }
            BlockRef::Number(n) => match self.provider.block_hash(n).map_err(internal)? {
                Some(hash) => Ok((n, hash)),
                None => Err(BackendError::Unavailable(format!("block {n} is not known to the node"))),
            },
            BlockRef::Hash(hash) => match self.provider.block_number(hash).map_err(internal)? {
                Some(n) => Ok((n, hash)),
                None => Err(BackendError::Unavailable(format!("block {hash} is not known to the node"))),
            },
            BlockRef::Finalized => match self.provider.finalized_block_num_hash().map_err(internal)? {
                Some(block) => Ok((block.number, block.hash)),
                None => Err(BackendError::Unavailable("the node has no finalized block yet".to_owned())),
            },
        }
    }

    /// The state after block `number` (`hash`).
    fn state_at(&self, number: u64, hash: B256) -> Result<StateProviderBox, BackendError> {
        if number < self.first_state {
            return Err(BackendError::Unavailable(format!(
                "block {number} is before block {}, the node's first state: its history is imported, without state",
                self.first_state
            )));
        }
        let unavailable = |e: ProviderError| BackendError::Unavailable(format!("state at block {number}: {e}"));
        let frontiers = Frontiers::read(&self.provider).map_err(internal)?;
        match frontiers.state_at(number) {
            StateAt::History => self.provider.state_by_block_hash(hash).map_err(unavailable),
            StateAt::Latest => self.provider.latest().map_err(unavailable),
            StateAt::Pending if self.latest_when_pending => self.provider.latest().map_err(unavailable),
            StateAt::Pending => Err(BackendError::Unavailable(format!(
                "state at block {number} isn't readable until the node finishes indexing history to block {}",
                frontiers.executed
            ))),
        }
    }
}

/// Runs blocking provider reads off the async runtime.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, BackendError> + Send + 'static,
) -> Result<T, BackendError> {
    tokio::task::spawn_blocking(f).await.map_err(internal)?
}

/// Runs a read-only call on `state` in `header`'s block environment, from the zero address with
/// the block's gas limit (30M at most) and no gas price, with the account and fee checks
/// `eth_call` skips: what `eth_call` does for a view function.
fn run_call<E>(
    evm_config: &E,
    header: &<E::Primitives as NodePrimitives>::BlockHeader,
    state: StateProviderBox,
    to: Address,
    data: Bytes,
) -> Result<CallOutcome, BackendError>
where
    E: ConfigureEvm,
    TxEnvFor<E>: FromRecoveredTx<CallTx>,
{
    let mut env = evm_config.evm_env(header).map_err(internal)?;
    let version = env.version_mut();
    version.features.remove(
        EvmFeatures::BLOCK_GAS_LIMIT_CHECK
            | EvmFeatures::EIP3607
            | EvmFeatures::BASE_FEE_CHECK
            | EvmFeatures::FEE_CHARGE
            | EvmFeatures::BALANCE_CHECK
            | EvmFeatures::BALANCE_TOP_UP
            | EvmFeatures::NONCE_CHECK,
    );
    // EIP-7825's cap; under Amsterdam's EIP-8037 it caps only
    // execution gas, so it stays.
    if !version.feature(EvmFeatures::EIP8037) {
        version.tx_gas_limit_cap = u64::MAX;
    }
    // The EVM takes the sender as given and never checks the
    // signature.
    let gas_limit = header.gas_limit().min(CALL_GAS);
    let tx = TxLegacy { to: TxKind::Call(to), input: data, gas_limit, ..Default::default() };
    let tx = CallTx::Legacy(Signed::new_unhashed(tx, Signature::new(U256::ZERO, U256::ZERO, false)));
    let tx = evm_config.tx_env(Recovered::new_unchecked(tx, Address::ZERO));
    let mut evm = evm_config.evm_with_env(StateProviderDatabase::new(state.into_evm_state_provider()), env);
    let result = evm.transact_result(&tx).map_err(internal)?;
    Ok(if result.is_success() {
        CallOutcome::Success(result.output)
    } else if result.is_revert() {
        CallOutcome::Revert(result.output)
    } else {
        CallOutcome::Revert(Bytes::new())
    })
}

/// Read-only calls against one block's state, whatever block they name: a chain's first state
/// before its node runs (a history import's check), on a provider opened for it.
pub struct StateCaller<P, E> {
    provider: P,
    evm_config: E,
    block: u64,
}

impl<P, E> StateCaller<P, E> {
    pub fn new(provider: P, evm_config: E, block: u64) -> Self {
        Self { provider, evm_config, block }
    }
}

#[async_trait]
impl<P, E> ContractCaller for StateCaller<P, E>
where
    P: StateProviderFactory
        + BlockNumReader
        + HeaderProvider<Header = <E::Primitives as NodePrimitives>::BlockHeader>
        + Clone
        + Send
        + Sync
        + 'static,
    E: ConfigureEvm + 'static,
    TxEnvFor<E>: FromRecoveredTx<CallTx>,
{
    async fn call(&self, to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        let (provider, evm_config, block) = (self.provider.clone(), self.evm_config.clone(), self.block);
        blocking(move || {
            let header = provider
                .header_by_number(block)
                .map_err(internal)?
                .ok_or_else(|| BackendError::Unavailable(format!("no header for block {block}")))?;
            let unavailable = |e: ProviderError| BackendError::Unavailable(format!("state at block {block}: {e}"));
            let state = if provider.best_block_number().map_err(internal)? == block {
                provider.latest().map_err(unavailable)?
            } else {
                provider.history_by_block_number(block).map_err(unavailable)?
            };
            run_call(&evm_config, &header, state, to, data)
        })
        .await
    }
}

#[async_trait]
impl<P, E> ContractCaller for RethBackend<P, E>
where
    P: StateProviderFactory
        + BlockHashReader
        + BlockNumReader
        + StageCheckpointReader
        + HeaderProvider<Header = <E::Primitives as NodePrimitives>::BlockHeader>
        + Clone
        + Send
        + Sync
        + 'static,
    E: ConfigureEvm + 'static,
    TxEnvFor<E>: FromRecoveredTx<CallTx>,
{
    /// Runs the call from the zero address with the block's gas limit (30M
    /// at most) and no gas price, against the state after block `at` and in that block's
    /// environment, with the account and fee checks `eth_call` skips. That
    /// is what `eth_call` does for a view function.
    async fn call(&self, to: Address, data: Bytes, at: BlockRef) -> Result<CallOutcome, BackendError> {
        let (number, hash) = self.resolve(at)?;
        let state = self.state_at(number, hash)?;
        let header = self
            .provider
            .header(hash)
            .map_err(internal)?
            .ok_or_else(|| BackendError::Unavailable(format!("no header for {hash}")))?;
        let evm_config = self.evm_config.clone();
        blocking(move || run_call(&evm_config, &header, state, to, data)).await
    }
}

#[async_trait]
impl<P, E> ChainBackend for RethBackend<P, E>
where
    P: StateProviderFactory
        + DatabaseProviderFactory<Provider: BlockNumReader>
        + ChangeSetReader
        + BlockHashReader
        + BlockNumReader
        + StageCheckpointReader
        + HeaderProvider<Header = <E::Primitives as NodePrimitives>::BlockHeader>
        + Clone
        + Send
        + Sync
        + 'static,
    E: ConfigureEvm + 'static,
    TxEnvFor<E>: FromRecoveredTx<CallTx>,
{
    fn accounts(&self) -> Option<Arc<dyn megarpc_types::AccountSource>> {
        Some(Arc::new(crate::accounts::RethAccounts::new(self.provider.clone())))
    }

    async fn native_balance(&self, owner: Address, at: BlockRef) -> Result<BalanceAt, BackendError> {
        let (block_number, hash) = self.resolve(at)?;
        let state = self.state_at(block_number, hash)?;
        let balance = blocking(move || {
            Ok(state.basic_account(&owner).map_err(internal)?.map_or(U256::ZERO, |account| account.balance))
        })
        .await?;
        Ok(BalanceAt { balance, block_number })
    }

    /// Healthy while the indexer runs and keeps within [`MAX_LAG`] blocks
    /// of what the node has executed.
    fn health(&self) -> ChainHealth {
        if let Some(error) = self.status.error() {
            return ChainHealth { healthy: false, detail: format!("indexer stopped: {error}") };
        }
        if let Some(problem) = self.status.head_problem() {
            return ChainHealth { healthy: false, detail: problem };
        }
        let indexed = self.status.indexed();
        match self.provider.best_block_number() {
            Ok(node) if node > indexed + MAX_LAG => {
                ChainHealth { healthy: false, detail: format!("indexed {indexed}, {} behind the node", node - indexed) }
            }
            Ok(node) => {
                let mut detail = format!("indexed {indexed} of {node} executed");
                if let Some(trust) = self.status.trust() {
                    detail.push_str("; ");
                    detail.push_str(&trust);
                }
                ChainHealth { healthy: true, detail }
            }
            Err(e) => ChainHealth { healthy: false, detail: format!("node: {e}") },
        }
    }
}
