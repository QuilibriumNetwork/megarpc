//! Internal native transfers: value moved by calls inside a transaction,
//! found by re-executing each indexed block with an inspector.
//!
//! A trace worker per chain follows the indexed head, lagging as it needs
//! to. For each block it re-executes the block on its parent's state with
//! [`InternalTransfers`] attached, records the transfers with the block's
//! history, and reconciles every account's native balance change against
//! what the block's transfers, fees and the chain's system rules explain.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::BlockHeader;
use alloy_primitives::{Address, U256};
use evm2::interpreter::{Interpreter, Message, MessageKind, MessageResult};
use evm2::{EvmFeatures, EvmTypes, Inspector, InspectorConfig};
use megarpc_index::IndexPipeline;
use megarpc_store::ChainStore;
use megarpc_types::{ExecutedBlock, InternalTransfer, TransferKind};
use parking_lot::Mutex;
use reth_evm::database::StateProviderDatabase;
use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm, Evm, EvmEnv};
use reth_primitives_traits::{NodePrimitives, RecoveredBlock};
use reth_storage_api::{
    BlockReader, StageCheckpointReader, StateProvider, StateProviderBox, StateProviderFactory, TransactionVariant,
};
use tokio::sync::watch;

use crate::convert::{account_diffs, executed_block};
use crate::family::Family;
use crate::history::{Frontiers, StateAt};

/// How often an idle trace worker checks whether waiting blocks became
/// traceable.
const RECHECK: Duration = Duration::from_secs(5);

/// Native value moved (or destroyed) inside a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moved {
    pub from: Address,
    /// The zero address for a burn.
    pub to: Address,
    pub value: U256,
    pub burn: bool,
}

/// Collects one transaction's internal native transfers. Transfers made in
/// a call frame that reverts are dropped with it, so only value that
/// actually moved is reported.
///
/// Clones share what they collect: one goes into the EVM, another reads
/// each transaction's transfers back out.
#[derive(Clone, Debug, Default)]
pub struct InternalTransfers {
    /// EIP-6780: from Cancun, SELFDESTRUCT only destroys a contract created
    /// in the same transaction.
    cancun: bool,
    /// EIP-8246: from Amsterdam, a contract destroyed with itself as
    /// beneficiary keeps its balance rather than burning it.
    keeps_balance: bool,
    collected: Arc<Mutex<Collected>>,
}

#[derive(Debug, Default)]
struct Collected {
    transfers: Vec<Moved>,
    /// Where each open frame's transfers start in `transfers`.
    frames: Vec<usize>,
    /// Contracts created by the current transaction.
    created: HashSet<Address>,
}

impl Collected {
    fn record(&mut self, from: Address, to: Address, value: U256) {
        if !value.is_zero() && from != to {
            self.transfers.push(Moved { from, to, value, burn: false });
        }
    }

    fn close_frame(&mut self, ok: bool) {
        let start = self.frames.pop().unwrap_or(0);
        if !ok {
            self.transfers.truncate(start);
        }
    }
}

impl InternalTransfers {
    /// For transactions run under `version`'s rules.
    pub fn new(version: &evm2::Version) -> Self {
        Self {
            cancun: version.feature(EvmFeatures::EIP6780),
            keeps_balance: version.feature(EvmFeatures::EIP8246),
            ..Default::default()
        }
    }

    /// The current transaction's transfers, oldest first; resets for the
    /// next transaction.
    pub fn take(&self) -> Vec<Moved> {
        let mut collected = self.collected.lock();
        collected.frames.clear();
        collected.created.clear();
        std::mem::take(&mut collected.transfers)
    }
}

impl<T: EvmTypes> Inspector<T> for InternalTransfers {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::without_steps()
    }

    fn call(&mut self, interp: &mut Interpreter<'_, '_, T>, message: &mut Message<T>) -> Option<MessageResult<T>> {
        let mut collected = self.collected.lock();
        let start = collected.transfers.len();
        collected.frames.push(start);
        // The transaction's own value is its top-level transfer, not an
        // internal one. Only CALL moves value: CALLCODE keeps it with the
        // caller, and DELEGATECALL and STATICCALL carry none.
        if message.depth > interp.host().initial_call_depth() && message.kind == MessageKind::Call {
            collected.record(message.caller, message.destination, message.value);
        }
        None
    }

    fn call_end(&mut self, _interp: &mut Interpreter<'_, '_, T>, _message: &Message<T>, result: &mut MessageResult<T>) {
        self.collected.lock().close_frame(result.is_success());
    }

    fn create(&mut self, interp: &mut Interpreter<'_, '_, T>, message: &mut Message<T>) -> Option<MessageResult<T>> {
        let mut collected = self.collected.lock();
        let start = collected.transfers.len();
        collected.frames.push(start);
        if message.depth > interp.host().initial_call_depth() {
            collected.record(message.caller, message.destination, message.value);
        }
        None
    }

    fn create_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        let ok = result.is_success();
        let mut collected = self.collected.lock();
        if ok {
            collected.created.insert(message.destination);
        }
        collected.close_frame(ok);
    }

    fn selfdestruct(&mut self, contract: &Address, target: &Address, value: &U256, _host: &mut T::Host<'_>) {
        if value.is_zero() {
            return;
        }
        let mut collected = self.collected.lock();
        if target != contract {
            collected.record(*contract, *target, *value);
        } else if !self.keeps_balance && (!self.cancun || collected.created.contains(contract)) {
            // Destroying itself with itself as beneficiary burns the balance.
            collected.transfers.push(Moved { from: *contract, to: Address::ZERO, value: *value, burn: true });
        }
        // Otherwise (Cancun, not created in this transaction; or Amsterdam)
        // the balance stays and nothing moves.
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    #[error(transparent)]
    Provider(#[from] reth_storage_api::errors::provider::ProviderError),
    #[error(transparent)]
    Execution(#[from] reth_evm::execute::BlockExecutionError),
    #[error(transparent)]
    Convert(#[from] crate::convert::ConvertError),
    #[error("{0}")]
    Evm(String),
}

/// A block re-executed with its internal transfers.
#[derive(Clone, Debug)]
pub struct TracedBlock {
    pub block: ExecutedBlock,
    pub internal: Vec<InternalTransfer>,
}

/// Re-executes a block on its parent's state, recording internal transfers
/// per transaction and the native balance changes of the whole block.
pub fn trace_block<F, P, E>(
    family: &F,
    provider: &P,
    evm_config: &E,
    block: &RecoveredBlock<<F::Primitives as NodePrimitives>::Block>,
) -> Result<TracedBlock, TraceError>
where
    F: Family,
    P: StateProviderFactory,
    E: ConfigureEvm<Primitives = F::Primitives>,
{
    let state = provider.state_by_block_hash(block.header().parent_hash())?;
    trace_block_on(family, state, evm_config, block)
}

/// [`trace_block`] with the parent's state given.
pub fn trace_block_on<F, E>(
    family: &F,
    state: StateProviderBox,
    evm_config: &E,
    block: &RecoveredBlock<<F::Primitives as NodePrimitives>::Block>,
) -> Result<TracedBlock, TraceError>
where
    F: Family,
    E: ConfigureEvm<Primitives = F::Primitives>,
{
    let db = StateProviderDatabase::new(state.into_evm_state_provider());
    let env = evm_config.evm_env(block.header()).map_err(|e| TraceError::Evm(e.to_string()))?;
    let inspector = InternalTransfers::new(env.version());
    let ctx = evm_config.context_for_block(block.sealed_block()).map_err(|e| TraceError::Evm(e.to_string()))?;
    let mut evm = evm_config.evm_with_env(db, env);
    evm.set_inspector(inspector.clone());
    let mut executor = evm_config.block_executor_factory().create_executor(evm, ctx);

    let mut internal = Vec::new();
    executor.apply_pre_execution_changes()?;
    // System calls before the first transaction carry no value.
    inspector.take();
    for (index, tx) in block.transactions_recovered().enumerate() {
        executor.execute_transaction(tx)?;
        internal.extend(inspector.take().into_iter().enumerate().map(|(seq, moved)| InternalTransfer {
            tx_index: index as u32,
            seq: seq as u32,
            from: moved.from,
            to: moved.to,
            value: moved.value,
            burn: moved.burn,
        }));
    }
    let system_credits =
        family.system_credits(block.header(), executor.evm_mut().state_db_mut()).map_err(TraceError::Evm)?;
    let output = executor.finish()?;
    // The block's end: system calls, and on BSC the system transactions deferred to it.
    let at_end = inspector.take();
    if let Some(index) = family.deferred_tx(block) {
        let first = internal.iter().filter(|t| t.tx_index == index as u32).count() as u32;
        internal.extend(at_end.into_iter().enumerate().map(|(seq, moved)| InternalTransfer {
            tx_index: index as u32,
            seq: first + seq as u32,
            from: moved.from,
            to: moved.to,
            value: moved.value,
            burn: moved.burn,
        }));
    }
    let diffs = account_diffs(&output.state, 1)?.pop().unwrap_or_default();
    let block = ExecutedBlock { system_credits, ..executed_block(family, block, &output.result.receipts, diffs) };
    Ok(TracedBlock { block, internal })
}

/// Most blocks traced at once. Each needs only its parent's state, so
/// blocks behind the head trace in parallel.
fn window() -> u64 {
    std::thread::available_parallelism().map_or(4, |n| n.get() as u64).clamp(1, 16)
}

/// Traces indexed block `number` if the node has it with `hash` and can
/// read its parent's state exactly.
fn trace_indexed<F, P, E>(
    family: &F,
    provider: &P,
    evm_config: &E,
    number: u64,
    hash: alloy_primitives::B256,
) -> eyre::Result<Option<TracedBlock>>
where
    F: Family,
    P: StateProviderFactory + BlockReader<Block = <F::Primitives as NodePrimitives>::Block> + StageCheckpointReader,
    E: ConfigureEvm<Primitives = F::Primitives>,
{
    let Some(block) = provider.recovered_block(number.into(), TransactionVariant::WithHash)? else {
        return Ok(None);
    };
    if block.hash() != hash {
        return Ok(None);
    }
    let parent = match Frontiers::read(provider)?.state_at(number - 1) {
        StateAt::History => provider.state_by_block_hash(block.header().parent_hash())?,
        StateAt::Latest => provider.latest()?,
        StateAt::Pending => return Ok(None),
    };
    Ok(Some(trace_block_on(family, parent, evm_config, &block)?))
}

/// Follows the indexed head, tracing each block once.
pub struct TraceWorker<F, P, E> {
    family: Arc<F>,
    provider: P,
    evm_config: E,
    pipeline: Arc<IndexPipeline>,
    indexed: watch::Receiver<u64>,
}

impl<F, P, E> TraceWorker<F, P, E>
where
    F: Family,
    P: StateProviderFactory
        + BlockReader<Block = <F::Primitives as NodePrimitives>::Block>
        + StageCheckpointReader
        + Clone
        + 'static,
    E: ConfigureEvm<Primitives = F::Primitives> + 'static,
{
    pub fn new(
        family: Arc<F>,
        provider: P,
        evm_config: E,
        pipeline: Arc<IndexPipeline>,
        indexed: watch::Receiver<u64>,
    ) -> Self {
        Self { family, provider, evm_config, pipeline, indexed }
    }

    fn store(&self) -> &Arc<ChainStore> {
        self.pipeline.store()
    }

    /// Runs until the indexer stops. Errors are logged and retried, since a
    /// block the node can't re-execute now (state not yet persisted) may be
    /// fine a moment later.
    pub async fn run(mut self) {
        let chain = self.family.chain_id();
        let mut backoff = Duration::from_millis(100);
        loop {
            match self.step().await {
                Ok(true) => backoff = Duration::from_millis(100),
                Ok(false) => {
                    // Wait for the next indexed block, or recheck after a
                    // while: a staged sync run finishing makes blocks we
                    // already indexed traceable without moving the head.
                    if let Ok(Err(_)) = tokio::time::timeout(RECHECK, self.indexed.changed()).await {
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(%chain, error = %e, "tracing internal transfers failed; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }

    /// Traces the indexed blocks after the trace cursor, up to [`WINDOW`]
    /// of them at once, and records them in order. Returns whether any
    /// were recorded.
    pub async fn step(&self) -> eyre::Result<bool> {
        let store = self.store().clone();
        let next = store.trace_cursor()? + 1;
        let mut targets = Vec::new();
        for number in next..next + window() {
            let Some((hash, _)) = store.hot().block_hash(number)? else { break };
            targets.push((number, hash));
        }
        let traces = futures::future::join_all(targets.iter().map(|&(number, hash)| {
            let (family, provider, evm_config) = (self.family.clone(), self.provider.clone(), self.evm_config.clone());
            tokio::task::spawn_blocking(move || trace_indexed(&*family, &provider, &evm_config, number, hash))
        }))
        .await;

        let mut recorded = false;
        for ((number, hash), traced) in targets.into_iter().zip(traces) {
            // A cancelled trace means the runtime is shutting down.
            let Ok(traced) = traced else { return Ok(recorded) };
            // The node may not have an indexed block (yet, or any more after
            // a reorg), or not be able to read its parent's state exactly;
            // stop there and try again once the indexed head moves.
            let Some(TracedBlock { block, internal }) = traced? else { break };
            let transfers: Vec<_> = megarpc_index::parse::transfers(&block, &Default::default(), &internal)
                .into_iter()
                .filter(|t| matches!(t.kind, TransferKind::Internal | TransferKind::Burn))
                .collect();
            if !store.record_internal(number, hash, &transfers)? {
                // Reverted or replaced meanwhile.
                return Ok(recorded);
            }
            self.pipeline.reconcile(&block, &internal)?;
            recorded = true;
        }
        Ok(recorded)
    }
}
