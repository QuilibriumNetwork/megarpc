//! A block's execution on evm2's Ethereum block executor: no pre- or post-block changes (ArbOS's
//! start-block transaction does that work), no rewards, every transaction through ArbOS's
//! transition ([`crate::evm::transition`]).

use std::borrow::Cow;

use alloy_consensus::Header;
use alloy_consensus::transaction::{Recovered, TxHashRef};
use alloy_primitives::{Address, B256, TxHash, U256};
use evm2::block::ethereum::{EthBlockExecutionCtx, EthBlockExecutor, EthBlockRules};
use evm2::block::{BlockExecutionError, BlockExecutionOutput, BlockExecutor as _, ReceiptBuilderCtx};
use evm2::env::BlockEnvExt;
use evm2::evm::DynDatabase;
use evm2::{EvmTypes, TxResult};
use reth_evm_ethereum::EvmFactory as _;

use crate::evm::{ArbBlockExt, ArbEvmFactory, ArbEvmTypes, ArbSpecId, precompile_table, tx_registry, version_of};
use crate::receipt::ArbReceipt;
use crate::tx::ArbTxEnvelope;

impl TxHashRef for ArbTxEnvelope {
    fn tx_hash(&self) -> &TxHash {
        match self {
            Self::Legacy(tx) => tx.hash(),
            Self::Eip2930(tx) => tx.hash(),
            Self::Eip1559(tx) => tx.hash(),
            Self::Eip4844(tx) => tx.hash(),
            Self::Eip7702(tx) => tx.hash(),
            Self::Deposit(tx) => tx.hash_ref(),
            Self::Unsigned(tx) => tx.hash_ref(),
            Self::Contract(tx) => tx.hash_ref(),
            Self::Retry(tx) => tx.hash_ref(),
            Self::SubmitRetryable(tx) => tx.hash_ref(),
            Self::Internal(tx) => tx.hash_ref(),
        }
    }
}

/// Builds Arbitrum receipts.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArbReceiptBuilder;

impl evm2::block::ReceiptBuilder for ArbReceiptBuilder {
    type Transaction = ArbTxEnvelope;
    type Receipt = ArbReceipt;

    fn build_receipt<T: EvmTypes>(
        &self,
        ctx: ReceiptBuilderCtx<<ArbTxEnvelope as alloy_consensus::TransactionEnvelope>::TxType, TxResult<T>>,
    ) -> ArbReceipt {
        let ReceiptBuilderCtx { tx_type, result, cumulative_gas_used } = ctx;
        ArbReceipt { tx_type, success: result.status, cumulative_gas_used, logs: result.logs }
    }
}

/// The ArbOS version a block starts with: the one its parent's header carries.
pub fn arbos_version_of(parent: &Header) -> u64 {
    u64::from_be_bytes(parent.mix_hash[16..24].try_into().expect("eight bytes"))
}

/// The block's environment.
pub fn block_env(header: &Header, arbos: u64) -> evm2::env::BlockEnv<ArbEvmTypes> {
    BlockEnvExt {
        number: U256::from(header.number),
        beneficiary: header.beneficiary,
        timestamp: U256::from(header.timestamp),
        gas_limit: U256::from(header.gas_limit),
        basefee: U256::from(header.base_fee_per_gas.unwrap_or_default()),
        difficulty: header.difficulty,
        // The geth fork's `NewEVMBlockContext`: an Arbitrum header's random is its difficulty
        // (always 1) as a hash, not the mix digest (which carries the send count, the L1 block
        // number and the ArbOS version); PREVRANDAO reads it from the Merge rules (ArbOS 11) on.
        prevrandao: B256::from(header.difficulty).into(),
        blob_basefee: U256::from(1),
        ext: ArbBlockExt { arbos },
        ..Default::default()
    }
}

/// Executes a block's transactions (with their senders) on `db`, its parent's state; the
/// outcome and each transaction's L1 gas.
pub fn execute_block<'a>(
    db: impl DynDatabase + 'a,
    chain_id: u64,
    header: &Header,
    arbos: u64,
    transactions: &[(ArbTxEnvelope, Address)],
) -> Result<(BlockExecutionOutput<ArbReceipt>, Vec<u64>), BlockExecutionError> {
    let spec = ArbSpecId::of(arbos);
    let factory = ArbEvmFactory;
    let mut evm = evm2::Evm::new_with_execution_config(
        factory.execution_config(spec, version_of(chain_id, spec)),
        spec,
        block_env(header, arbos),
        tx_registry(),
        db,
        precompile_table(spec),
    );
    crate::evm::configure(&mut evm);
    let ctx = EthBlockExecutionCtx {
        tx_count_hint: Some(transactions.len()),
        parent_hash: header.parent_hash,
        parent_beacon_block_root: None,
        ommers: Cow::Borrowed(&[]),
        withdrawals: None,
    };
    let rules = EthBlockRules {
        base_block_reward: None,
        dao_fork_transition: false,
        deposit_contract_address: None,
        max_blob_gas_per_block: None,
    };
    let mut executor: EthBlockExecutor<'_, ArbEvmTypes, ArbReceiptBuilder> =
        EthBlockExecutor::new(evm, ctx, rules, ArbReceiptBuilder);
    let mut l1_gas = Vec::with_capacity(transactions.len());
    for (tx, sender) in transactions {
        executor.execute_transaction((Recovered::new_unchecked(tx.clone(), *sender), tx))?;
        l1_gas.push(executor.evm.ext().poster_gas);
    }
    Ok((executor.finish()?, l1_gas))
}

// reth's side: the block executor reth's engine and RPC run, and its factory.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use alloy_eips::eip7685::Requests;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use evm2::block::BlockExecutionResult;
use evm2::block::ethereum::EthTransactionResultWithState;
use evm2::evm::Bal;
use reth_evm::{
    BlockExecutionError as RethExecutionError, BlockExecutionOutput as RethOutput, BlockExecutor as RethExecutor,
    BlockExecutorFactory, ExecutorTx, GasOutput, RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::EthEvmEnv;

use crate::arbos::Move;
use crate::evm::ArbEvmFactory as Factory;
use crate::tx::ArbTxType;

/// Each transaction's movements, a block's worth.
pub type BlockLedger = Vec<Vec<Move>>;

/// The ArbOS movements of each block executed, by number and hash, for the indexer's family.
/// The latest entries inserted are kept, not the latest blocks: the indexer reconciles a block
/// right after re-executing it (its trace), which inserts the block's entry again, while the
/// engine may be inserting blocks thousands ahead; evicting by block number would drop the entry
/// between the two.
#[derive(Clone, Debug, Default)]
pub struct LedgerSink(Arc<Mutex<Ledgers>>);

#[derive(Debug, Default)]
struct Ledgers {
    /// Each block's movements, with the sequence number of its latest insertion.
    blocks: HashMap<(u64, B256), (u64, BlockLedger)>,
    /// Insertions, oldest first: (sequence number, block).
    order: VecDeque<(u64, (u64, B256))>,
    next: u64,
}

/// Entries kept: the most recently inserted.
const LEDGER_ENTRIES: usize = 4096;

impl LedgerSink {
    pub fn insert(&self, number: u64, hash: B256, ledger: BlockLedger) {
        let mut ledgers = self.0.lock().expect("the ledger lock");
        let seq = ledgers.next;
        ledgers.next += 1;
        ledgers.blocks.insert((number, hash), (seq, ledger));
        ledgers.order.push_back((seq, (number, hash)));
        while ledgers.order.len() > LEDGER_ENTRIES {
            let (seq, key) = ledgers.order.pop_front().expect("over capacity");
            // A block inserted again since is kept.
            if ledgers.blocks.get(&key).is_some_and(|(latest, _)| *latest == seq) {
                ledgers.blocks.remove(&key);
            }
        }
    }

    /// A block's movements, each transaction's.
    pub fn get(&self, number: u64, hash: B256) -> Option<BlockLedger> {
        self.0.lock().expect("the ledger lock").blocks.get(&(number, hash)).map(|(_, ledger)| ledger.clone())
    }
}

#[derive(Clone, Debug)]
pub struct ArbExecutionCtx {
    pub parent_hash: B256,
    pub number: u64,
    /// The block's hash, when it's a known block (not one being built).
    pub block_hash: Option<B256>,
    pub tx_count_hint: Option<usize>,
}

impl ArbExecutionCtx {
    pub fn for_block(header: &Header, hash: Option<B256>, tx_count: usize) -> Self {
        Self { parent_hash: header.parent_hash, number: header.number, block_hash: hash, tx_count_hint: Some(tx_count) }
    }
}

/// The environment a block executes in. Its ArbOS version is the one its header carries (where
/// the block ended); the transition reads the running version from ArbOS's state.
pub fn evm_env(chain_id: u64, header: &Header) -> EthEvmEnv<ArbEvmTypes> {
    let arbos = arbos_version_of(header);
    let spec = ArbSpecId::of(arbos);
    EthEvmEnv::new_with_version(spec, block_env(header, arbos), version_of(chain_id, spec))
}

pub struct ArbBlockExecutor<'a> {
    inner: EthBlockExecutor<'a, ArbEvmTypes, ArbReceiptBuilder>,
    ctx: ArbExecutionCtx,
    ledger: Vec<Vec<Move>>,
    sink: Option<LedgerSink>,
}

impl std::fmt::Debug for ArbBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArbBlockExecutor").field("block", &self.ctx.number).finish_non_exhaustive()
    }
}

impl<'a> RethExecutor for ArbBlockExecutor<'a> {
    type Transaction = ArbTxEnvelope;
    type Receipt = ArbReceipt;
    type Evm = evm2::Evm<'a, ArbEvmTypes>;
    type TransactionResultWithState = EthTransactionResultWithState<ArbEvmTypes, ArbTxType>;
    type BlockAccessList = Bal;

    fn evm(&self) -> &Self::Evm {
        &self.inner.evm
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        &mut self.inner.evm
    }

    fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.inner.set_state_hook(hook)
    }

    fn convert_block_access_list(block_access_list: &BlockAccessList) -> Result<Bal, RethExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(RethExecutionError::other)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Bal>) {
        self.inner.set_block_access_list(block_access_list);
    }

    fn set_block_access_index(&mut self, index: BlockAccessIndex) {
        self.inner.set_block_access_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.inner.enable_block_access_list_builder();
    }

    fn take_block_access_list(&mut self) -> Option<BlockAccessList> {
        self.inner.take_block_access_list().map(Into::into)
    }

    /// None: ArbOS's start-block transaction does a block's opening work.
    fn apply_pre_execution_changes(&mut self) -> Result<(), RethExecutionError> {
        Ok(())
    }

    fn into_state(self) -> reth_evm::BundleState {
        self.inner.into_state()
    }

    fn validate_transaction_gas_limit(&mut self, gas_limit: u64) -> Result<(), RethExecutionError> {
        self.inner.validate_transaction_gas_limit(gas_limit)
    }

    fn execute_transaction_without_commit(
        &mut self,
        transaction: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, RethExecutionError> {
        let (tx_env, tx) = transaction.into_parts();
        let signed: &ArbTxEnvelope = tx.tx();
        self.inner.execute_transaction_without_commit((tx_env, signed))
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<GasOutput, RethExecutionError> {
        let gas = self.inner.commit_transaction(output)?;
        self.ledger.push(std::mem::take(&mut self.inner.evm.ext_mut().moves));
        Ok(gas)
    }

    fn receipts(&self) -> &[ArbReceipt] {
        &self.inner.receipts
    }

    fn finish_with_block_access_list(
        self,
    ) -> Result<(RethOutput<ArbReceipt>, Option<BlockAccessList>), RethExecutionError> {
        let Self { inner, ctx, ledger, sink } = self;
        if let (Some(sink), Some(hash)) = (sink, ctx.block_hash) {
            sink.insert(ctx.number, hash, ledger);
        }
        let result = BlockExecutionResult {
            receipts: inner.receipts,
            requests: Requests::default(),
            gas_used: inner.cumulative_gas_used,
            blob_gas_used: 0,
        };
        Ok((BlockExecutionOutput::new(result, inner.block_state.into_bundle()).into(), None))
    }
}

#[derive(Clone, Debug)]
pub struct ArbBlockExecutorFactory {
    chain_id: u64,
    evm_factory: Factory,
    sink: Option<LedgerSink>,
}

impl ArbBlockExecutorFactory {
    pub fn new(chain_id: u64) -> Self {
        Self { chain_id, evm_factory: Factory, sink: None }
    }

    /// Hands each known block's ArbOS movements to `sink`.
    pub fn with_ledger(mut self, sink: LedgerSink) -> Self {
        self.sink = Some(sink);
        self
    }

    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }
}

impl BlockExecutorFactory for ArbBlockExecutorFactory {
    type EvmFactory = Factory;
    type EvmTypes = ArbEvmTypes;
    type Transaction = ArbTxEnvelope;
    type Receipt = ArbReceipt;
    type Evm<'a> = evm2::Evm<'a, ArbEvmTypes>;
    type EvmEnv = EthEvmEnv<ArbEvmTypes>;
    type ExecutionCtx<'a>
        = ArbExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = ArbBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: Self::Evm<'a>, ctx: ArbExecutionCtx) -> ArbBlockExecutor<'a>
    where
        Self: 'a,
    {
        let inner_ctx = EthBlockExecutionCtx {
            tx_count_hint: ctx.tx_count_hint,
            parent_hash: ctx.parent_hash,
            parent_beacon_block_root: None,
            ommers: Cow::Borrowed(&[]),
            withdrawals: None,
        };
        let rules = EthBlockRules {
            base_block_reward: None,
            dao_fork_transition: false,
            deposit_contract_address: None,
            max_blob_gas_per_block: None,
        };
        let ledger = Vec::with_capacity(ctx.tx_count_hint.unwrap_or_default());
        ArbBlockExecutor {
            inner: EthBlockExecutor::new(evm, inner_ctx, rules, ArbReceiptBuilder),
            ctx,
            ledger,
            sink: self.sink.clone(),
        }
    }

    fn evm_factory(&self) -> &Factory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<ArbEvmTypes>) -> evm2::Evm<'a, ArbEvmTypes>
    where
        DB: DynDatabase + 'a,
    {
        let factory = &self.evm_factory;
        let mut evm = evm2::Evm::new_with_execution_config(
            factory.execution_config(env.spec, env.version),
            env.spec,
            env.block,
            factory.tx_registry(env.spec),
            db,
            factory.precompiles(env.spec),
        );
        factory.configure_evm(&mut evm);
        evm
    }
}

#[cfg(test)]
mod ledger_tests {
    use super::*;

    /// A block inserted again (re-executed for its trace) outlives newer blocks inserted after it.
    #[test]
    fn the_ledger_keeps_what_was_inserted_last() {
        let sink = LedgerSink::default();
        let ledger = |n: u64| vec![vec![Move { from: None, to: None, amount: alloy_primitives::U256::from(n) }]];
        sink.insert(1, B256::ZERO, ledger(1));
        for n in 10_000..10_000 + LEDGER_ENTRIES as u64 {
            sink.insert(n, B256::ZERO, ledger(n));
        }
        assert!(sink.get(1, B256::ZERO).is_none(), "evicted once that many came after it");
        sink.insert(1, B256::ZERO, ledger(1));
        for n in 20_000..20_100 {
            sink.insert(n, B256::ZERO, ledger(n));
        }
        assert_eq!(sink.get(1, B256::ZERO), Some(ledger(1)), "kept: inserted again since");
        assert!(sink.get(10_000 + LEDGER_ENTRIES as u64 - 1, B256::ZERO).is_some());
    }
}
