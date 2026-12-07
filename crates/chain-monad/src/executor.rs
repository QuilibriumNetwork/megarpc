//! Monad's block executor on evm2's Ethereum block executor (`execute_block_header.cpp`,
//! `block_hash_history.cpp` of monad v0.16.7): before the transactions, the EIP-2935 history
//! contract is deployed if missing (from Prague) and, from SIX, given the parent's hash; the
//! parent beacon root goes straight into EIP-4788's storage when that account exists (no system
//! call). Receipts are Ethereum's.

use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::eip7685::Requests;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, B256, U256, address, b256, hex};
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::{self as evm2_eth, EthBlockRules, EthTransactionResultWithState};
use evm2::block::{BlockExecutionOutput as Evm2Output, BlockExecutionResult};
use evm2::bytecode::Bytecode;
use evm2::env::BlockEnvExt;
use evm2::evm::{AccountInfo, Bal, DynDatabase, HISTORY_STORAGE_ADDRESS, PendingState};
use evm2::{EvmTypes, TxResult};
use reth_ethereum_primitives::{Receipt, TransactionSigned, TxType};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockExecutorFactory, ExecutorTx, GasOutput,
    InternalBlockExecutionError, ReceiptBuilderCtx, RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::{EthEvmEnv, EvmFactory};

use crate::chainspec::{MonadChain, Revision};
use crate::evm::{MonadBlockExt, MonadEvmFactory, MonadEvmTypes, MonadSpecId, version_of};
use crate::reserve::ChainContext;

pub(crate) fn fail(message: impl std::fmt::Display) -> BlockExecutionError {
    BlockExecutionError::Internal(InternalBlockExecutionError::Other(message.to_string().into()))
}

fn db_error(error: impl std::fmt::Display) -> BlockExecutionError {
    fail(format!("state: {error}"))
}

/// EIP-4788's ring buffer.
pub const BEACON_ROOTS_ADDRESS: Address = address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
pub const HISTORY_BUFFER_LENGTH: u64 = 8191;

/// EIP-2935's contract (`BLOCK_HISTORY_CODE`), and its hash.
pub const BLOCK_HISTORY_CODE: [u8; 83] = hex!(
    "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500"
);
pub const BLOCK_HISTORY_CODE_HASH: B256 = b256!("0x6e49e66782037c0555897870e29fa5e552daf4719552131a0abce779daec0a5d");

/// What executing a block needs beyond its header and transactions: who sent and authorized in it
/// and the two blocks before (for the reserve balance, from FOUR).
#[derive(Clone, Debug)]
pub struct MonadExecutionCtx {
    pub parent_hash: B256,
    pub number: u64,
    pub timestamp: u64,
    pub parent_beacon_block_root: Option<B256>,
    pub tx_count_hint: Option<usize>,
    pub chain_ctx: Arc<ChainContext>,
}

impl MonadExecutionCtx {
    pub fn for_header(header: &Header, tx_count: usize, chain_ctx: Arc<ChainContext>) -> Self {
        Self {
            parent_hash: header.parent_hash,
            number: header.number,
            timestamp: header.timestamp,
            parent_beacon_block_root: header.parent_beacon_block_root,
            tx_count_hint: Some(tx_count),
            chain_ctx,
        }
    }
}

/// The EVM environment of a block: its revision's spec and version (by timestamp).
pub fn evm_env(chain: &MonadChain, header: &Header) -> EthEvmEnv<MonadEvmTypes> {
    let revision = chain.revision(header.timestamp);
    let block = BlockEnvExt {
        number: U256::from(header.number),
        beneficiary: header.beneficiary,
        timestamp: U256::from(header.timestamp),
        gas_limit: U256::from(header.gas_limit),
        basefee: U256::from(header.base_fee_per_gas.unwrap_or_default()),
        difficulty: header.difficulty,
        prevrandao: header.mix_hash.into(),
        blob_basefee: U256::from(1),
        ext: MonadBlockExt { revision },
        ..Default::default()
    };
    EthEvmEnv::new_with_version(MonadSpecId::of(revision), block, version_of(chain, revision))
}

/// Builds Ethereum receipts from evm2's execution results.
#[derive(Clone, Copy, Debug, Default)]
pub struct MonadReceiptBuilder;

impl evm2::block::ReceiptBuilder for MonadReceiptBuilder {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;

    fn build_receipt<T: EvmTypes>(&self, ctx: ReceiptBuilderCtx<TxType, TxResult<T>>) -> Receipt {
        let ReceiptBuilderCtx { tx_type, result, cumulative_gas_used } = ctx;
        Receipt { tx_type, success: result.status, cumulative_gas_used, logs: result.logs }
    }
}

/// The Monad block executor.
pub struct MonadBlockExecutor<'a> {
    inner: evm2_eth::EthBlockExecutor<'a, MonadEvmTypes, MonadReceiptBuilder>,
    ctx: MonadExecutionCtx,
    revision: Revision,
}

impl std::fmt::Debug for MonadBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonadBlockExecutor").field("block", &self.ctx.number).finish_non_exhaustive()
    }
}

impl MonadBlockExecutor<'_> {
    fn account(&mut self, address: &Address) -> Result<Option<AccountInfo>, BlockExecutionError> {
        self.inner.evm.read_account_info(address).map_err(db_error)
    }

    fn storage(&mut self, address: &Address, key: U256) -> Result<U256, BlockExecutionError> {
        self.inner.evm.state_mut().read_committed_storage(address, &key).map_err(db_error)
    }

    /// Deploys EIP-2935's contract where the address has neither code nor nonce (from Prague), and
    /// on Monad from SIX puts its code back if it differs (`deploy_block_hash_history_contract`).
    fn deploy_history_contract(&mut self) -> Result<(), BlockExecutionError> {
        if self.revision.rules().eth < crate::chainspec::EthRevision::Prague {
            return Ok(());
        }
        let before = self.account(&HISTORY_STORAGE_ADDRESS)?;
        let has_code_or_nonce = before.as_ref().is_some_and(|a| a.nonce != 0 || !a.is_empty_code_hash());
        let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
        if !has_code_or_nonce {
            after.nonce = 1;
        } else if !self.revision.rules().history_storage || after.code_hash == BLOCK_HISTORY_CODE_HASH {
            return Ok(());
        }
        let code = Bytecode::new_raw(BLOCK_HISTORY_CODE.to_vec().into());
        after.code_hash = code.hash_slow();
        after.code = Some(code);
        let mut state = PendingState::default();
        state.insert_account(HISTORY_STORAGE_ADDRESS, before, Some(after));
        self.inner.commit_pending_state(&state);
        Ok(())
    }

    /// Stores the parent's hash in EIP-2935's ring buffer (from SIX; `set_block_hash_history`).
    fn set_block_hash_history(&mut self) -> Result<(), BlockExecutionError> {
        if !self.revision.rules().history_storage || self.ctx.number == 0 {
            return Ok(());
        }
        let account = self.account(&HISTORY_STORAGE_ADDRESS)?;
        if account.as_ref().is_none_or(|a| a.code_hash != BLOCK_HISTORY_CODE_HASH) {
            return Ok(());
        }
        let index = U256::from((self.ctx.number - 1) % HISTORY_BUFFER_LENGTH);
        let before = self.storage(&HISTORY_STORAGE_ADDRESS, index)?;
        let mut state = PendingState::default();
        state.insert_account(HISTORY_STORAGE_ADDRESS, account.clone(), account);
        state.insert_storage(HISTORY_STORAGE_ADDRESS, index, before, U256::from_be_bytes(self.ctx.parent_hash.0));
        self.inner.commit_pending_state(&state);
        Ok(())
    }

    /// Clears the staking contract's proposer before the block (`execute_block_prelude`, from
    /// FIVE, when the contract exists).
    fn staking_prelude(&mut self) -> Result<(), BlockExecutionError> {
        if self.revision < Revision::Five {
            return Ok(());
        }
        let account = self.account(&crate::staking::STAKING_CA)?;
        if account.is_none() {
            return Ok(());
        }
        let key = crate::staking::storage::vars::PROPOSER_VAL_ID;
        let before = self.storage(&crate::staking::STAKING_CA, key)?;
        if before.is_zero() {
            return Ok(());
        }
        let mut state = PendingState::default();
        state.insert_account(crate::staking::STAKING_CA, account.clone(), account);
        state.insert_storage(crate::staking::STAKING_CA, key, before, U256::ZERO);
        self.inner.commit_pending_state(&state);
        Ok(())
    }

    /// Writes EIP-4788's ring buffer when its account exists (`set_beacon_root`).
    fn set_beacon_root(&mut self) -> Result<(), BlockExecutionError> {
        let Some(root) = self.ctx.parent_beacon_block_root else { return Ok(()) };
        let account = self.account(&BEACON_ROOTS_ADDRESS)?;
        if account.is_none() {
            return Ok(());
        }
        let time = self.ctx.timestamp;
        let time_index = U256::from(time % HISTORY_BUFFER_LENGTH);
        let root_index = U256::from(time % HISTORY_BUFFER_LENGTH + HISTORY_BUFFER_LENGTH);
        let (time_before, root_before) =
            (self.storage(&BEACON_ROOTS_ADDRESS, time_index)?, self.storage(&BEACON_ROOTS_ADDRESS, root_index)?);
        let mut state = PendingState::default();
        state.insert_account(BEACON_ROOTS_ADDRESS, account.clone(), account);
        state.insert_storage(BEACON_ROOTS_ADDRESS, time_index, time_before, U256::from(time));
        state.insert_storage(BEACON_ROOTS_ADDRESS, root_index, root_before, U256::from_be_bytes(root.0));
        self.inner.commit_pending_state(&state);
        Ok(())
    }
}

impl<'a> BlockExecutor for MonadBlockExecutor<'a> {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm = evm2::Evm<'a, MonadEvmTypes>;
    type TransactionResultWithState = EthTransactionResultWithState<MonadEvmTypes, TxType>;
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

    fn convert_block_access_list(block_access_list: &BlockAccessList) -> Result<Bal, BlockExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other)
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

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        self.deploy_history_contract()?;
        self.set_block_hash_history()?;
        self.set_beacon_root()?;
        self.staking_prelude()
    }

    fn into_state(self) -> reth_evm::BundleState {
        self.inner.into_state()
    }

    fn validate_transaction_gas_limit(&mut self, gas_limit: u64) -> Result<(), BlockExecutionError> {
        self.inner.validate_transaction_gas_limit(gas_limit)
    }

    fn execute_transaction_without_commit(
        &mut self,
        transaction: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        let (tx_env, tx) = transaction.into_parts();
        let signed: &TransactionSigned = tx.tx();
        if signed.tx_type() == TxType::Eip4844 {
            return Err(fail(format!("block {} has a blob transaction", self.ctx.number)));
        }
        // The reserve balance looks the transaction up in the block's context by index.
        self.inner.evm.ext_mut().tx_index = self.inner.receipts.len();
        self.inner.execute_transaction_without_commit((tx_env, signed))
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<GasOutput, BlockExecutionError> {
        self.inner.commit_transaction(output)
    }

    fn receipts(&self) -> &[Receipt] {
        &self.inner.receipts
    }

    fn finish_with_block_access_list(
        self,
    ) -> Result<(BlockExecutionOutput<Receipt>, Option<BlockAccessList>), BlockExecutionError> {
        let inner = self.inner;
        let result = BlockExecutionResult {
            receipts: inner.receipts,
            requests: Requests::default(),
            gas_used: inner.cumulative_gas_used,
            blob_gas_used: 0,
        };
        Ok((Evm2Output::new(result, inner.block_state.into_bundle()).into(), None))
    }
}

/// Creates [`MonadBlockExecutor`]s and Monad EVMs.
#[derive(Clone, Debug)]
pub struct MonadBlockExecutorFactory {
    chain: Arc<MonadChain>,
    evm_factory: MonadEvmFactory,
}

impl MonadBlockExecutorFactory {
    pub fn new(chain: Arc<MonadChain>) -> Self {
        Self { chain, evm_factory: MonadEvmFactory }
    }

    pub fn chain(&self) -> &Arc<MonadChain> {
        &self.chain
    }
}

impl BlockExecutorFactory for MonadBlockExecutorFactory {
    type EvmFactory = MonadEvmFactory;
    type EvmTypes = MonadEvmTypes;
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm<'a> = evm2::Evm<'a, MonadEvmTypes>;
    type EvmEnv = EthEvmEnv<MonadEvmTypes>;
    type ExecutionCtx<'a>
        = MonadExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = MonadBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, mut evm: Self::Evm<'a>, ctx: MonadExecutionCtx) -> MonadBlockExecutor<'a>
    where
        Self: 'a,
    {
        let revision = evm.block().ext.revision;
        evm.ext_mut().ctx = ctx.chain_ctx.clone();
        let rules = EthBlockRules {
            base_block_reward: None,
            dao_fork_transition: false,
            deposit_contract_address: None,
            max_blob_gas_per_block: None,
        };
        let inner_ctx = evm2_eth::EthBlockExecutionCtx {
            tx_count_hint: ctx.tx_count_hint,
            parent_hash: ctx.parent_hash,
            parent_beacon_block_root: None,
            ommers: std::borrow::Cow::Borrowed(&[]),
            withdrawals: None,
        };
        MonadBlockExecutor {
            inner: evm2_eth::EthBlockExecutor::new(evm, inner_ctx, rules, MonadReceiptBuilder),
            ctx,
            revision,
        }
    }

    fn evm_factory(&self) -> &MonadEvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<MonadEvmTypes>) -> evm2::Evm<'a, MonadEvmTypes>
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
