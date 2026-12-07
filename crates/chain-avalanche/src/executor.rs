//! Executing C-Chain blocks as SAE's `saexec.Execute` does, on evm2's Ethereum executor with
//! [`crate::evm`]'s EVM:
//!
//! 1. before the transactions, EIP-4788's ring buffer written directly when the contract is
//!    deployed with its canonical code (libevm's `SetBeaconBlockRoot`; there's no system call),
//!    and at the first Durango block the Warp precompile's account given a nonce and code;
//! 2. the transactions, at the header's base fee before Helicon and at the gas clock's after it
//!    ([`crate::gastime`]; the caller sets it in the environment);
//! 3. the atomic transactions as end-of-block operations ([`crate::atomic`]): each one's AVAX
//!    debits (with nonce bumps) and credits in turn, then every one's multicoin moves.
//!
//! No block rewards, withdrawals, requests or blob gas.

use std::sync::Arc;

use alloy_eips::eip7685::Requests;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, B256, U256, address, b256};
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::{self as evm2_eth, EthBlockRules, EthTransactionResultWithState};
use evm2::block::{BlockExecutionOutput as Evm2Output, BlockExecutionResult};
use evm2::bytecode::Bytecode;
use evm2::env::BlockEnvExt;
use evm2::evm::{AccountInfo, Bal, DynDatabase, PendingState};
use evm2::{EvmTypes, TxResult, Version};
use reth_ethereum_primitives::{Receipt, TransactionSigned, TxType};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockExecutorFactory, ExecutorTx, GasOutput,
    InternalBlockExecutionError, ReceiptBuilderCtx, RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::{EthEvmEnv, EvmFactory};

use crate::atomic::{AtomicTx, Unsigned};
use crate::chainspec::{AvalancheChain, Fork, Rules};
use crate::clocks::{Executed, GasClocks};
use crate::evm::{AvalancheBlockExt, AvalancheEvmFactory, AvalancheEvmTypes, AvalancheSpecId, asset_key};
use crate::gastime;
use crate::header::AvalancheHeader;
use crate::warp;

/// EIP-4788's contract, and the code hash libevm requires of it (`beaconRootsCodeHash`).
pub const BEACON_ROOTS_ADDRESS: Address = address!("0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
pub const BEACON_ROOTS_CODE_HASH: B256 = b256!("0xf57acd40259872606d76197ef052f3d35588dadf919ee1f0e3cb9b62d3f4b02c");
const BEACON_ROOTS_BUFFER: u64 = 8191;

pub(crate) fn fail(message: impl std::fmt::Display) -> BlockExecutionError {
    BlockExecutionError::Internal(InternalBlockExecutionError::Other(message.to_string().into()))
}

fn db_error(error: impl std::fmt::Display) -> BlockExecutionError {
    fail(format!("state: {error}"))
}

/// What executing a block needs beyond its transactions.
#[derive(Clone, Debug)]
pub struct AvalancheExecutionCtx {
    pub header: Arc<AvalancheHeader>,
    pub hash: B256,
    /// The parent's record: from Helicon, the gas time whose price the block pays.
    pub parent: Option<Executed>,
    /// The block's atomic transactions, parsed from its ext data.
    pub atomic: Arc<[AtomicTx]>,
    /// Which Warp predicates the block's header says failed.
    pub warp_results: Arc<warp::BlockResults>,
    pub tx_count_hint: Option<usize>,
}

impl AvalancheExecutionCtx {
    /// The context of a block whose ext data parses.
    pub fn new(
        chain: &AvalancheChain,
        header: AvalancheHeader,
        hash: B256,
        parent: Option<Executed>,
    ) -> Result<Self, crate::codec::CodecError> {
        let h = &header.inner;
        let rules = chain.rules(h.timestamp);
        let atomic = atomic_txs(chain, h.timestamp, &header.ext_data)?;
        let warp_results = Arc::new(warp::BlockResults::from_extra(&h.extra_data, rules.fortuna, rules.helicon));
        Ok(Self { header: Arc::new(header), hash, parent, atomic, warp_results, tx_count_hint: None })
    }

    fn number(&self) -> u64 {
        self.header.inner.number
    }
}

/// A block's base fee: its header's (worst-case) before Helicon, its parent's executed gas time's
/// price at its time after.
pub fn base_fee(
    chain: &AvalancheChain,
    header: &AvalancheHeader,
    parent: Option<&Executed>,
) -> Result<u64, BlockExecutionError> {
    if !chain.is_active(Fork::Helicon, header.inner.timestamp) {
        return Ok(header.inner.base_fee_per_gas.unwrap_or_default());
    }
    let parent =
        parent.ok_or_else(|| fail(format!("block {}'s parent has no executed gas time", header.inner.number)))?;
    let mut clock = parent.gas_time;
    let (unix, nanos) = gastime::block_time(header);
    clock.before_block(unix, nanos);
    Ok(clock.price())
}

/// The EVM environment of a block at `base_fee`: its header's (worst-case) fee before Helicon,
/// the gas clock's after. `DIFFICULTY` reads the difficulty (1) before Durango and the randomness
/// (the difficulty again) after.
pub fn evm_env(chain: &AvalancheChain, header: &AvalancheHeader, base_fee: u64) -> EthEvmEnv<AvalancheEvmTypes> {
    let h = &header.inner;
    let rules = chain.rules(h.timestamp);
    let spec = AvalancheSpecId::new(chain.ethereum_spec(h.number, h.timestamp), &rules);
    let block = BlockEnvExt {
        number: U256::from(h.number),
        beneficiary: h.beneficiary,
        timestamp: U256::from(h.timestamp),
        gas_limit: U256::from(h.gas_limit),
        basefee: U256::from(base_fee),
        difficulty: h.difficulty,
        prevrandao: h.difficulty,
        blob_basefee: U256::from(1),
        ext: AvalancheBlockExt { rules, timestamp: h.timestamp },
        ..Default::default()
    };
    let mut version = Version::new(spec.into());
    version.chain_id = chain.chain_id;
    EthEvmEnv::new_with_version(spec, block, version)
}

/// Builds receipts from evm2's execution results, as reth's Ethereum builder does.
#[derive(Clone, Copy, Debug, Default)]
pub struct AvalancheReceiptBuilder;

impl evm2::block::ReceiptBuilder for AvalancheReceiptBuilder {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;

    fn build_receipt<T: EvmTypes>(&self, ctx: ReceiptBuilderCtx<TxType, TxResult<T>>) -> Receipt {
        let ReceiptBuilderCtx { tx_type, result, cumulative_gas_used } = ctx;
        Receipt { tx_type, success: result.status, cumulative_gas_used, logs: result.logs }
    }
}

/// The C-Chain block executor.
pub struct AvalancheBlockExecutor<'a> {
    inner: evm2_eth::EthBlockExecutor<'a, AvalancheEvmTypes, AvalancheReceiptBuilder>,
    chain: &'a AvalancheChain,
    ctx: AvalancheExecutionCtx,
    rules: Rules,
    /// Gas the atomic transactions consumed (SAE's clock counts it).
    pub atomic_gas: u64,
    clocks: Option<&'a dyn GasClocks>,
}

impl std::fmt::Debug for AvalancheBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvalancheBlockExecutor").field("block", &self.ctx.number()).finish_non_exhaustive()
    }
}

impl AvalancheBlockExecutor<'_> {
    fn account(&mut self, address: &Address) -> Result<Option<AccountInfo>, BlockExecutionError> {
        self.inner.evm.read_account_info(address).map_err(db_error)
    }

    fn storage(&mut self, address: &Address, key: U256) -> Result<U256, BlockExecutionError> {
        self.inner.evm.state_mut().read_committed_storage(address, &key).map_err(db_error)
    }

    /// Writes the EIP-4788 ring buffer (libevm's `SetBeaconBlockRoot`).
    fn set_beacon_root(&mut self) -> Result<(), BlockExecutionError> {
        let Some(root) = self.ctx.header.inner.parent_beacon_block_root else { return Ok(()) };
        let account = self.account(&BEACON_ROOTS_ADDRESS)?;
        if account.as_ref().is_none_or(|a| a.code_hash != BEACON_ROOTS_CODE_HASH) {
            return Ok(());
        }
        let time = self.ctx.header.inner.timestamp;
        let time_index = U256::from(time % BEACON_ROOTS_BUFFER);
        let root_index = U256::from(time % BEACON_ROOTS_BUFFER + BEACON_ROOTS_BUFFER);
        let mut state = PendingState::default();
        let (time_before, root_before) =
            (self.storage(&BEACON_ROOTS_ADDRESS, time_index)?, self.storage(&BEACON_ROOTS_ADDRESS, root_index)?);
        // evm2's pending state takes the (unchanged) account before its storage.
        state.insert_account(BEACON_ROOTS_ADDRESS, account.clone(), account);
        state.insert_storage(BEACON_ROOTS_ADDRESS, time_index, time_before, U256::from(time));
        state.insert_storage(BEACON_ROOTS_ADDRESS, root_index, root_before, U256::from_be_bytes(root.0));
        self.inner.commit_pending_state(&state);
        Ok(())
    }

    /// Gives the Warp precompile's account a nonce and code at the first Durango block
    /// (`activatePrecompile`), so it isn't empty.
    fn activate_warp(&mut self) -> Result<(), BlockExecutionError> {
        if self.ctx.number() != self.chain.durango_block {
            return Ok(());
        }
        let before = self.account(&warp::ADDRESS)?;
        let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
        after.nonce = 1;
        let code = Bytecode::new_raw(vec![0x01].into());
        after.code_hash = code.hash_slow();
        after.code = Some(code);
        let mut state = PendingState::default();
        state.insert_account(warp::ADDRESS, before, Some(after));
        self.inner.commit_pending_state(&state);
        Ok(())
    }

    /// Applies the atomic transactions (`EndOfBlockOps`, then `FinishExecutingBlock`).
    fn apply_atomic(&mut self) -> Result<(), BlockExecutionError> {
        let avax = self.chain.avax_asset_id;
        let atomic = self.ctx.atomic.clone();
        for tx in atomic.iter() {
            let op = tx.op(avax).map_err(|e| fail(format!("atomic tx {}: {e}", tx.id)))?;
            self.atomic_gas += op.gas;
            let mut state = PendingState::default();
            let mut accounts: Vec<(Address, Option<AccountInfo>, AccountInfo)> = Vec::new();
            for (address, (_, amount)) in &op.burn {
                let balance = self.account(address)?.map(|a| a.balance).unwrap_or_default();
                if balance < *amount {
                    return Err(fail(format!("atomic tx {}: {address} has {balance}, debits {amount}", tx.id)));
                }
            }
            for (address, (_, amount)) in &op.burn {
                let before = self.account(address)?;
                let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
                after.nonce = after.nonce.saturating_add(1);
                after.balance -= *amount;
                accounts.push((*address, before, after));
            }
            for (address, amount) in &op.mint {
                let before = match accounts.iter().position(|(a, ..)| a == address) {
                    Some(i) => Some(accounts.remove(i).2),
                    None => self.account(address)?,
                };
                let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
                after.balance = after.balance.checked_add(*amount).ok_or_else(|| fail("balance overflow"))?;
                accounts.push((*address, before, after));
            }
            for (address, before, after) in accounts {
                state.insert_account(address, before, Some(after));
            }
            if !state.is_empty() {
                self.inner.commit_pending_state(&state);
            }
        }
        for tx in atomic.iter() {
            for (address, asset, amount, credit) in tx.non_avax(avax) {
                if amount == 0 {
                    // `AddAssetBalance(0)` only touches the account, and there are no empty
                    // accounts to delete; `SubAssetBalance(0)` does nothing.
                    continue;
                }
                let key = asset_key(asset);
                let before = self.storage(&address, key)?;
                let mut state = PendingState::default();
                let after = if credit {
                    // `MarkHeldXChainAsset`: the account keeps the flag for good.
                    let account = self.account(&address)?;
                    if account.as_ref().is_none_or(|info| info.extension.is_empty()) {
                        let mut flagged = account.clone().unwrap_or_else(AccountInfo::empty);
                        flagged.extension = crate::evm::held_x_chain_asset();
                        state.insert_account(address, account, Some(flagged));
                    }
                    before + U256::from(amount)
                } else {
                    before.checked_sub(U256::from(amount)).ok_or_else(|| {
                        fail(format!("atomic tx {}: {address} has {before} of {asset}, exports {amount}", tx.id))
                    })?
                };
                state.insert_storage(address, key, before, after);
                self.inner.commit_pending_state(&state);
            }
        }
        Ok(())
    }
}

impl<'a> BlockExecutor for AvalancheBlockExecutor<'a> {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm = evm2::Evm<'a, AvalancheEvmTypes>;
    type TransactionResultWithState = EthTransactionResultWithState<AvalancheEvmTypes, TxType>;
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
        self.set_beacon_root()?;
        self.activate_warp()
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
        if matches!(signed.tx_type(), TxType::Eip4844 | TxType::Eip7702) {
            return Err(fail(format!("block {} has a {:?} transaction", self.ctx.number(), signed.tx_type())));
        }
        // The Warp precompile looks up the header's predicate results by transaction hash.
        self.inner.evm.ext_mut().tx_hash = *signed.tx_hash();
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
        let finished = self.finish_avalanche()?;
        Ok((finished.output, None))
    }
}

/// A finished block: its output, and what the C-Chain's own rules add.
#[derive(Debug)]
pub struct Finished {
    pub output: BlockExecutionOutput<Receipt>,
    /// Gas the atomic transactions consumed (SAE's clock counts it).
    pub atomic_gas: u64,
    /// The block's record for the next one.
    pub executed: Executed,
}

impl AvalancheBlockExecutor<'_> {
    /// The block's executed gas time (`saexec`'s gas clock after the block): its header's own
    /// before Helicon, its parent's ticked by the gas it consumed after.
    fn executed_gas_time(&self, consumed: u64) -> Result<gastime::GasTime, BlockExecutionError> {
        let header = &self.ctx.header;
        let fortuna = self.rules.fortuna;
        if !self.rules.helicon {
            return gastime::synchronous(header, fortuna).map_err(fail);
        }
        let parent =
            self.ctx.parent.ok_or_else(|| fail(format!("block {}'s parent has no gas time", self.ctx.number())))?;
        let mut clock = parent.gas_time;
        let (unix, nanos) = gastime::block_time(header);
        clock.before_block(unix, nanos);
        let (target, config) = gastime::config_after(header, fortuna);
        clock.after_block(consumed, target, config).map_err(fail)?;
        Ok(clock)
    }

    /// Checks the header's settlement markers against the recorded gas time of the block they
    /// settle (when there's a record; a node that started later has none for older blocks).
    fn check_settlement(&self) -> Result<(), BlockExecutionError> {
        let settled = self.ctx.header.settled();
        let (Some(clocks), false) = (self.clocks, settled.is_self()) else { return Ok(()) };
        let Some(record) = clocks.get(settled.height) else { return Ok(()) };
        let ours = record.gas_time.settled(settled.height);
        if ours != settled {
            return Err(fail(format!(
                "block {} settles block {} at gas time {settled:?}, executed at {ours:?}",
                self.ctx.number(),
                settled.height
            )));
        }
        Ok(())
    }

    /// Finishes the block: the atomic transactions, then its gas time, checked against its
    /// settlement markers and recorded.
    pub fn finish_avalanche(mut self) -> Result<Finished, BlockExecutionError> {
        self.apply_atomic()?;
        let gas_time = self.executed_gas_time(self.inner.cumulative_gas_used + self.atomic_gas)?;
        self.check_settlement()?;
        let executed = Executed { hash: self.ctx.hash, timestamp: self.ctx.header.inner.timestamp, gas_time };
        // Only Helicon blocks need their parents' records (the first one's parent is the last
        // block before Helicon).
        if let Some(clocks) = self.clocks
            && (self.rules.helicon || self.ctx.number() + 1 == self.chain.helicon_block)
        {
            clocks.put(self.ctx.number(), executed);
        }
        let atomic_gas = self.atomic_gas;
        let inner = self.inner;
        let result = BlockExecutionResult {
            receipts: inner.receipts,
            requests: Requests::default(),
            gas_used: inner.cumulative_gas_used,
            blob_gas_used: 0,
        };
        let output = Evm2Output::new(result, inner.block_state.into_bundle()).into();
        Ok(Finished { output, atomic_gas, executed })
    }
}

/// Creates [`AvalancheBlockExecutor`]s and C-Chain EVMs.
#[derive(Clone, Debug)]
pub struct AvalancheBlockExecutorFactory {
    chain: Arc<AvalancheChain>,
    evm_factory: AvalancheEvmFactory,
    clocks: Option<Arc<dyn GasClocks>>,
}

impl AvalancheBlockExecutorFactory {
    pub fn new(chain: Arc<AvalancheChain>) -> Self {
        Self { chain, evm_factory: AvalancheEvmFactory, clocks: None }
    }

    /// Records executed blocks' gas times in `clocks`, and checks settlement markers against them.
    pub fn with_clocks(mut self, clocks: Arc<dyn GasClocks>) -> Self {
        self.clocks = Some(clocks);
        self
    }

    pub fn clocks(&self) -> Option<&Arc<dyn GasClocks>> {
        self.clocks.as_ref()
    }

    pub fn chain(&self) -> &Arc<AvalancheChain> {
        &self.chain
    }
}

impl BlockExecutorFactory for AvalancheBlockExecutorFactory {
    type EvmFactory = AvalancheEvmFactory;
    type EvmTypes = AvalancheEvmTypes;
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm<'a> = evm2::Evm<'a, AvalancheEvmTypes>;
    type EvmEnv = EthEvmEnv<AvalancheEvmTypes>;
    type ExecutionCtx<'a>
        = AvalancheExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = AvalancheBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, mut evm: Self::Evm<'a>, ctx: AvalancheExecutionCtx) -> AvalancheBlockExecutor<'a>
    where
        Self: 'a,
    {
        let rules = evm.block().ext.rules;
        let ext = evm.ext_mut();
        ext.network_id = self.chain.network_id;
        ext.blockchain_id = self.chain.blockchain_id;
        ext.warp_results = ctx.warp_results.clone();
        let block_rules = EthBlockRules {
            base_block_reward: None,
            dao_fork_transition: false,
            deposit_contract_address: None,
            max_blob_gas_per_block: None,
        };
        let inner_ctx = evm2_eth::EthBlockExecutionCtx {
            tx_count_hint: ctx.tx_count_hint,
            parent_hash: ctx.header.inner.parent_hash,
            parent_beacon_block_root: None,
            ommers: std::borrow::Cow::Borrowed(&[]),
            withdrawals: None,
        };
        AvalancheBlockExecutor {
            inner: evm2_eth::EthBlockExecutor::new(evm, inner_ctx, block_rules, AvalancheReceiptBuilder),
            chain: &self.chain,
            ctx,
            rules,
            atomic_gas: 0,
            clocks: self.clocks.as_deref(),
        }
    }

    fn evm_factory(&self) -> &AvalancheEvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<AvalancheEvmTypes>) -> evm2::Evm<'a, AvalancheEvmTypes>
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

/// The atomic transactions a block's ext data holds (a list from Apricot Phase 5).
pub fn atomic_txs(
    chain: &AvalancheChain,
    timestamp: u64,
    ext_data: &[u8],
) -> Result<Arc<[AtomicTx]>, crate::codec::CodecError> {
    Ok(crate::atomic::parse(ext_data, chain.is_active(Fork::ApricotPhase5, timestamp))?.into())
}

/// Every address an atomic transaction moves AVAX for, credited or debited.
pub fn atomic_addresses(txs: &[AtomicTx]) -> Vec<Address> {
    let mut out = Vec::new();
    for tx in txs {
        match &tx.unsigned {
            Unsigned::Import { outputs, .. } => out.extend(outputs.iter().map(|o| o.address)),
            Unsigned::Export { inputs, .. } => out.extend(inputs.iter().map(|i| i.address)),
        }
    }
    out.sort();
    out.dedup();
    out
}
