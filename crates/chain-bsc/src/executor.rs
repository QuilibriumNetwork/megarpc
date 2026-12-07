//! Executing BSC blocks (reth-bsc v0.1.4-hotfix's `node/evm/{executor,pre_execution,post_execution}.rs`,
//! MIT, which follow bsc's `consensus/parlia/parlia.go`), on evm2's Ethereum executor:
//!
//! 1. before the transactions: at a breathe block (the first of a UTC day, from Feynman), the
//!    stake hub's elected validators read from the parent's state; before Feynman, the system
//!    contracts the block's forks install; at Prague's block, EIP-2935's history contract
//!    deployed (BSC deploys it rather than waiting for a transaction); from Prague, the parent
//!    hash recorded in it;
//! 2. the user transactions, their fees collected at the system address; system transactions (the
//!    validator's free calls to system contracts, from Cancun all at the block's end) set aside;
//! 3. after them: from Feynman, the system contracts the block's forks install; the genesis
//!    contracts initialized at block 1 and Feynman's contracts at its transition; the in-turn
//!    validator slashed when another signed and it hadn't signed recently; the collected fees
//!    distributed (to the validator, then from it a share to the system reward contract before
//!    Kepler, the rest deposited to the validator contract); from Plato, every 200 blocks, the
//!    finality reward; at a breathe block, the new validator set. Each is a system transaction the
//!    block must carry, in that order (a slash that failed may be absent); none may be left over.
//!
//! What the block's header commits to beyond execution (its seal, the validators of an epoch
//! block, the vote attestation) is the consensus's to check, not the executor's.

use std::collections::VecDeque;
use std::sync::Arc;

use alloy_consensus::{Header, SignableTransaction, Transaction as _, TxLegacy, TxType};
use alloy_eips::eip2935::HISTORY_STORAGE_CODE;
use alloy_eips::eip7685::Requests;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_sol_types::SolCall;
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::{self as evm2_eth, EthBlockRules, EthTransactionResultWithState};
use evm2::block::{BlockExecutionOutput as Evm2Output, BlockExecutionResult};
use evm2::bytecode::Bytecode;
use evm2::env::BlockEnvExt;
use evm2::evm::{AccountInfo, Bal, DynDatabase, HISTORY_STORAGE_ADDRESS, PendingState, SystemTx};
use evm2::{EvmTypes, TxResult};
use reth_ethereum_primitives::{Receipt, TransactionSigned};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockExecutorFactory, ExecutorTx, GasOutput,
    InternalBlockExecutionError, ReceiptBuilderCtx, RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::{EthEvmEnv, EvmFactory};

use crate::chainspec::{BscChain, BscFork};
use crate::evm::{BscEvmFactory, BscEvmTypes, BscSpec, version_at};
use crate::parlia::{DIFF_INTURN, FF_REWARD_DISTRIBUTION_INTERVAL, Snapshot};
use crate::system_contracts::{
    self as sc, SLASH_CONTRACT, STAKE_HUB_CONTRACT, SYSTEM_ADDRESS, SYSTEM_REWARD_CONTRACT, SystemCall,
};

/// Before Kepler, the system reward contract is topped up to at most this much.
const MAX_SYSTEM_REWARD: U256 = alloy_primitives::uint!(100_000_000_000_000_000_000_U256);
/// Before Kepler, `1 / 2^SYSTEM_REWARD_PERCENT` of a block's fees go to the system reward contract.
const SYSTEM_REWARD_PERCENT: usize = 4;
/// A system transaction's gas.
const SYSTEM_TX_GAS: u64 = u64::MAX / 2;

pub(crate) fn fail(message: impl std::fmt::Display) -> BlockExecutionError {
    BlockExecutionError::Internal(InternalBlockExecutionError::Other(message.to_string().into()))
}

fn db_error(error: impl std::fmt::Display) -> BlockExecutionError {
    fail(format!("state: {error}"))
}

/// What executing a block needs beyond its header and transactions: its parent, the Parlia
/// snapshot after the parent, and (on a finality reward block) the validators' vote weights over
/// the reward window.
#[derive(Clone, Debug)]
pub struct BscExecutionCtx {
    pub header: Header,
    pub parent: Header,
    pub snapshot: Snapshot,
    /// From Plato, at every 200th block: the validators (sorted) and their weights.
    pub finality_reward: Option<(Vec<Address>, Vec<U256>)>,
    pub tx_count_hint: Option<usize>,
}

/// Whether `timestamp` starts a new UTC day after `parent_timestamp` (a breathe block).
pub fn is_breathe_block(parent_timestamp: u64, timestamp: u64) -> bool {
    parent_timestamp != 0 && parent_timestamp / 86_400 != timestamp / 86_400
}

/// The EVM environment of a block: its spec and version by BSC's forks, `DIFFICULTY` reading the
/// difficulty, and Cancun's blob parameters from Cancun on (BSC never changed them).
pub fn evm_env(chain: &BscChain, header: &Header) -> EthEvmEnv<BscEvmTypes> {
    let spec = BscSpec::at(chain, header.number, header.timestamp);
    let blob_basefee = match header.excess_blob_gas {
        Some(excess) => U256::from(alloy_eips::eip7840::BlobParams::cancun().calc_blob_fee(excess)),
        None => U256::ZERO,
    };
    let block = BlockEnvExt {
        number: U256::from(header.number),
        beneficiary: header.beneficiary,
        timestamp: U256::from(header.timestamp),
        gas_limit: U256::from(header.gas_limit),
        basefee: U256::from(header.base_fee_per_gas.unwrap_or_default()),
        difficulty: header.difficulty,
        prevrandao: header.difficulty,
        blob_basefee,
        ext: crate::evm::BscBlockExt { milli_remainder: crate::consensus::millisecond_timestamp(header) % 1000 },
        ..Default::default()
    };
    EthEvmEnv::new_with_version(spec, block, version_at(chain, header.number, header.timestamp))
}

/// Builds Ethereum receipts from evm2's execution results.
#[derive(Clone, Copy, Debug, Default)]
pub struct BscReceiptBuilder;

impl evm2::block::ReceiptBuilder for BscReceiptBuilder {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;

    fn build_receipt<T: EvmTypes>(&self, ctx: ReceiptBuilderCtx<TxType, TxResult<T>>) -> Receipt {
        let ReceiptBuilderCtx { tx_type, result, cumulative_gas_used } = ctx;
        Receipt { tx_type, success: result.status, cumulative_gas_used, logs: result.logs }
    }
}

/// A transaction's outcome: executed, or a system transaction set aside for the block's end.
#[derive(Debug)]
pub enum BscTxResult {
    Executed(EthTransactionResultWithState<BscEvmTypes, TxType>),
    System { queued: Box<QueuedSystemTx>, none: evm2::TxResultWithState<BscEvmTypes> },
}

/// A system transaction the block carries, waiting for its turn.
#[derive(Debug, Clone)]
pub struct QueuedSystemTx {
    tx_env: alloy_consensus::transaction::Recovered<evm2::ethereum::TxEnvelope>,
    signed: TransactionSigned,
}

impl evm2::block::BlockTransactionResult<BscEvmTypes> for BscTxResult {
    fn result(&self) -> &evm2::TxResultWithState<BscEvmTypes> {
        match self {
            Self::Executed(inner) => inner.result(),
            Self::System { none, .. } => none,
        }
    }

    fn into_result(self) -> evm2::TxResultWithState<BscEvmTypes> {
        match self {
            Self::Executed(inner) => inner.into_result(),
            Self::System { none, .. } => none,
        }
    }
}

/// The validators the stake hub elects at a breathe block, read before the block runs.
#[derive(Clone, Debug, Default)]
struct Election {
    max_elected: U256,
    candidates: Vec<(Address, U256, Bytes)>,
}

/// The BSC block executor.
pub struct BscBlockExecutor<'a> {
    inner: evm2_eth::EthBlockExecutor<'a, BscEvmTypes, BscReceiptBuilder>,
    chain: &'a BscChain,
    ctx: BscExecutionCtx,
    system_txs: VecDeque<QueuedSystemTx>,
    election: Option<Election>,
    /// From the block after Jenner's, BEP-703's payment lane.
    lane: Option<crate::payment_lane::Lane>,
    /// The lane of the transaction executed and not yet committed.
    pending_lane: Option<crate::payment_lane::LaneType>,
}

impl std::fmt::Debug for BscBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscBlockExecutor").field("block", &self.ctx.header.number).finish_non_exhaustive()
    }
}

impl BscBlockExecutor<'_> {
    fn number(&self) -> u64 {
        self.ctx.header.number
    }

    fn timestamp(&self) -> u64 {
        self.ctx.header.timestamp
    }

    fn active(&self, fork: BscFork) -> bool {
        self.chain.is_active(fork, self.number(), self.timestamp())
    }

    fn transition(&self, fork: BscFork) -> bool {
        self.chain.transitions_at(fork, self.number(), self.timestamp(), self.ctx.parent.timestamp)
    }

    fn account(&mut self, address: &Address) -> Result<Option<AccountInfo>, BlockExecutionError> {
        self.inner.evm.read_account_info(address).map_err(db_error)
    }

    /// Commits account changes made outside any transaction (each account before and after).
    fn commit_accounts(&mut self, accounts: impl IntoIterator<Item = (Address, Option<AccountInfo>, AccountInfo)>) {
        let mut state = PendingState::default();
        for (address, before, after) in accounts {
            state.insert_account(address, before, Some(after));
        }
        if !state.is_empty() {
            self.inner.commit_pending_state(&state);
        }
    }

    /// Installs the system contract code the block's forks bring (`upgradeBuildInSystemContract`).
    fn upgrade_contracts(&mut self) -> Result<(), BlockExecutionError> {
        let upgrades = sc::upgrades(self.chain, self.number(), self.timestamp(), self.ctx.parent.timestamp);
        let mut accounts = Vec::with_capacity(upgrades.len());
        for (address, code) in upgrades {
            let before = self.account(&address)?;
            let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
            after.code_hash = keccak256(&code);
            after.code = Some(Bytecode::new_raw(code));
            accounts.push((address, before, after));
        }
        self.commit_accounts(accounts);
        Ok(())
    }

    /// Prague's block: EIP-2935's history contract, its code and nonce 1, no balance.
    fn deploy_history_contract(&mut self) -> Result<(), BlockExecutionError> {
        let before = self.account(&HISTORY_STORAGE_ADDRESS)?;
        let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
        after.code_hash = keccak256(&HISTORY_STORAGE_CODE);
        after.code = Some(Bytecode::new_raw(HISTORY_STORAGE_CODE.clone()));
        after.nonce = 1;
        after.balance = U256::ZERO;
        self.commit_accounts([(HISTORY_STORAGE_ADDRESS, before, after)]);
        Ok(())
    }

    /// Jenner's transition (BEP-702 3.16, bsc's `SeedCAS20Activation`): the CAS20 registries get
    /// the marker code, so EIP-161 can't clear them and GovHub sees code. An account that already
    /// carries code keeps it.
    fn seed_cas20_registries(&mut self) -> Result<(), BlockExecutionError> {
        for address in [crate::cas20::ACTIVATION_REGISTRY_ADDRESS, crate::cas20::POLICY_REGISTRY_ADDRESS] {
            let before = self.account(&address)?;
            let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
            if after.code_hash != alloy_primitives::KECCAK256_EMPTY && after.code_hash != B256::ZERO {
                tracing::error!(block = self.number(), %address, "a CAS20 registry already carries code");
                continue;
            }
            let code = crate::cas20::marker_bytecode();
            after.code_hash = keccak256(code.original_byte_slice());
            after.code = Some(code);
            self.commit_accounts([(address, before, after)]);
        }
        Ok(())
    }

    /// A raw view call (it changes nothing): its output, or why it failed.
    fn view_raw(&mut self, to: Address, data: Bytes) -> Result<Bytes, BlockExecutionError> {
        let executed = self
            .inner
            .evm
            .system_call(SystemTx::new(to, data).with_gas_limit(SYSTEM_TX_GAS))
            .map_err(|e| fail(format!("a view call to {to}: {e}")))?
            .discard();
        if !executed.is_success() {
            return Err(fail(format!("a view call to {to} failed: {:?}", executed.stop)));
        }
        Ok(executed.output)
    }

    /// The payment lane's configuration in the parent state (`0x2007`'s getters).
    fn load_lane(&mut self) -> Result<crate::payment_lane::Lane, BlockExecutionError> {
        use crate::payment_lane::*;
        let contract = crate::system_contracts::PAYMENT_LANE_CONTRACT;
        let ratio = decode_ratio(&self.view_raw(contract, ratio_call())?).map_err(fail)?;
        let mut walk = PageWalk::default();
        let mut offset = 0;
        while let Some(next) = walk.accept(offset, &self.view_raw(contract, contracts_call(offset))?).map_err(fail)? {
            offset = next;
        }
        let listed = walk.finish().map_err(fail)?;
        Ok(Lane::new(LaneMeta { ratio, listed }, self.ctx.header.gas_limit))
    }

    /// A read of the state as it stands (a call that changes nothing).
    fn view<C: SolCall>(&mut self, to: Address, call: C) -> Result<C::Return, BlockExecutionError> {
        let executed = self
            .inner
            .evm
            .system_call(SystemTx::new(to, call.abi_encode().into()).with_gas_limit(SYSTEM_TX_GAS))
            .map_err(|e| fail(format!("{} on {to}: {e}", C::SIGNATURE)))?
            .discard();
        if !executed.is_success() {
            return Err(fail(format!("{} on {to} failed: {:?}", C::SIGNATURE, executed.stop)));
        }
        C::abi_decode_returns(&executed.output).map_err(|e| fail(format!("{} on {to}: {e}", C::SIGNATURE)))
    }

    /// Runs the system transaction Parlia expects next, as the block carries it: the next one set
    /// aside must be it (the validator's, at its nonce, for `u64::MAX / 2` gas at price 0). A
    /// slash that failed in the producer is absent, which is allowed.
    fn system_tx(&mut self, call: SystemCall) -> Result<(), BlockExecutionError> {
        let validator = self.ctx.header.beneficiary;
        let nonce = self.account(&validator)?.map(|a| a.nonce).unwrap_or_default();
        let expected = TxLegacy {
            chain_id: Some(self.chain.chain_id),
            nonce,
            gas_price: 0,
            gas_limit: SYSTEM_TX_GAS,
            to: TxKind::Call(call.to),
            value: call.value,
            input: call.input.clone(),
        };
        let matches = self.system_txs.front().is_some_and(|q| q.signed.signature_hash() == expected.signature_hash());
        if !matches {
            let next_is_slash = self.system_txs.front().is_some_and(|q| q.signed.to() == Some(SLASH_CONTRACT));
            if call.to == SLASH_CONTRACT && !next_is_slash {
                tracing::debug!(block = self.number(), "the slash failed in the producer: absent");
                return Ok(());
            }
            return Err(fail(format!(
                "block {}: the next system transaction isn't the expected call to {} ({} queued)",
                self.number(),
                call.to,
                self.system_txs.len()
            )));
        }
        let queued = self.system_txs.pop_front().expect("checked");
        let result = evm2_eth::execution::execute_transaction_without_commit(&mut self.inner.evm, &queued.tx_env)
            .map_err(|e| fail(format!("system transaction {}: {e}", queued.signed.tx_hash())))?;
        self.inner.commit_transaction(EthTransactionResultWithState::new(result, queued.signed.tx_type(), 0))?;
        Ok(())
    }

    /// The fees the system address collected: to the validator, then system transactions from it.
    fn distribute_incoming(&mut self) -> Result<(), BlockExecutionError> {
        let validator = self.ctx.header.beneficiary;
        let system = self.account(&SYSTEM_ADDRESS)?;
        let mut reward = system.as_ref().map(|a| a.balance).unwrap_or_default();
        if reward.is_zero() {
            return Ok(());
        }
        let mut emptied = system.clone().unwrap_or_else(AccountInfo::empty);
        emptied.balance = U256::ZERO;
        let before = self.account(&validator)?;
        let mut credited = before.clone().unwrap_or_else(AccountInfo::empty);
        credited.balance = credited.balance.saturating_add(reward);
        self.commit_accounts([(SYSTEM_ADDRESS, system, emptied)]);
        self.commit_accounts([(validator, before, credited)]);

        if !self.active(BscFork::Kepler) {
            let held = self.account(&SYSTEM_REWARD_CONTRACT)?.map(|a| a.balance).unwrap_or_default();
            if held < MAX_SYSTEM_REWARD {
                let to_system = reward >> SYSTEM_REWARD_PERCENT;
                if !to_system.is_zero() {
                    self.system_tx(SystemCall::distribute_to_system(to_system))?;
                }
                reward -= to_system;
            }
        }
        self.system_tx(SystemCall::distribute_to_validator(validator, reward))
    }

    /// Bsc's `updateValidatorSetV2`: the stake hub's candidates with voting power, the strongest
    /// first (ties by address, as strings, descending), at most the elected count, their power in
    /// the Beacon Chain's units.
    fn update_validator_set(&mut self, election: Election) -> Result<(), BlockExecutionError> {
        let mut candidates: Vec<_> = election.candidates.into_iter().filter(|(_, power, _)| !power.is_zero()).collect();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.to_string().cmp(&a.0.to_string())));
        candidates.truncate(election.max_elected.saturating_to::<usize>());
        let unit = U256::from(10_000_000_000u64);
        let (validators, powers, votes) = candidates.into_iter().fold(
            (Vec::new(), Vec::new(), Vec::new()),
            |(mut v, mut p, mut b), (address, power, vote)| {
                v.push(address);
                p.push((power / unit).saturating_to::<u64>());
                b.push(vote);
                (v, p, b)
            },
        );
        self.system_tx(SystemCall::update_validator_set_v2(validators, powers, votes))
    }

    /// The Hertz patches' slots, before or after their transactions (mainnet and Chapel).
    fn patch(&mut self, hash: B256, after: bool) -> Result<(), BlockExecutionError> {
        use crate::patches::*;
        let table = match (self.chain.chain_id, after) {
            (crate::chainspec::BSC_MAINNET, false) => MAINNET_BEFORE_TX,
            (crate::chainspec::BSC_MAINNET, true) => MAINNET_AFTER_TX,
            (crate::chainspec::BSC_CHAPEL, false) => CHAPEL_BEFORE_TX,
            (crate::chainspec::BSC_CHAPEL, true) => CHAPEL_AFTER_TX,
            _ => return Ok(()),
        };
        let Some((_, address, slots)) = table.iter().find(|(tx, _, _)| *tx == hash) else { return Ok(()) };
        let account = self.account(address)?;
        let mut state = PendingState::default();
        state.insert_account(*address, account.clone(), Some(account.unwrap_or_else(AccountInfo::empty)));
        for (key, value) in *slots {
            let current = self.inner.evm.state_mut().read_committed_storage(address, key).map_err(db_error)?;
            state.insert_storage(*address, *key, current, *value);
        }
        self.inner.commit_pending_state(&state);
        Ok(())
    }
}

impl<'a> BlockExecutor for BscBlockExecutor<'a> {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm = evm2::Evm<'a, BscEvmTypes>;
    type TransactionResultWithState = BscTxResult;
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
        // BEP-703's lane, from the parent state, in the blocks after Jenner's (which installs
        // `0x2007`).
        if self.chain.is_active(BscFork::Jenner, self.ctx.parent.number, self.ctx.parent.timestamp) {
            self.lane = Some(self.load_lane()?);
        }
        // The stake hub's election, from the parent's state, at a breathe block (Feynman on).
        if self.active(BscFork::Feynman)
            && !self.transition(BscFork::Feynman)
            && is_breathe_block(self.ctx.parent.timestamp, self.timestamp())
        {
            let max_elected = self.view(STAKE_HUB_CONTRACT, sc::maxElectedValidatorsCall {})?;
            let info = self
                .view(STAKE_HUB_CONTRACT, sc::getValidatorElectionInfoCall { offset: U256::ZERO, limit: U256::ZERO })?;
            let total = info.totalLength.saturating_to::<usize>();
            if info.consensusAddrs.len() != total || info.votingPowers.len() != total || info.voteAddrs.len() != total {
                return Err(fail(format!("block {}: the stake hub's election info is inconsistent", self.number())));
            }
            let candidates = info
                .consensusAddrs
                .into_iter()
                .zip(info.votingPowers)
                .zip(info.voteAddrs)
                .map(|((a, p), v)| (a, p, v))
                .collect();
            self.election = Some(Election { max_elected, candidates });
        }
        // Before Feynman the forks' system contracts go in at the block's start.
        if !self.chain.is_active(BscFork::Feynman, self.number(), self.ctx.parent.timestamp) {
            self.upgrade_contracts()?;
        }
        if self.transition(BscFork::Prague) {
            self.deploy_history_contract()?;
        }
        if self.active(BscFork::Prague) {
            let executed = self
                .inner
                .evm
                .system_call(SystemTx::new(HISTORY_STORAGE_ADDRESS, self.ctx.header.parent_hash.0.into()))
                .map_err(|e| fail(format!("EIP-2935 system call: {e}")))?
                .detach();
            self.inner.commit_pending_state(&executed.pending_state);
        }
        if self.transition(BscFork::Jenner) {
            self.seed_cas20_registries()?;
        }
        Ok(())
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
    ) -> Result<BscTxResult, BlockExecutionError> {
        let (tx_env, tx) = transaction.into_parts();
        let signed: &TransactionSigned = tx.tx();
        let signer = *tx.signer();
        let price = signed.effective_gas_price(Some(0));
        if sc::is_system_transaction(signer, self.ctx.header.beneficiary, signed.to(), price) {
            let none = evm2::TxResultWithState {
                result: TxResult::<BscEvmTypes>::default(),
                pending_state: PendingState::default(),
                _non_exhaustive: (),
            };
            let queued = QueuedSystemTx { tx_env, signed: signed.clone() };
            return Ok(BscTxResult::System { queued: Box::new(queued), none });
        }
        // From Cancun every system transaction comes after the users'.
        if !self.system_txs.is_empty() && self.active(BscFork::Cancun) {
            return Err(fail(format!("block {}: a user transaction after a system transaction", self.number())));
        }
        if self.active(BscFork::Nano) && crate::blacklist::blocks(signer, signed.to()) {
            return Err(fail(format!("block {}: transaction {} involves a blacklisted account", self.number(), signed.tx_hash())));
        }
        if self.lane.is_some() {
            use alloy_consensus::Typed2718 as _;
            let to = signed.to();
            let listed_hit = to.is_some_and(|to| self.lane.as_ref().expect("checked").meta.listed.contains(&to));
            // (the code probe, the state's before the transaction, only where it decides)
            let probe = !listed_hit && !signed.value().is_zero() && matches!(signed.ty(), 0x00..=0x02);
            let code_is_empty = match to.filter(|_| probe) {
                Some(to) => {
                    let code_hash =
                        self.account(&to)?.map(|a| a.code_hash).unwrap_or(alloy_primitives::KECCAK256_EMPTY);
                    Some(code_hash == alloy_primitives::KECCAK256_EMPTY || code_hash == B256::ZERO)
                }
                None => None,
            };
            let listed = &self.lane.as_ref().expect("checked").meta.listed;
            let lane = crate::payment_lane::classify(false, to, signed.ty(), signed.value(), listed, |_| {
                code_is_empty.ok_or_else(|| "the code probe didn't run".to_owned())
            })
            .map_err(fail)?;
            self.pending_lane = Some(lane);
        }
        self.patch(*signed.tx_hash(), false)?;
        Ok(BscTxResult::Executed(self.inner.execute_transaction_without_commit((tx_env, signed))?))
    }

    fn commit_transaction(&mut self, output: BscTxResult) -> Result<GasOutput, BlockExecutionError> {
        match output {
            BscTxResult::System { queued, .. } => {
                self.system_txs.push_back(*queued);
                Ok(GasOutput::new_with_regular(0, 0, 0))
            }
            BscTxResult::Executed(inner) => {
                let before = self.inner.cumulative_gas_used;
                let gas = self.inner.commit_transaction(inner)?;
                if let (Some(lane), Some(kind)) = (self.lane.as_mut(), self.pending_lane.take()) {
                    lane.record(kind, self.inner.cumulative_gas_used - before);
                }
                Ok(gas)
            }
        }
    }

    fn receipts(&self) -> &[Receipt] {
        &self.inner.receipts
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<Receipt>, Option<BlockAccessList>), BlockExecutionError> {
        // From Feynman the forks' system contracts go in at the block's end.
        if self.chain.is_active(BscFork::Feynman, self.number(), self.ctx.parent.timestamp) {
            self.upgrade_contracts()?;
        }
        if self.transition(BscFork::Feynman) {
            for call in SystemCall::feynman_inits() {
                self.system_tx(call)?;
            }
        }
        if self.number() == 1 {
            for call in SystemCall::genesis_inits() {
                self.system_tx(call)?;
            }
        }
        // The in-turn validator, out of turn and not signing recently, is slashed.
        if self.ctx.header.difficulty != DIFF_INTURN {
            let snap = &self.ctx.snapshot;
            let spoiled = snap.inturn_validator();
            let signed_recently = if self.active(BscFork::Plato) {
                snap.sign_recently(spoiled)
            } else {
                snap.recent_proposers.values().any(|v| *v == spoiled)
            };
            if !signed_recently {
                self.system_tx(SystemCall::slash(spoiled))?;
            }
        }
        self.distribute_incoming()?;
        if self.active(BscFork::Plato) && self.number().is_multiple_of(FF_REWARD_DISTRIBUTION_INTERVAL) {
            let (validators, weights) = self.ctx.finality_reward.clone().ok_or_else(|| {
                fail(format!("block {} distributes the finality reward: its weights weren't given", self.number()))
            })?;
            self.system_tx(SystemCall::distribute_finality_reward(validators, weights))?;
        }
        if let Some(election) = self.election.take() {
            self.update_validator_set(election)?;
        }
        if !self.system_txs.is_empty() {
            return Err(fail(format!("block {}: {} system transactions left over", self.number(), self.system_txs.len())));
        }
        if let Some(lane) = &self.lane {
            lane.verify(self.ctx.header.gas_limit, self.inner.cumulative_gas_used)
                .map_err(|e| fail(format!("block {}: {e}", self.number())))?;
        }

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

/// Creates [`BscBlockExecutor`]s and BSC EVMs.
#[derive(Clone, Debug)]
pub struct BscBlockExecutorFactory {
    chain: Arc<BscChain>,
    evm_factory: BscEvmFactory,
}

impl BscBlockExecutorFactory {
    pub fn new(chain: Arc<BscChain>) -> Self {
        Self { chain, evm_factory: BscEvmFactory }
    }

    pub fn chain(&self) -> &Arc<BscChain> {
        &self.chain
    }
}

impl BlockExecutorFactory for BscBlockExecutorFactory {
    type EvmFactory = BscEvmFactory;
    type EvmTypes = BscEvmTypes;
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm<'a> = evm2::Evm<'a, BscEvmTypes>;
    type EvmEnv = EthEvmEnv<BscEvmTypes>;
    type ExecutionCtx<'a>
        = BscExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = BscBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: Self::Evm<'a>, ctx: BscExecutionCtx) -> BscBlockExecutor<'a>
    where
        Self: 'a,
    {
        let rules = EthBlockRules {
            base_block_reward: None,
            dao_fork_transition: false,
            deposit_contract_address: None,
            max_blob_gas_per_block: None,
        };
        let inner_ctx = evm2_eth::EthBlockExecutionCtx {
            tx_count_hint: ctx.tx_count_hint,
            parent_hash: ctx.header.parent_hash,
            parent_beacon_block_root: None,
            ommers: std::borrow::Cow::Borrowed(&[]),
            withdrawals: None,
        };
        BscBlockExecutor {
            inner: evm2_eth::EthBlockExecutor::new(evm, inner_ctx, rules, BscReceiptBuilder),
            chain: &self.chain,
            ctx,
            system_txs: VecDeque::new(),
            election: None,
            lane: None,
            pending_lane: None,
        }
    }

    fn evm_factory(&self) -> &BscEvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<BscEvmTypes>) -> evm2::Evm<'a, BscEvmTypes>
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
