//! Shared test utilities for zk gas integration tests.
//!
//! These helpers are used by `crate::executor`, `crate::tx_selection`, and
//! `alethia_reth_payload::builder::execution` tests to avoid duplicating EVM
//! setup, chain spec creation, and bytecode generation.

use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
use alloy_hardforks::ForkCondition;
use alloy_primitives::{Address, B256, Bytes, ChainId, Signature, TxKind, U256};
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{AccountInfo, InMemoryDB},
    interpreter::op as opcode,
};
use reth_ethereum_primitives::{EthPrimitives, Receipt, TransactionSigned};
use reth_evm::{
    BlockBuilder, BlockBuilderOutcome, BlockExecutionError, BlockExecutionOutput, BlockExecutor, CommitChanges, Evm,
    ExecutorTx, GasOutput,
};
use reth_storage_api::StateProvider;
use reth_trie_common::updates::TrieUpdates;

use crate::factory::TaikoBlockExecutionCtx;
use alethia_reth_chainspec::{TAIKO_DEVNET, hardfork::TaikoHardfork, spec::TaikoChainSpec};
use alethia_reth_evm::{
    evm::{TaikoEvm, TaikoEvmTypes},
    factory::TaikoEvmEnv,
    spec::TaikoSpecId,
};

/// Target address for contracts whose execution succeeds within the zk gas budget.
pub const BENCH_SUCCESS_TARGET: Address = Address::with_last_byte(0x21);

/// Target address for contracts whose execution exceeds the zk gas limit.
pub const BENCH_LIMIT_TARGET: Address = Address::with_last_byte(0x22);

/// Target address for contracts whose execution fits the full block zk gas budget but not the
/// tx-pool budget after reserving zk gas for the anchor transaction.
pub const BENCH_NEAR_LIMIT_TARGET: Address = Address::with_last_byte(0x23);

/// Returns a [`TaikoChainSpec`] with Unzen activated at timestamp 0.
pub fn unzen_chain_spec() -> TaikoChainSpec {
    let mut chain_spec = (*TAIKO_DEVNET).as_ref().clone();
    chain_spec.inner.hardforks.insert(TaikoHardfork::Unzen, ForkCondition::Timestamp(0));
    chain_spec
}

/// Returns a [`TaikoEvmEnv`] configured for Unzen execution.
pub fn unzen_evm_env() -> TaikoEvmEnv {
    let block = BlockEnv::<TaikoEvmTypes> {
        number: U256::from(1_u64),
        timestamp: U256::from(1_u64),
        gas_limit: U256::from(30_000_000_u64),
        ..Default::default()
    };
    TaikoEvmEnv::new(TaikoSpecId::UNZEN, block, 167)
}

/// Returns a [`TaikoBlockExecutionCtx`] for Unzen test blocks.
pub fn unzen_execution_ctx<'a>() -> TaikoBlockExecutionCtx<'a> {
    TaikoBlockExecutionCtx {
        parent_hash: B256::ZERO,
        parent_beacon_block_root: Some(B256::ZERO),
        ommers: &[],
        withdrawals: None,
        basefee_per_gas: 0,
        extra_data: Bytes::default(),
        is_unzen_active: true,
        expected_difficulty: None,
        finalized_block_zk_gas: Default::default(),
    }
}

/// Builds a recovered legacy transaction targeting `to` from `caller`, defaulting to the
/// Devnet chain id (`167`).
pub fn recovered_tx(caller: Address, to: Address, nonce: u64, gas_price: u64) -> Recovered<TransactionSigned> {
    recovered_tx_with_chain_id(caller, to, nonce, gas_price, 167)
}

/// Builds a recovered legacy transaction targeting `to` from `caller` with an explicit chain id,
/// so tests can submit transactions against chain ids other than the default.
pub fn recovered_tx_with_chain_id(
    caller: Address,
    to: Address,
    nonce: u64,
    gas_price: u64,
    chain_id: u64,
) -> Recovered<TransactionSigned> {
    let tx = TxLegacy {
        chain_id: Some(ChainId::from(chain_id)),
        nonce,
        gas_price: gas_price.into(),
        gas_limit: 5_000_000,
        to: TxKind::Call(to),
        value: U256::ZERO,
        input: Bytes::default(),
    };
    let signature = Signature::new(U256::from(1_u64), U256::from(2_u64), false);
    Recovered::new_unchecked(
        Signed::new_unchecked(tx, signature, B256::with_last_byte(caller.as_slice()[19])).into(),
        caller,
    )
}

/// Creates an in-memory database preloaded with the standard test contracts and caller accounts.
pub fn db_with_contracts(accounts: &[(Address, u64)]) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    insert_contract(&mut db, BENCH_SUCCESS_TARGET, arithmetic_bytecode());
    insert_contract(&mut db, BENCH_LIMIT_TARGET, limit_exceeding_keccak_bytecode());
    insert_contract(&mut db, BENCH_NEAR_LIMIT_TARGET, near_limit_keccak_bytecode());
    for &(address, nonce) in accounts {
        db.insert_account_info(
            &address,
            AccountInfo::default().with_nonce(nonce).with_balance(U256::from(10_000_000_000_u64)),
        );
    }
    db
}

/// Inserts a contract bytecode at the given address.
pub fn insert_contract(db: &mut InMemoryDB, address: Address, bytecode: Bytecode) {
    db.insert_account_info(&address, AccountInfo::default().with_nonce(1).with_code(bytecode));
}

/// Simple arithmetic bytecode: `PUSH1 1, PUSH1 2, ADD, STOP`.
pub fn arithmetic_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![opcode::PUSH1, 0x01, opcode::PUSH1, 0x02, opcode::ADD, opcode::STOP]))
}

/// KECCAK256 bytecode that exceeds the zk gas block limit.
///
/// Hashes a 64 KiB memory region in an infinite loop so the accumulated metered KECCAK256 cost
/// busts the 100M Unzen block zk gas limit within the per-tx EVM gas budget, even after the
/// recalibration lowered the keccak256 opcode multiplier (85 -> 31). The metered instructions
/// abort with the zk gas limit error before the loop runs out of EVM gas.
pub fn limit_exceeding_keccak_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![
        opcode::JUMPDEST, // loop entry at offset 0
        opcode::PUSH3,
        0x01,
        0x00,
        0x00, // len 0x010000 (64 KiB)
        opcode::PUSH1,
        0x00, // memory offset 0
        opcode::KECCAK256,
        opcode::POP, // discard the digest
        opcode::PUSH1,
        0x00,         // jump destination 0
        opcode::JUMP, // loop
    ]))
}

/// KECCAK256 bytecode that consumes about 99.04M zk gas under the Unzen schedule.
///
/// Expanding memory to offset `0x135a00` keeps the transaction below the full 100M block budget,
/// but pushes it above the 98M user budget left after the tx-pool anchor reserve.
pub fn near_limit_keccak_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH1,
        0x20, // hash one 32-byte word
        opcode::PUSH3,
        0x13,
        0x5a,
        0x00, // memory offset 0x135a00
        opcode::KECCAK256,
        opcode::STOP,
    ]))
}

/// Minimal [`BlockBuilder`] adapter backed by a [`BlockExecutor`] for unit tests.
pub struct ExecutorBackedBuilder<E> {
    /// The underlying executor.
    pub executor: E,
    /// The EVM environment of the executor's EVM.
    pub evm_env: TaikoEvmEnv,
}

impl<'a, E> ExecutorBackedBuilder<E>
where
    E: BlockExecutor<Evm = TaikoEvm<'a>>,
{
    /// Wraps `executor`, recording the environment of its EVM.
    pub fn new(executor: E) -> Self {
        let evm = executor.evm();
        let evm_env = TaikoEvmEnv::new_with_version(evm.config_spec_id(), *evm.block(), *evm.version());
        Self { executor, evm_env }
    }
}

impl<'a, E> BlockBuilder for ExecutorBackedBuilder<E>
where
    E: BlockExecutor<Transaction = TransactionSigned, Receipt = Receipt, Evm = TaikoEvm<'a>>,
{
    type Primitives = EthPrimitives;
    type Executor = E;
    type EvmEnv = TaikoEvmEnv;

    fn evm_env(&self) -> &Self::EvmEnv {
        &self.evm_env
    }

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        self.executor.apply_pre_execution_changes()
    }

    fn execute_transaction_with_commit_condition(
        &mut self,
        tx: impl ExecutorTx<Self::Executor>,
        f: impl FnOnce(&evm2::TxResult<<E::Evm as Evm>::EvmTypes>, evm2::TxStateChanges<'_>) -> CommitChanges,
    ) -> Result<Option<GasOutput>, BlockExecutionError> {
        self.executor.execute_transaction_with_commit_condition(tx, f)
    }

    fn execute_transaction_with_result_closure(
        &mut self,
        tx: impl ExecutorTx<Self::Executor>,
        f: impl FnOnce(&<Self::Executor as BlockExecutor>::TransactionResultWithState),
    ) -> Result<GasOutput, BlockExecutionError> {
        let output = self.executor.execute_transaction_without_commit(tx)?;
        f(&output);
        self.executor.commit_transaction(output)
    }

    fn finish_with_state_root(
        self,
        _state_provider: impl StateProvider,
        _state_root: impl FnOnce(&BlockExecutionOutput<Receipt>) -> Result<Option<(B256, TrieUpdates)>, BlockExecutionError>,
    ) -> Result<BlockBuilderOutcome<Self::Primitives>, BlockExecutionError> {
        unreachable!("finish is not used in these unit tests")
    }

    fn executor_mut(&mut self) -> &mut Self::Executor {
        &mut self.executor
    }

    fn executor(&self) -> &Self::Executor {
        &self.executor
    }

    fn into_executor(self) -> Self::Executor {
        self.executor
    }
}
