//! Executor tests (megarpc: upstream's `block/tests.rs` and `block/tests/structural_tests.rs`,
//! ported to op-revm on evm2).
//!
//! Upstream drives the producer side with refund policies (revm inspectors), which are not ported:
//! the producer here refunds nothing, as upstream's default `NullRefundPolicy`. The tests that
//! exercise a refunding producer are ported to the verifier, with the refunds taken from a payload
//! instead of a policy; the policy-only tests (checkpoints, faulty-policy containment, hook
//! dispatch) have nothing to port.

use super::*;
use crate::OpAlloyReceiptBuilder;
use alloy_consensus::{Sealable, Sealed, SignableTransaction, TxLegacy, transaction::Recovered};
use alloy_eips::eip2718::WithEncoded;
use alloy_hardforks::ForkCondition;
use alloy_op_hardforks::{OpChainHardforks, OpHardfork};
use alloy_primitives::{Signature, TxKind, uint};
use evm2::{Version, bytecode::Bytecode, env::BlockEnvExt, evm::InMemoryDB};
use op_alloy::consensus::{
    OpTxEnvelope as SignedOpTxEnvelope, PostExecPayload, TxDeposit, build_post_exec_tx,
};
use op_revm::{
    OpEvmExt,
    constants::{
        BASE_FEE_SCALAR_OFFSET, ECOTONE_L1_BLOB_BASE_FEE_SLOT, ECOTONE_L1_FEE_SCALARS_SLOT,
        L1_BASE_FEE_SLOT, L1_BLOCK_CONTRACT, L1_FEE_RECIPIENT, OPERATOR_FEE_SCALARS_SLOT,
    },
};

/// Wraps a `TxLegacy` in an `OpTxEnvelope::Legacy` recovered with a zero signer.
fn recovered_legacy(tx: TxLegacy) -> Recovered<SignedOpTxEnvelope> {
    recovered_legacy_from(Address::ZERO, tx)
}

/// Wraps a `TxLegacy` in an `OpTxEnvelope::Legacy` recovered with the given signer.
fn recovered_legacy_from(sender: Address, tx: TxLegacy) -> Recovered<SignedOpTxEnvelope> {
    Recovered::new_unchecked(
        SignedOpTxEnvelope::Legacy(tx.into_signed(Signature::new(
            Default::default(),
            Default::default(),
            Default::default(),
        ))),
        sender,
    )
}

fn recovered_post_exec(
    block_number: u64,
    entries: Vec<SDMGasEntry>,
) -> Recovered<SignedOpTxEnvelope> {
    Recovered::new_unchecked(
        SignedOpTxEnvelope::PostExec(build_post_exec_tx(block_number, entries).seal_slow()),
        Address::ZERO,
    )
}

fn legacy_tx(nonce: u64, to: Address) -> Recovered<SignedOpTxEnvelope> {
    legacy_tx_with_gas(nonce, to, 50_000)
}

fn legacy_tx_with_gas(nonce: u64, to: Address, gas_limit: u64) -> Recovered<SignedOpTxEnvelope> {
    recovered_legacy(TxLegacy { nonce, gas_limit, to: TxKind::Call(to), ..Default::default() })
}

fn legacy_tx_with_price(
    nonce: u64,
    to: Address,
    gas_limit: u64,
    gas_price: u128,
) -> Recovered<SignedOpTxEnvelope> {
    recovered_legacy(TxLegacy {
        nonce,
        gas_limit,
        gas_price,
        to: TxKind::Call(to),
        ..Default::default()
    })
}

fn prepare_jovian_db(da_footprint_gas_scalar: u16) -> InMemoryDB {
    const L1_BASE_FEE: U256 = uint!(1_U256);
    const L1_BLOB_BASE_FEE: U256 = uint!(2_U256);
    const L1_BASE_FEE_SCALAR: u64 = 3;
    const L1_BLOB_BASE_FEE_SCALAR: u64 = 4;
    const L1_FEE_SCALARS: U256 = U256::from_limbs([
        0,
        (L1_BASE_FEE_SCALAR << (64 - BASE_FEE_SCALAR_OFFSET * 2)) | L1_BLOB_BASE_FEE_SCALAR,
        0,
        0,
    ]);
    const OPERATOR_FEE_SCALAR: u8 = 5;
    const OPERATOR_FEE_CONST: u8 = 6;
    let da_footprint_gas_scalar_bytes = da_footprint_gas_scalar.to_be_bytes();
    let mut operator_fee_and_da_footprint = [0u8; 32];
    operator_fee_and_da_footprint[31] = OPERATOR_FEE_CONST;
    operator_fee_and_da_footprint[23] = OPERATOR_FEE_SCALAR;
    operator_fee_and_da_footprint[19] = da_footprint_gas_scalar_bytes[1];
    operator_fee_and_da_footprint[18] = da_footprint_gas_scalar_bytes[0];
    let operator_fee_and_da_footprint_u256 = U256::from_be_bytes(operator_fee_and_da_footprint);

    let mut db = InMemoryDB::default();
    db.insert_account_info(&L1_BLOCK_CONTRACT, AccountInfo::default());
    for (slot, value) in [
        (L1_BASE_FEE_SLOT, L1_BASE_FEE),
        (ECOTONE_L1_FEE_SCALARS_SLOT, L1_FEE_SCALARS),
        (ECOTONE_L1_BLOB_BASE_FEE_SLOT, L1_BLOB_BASE_FEE),
        (OPERATOR_FEE_SCALARS_SLOT, operator_fee_and_da_footprint_u256),
    ] {
        db.insert_account_storage(&L1_BLOCK_CONTRACT, &slot, &value);
    }
    db.insert_account_info(
        &Address::ZERO,
        AccountInfo::default().with_balance(U256::from(400_000_000)),
    );
    db
}

const OBSERVER_TEST_CONTRACT: Address = Address::with_last_byte(0x42);
const CALLDATA_FLOOR_TEST_CONTRACT: Address = Address::with_last_byte(0x43);

/// Bytecode that executes CREATE, CALL, and SELFDESTRUCT.
const OBSERVER_TEST_BYTECODE: &[u8] = &[
    0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf0, 0x50, // CREATE; POP
    0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, // CALL output/input offsets
    0x60, 0x00, 0x60, 0x00, 0x5a, 0xf1, 0x50, // value, target, GAS, CALL, POP
    0x60, 0x00, 0xff, // SELFDESTRUCT to the zero address
];

fn insert_code(db: &mut InMemoryDB, address: Address, code: Bytes) {
    db.insert_account_info(&address, AccountInfo::default().with_code(Bytecode::new_raw(code)));
}

fn prepare_observer_db() -> InMemoryDB {
    let mut db = prepare_jovian_db(0);
    insert_code(&mut db, OBSERVER_TEST_CONTRACT, Bytes::from_static(OBSERVER_TEST_BYTECODE));
    db
}

/// Builds a state whose test contract both earns a native EVM refund and executes enough work to
/// remain above the EIP-7623 floor before SDM is applied.
fn prepare_calldata_floor_db() -> InMemoryDB {
    let mut db = prepare_jovian_db(0);
    let mut raw_code = Vec::with_capacity(304);
    for _ in 0..100 {
        // Repeatedly read slot zero: PUSH0; SLOAD; POP.
        raw_code.extend_from_slice(&[0x5f, 0x54, 0x50]);
    }
    // Clear the originally non-zero slot to earn a native EVM storage refund, then stop.
    raw_code.extend_from_slice(&[0x5f, 0x5f, 0x55, 0x00]);
    insert_code(&mut db, CALLDATA_FLOOR_TEST_CONTRACT, Bytes::from(raw_code));
    db.insert_account_storage(&CALLDATA_FLOOR_TEST_CONTRACT, &U256::ZERO, &U256::from(1));
    db
}

fn observer_test_tx() -> Recovered<SignedOpTxEnvelope> {
    recovered_legacy(TxLegacy {
        to: TxKind::Call(OBSERVER_TEST_CONTRACT),
        gas_limit: 200_000,
        ..Default::default()
    })
}

/// An execution-heavy transaction with enough non-zero calldata for a meaningful EIP-7623 floor.
fn calldata_floor_test_tx() -> Recovered<SignedOpTxEnvelope> {
    recovered_legacy(TxLegacy {
        to: TxKind::Call(CALLDATA_FLOOR_TEST_CONTRACT),
        gas_limit: 200_000,
        input: Bytes::from(vec![0xff; 128]),
        ..Default::default()
    })
}

type TestExecutor<'a> = OpBlockExecutor<'static, &'a OpAlloyReceiptBuilder, &'a OpChainHardforks>;

const DEFAULT_DA_FOOTPRINT_GAS_SCALAR: u16 = 7;
const DEFAULT_GAS_LIMIT: u64 = 100_000;
const JOVIAN_TIMESTAMP: u64 = 1_746_806_402;

/// Every fork through `genesis` active from genesis, each `scheduled` fork at its timestamp, and
/// every other fork never (upstream's helper, now that the OP Mainnet schedule has left
/// alloy-op-hardforks).
fn hardforks(genesis: OpHardfork, scheduled: &[(OpHardfork, u64)]) -> OpChainHardforks {
    OpChainHardforks::new(OpHardfork::VARIANTS.iter().map(|&fork| {
        let condition = if fork == OpHardfork::Bedrock {
            ForkCondition::Block(0)
        } else if fork <= genesis {
            ForkCondition::Timestamp(0)
        } else if let Some(&(_, timestamp)) = scheduled.iter().find(|(f, _)| *f == fork) {
            ForkCondition::Timestamp(timestamp)
        } else {
            ForkCondition::Never
        };
        (fork, condition)
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_executor<'a>(
    db: InMemoryDB,
    receipt_builder: &'a OpAlloyReceiptBuilder,
    op_chain_hardforks: &'a OpChainHardforks,
    gas_limit: u64,
    block_timestamp: u64,
    parent_timestamp: Option<u64>,
    base_fee: u64,
    beneficiary: Address,
) -> TestExecutor<'a> {
    // Initialize directly at Jovian so the gas rules include Prague's EIP-7623 floor.
    let spec = OpSpecId::JOVIAN;
    let block = BlockEnvExt {
        timestamp: U256::from(block_timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        beneficiary,
        ..Default::default()
    };
    let evm = op_revm::op_evm(
        spec,
        Version::new(spec.into_eth_spec()),
        block,
        db,
        OpEvmExt::new(L1BlockInfo {
            operator_fee_scalar: Some(U256::from(2)),
            operator_fee_constant: Some(U256::from(50)),
            ..Default::default()
        }),
    );

    // Like production call sites, the activation-block flag is computed where the parent
    // timestamp is available and left `false` where it isn't.
    let no_user_tx_activation_block = parent_timestamp.is_some_and(|parent_timestamp| {
        op_chain_hardforks.is_no_user_tx_activation_block(parent_timestamp, block_timestamp)
    });

    OpBlockExecutor::new(
        evm,
        OpBlockExecutionCtx { no_user_tx_activation_block, ..Default::default() },
        op_chain_hardforks,
        receipt_builder,
    )
}

struct JovianExecutorFixture {
    db: InMemoryDB,
    receipt_builder: OpAlloyReceiptBuilder,
    op_chain_hardforks: OpChainHardforks,
    gas_limit: u64,
    jovian_timestamp: u64,
    parent_timestamp: Option<u64>,
    base_fee: u64,
    beneficiary: Address,
}

/// Every fork through Isthmus at genesis, with Jovian at `jovian_timestamp`.
fn jovian_hardforks(jovian_timestamp: u64) -> OpChainHardforks {
    hardforks(OpHardfork::Isthmus, &[(OpHardfork::Jovian, jovian_timestamp)])
}

impl JovianExecutorFixture {
    fn new(da_footprint_gas_scalar: u16, gas_limit: u64, jovian_timestamp: u64) -> Self {
        Self {
            db: prepare_jovian_db(da_footprint_gas_scalar),
            receipt_builder: OpAlloyReceiptBuilder::default(),
            op_chain_hardforks: jovian_hardforks(jovian_timestamp),
            gas_limit,
            jovian_timestamp,
            // These Jovian execution tests run normal (non-activation) blocks; leaving the parent
            // timestamp unset skips the fork-activation guard, matching op-reth's import path.
            parent_timestamp: None,
            // Default to a zero base fee; settlement tests opt into a non-zero one.
            base_fee: 0,
            beneficiary: Address::ZERO,
        }
    }

    fn executor(&self) -> TestExecutor<'_> {
        build_executor(
            self.db.clone(),
            &self.receipt_builder,
            &self.op_chain_hardforks,
            self.gas_limit,
            self.jovian_timestamp,
            self.parent_timestamp,
            self.base_fee,
            self.beneficiary,
        )
    }

    fn executor_with_post_exec_mode(&self, post_exec_mode: PostExecMode) -> TestExecutor<'_> {
        let mut executor = self.executor();
        executor.set_post_exec_mode(post_exec_mode);
        executor
    }

    fn verifier(&self, block_number: u64, entries: Vec<SDMGasEntry>) -> TestExecutor<'_> {
        self.executor_with_post_exec_mode(PostExecMode::Verify(PostExecPayload {
            version: 1,
            block_number,
            gas_refund_entries: entries,
        }))
    }
}

impl Default for JovianExecutorFixture {
    fn default() -> Self {
        Self::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, DEFAULT_GAS_LIMIT, JOVIAN_TIMESTAMP)
    }
}

fn balance(executor: &mut TestExecutor<'_>, address: Address) -> U256 {
    executor
        .evm
        .state_mut()
        .account_info_untracked(&address)
        .expect("account is readable")
        .map(|info| info.balance)
        .unwrap_or_default()
}

fn pending_balance(state: &PendingState, address: Address) -> U256 {
    state.account_info(&address).map(|info| info.balance).unwrap_or_default()
}

fn assert_invalid_post_exec(err: BlockExecutionError, expected_reason: &str) {
    match err {
        BlockExecutionError::Validation(BlockValidationError::Other(err)) => {
            match err.downcast_ref::<OpBlockExecutionError>() {
                Some(OpBlockExecutionError::InvalidPostExecPayload(reason)) => {
                    assert_eq!(reason, expected_reason);
                }
                other => panic!("expected invalid post-exec payload error, got: {other:?}"),
            }
        }
        other => panic!("expected invalid post-exec payload error, got: {other:?}"),
    }
}

/// Asserts that `err` is a `TransactionGasLimitMoreThanAvailableBlockGas` with the expected fields.
fn assert_gas_limit_exceeded(
    err: BlockExecutionError,
    expected_tx_gas_limit: u64,
    expected_available: u64,
) {
    match err {
        BlockExecutionError::Validation(
            BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit,
                block_available_gas,
            },
        ) => {
            assert_eq!(transaction_gas_limit, expected_tx_gas_limit);
            assert_eq!(block_available_gas, expected_available);
        }
        other => panic!("expected TransactionGasLimitMoreThanAvailableBlockGas, got: {other:?}"),
    }
}

/// The evm gas of the second transaction of a two-transaction block, as a full-refund entry for it.
fn full_refund_for_second_tx(
    block_gas_limit: u64,
    tx0: &Recovered<SignedOpTxEnvelope>,
    tx1: &Recovered<SignedOpTxEnvelope>,
) -> Vec<SDMGasEntry> {
    let fixture = JovianExecutorFixture::new(
        DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
        block_gas_limit,
        JOVIAN_TIMESTAMP,
    );
    let mut probe = fixture.executor();
    probe.execute_transaction(tx0.as_recovered_ref()).expect("probe first tx");
    let tx1_evm_gas_used =
        probe.execute_transaction(tx1.as_recovered_ref()).expect("probe second tx").tx_gas_used();

    vec![SDMGasEntry { index: 1, gas_refund: tx1_evm_gas_used }]
}

#[test]
fn test_with_encoded() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.executor();
    let tx = recovered_legacy(TxLegacy::default());
    let tx_with_encoded = WithEncoded::new(tx.encoded_2718().into(), tx.clone());

    // make sure we can use both `WithEncoded` and transaction itself as inputs.
    let _ = executor.execute_transaction(tx.as_recovered_ref());
    let _ = executor.execute_transaction(tx_with_encoded);
}

#[test]
fn test_jovian_da_footprint_estimation() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.executor();
    let tx = recovered_legacy(TxLegacy { gas_limit: DEFAULT_GAS_LIMIT, ..Default::default() });
    let tx_env = OpTxEnvelope::from(tx.inner());

    let expected_da_footprint =
        executor.jovian_da_footprint_estimation(&tx_env, tx.inner()).unwrap();

    executor.execute_transaction(tx.as_recovered_ref()).expect("legacy tx executes");
    assert_eq!(executor.da_footprint_used, expected_da_footprint);
}

/// Without an encoding in the transaction environment, the DA footprint is computed over the
/// transaction encoded by the executor, as upstream falls back to (megarpc addition).
#[test]
fn test_jovian_da_footprint_estimation_without_encoding() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.executor();
    let tx = recovered_legacy(TxLegacy { gas_limit: DEFAULT_GAS_LIMIT, ..Default::default() });
    let with_encoding = OpTxEnvelope::from(tx.inner());
    let without_encoding = OpTxEnvelope::without_encoding(with_encoding.tx.clone());

    assert_eq!(
        executor.jovian_da_footprint_estimation(&without_encoding, tx.inner()).unwrap(),
        executor.jovian_da_footprint_estimation(&with_encoding, tx.inner()).unwrap(),
    );
}

#[test]
fn test_jovian_da_footprint_estimation_out_of_gas() {
    const GAS_LIMIT: u64 = 100;

    let fixture =
        JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, GAS_LIMIT, JOVIAN_TIMESTAMP);
    let mut executor = fixture.executor();
    let tx = recovered_legacy(TxLegacy { gas_limit: GAS_LIMIT, ..Default::default() });
    let tx_env = OpTxEnvelope::from(tx.inner());

    let expected_da_footprint =
        executor.jovian_da_footprint_estimation(&tx_env, tx.inner()).unwrap();

    let err = executor
        .execute_transaction(tx.as_recovered_ref())
        .expect_err("must reject when DA exceeds limit");
    match err {
        BlockExecutionError::Validation(BlockValidationError::Other(err)) => {
            assert_eq!(
                err.to_string(),
                OpBlockExecutionError::TransactionDaFootprintAboveGasLimit {
                    transaction_da_footprint: expected_da_footprint,
                    available_block_da_footprint: GAS_LIMIT,
                }
                .to_string(),
            );
        }
        _ => panic!("expected TransactionDaFootprintAboveGasLimit error"),
    }
}

#[test]
fn test_jovian_da_footprint_estimation_maxed_out_da_footprint() {
    const DA_FOOTPRINT_GAS_SCALAR: u16 = 2000;
    const GAS_LIMIT: u64 = 200_000;

    let fixture = JovianExecutorFixture::new(DA_FOOTPRINT_GAS_SCALAR, GAS_LIMIT, JOVIAN_TIMESTAMP);
    let mut executor = fixture.executor();
    let tx = recovered_legacy(TxLegacy { gas_limit: GAS_LIMIT, ..Default::default() });
    let tx_env = OpTxEnvelope::from(tx.inner());

    let expected_da_footprint =
        executor.jovian_da_footprint_estimation(&tx_env, tx.inner()).unwrap();
    let gas_used_tx = executor
        .execute_transaction(tx.as_recovered_ref())
        .expect("failed to execute transaction")
        .tx_gas_used();

    // The legacy gas used must stay below the DA-derived footprint so the latter dominates.
    assert!(gas_used_tx < expected_da_footprint);

    // After Jovian, `blob_gas_used` reports the DA footprint when it exceeds the legacy gas used.
    let result = executor.finish().expect("failed to finish executor").result;
    assert_eq!(result.blob_gas_used, expected_da_footprint);
    assert_eq!(result.gas_used, gas_used_tx);
    assert!(result.blob_gas_used > result.gas_used);
}

// With SDM off `evm_gas_used` equals `gas_used`, so a tx over the block gas limit is rejected with
// the full block gas limit as available gas.
#[test]
fn test_pre_refund_gas_limit_never_binds_with_sdm_off() {
    const BLOCK_GAS_LIMIT: u64 = 100_000;
    let fixture = JovianExecutorFixture::new(
        DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
        BLOCK_GAS_LIMIT,
        JOVIAN_TIMESTAMP,
    );
    let mut executor = fixture.executor();

    let tx = recovered_legacy(TxLegacy { gas_limit: BLOCK_GAS_LIMIT + 1, ..Default::default() });
    let err = executor
        .execute_transaction(tx.as_recovered_ref())
        .expect_err("tx over the block gas limit");

    assert_gas_limit_exceeded(err, BLOCK_GAS_LIMIT + 1, BLOCK_GAS_LIMIT);
}

/// A deposit transaction emulating the L1-attributes / network-upgrade deposits that a
/// fork-activation block legitimately contains. Detection is parent-timestamp based, so the
/// calldata contents are irrelevant here.
fn recovered_deposit() -> Recovered<SignedOpTxEnvelope> {
    // A depositor distinct from `Address::ZERO` (the signer of the user legacy txs) so the deposit
    // doesn't bump the user's nonce.
    let deposit = TxDeposit {
        source_hash: B256::ZERO,
        from: Address::with_last_byte(1),
        to: TxKind::Call(L1_BLOCK_CONTRACT),
        mint: U256::ZERO,
        value: U256::ZERO,
        gas_limit: 50_000,
        is_system_transaction: false,
        input: Bytes::new(),
    };
    Recovered::new_unchecked(
        SignedOpTxEnvelope::Deposit(Sealed::new_unchecked(deposit, B256::ZERO)),
        Address::with_last_byte(1),
    )
}

const KARST_TIMESTAMP: u64 = JOVIAN_TIMESTAMP + 1_000;

/// Builds a chain scheduling every fork at or after Jovian at a distinct, increasing timestamp,
/// returned alongside the `(fork, activation_timestamp)` schedule.
fn no_user_tx_activation_hardforks() -> (OpChainHardforks, Vec<(OpHardfork, u64)>) {
    let schedule: Vec<_> = OpHardfork::Jovian
        .forks_from()
        .enumerate()
        .map(|(i, fork)| (fork, JOVIAN_TIMESTAMP + i as u64 * 1_000))
        .collect();
    (hardforks(OpHardfork::Isthmus, &schedule), schedule)
}

#[test]
fn test_no_user_tx_activation_block_rejects_user_tx() {
    let (hardforks, schedule) = no_user_tx_activation_hardforks();
    let receipt_builder = OpAlloyReceiptBuilder::default();
    for (fork, fork_timestamp) in schedule {
        let mut executor = build_executor(
            prepare_jovian_db(0),
            &receipt_builder,
            &hardforks,
            DEFAULT_GAS_LIMIT,
            fork_timestamp,
            Some(fork_timestamp - 1),
            0,
            Address::ZERO,
        );
        assert!(
            executor.ctx.no_user_tx_activation_block,
            "{fork:?} activation block should be flagged"
        );

        let user_tx = recovered_legacy(TxLegacy { gas_limit: 21_000, ..Default::default() });
        let err = executor
            .execute_transaction(user_tx.as_recovered_ref())
            .expect_err("user tx must be rejected on a fork-activation block");
        match err {
            BlockExecutionError::Validation(BlockValidationError::Other(inner)) => assert!(
                matches!(
                    inner.downcast_ref::<OpBlockExecutionError>(),
                    Some(OpBlockExecutionError::UnexpectedNonDepositTxInForkActivationBlock)
                ),
                "expected UnexpectedNonDepositTxInForkActivationBlock for {fork:?}, got {inner}"
            ),
            other => panic!("expected a validation error for {fork:?}, got {other:?}"),
        }
    }
}

#[test]
fn test_fork_activation_block_accepts_deposits_only() {
    let receipt_builder = OpAlloyReceiptBuilder::default();
    let (hardforks, _) = no_user_tx_activation_hardforks();
    let mut executor = build_executor(
        prepare_jovian_db(0),
        &receipt_builder,
        &hardforks,
        DEFAULT_GAS_LIMIT,
        KARST_TIMESTAMP,
        Some(KARST_TIMESTAMP - 1),
        0,
        Address::ZERO,
    );
    assert!(executor.ctx.no_user_tx_activation_block);

    // Deposits (L1-attributes + network-upgrade automatic deposits) are accepted.
    let deposit = recovered_deposit();
    executor
        .execute_transaction(deposit.as_recovered_ref())
        .expect("deposit executes on activation block");

    let result = executor.finish().expect("activation block finishes").result;
    // With no user transactions the DA footprint stays at zero.
    assert_eq!(result.blob_gas_used, 0);
}

#[test]
fn test_normal_post_activation_block_accepts_user_tx() {
    // Parent already in Karst -> this is NOT an activation block, so user txs are allowed.
    let receipt_builder = OpAlloyReceiptBuilder::default();
    let (hardforks, _) = no_user_tx_activation_hardforks();
    let mut executor = build_executor(
        prepare_jovian_db(DEFAULT_DA_FOOTPRINT_GAS_SCALAR),
        &receipt_builder,
        &hardforks,
        DEFAULT_GAS_LIMIT,
        KARST_TIMESTAMP + 2,
        Some(KARST_TIMESTAMP + 1),
        0,
        Address::ZERO,
    );
    assert!(!executor.ctx.no_user_tx_activation_block);

    let user_tx = recovered_legacy(TxLegacy { gas_limit: DEFAULT_GAS_LIMIT, ..Default::default() });
    executor
        .execute_transaction(user_tx.as_recovered_ref())
        .expect("user tx accepted on a normal Karst block");
}

#[test]
fn test_non_activation_karst_block_not_rejected() {
    // False-trigger guard: a Karst block whose parent is also in Karst is NOT an activation block.
    let receipt_builder = OpAlloyReceiptBuilder::default();
    let (hardforks, _) = no_user_tx_activation_hardforks();
    let mut executor = build_executor(
        prepare_jovian_db(DEFAULT_DA_FOOTPRINT_GAS_SCALAR),
        &receipt_builder,
        &hardforks,
        DEFAULT_GAS_LIMIT,
        KARST_TIMESTAMP + 100,
        Some(KARST_TIMESTAMP + 50),
        0,
        Address::ZERO,
    );
    assert!(!executor.ctx.no_user_tx_activation_block);

    let user_tx = recovered_legacy(TxLegacy { gas_limit: DEFAULT_GAS_LIMIT, ..Default::default() });
    executor
        .execute_transaction(user_tx.as_recovered_ref())
        .expect("user tx accepted on a non-activation Karst block");
}

#[test]
fn test_none_parent_timestamp_skips_check() {
    // With no parent timestamp (op-reth import path), the guard is skipped even though the
    // block/parent would otherwise make this the Karst activation block.
    let receipt_builder = OpAlloyReceiptBuilder::default();
    let (hardforks, _) = no_user_tx_activation_hardforks();
    let mut executor = build_executor(
        prepare_jovian_db(0),
        &receipt_builder,
        &hardforks,
        DEFAULT_GAS_LIMIT,
        KARST_TIMESTAMP,
        None,
        0,
        Address::ZERO,
    );
    assert!(!executor.ctx.no_user_tx_activation_block);

    let user_tx = recovered_legacy(TxLegacy { gas_limit: DEFAULT_GAS_LIMIT, ..Default::default() });
    executor
        .execute_transaction(user_tx.as_recovered_ref())
        .expect("check skipped when the parent timestamp is unavailable");
}

/// Only errors that the transactions cause make a derived payload invalid. A failure of the node
/// classified as invalid would derive a wrong deposits-only block.
#[test]
fn only_transaction_errors_make_a_payload_invalid() {
    let validation = BlockExecutionError::Validation;
    let op = validation_error;
    let cases = [
        (
            validation(BlockValidationError::InvalidTx {
                hash: B256::ZERO,
                error: Box::new(crate::OpTxError(op_revm::OpTransactionError::MissingEnvelopedTx)),
            }),
            true,
        ),
        (
            validation(BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit: 2,
                block_available_gas: 1,
            }),
            true,
        ),
        (validation(BlockValidationError::BlockGasExceeded), true),
        (
            op(OpBlockExecutionError::TransactionDaFootprintAboveGasLimit {
                transaction_da_footprint: 2,
                available_block_da_footprint: 1,
            }),
            true,
        ),
        (op(OpBlockExecutionError::UnexpectedNonDepositTxInForkActivationBlock), true),
        (op(OpBlockExecutionError::InvalidPostExecPayload("invalid".to_string())), true),
        (
            op(OpBlockExecutionError::PostExecSettlementUnderflow {
                address: Address::ZERO,
                delta: U256::from(1),
            }),
            true,
        ),
        (validation(BlockValidationError::msg("unclassified")), false),
        (validation(BlockValidationError::IncrementBalanceFailed), false),
        (validation(BlockValidationError::MissingParentBeaconBlockRoot), false),
        (BlockExecutionError::msg("database read failed"), false),
        // A failure of the node goes through `BlockExecutionError::other`, whatever its type.
        (
            BlockExecutionError::other(OpBlockExecutionError::InvalidPostExecPayload(
                "invalid".to_string(),
            )),
            false,
        ),
        (
            BlockExecutionError::Internal(InternalBlockExecutionError::EVM {
                hash: B256::ZERO,
                error: "internal EVM failure".into(),
            }),
            false,
        ),
    ];

    for (err, expected) in cases {
        assert_eq!(is_invalid_payload_error(&err), expected, "{err:?}");
    }
}

// --- SDM post-exec (upstream's structural tests) ---

#[test]
fn invalid_post_exec_mode_rejects_before_execution() {
    let reason = "payload block number 8 does not match block number 7";
    let fixture =
        JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
    let mut executor =
        fixture.executor_with_post_exec_mode(PostExecMode::Invalid(reason.to_string()));

    let err = executor.apply_pre_execution_changes().expect_err("invalid mode rejects the block");
    assert_invalid_post_exec(err, reason);
}

/// Upstream's `canonicalized_result_gas_applies_refund_exactly_once`, with the refund from a
/// verifier payload instead of a fixed refund policy.
#[test]
fn canonicalized_result_gas_applies_refund_exactly_once() {
    let mut fixture =
        JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
    fixture.db = prepare_observer_db();
    let mut executor = fixture.verifier(0, vec![SDMGasEntry { index: 0, gas_refund: 1 }]);

    let tx = observer_test_tx();
    let output = executor
        .execute_transaction_without_commit(tx.as_recovered_ref())
        .expect("refunded workload executes");

    let refund = output.post_exec().expect("refund adjustment present").refund;
    assert_eq!(refund, 1);
    let gas = &output.result.result;
    // The EIP-7623 floor must stay below the refunded gas, or `tx_gas_used()` would pin at
    // the floor and mask a double-subtracted refund.
    assert!(
        output.evm_gas_used().saturating_sub(2 * refund) > gas.floor_gas,
        "workload too cheap to distinguish a double-subtracted refund from the floor"
    );

    // The exposed result must agree with the canonical gas the block accounts: the refund
    // applied exactly once, not twice.
    let canonical_gas_used = output.evm_gas_used() - refund;
    assert_eq!(gas.tx_gas_used(), canonical_gas_used, "canonicalized result gas");
    // The refund must lower `total_gas_spent`, not inflate the EVM's own refund counter —
    // this workload earns no EVM refund, so any value here is SDM leakage.
    assert_eq!(gas.refunded, 0, "post-exec refund folded into the EVM refund counter");

    executor.commit_transaction(output).expect("commits");
    assert_eq!(executor.gas_used, canonical_gas_used, "block must accumulate canonical gas");
}

/// A replay of an imported block runs in Verify mode and may read each transaction's result before
/// committing it, so that result must already carry the recorded refund in both its gas and its
/// state: the sender keeps the refunded gas at the transaction's price plus the operator fee the
/// lower canonical gas saves, compared with the same transaction run without post-exec accounting,
/// and the uncommitted state equals what a commit writes.
#[test]
fn verify_mode_result_is_settled_before_commit() {
    let gas_price = 1u128;
    let beneficiary = Address::repeat_byte(0xbe);
    let payload = PostExecPayload {
        block_number: 0,
        gas_refund_entries: vec![SDMGasEntry { index: 0, gas_refund: 1 }],
        version: 1,
    };
    // Operator fees are only charged on transactions that carry calldata.
    let priced_tx = recovered_legacy(TxLegacy {
        gas_limit: 200_000,
        gas_price,
        input: Bytes::from_static(&[0x01]),
        to: TxKind::Call(OBSERVER_TEST_CONTRACT),
        ..Default::default()
    });
    let fixture = || {
        let mut fixture =
            JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
        fixture.db = prepare_observer_db();
        fixture.base_fee = 1;
        fixture.beneficiary = beneficiary;
        fixture
    };

    let uncommitted = |mode: PostExecMode| {
        let fixture = fixture();
        let mut executor = fixture.executor_with_post_exec_mode(mode);
        let output = executor
            .execute_transaction_without_commit(priced_tx.as_recovered_ref())
            .expect("transaction executes");
        let result_gas = output.result.result.tx_gas_used();
        (output.evm_gas_used(), result_gas, output.result.pending_state)
    };
    let (evm_gas, result_gas, verify_state) = uncommitted(PostExecMode::Verify(payload.clone()));
    let (_, _, disabled_state) = uncommitted(PostExecMode::Disabled);

    assert_eq!(result_gas, evm_gas - 1, "the refund entry lowers canonical gas by one");
    let operator_fee_saved = pending_balance(&disabled_state, OPERATOR_FEE_RECIPIENT)
        - pending_balance(&verify_state, OPERATOR_FEE_RECIPIENT);
    assert_eq!(operator_fee_saved, U256::from(500), "1 gas * scalar 5 * Jovian multiplier 100");
    assert_eq!(
        pending_balance(&verify_state, Address::ZERO)
            - pending_balance(&disabled_state, Address::ZERO),
        U256::from(gas_price) + operator_fee_saved,
        "uncommitted state must credit the refunded gas and the saved operator fee to the sender"
    );

    let fixture = fixture();
    let mut committing = fixture.executor_with_post_exec_mode(PostExecMode::Verify(payload));
    committing
        .execute_transaction(priced_tx.as_recovered_ref())
        .expect("refunded transaction commits");
    assert_eq!(
        pending_balance(&verify_state, Address::ZERO),
        balance(&mut committing, Address::ZERO),
        "uncommitted state must equal what a commit writes"
    );
}

#[test]
fn sdm_refund_can_reduce_canonical_gas_across_eip7623_floor() {
    let tx = calldata_floor_test_tx();
    let (evm_gas_used, floor_gas, native_evm_refund) = {
        let mut fixture =
            JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
        fixture.db = prepare_calldata_floor_db();
        let mut executor = fixture.executor();
        let output = executor
            .execute_transaction_without_commit(tx.as_recovered_ref())
            .expect("floor probe executes");
        let gas = &output.result.result;
        (output.evm_gas_used(), gas.floor_gas, gas.refunded)
    };
    assert!(floor_gas > 0, "Jovian transaction must compute an EIP-7623 floor");
    assert!(native_evm_refund > 0, "test transaction must earn a native EVM refund");
    let gas_above_floor = evm_gas_used
        .checked_sub(floor_gas)
        .expect("test transaction executes above its calldata floor");
    assert!(gas_above_floor > 1, "test needs room on both sides of the floor");

    for (case, refund, expected_canonical_gas) in [
        ("above floor", gas_above_floor - 1, floor_gas + 1),
        ("at floor", gas_above_floor, floor_gas),
        ("below floor", gas_above_floor + 1, floor_gas - 1),
    ] {
        let entries = vec![SDMGasEntry { index: 0, gas_refund: refund }];
        let mut fixture =
            JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
        fixture.db = prepare_calldata_floor_db();
        let mut verifier = fixture.verifier(0, entries.clone());

        let output = verifier
            .execute_transaction_without_commit(tx.as_recovered_ref())
            .unwrap_or_else(|err| panic!("{case}: refunded transaction executes: {err}"));
        assert_eq!(output.evm_gas_used(), evm_gas_used, "{case}: raw gas remains unchanged");
        let result_gas = &output.result.result;
        assert_eq!(
            result_gas.tx_gas_used(),
            expected_canonical_gas,
            "{case}: execution-result gas must agree with canonical gas"
        );
        assert_eq!(
            result_gas.refunded, native_evm_refund,
            "{case}: SDM must not alter the EVM's own refund counter"
        );
        assert_eq!(
            result_gas.floor_gas,
            floor_gas.saturating_sub(refund),
            "{case}: the post-EVM SDM refund must discount the stored floor too"
        );

        verifier.commit_transaction(output).expect("commits");
        let post_exec = recovered_post_exec(0, entries);
        verifier
            .execute_transaction(post_exec.as_recovered_ref())
            .expect("post-exec transaction verifies");
        let result = verifier.finish().expect("floor-bound block finishes").result;
        assert_eq!(result.gas_used, expected_canonical_gas, "{case}: block gas");
        assert_eq!(
            result.receipts[0].cumulative_gas_used(),
            expected_canonical_gas,
            "{case}: user receipt cumulative gas"
        );
        assert_eq!(
            result.receipts[1].cumulative_gas_used(),
            expected_canonical_gas,
            "{case}: zero-gas PostExec receipt inherits canonical cumulative gas"
        );
    }
}

/// Every account that can hold ETH over the audited block.
fn eth_holding_universe(beneficiary: Address, target: Address) -> [Address; 7] {
    [
        Address::ZERO, // the transaction sender
        beneficiary,
        target,
        L1_BLOCK_CONTRACT,
        L1_FEE_RECIPIENT,
        BASE_FEE_RECIPIENT,
        OPERATOR_FEE_RECIPIENT,
    ]
}

/// Runs an identical two-transaction block, verified against `entries` (none: SDM off), and
/// returns the total ETH balance over `universe` after the block finishes and the sender's.
fn run_block_and_total(
    beneficiary: Address,
    target: Address,
    universe: &[Address],
    entries: Vec<SDMGasEntry>,
) -> (U256, U256) {
    const BASE_FEE: u64 = 7;
    // Priced above basefee so the priority-fee share that settlement moves between the sender and
    // the beneficiary is non-trivial.
    const GAS_PRICE: u128 = 100;

    let mut fixture =
        JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
    fixture.db = prepare_observer_db();
    fixture.base_fee = BASE_FEE;
    fixture.beneficiary = beneficiary;
    let mut executor =
        if entries.is_empty() { fixture.executor() } else { fixture.verifier(0, entries.clone()) };
    for nonce in 0..2 {
        let tx = legacy_tx_with_price(nonce, target, 50_000, GAS_PRICE);
        executor.execute_transaction(tx.as_recovered_ref()).expect("tx executes");
    }
    if !entries.is_empty() {
        let post_exec = recovered_post_exec(0, entries);
        executor.execute_transaction(post_exec.as_recovered_ref()).expect("post-exec tx verifies");
    }
    let total =
        universe.iter().fold(U256::ZERO, |acc, address| acc + balance(&mut executor, *address));
    let sender = balance(&mut executor, Address::ZERO);
    executor.finish().expect("block finishes");
    (total, sender)
}

// State-level ETH-supply audit of post-exec settlement: the identical two-tx block runs settled
// and unsettled, and every account that can hold ETH is summed. Settlement only moves ETH between
// the sender and the fee recipients, so the totals must match exactly.
#[test]
fn settlement_conserves_total_eth_supply() {
    let beneficiary = Address::from([0x99; 20]);
    // A contract call, not a plain transfer: a 21,000-gas transfer sits on the EIP-7623 floor.
    let target = OBSERVER_TEST_CONTRACT;
    let universe = eth_holding_universe(beneficiary, target);

    let entries =
        vec![SDMGasEntry { index: 0, gas_refund: 1_000 }, SDMGasEntry { index: 1, gas_refund: 7 }];
    let (total_settled, sender_settled) =
        run_block_and_total(beneficiary, target, &universe, entries);
    let (total_unsettled, sender_unsettled) =
        run_block_and_total(beneficiary, target, &universe, Vec::new());

    assert_ne!(
        sender_settled, sender_unsettled,
        "settlement must credit the refunding sender, otherwise the audit proves nothing",
    );
    assert_eq!(
        total_settled, total_unsettled,
        "SDM post-exec settlement minted or burned ETH relative to the unsettled block",
    );
}

#[test]
fn test_post_exec_settlement_deltas_conserve_value() {
    const BASE_FEE: u64 = 7;
    const GAS_PRICE: u128 = 100;
    const EVM_GAS_USED: u64 = 50_000;
    const REFUND: u64 = 1_000;

    let fixture = JovianExecutorFixture { base_fee: BASE_FEE, ..Default::default() };
    let mut executor = fixture.executor();

    let tx = legacy_tx_with_price(0, Address::from([0x11; 20]), DEFAULT_GAS_LIMIT, GAS_PRICE);
    let deltas = executor
        .post_exec_settlement_deltas(tx.inner(), EVM_GAS_USED, REFUND, false, false)
        .expect("settlement deltas computed");

    let refund = U256::from(REFUND);
    // Base-fee share: refund * basefee.
    assert_eq!(deltas.base_fee_balance_delta, refund * U256::from(BASE_FEE));
    // Beneficiary (priority) share: refund * (effective_gas_price - basefee).
    assert_eq!(
        deltas.beneficiary_balance_delta,
        refund * U256::from(GAS_PRICE - u128::from(BASE_FEE)),
    );
    // Operator-fee share is non-zero post-Isthmus (the Jovian fixture sets operator-fee scalars).
    assert!(
        deltas.operator_fee_balance_delta > U256::ZERO,
        "operator-fee delta should be charged post-Isthmus",
    );

    // Conservation ("no infinite mint"): the sender credit equals the sum of the three
    // recipient debits, so settlement neither creates nor destroys ETH.
    assert_eq!(
        deltas.sender_balance_delta,
        deltas.beneficiary_balance_delta
            + deltas.base_fee_balance_delta
            + deltas.operator_fee_balance_delta,
    );
    // Cross-check the sender credit against the spec formula directly.
    assert_eq!(
        deltas.sender_balance_delta,
        refund * U256::from(GAS_PRICE) + deltas.operator_fee_balance_delta,
    );
}

#[test]
fn test_post_exec_settlement_deltas_skip_non_refunding_txs() {
    let fixture = JovianExecutorFixture { base_fee: 7, ..Default::default() };
    let mut executor = fixture.executor();
    let tx = legacy_tx_with_price(0, Address::from([0x11; 20]), DEFAULT_GAS_LIMIT, 100);

    let is_no_op = |d: PostExecAdjustment| {
        d.sender_balance_delta.is_zero()
            && d.beneficiary_balance_delta.is_zero()
            && d.base_fee_balance_delta.is_zero()
            && d.operator_fee_balance_delta.is_zero()
    };

    // Deposit: warms state for later txs but is never refunded.
    assert!(
        is_no_op(
            executor.post_exec_settlement_deltas(tx.inner(), 50_000, 1_000, true, false).unwrap()
        ),
        "deposits never settle a refund",
    );
    // The post-exec (0x7D) tx itself never claims.
    assert!(
        is_no_op(
            executor.post_exec_settlement_deltas(tx.inner(), 50_000, 1_000, false, true).unwrap()
        ),
        "the post-exec tx never settles a refund",
    );
    // Zero refund: nothing to settle.
    assert!(
        is_no_op(
            executor.post_exec_settlement_deltas(tx.inner(), 50_000, 0, false, false).unwrap()
        ),
        "a zero refund produces no settlement",
    );
}

#[test]
fn test_post_exec_settlement_conserves_value_at_arithmetic_extremes() {
    for base_fee in [0u64, 1, 1_000_000_000, u64::MAX] {
        let fixture = JovianExecutorFixture { base_fee, ..Default::default() };
        let mut executor = fixture.executor();

        for refund in [1u64, 21_000, u64::MAX / 2, u64::MAX] {
            for gas_price in [u128::from(base_fee), u128::from(base_fee) + 1, u128::MAX] {
                let tx = legacy_tx_with_price(0, Address::from([0x11; 20]), 50_000, gas_price);
                let deltas = executor
                    .post_exec_settlement_deltas(tx.inner(), u64::MAX, refund, false, false)
                    .expect("settlement deltas");
                let inputs = format!("base_fee={base_fee}, refund={refund}, gas_price={gas_price}");

                // Check each leg; conservation alone can hide offsetting clamps.
                let refund_u256 = U256::from(refund);
                assert_eq!(
                    deltas.base_fee_balance_delta,
                    refund_u256 * U256::from(base_fee),
                    "base-fee leg must not saturate ({inputs})",
                );
                assert_eq!(
                    deltas.beneficiary_balance_delta,
                    refund_u256 * U256::from(gas_price - u128::from(base_fee)),
                    "beneficiary leg must not saturate ({inputs})",
                );
                assert_eq!(
                    deltas.operator_fee_balance_delta,
                    refund_u256 * U256::from(5 * 100),
                    "operator-fee leg must not saturate ({inputs})",
                );
                assert_eq!(
                    deltas.sender_balance_delta,
                    refund_u256 * U256::from(gas_price) + deltas.operator_fee_balance_delta,
                    "sender credit must not saturate ({inputs})",
                );
                assert_eq!(
                    deltas.sender_balance_delta,
                    deltas.beneficiary_balance_delta
                        + deltas.base_fee_balance_delta
                        + deltas.operator_fee_balance_delta,
                    "settlement must conserve value ({inputs})",
                );
            }
        }
    }
}

#[test]
fn test_post_exec_settlement_underflow_is_rejected() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.executor();

    // BASE_FEE_RECIPIENT is unfunded in the test DB, so any base-fee debit underflows.
    let deltas = PostExecAdjustment {
        refund: 1,
        sender_balance_delta: U256::from(5),
        base_fee_balance_delta: U256::from(5),
        ..Default::default()
    };

    let sender = Address::from([0x22; 20]);
    let mut state = PendingState::default();
    let err = executor
        .apply_post_exec_refund_to_state(&mut state, sender, &deltas)
        .expect_err("settlement must reject an unfunded recipient debit");

    match err {
        BlockExecutionError::Validation(BlockValidationError::Other(inner)) => {
            match inner.downcast_ref::<OpBlockExecutionError>() {
                Some(OpBlockExecutionError::PostExecSettlementUnderflow { address, delta }) => {
                    assert_eq!(*address, BASE_FEE_RECIPIENT);
                    assert_eq!(*delta, U256::from(5));
                }
                other => panic!("expected PostExecSettlementUnderflow, got: {other:?}"),
            }
        }
        other => panic!("expected a validation error, got: {other:?}"),
    }
}

/// A patch that leaves a recipient empty clears it, as upstream's touched empty account is
/// cleared by EIP-161, and a patched account keeps its transaction-boundary original (megarpc
/// addition).
#[test]
fn settlement_patch_keeps_originals_and_clears_emptied_accounts() {
    let mut fixture = JovianExecutorFixture::default();
    fixture.db.insert_account_info(
        &BASE_FEE_RECIPIENT,
        AccountInfo::default().with_balance(U256::from(5)),
    );
    let mut executor = fixture.executor();
    let deltas = PostExecAdjustment {
        refund: 1,
        sender_balance_delta: U256::from(5),
        base_fee_balance_delta: U256::from(5),
        ..Default::default()
    };
    let mut state = PendingState::default();
    let deferred = executor
        .apply_post_exec_refund_to_state(&mut state, Address::ZERO, &deltas)
        .expect("settles");
    assert!(deferred.is_empty(), "no account was created or destroyed");

    let vault = state.account_changes_for(&BASE_FEE_RECIPIENT).expect("vault patched");
    assert_eq!(vault.original.map(|info| info.balance), Some(U256::from(5)));
    assert_eq!(vault.current, None, "an emptied account is cleared");
    let sender = state.account_changes_for(&Address::ZERO).expect("sender patched");
    assert_eq!(sender.original.map(|info| info.balance), Some(U256::from(400_000_000)));
    assert_eq!(sender.current.map(|info| info.balance), Some(U256::from(400_000_005)));
}

#[test]
fn test_verifier_rejects_malicious_payload_whose_refunds_hide_pre_refund_overuse() {
    const BLOCK_GAS_LIMIT: u64 = 100_000;
    let target = Address::from([0x11; 20]);
    let tx0 = legacy_tx(0, target);
    let tx1 = legacy_tx(1, target);

    // Refund the second tx completely. The verifier accepts refund == evm_gas_used but must not
    // let that canonical-gas discount buy extra real compute later in the block.
    let entries = full_refund_for_second_tx(BLOCK_GAS_LIMIT, &tx0, &tx1);

    let fixture = JovianExecutorFixture::new(
        DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
        BLOCK_GAS_LIMIT,
        JOVIAN_TIMESTAMP,
    );
    let mut verifier = fixture.verifier(0, entries);
    verifier.execute_transaction(tx0.as_recovered_ref()).expect("first tx fits");
    verifier
        .execute_transaction(tx1.as_recovered_ref())
        .expect("second tx is fully refunded canonically");

    let evm_gas_available = BLOCK_GAS_LIMIT - verifier.evm_gas_used;
    let canonical_gas_available = BLOCK_GAS_LIMIT - verifier.gas_used;
    assert!(evm_gas_available < canonical_gas_available);

    let tx2_gas_limit = evm_gas_available + 1;
    assert!(
        tx2_gas_limit <= canonical_gas_available,
        "malicious tx should fit canonical gas but exceed pre-refund gas"
    );
    let tx2 = legacy_tx_with_gas(2, target, tx2_gas_limit);

    let err = verifier
        .execute_transaction(tx2.as_recovered_ref())
        .expect_err("verifier must reject pre-refund gas overuse even if refunds hide it");
    assert_gas_limit_exceeded(err, tx2_gas_limit, evm_gas_available);
}

#[test]
fn test_verifier_accepts_payload_when_pre_refund_stays_below_limit() {
    const BLOCK_GAS_LIMIT: u64 = 100_000;
    let target = Address::from([0x11; 20]);
    let tx0 = legacy_tx(0, target);
    let tx1 = legacy_tx(1, target);
    let entries = full_refund_for_second_tx(BLOCK_GAS_LIMIT, &tx0, &tx1);

    let fixture = JovianExecutorFixture::new(
        DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
        BLOCK_GAS_LIMIT,
        JOVIAN_TIMESTAMP,
    );
    let mut verifier = fixture.verifier(0, entries.clone());
    verifier.execute_transaction(tx0.as_recovered_ref()).expect("first tx fits");
    verifier
        .execute_transaction(tx1.as_recovered_ref())
        .expect("second tx is fully refunded canonically");

    let tx2 = legacy_tx_with_gas(2, target, BLOCK_GAS_LIMIT - verifier.evm_gas_used);
    verifier
        .execute_transaction(tx2.as_recovered_ref())
        .expect("tx declared within the remaining pre-refund budget is accepted");
    let post_exec_recovered = recovered_post_exec(0, entries);
    verifier
        .execute_transaction(post_exec_recovered.as_recovered_ref())
        .expect("post-exec tx verifies");
    verifier.finish().expect("verifier finishes accepted boundary block");
}

#[test]
fn test_mismatched_payload_block_number_fails_pre_execution() {
    // build_executor configures BlockEnv with block number 0; a payload anchored to a
    // different block must be rejected before any tx runs.
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(42, vec![SDMGasEntry { index: 0, gas_refund: 1 }]);

    let err =
        executor.apply_pre_execution_changes().expect_err("mismatched block number must fail");
    assert_invalid_post_exec(err, "payload block number 42 does not match block number 0");
}

#[test]
fn test_resume_rejects_mismatched_payload_block_number() {
    // Resuming skips pre-execution, so it must raise the payload errors pre-execution would.
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(42, vec![SDMGasEntry { index: 0, gas_refund: 1 }]);

    let err = executor.resume_at_tx_index(1).expect_err("mismatched block number must fail");
    assert_invalid_post_exec(err, "payload block number 42 does not match block number 0");
}

#[test]
fn test_resume_rejects_producer() {
    // A producer's entries live in the executor, not the prestate.
    let fixture = JovianExecutorFixture::default();
    let mut producer = fixture.executor_with_post_exec_mode(PostExecMode::Produce);

    producer.resume_at_tx_index(1).expect_err("a producer cannot resume mid-block");
}

#[test]
fn test_resumed_verifier_applies_entries_at_block_indexes() {
    // A verifier resumed at index 1 runs the block's second transaction first: it must take the
    // index-1 refund, treat the index-0 entry as settled by the prefix, and finish clean.
    const REFUND: u64 = 1_000;
    let fixture = JovianExecutorFixture::default();
    let target = Address::repeat_byte(0x22);
    let entries =
        vec![SDMGasEntry { index: 0, gas_refund: 5 }, SDMGasEntry { index: 1, gas_refund: REFUND }];
    let mut verifier = fixture.verifier(0, entries.clone());
    verifier.resume_at_tx_index(1).expect("resume at index 1");

    verifier
        .execute_transaction(legacy_tx(0, target).as_recovered_ref())
        .expect("index-1 tx verifies");
    assert_eq!(verifier.gas_used, verifier.evm_gas_used - REFUND);
    verifier
        .execute_transaction(recovered_post_exec(0, entries).as_recovered_ref())
        .expect("post-exec tx verifies at index 2");
    verifier.finish().expect("no unconsumed entries");
}

#[test]
fn test_duplicate_payload_index_fails_pre_execution() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(
        0,
        vec![SDMGasEntry { index: 3, gas_refund: 10 }, SDMGasEntry { index: 3, gas_refund: 20 }],
    );

    let err = executor
        .apply_pre_execution_changes()
        .expect_err("duplicate payload index must fail pre-execution");
    assert_invalid_post_exec(err, "duplicate post-exec payload entry for tx index 3");
}

#[test]
fn test_empty_payload_entries_fail_pre_execution() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(0, vec![]);

    let err = executor
        .apply_pre_execution_changes()
        .expect_err("empty payload entries must fail pre-execution");
    assert_invalid_post_exec(err, "empty post-exec payload gas refund entries");
}

#[test]
fn test_zero_payload_refund_fails_pre_execution() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(0, vec![SDMGasEntry { index: 3, gas_refund: 0 }]);

    let err = executor
        .apply_pre_execution_changes()
        .expect_err("zero payload refund must fail pre-execution");
    assert_invalid_post_exec(err, "zero post-exec payload refund for tx index 3");
}

#[test]
fn test_out_of_order_payload_entries_fail_pre_execution() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(
        0,
        vec![SDMGasEntry { index: 3, gas_refund: 10 }, SDMGasEntry { index: 2, gas_refund: 20 }],
    );

    let err = executor
        .apply_pre_execution_changes()
        .expect_err("out-of-order payload entries must fail pre-execution");
    assert_invalid_post_exec(
        err,
        "post-exec payload entries not strictly increasing: tx index 2 follows 3",
    );
}

#[test]
fn test_sparse_ordered_payload_entries_are_consumed_linearly() {
    let fixture = JovianExecutorFixture::default();
    let mut executor = fixture.verifier(
        0,
        vec![SDMGasEntry { index: 2, gas_refund: 7 }, SDMGasEntry { index: 5, gas_refund: 11 }],
    );

    assert_eq!(executor.post_exec.invalid_reason(), None, "sparse ordered entries are valid");
    assert_eq!(executor.post_exec.verifier_refund(1), None);
    assert_eq!(executor.post_exec.verifier_refund(2), Some(7));
    executor.post_exec.consume_verifier_entry(2);
    assert_eq!(executor.post_exec.verifier_refund(4), None);
    assert_eq!(executor.post_exec.verifier_refund(5), Some(11));
}

#[test]
fn test_verifier_rejects_payload_targeting_non_normal_tx() {
    for (tx_index, is_deposit, is_post_exec, evm_gas_used, expected_reason) in [
        (0, true, false, 21_000, "payload entry targets deposit tx index 0"),
        (4, false, true, 0, "payload entry targets post-exec tx index 4"),
    ] {
        let fixture = JovianExecutorFixture::default();
        let executor = fixture.verifier(0, vec![SDMGasEntry { index: tx_index, gas_refund: 1 }]);

        let err = executor
            .verifier_post_exec_refund_for_tx(tx_index, is_deposit, is_post_exec, evm_gas_used)
            .expect_err("payload entries must not target non-normal txs");
        assert_invalid_post_exec(err, expected_reason);
    }
}

#[test]
fn test_verifier_rejects_refund_exceeding_evm_gas() {
    let fixture = JovianExecutorFixture::default();
    let executor = fixture.verifier(0, vec![SDMGasEntry { index: 2, gas_refund: 50_000 }]);

    let err = executor
        .verifier_post_exec_refund_for_tx(2, false, false, 40_000)
        .expect_err("refund greater than evm_gas_used must be rejected");
    assert_invalid_post_exec(err, "payload refund 50000 exceeds evm_gas_used 40000 for tx index 2");

    // Boundary: refund == evm_gas_used is permitted (canonical_gas_used ends up at zero).
    let ok = executor
        .verifier_post_exec_refund_for_tx(2, false, false, 50_000)
        .expect("refund equal to evm_gas_used is permitted");
    assert_eq!(ok, 50_000);
}

#[test]
fn test_verifier_returns_zero_when_no_entry_for_tx() {
    for (label, tx_index, is_deposit, is_post_exec) in [
        ("normal tx with no payload entry", 3, false, false),
        ("deposit tx with no payload entry", 3, true, false),
        ("post-exec tx with no payload entry", 3, false, true),
    ] {
        let fixture = JovianExecutorFixture::default();
        let executor = fixture.verifier(0, vec![SDMGasEntry { index: 7, gas_refund: 42 }]);

        let refund = executor
            .verifier_post_exec_refund_for_tx(tx_index, is_deposit, is_post_exec, 21_000)
            .unwrap_or_else(|err| panic!("{label}: expected no refund, got error: {err:?}"));
        assert_eq!(refund, 0, "{label}");
    }
}

#[test]
fn test_finish_reports_all_unconsumed_post_exec_entries() {
    let fixture = JovianExecutorFixture::default();
    let executor = fixture.verifier(
        0,
        vec![SDMGasEntry { index: 2, gas_refund: 7 }, SDMGasEntry { index: 5, gas_refund: 11 }],
    );

    let Err(err) = executor.finish() else {
        panic!("unconsumed verifier entries must fail");
    };
    assert_invalid_post_exec(err, "2 unconsumed post-exec payload entries for tx indexes [2, 5]");
}

#[test]
fn test_finish_rejects_verify_block_missing_post_exec_tx() {
    const BLOCK_GAS_LIMIT: u64 = 100_000;
    let target = Address::from([0x11; 20]);
    let tx0 = legacy_tx(0, target);
    let tx1 = legacy_tx(1, target);
    // Refund the second tx so its verifier entry is consumed during normal settlement.
    let entries = full_refund_for_second_tx(BLOCK_GAS_LIMIT, &tx0, &tx1);

    let fixture = JovianExecutorFixture::new(
        DEFAULT_DA_FOOTPRINT_GAS_SCALAR,
        BLOCK_GAS_LIMIT,
        JOVIAN_TIMESTAMP,
    );
    let mut verifier = fixture.verifier(0, entries);
    verifier.execute_transaction(tx0.as_recovered_ref()).expect("first tx executes");
    verifier
        .execute_transaction(tx1.as_recovered_ref())
        .expect("refunded tx consumes its verifier entry");
    assert!(
        verifier.post_exec.remaining_verifier_indexes().is_empty(),
        "the refunded tx must already have drained every verifier entry",
    );

    // The 0x7D was never executed, so the unconsumed-entries check cannot catch this.
    let Err(err) = verifier.finish() else {
        panic!("a Verify block that applies refunds but omits the 0x7D must be rejected");
    };
    assert_invalid_post_exec(err, "post-exec payload present but block carries no post-exec tx");
}

#[test]
fn test_disabled_mode_rejects_post_exec_tx() {
    let fixture = JovianExecutorFixture::default();
    // build_executor leaves post_exec_mode at the default (Disabled).
    let mut executor = fixture.executor();
    assert!(matches!(executor.post_exec, PostExecState::Disabled));

    let tx = recovered_post_exec(0, vec![]);
    let err = executor
        .execute_transaction(tx.as_recovered_ref())
        .expect_err("0x7D tx in Disabled mode must fail");
    assert_invalid_post_exec(
        err,
        "unexpected post-exec tx at index 0: SDM not active for this block",
    );
}

/// Post-exec (`0x7D`) transactions do not consume DA footprint.
#[test]
fn test_post_exec_tx_does_not_accrue_da_footprint() {
    let fixture = JovianExecutorFixture::default();
    let mut producer = fixture.executor_with_post_exec_mode(PostExecMode::Produce);

    let user_tx = recovered_legacy(TxLegacy { gas_limit: DEFAULT_GAS_LIMIT, ..Default::default() });
    producer.execute_transaction(user_tx.as_recovered_ref()).expect("producer executes user tx");

    let footprint_before = producer.da_footprint_used;
    assert!(footprint_before > 0, "the user tx must accrue a footprint for this test to bite");

    let post_exec = recovered_post_exec(0, vec![SDMGasEntry { index: 0, gas_refund: 7 }]);

    // The minimum-size floor ensures a counted 0x7D would have a non-zero footprint, so the
    // assertion below is about the exclusion and not about a 0x7D that is simply too small to
    // register.
    let counted_footprint =
        op_revm::estimate_tx_compressed_size(post_exec.inner().encoded_2718().as_ref())
            .saturating_div(1_000_000)
            .saturating_mul(DEFAULT_DA_FOOTPRINT_GAS_SCALAR.into());
    assert!(counted_footprint > 0, "a counted 0x7D would have added a non-zero footprint");

    producer.execute_transaction(post_exec.as_recovered_ref()).expect("producer executes the 0x7D");
    assert_eq!(
        producer.da_footprint_used, footprint_before,
        "the 0x7D must not accrue DA footprint"
    );

    let result = producer.finish().expect("producer finishes block").result;
    assert_eq!(result.blob_gas_used, footprint_before);
    assert_eq!(result.receipts.len(), 2, "the 0x7D still gets a receipt");
}

/// A producer refunds nothing, as under upstream's default `NullRefundPolicy`: it accumulates no
/// entries and its block equals the one executed with SDM off (megarpc addition).
#[test]
fn producer_with_the_null_policy_matches_sdm_off() {
    let tx = observer_test_tx();
    let run = |mode: PostExecMode| {
        let mut fixture =
            JovianExecutorFixture::new(DEFAULT_DA_FOOTPRINT_GAS_SCALAR, 500_000, JOVIAN_TIMESTAMP);
        fixture.db = prepare_observer_db();
        let mut executor = fixture.executor_with_post_exec_mode(mode);
        executor.execute_transaction(tx.as_recovered_ref()).expect("tx executes");
        assert!(executor.post_exec_entries().is_empty());
        assert_eq!(executor.gas_used, executor.evm_gas_used);
        executor.finish().expect("finishes")
    };
    let produced = run(PostExecMode::Produce);
    let disabled = run(PostExecMode::Disabled);
    assert_eq!(produced.result.receipts, disabled.result.receipts);
    assert_eq!(produced.result.gas_used, disabled.result.gas_used);
    assert_eq!(produced.state, disabled.state);
}
