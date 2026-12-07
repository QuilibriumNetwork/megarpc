//! Tests for fork-scoped zk gas schedule selection.

use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, Bytes, TxKind, U256, address};
use evm2::{
    BaseEvmTypes, EvmTypesHost, ExecutionConfig, Inspector, Precompiles, SpecId, TxResult, Version,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{TxEnvelope, ethereum_tx_registry},
    evm::{AccountInfo, InMemoryDB},
    interpreter::{InstrStop, Interpreter, Message, MessageResult, op as opcode},
};

use crate::{
    alloy::TaikoZkGasEvm,
    evm::TaikoEvmTypes,
    factory::{TaikoEvmEnv, TaikoEvmFactory},
    spec::TaikoSpecId,
};

use super::{
    ZK_GAS_LIMIT_ERR, is_zk_gas_limit_error,
    meter::{ZkGasMeter, ZkGasOutcome},
    runtime::UnzenZkGasConfig,
    schedule::{FAILSAFE_MULTIPLIER, ZkGasSchedule, schedule_for},
    unzen::{TX_INTRINSIC_ZK_GAS, UNZEN_ZK_GAS_SCHEDULE},
};

/// Contract the test transactions call (revm's `BENCH_TARGET`).
const BENCH_TARGET: Address = address!("0xffffffffffffffffffffffffffffffffffffffff");
/// Sender of the test transactions (revm's `BENCH_CALLER`).
const BENCH_CALLER: Address = address!("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
/// Balance of [`BENCH_TARGET`] and [`BENCH_CALLER`] (revm's `TEST_BALANCE`).
const BENCH_BALANCE: U256 = U256::from_limbs([10_000_000_000_000_000, 0, 0, 0]);

#[test]
fn unzen_schedule_is_selected_only_for_unzen() {
    assert!(std::ptr::eq(schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule"), &UNZEN_ZK_GAS_SCHEDULE));
    assert!(schedule_for(TaikoSpecId::SHASTA).is_none());
}

#[test]
fn unzen_schedule_uses_the_spec_block_limit() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    assert_eq!(schedule.block_limit, 100_000_000);
}

#[test]
fn unzen_schedule_uses_spec_opcode_and_precompile_multipliers() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");

    assert_eq!(schedule.opcode_multipliers[0x20], 31); // keccak256
    assert_eq!(schedule.opcode_multipliers[0xf1], 20); // call
    assert_eq!(schedule.opcode_multipliers[0xfe], 0); // invalid (terminal)
    assert_eq!(schedule.opcode_multipliers[0xac], u16::MAX); // unlisted -> failsafe

    assert_eq!(schedule.precompile_multiplier(&Address::with_last_byte(0x05)), 154); // modexp
    assert_eq!(schedule.precompile_multiplier(&Address::with_last_byte(0x01)), 47); // ecrecover
    assert_eq!(schedule.precompile_multiplier(&Address::with_last_byte(0x04)), 6); // identity
    assert_eq!(schedule.precompile_multiplier(&Address::with_last_byte(0x14)), u16::MAX); // failsafe
}

#[test]
fn unzen_schedule_uses_spec_spawn_estimates() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");

    assert_eq!(schedule.spawn_estimates.call, 12_500);
    assert_eq!(schedule.spawn_estimates.callcode, 12_500);
    assert_eq!(schedule.spawn_estimates.delegatecall, 3_500);
    assert_eq!(schedule.spawn_estimates.staticcall, 3_500);
    assert_eq!(schedule.spawn_estimates.create, 37_000);
    assert_eq!(schedule.spawn_estimates.create2, 44_500);
}

#[test]
fn unzen_schedule_pins_default_tx_intrinsic_zk_gas_at_243_000() {
    assert_eq!(UNZEN_ZK_GAS_SCHEDULE.tx_intrinsic_zk_gas, 243_000);
    assert_eq!(TX_INTRINSIC_ZK_GAS, 243_000);
}

#[test]
fn meter_promotes_committed_tx_usage_into_block_usage() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    meter.charge_opcode(0x01, 3).expect("charge");
    meter.commit_transaction().expect("commit");

    assert_eq!(meter.block_zk_gas_used(), 3 * u64::from(schedule.opcode_multipliers[0x01]));
}

#[test]
fn meter_reserves_finalized_block_budget_without_touching_in_flight_usage() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);
    meter.charge_opcode(0xf0, 7).expect("in-flight charge");

    meter.reserve_block_budget(2_000_000).expect("reserve");

    assert_eq!(meter.block_zk_gas_used(), 2_000_000);
    assert_eq!(meter.tx_zk_gas_used(), 7);
}

#[test]
fn meter_rejects_reserve_past_remaining_budget_without_mutation() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);
    meter.reserve_block_budget(schedule.block_limit - 1).expect("initial reserve");

    assert_eq!(meter.reserve_block_budget(2), Err(ZkGasOutcome::LimitExceeded));
    assert_eq!(meter.block_zk_gas_used(), schedule.block_limit - 1);
}

#[test]
fn meter_charge_tx_intrinsic_adds_schedule_value_to_in_flight_tx() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    meter.charge_tx_intrinsic().expect("intrinsic should fit");
    assert_eq!(meter.tx_zk_gas_used(), schedule.tx_intrinsic_zk_gas);
    assert_eq!(meter.block_zk_gas_used(), 0);

    meter.commit_transaction().expect("commit");
    assert_eq!(meter.block_zk_gas_used(), schedule.tx_intrinsic_zk_gas);
}

#[test]
fn meter_charge_tx_intrinsic_returns_limit_exceeded_when_remaining_budget_is_too_small() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    // Fill the block budget to within (intrinsic - 1) of the limit so the next intrinsic
    // charge alone would bust it. CREATE has a multiplier of 1, which makes the arithmetic
    // trivial.
    let prefill = schedule.block_limit - schedule.tx_intrinsic_zk_gas + 1;
    assert_eq!(u64::from(schedule.opcode_multipliers[0xf0]), 1);
    meter.charge_opcode(0xf0, prefill).expect("prefill");
    meter.commit_transaction().expect("commit prefill");

    assert!(matches!(meter.charge_tx_intrinsic(), Err(ZkGasOutcome::LimitExceeded)));
}

#[test]
fn meter_treats_opcode_multiplication_overflow_as_limit_exceeded() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);
    let raw_gas = (u64::MAX / u64::from(schedule.opcode_multipliers[0x01])) + 1;

    assert!(matches!(meter.charge_opcode(0x01, raw_gas), Err(ZkGasOutcome::LimitExceeded)));
}

#[test]
fn meter_treats_precompile_multiplication_overflow_as_limit_exceeded() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);
    let raw_gas = (u64::MAX / u64::from(schedule.precompile_multiplier(&Address::with_last_byte(0x01)))) + 1;

    assert!(matches!(
        meter.charge_precompile(&Address::with_last_byte(0x01), raw_gas),
        Err(ZkGasOutcome::LimitExceeded)
    ));
}

#[test]
fn meter_resets_transaction_usage_without_affecting_block_usage() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    meter.charge_opcode(0x01, 2).expect("charge");
    meter.reset_transaction();

    assert_eq!(meter.tx_zk_gas_used(), 0);
    assert_eq!(meter.block_zk_gas_used(), 0);
    meter.charge_opcode(0xf0, schedule.block_limit).expect("reset should restore full budget");
}

#[test]
fn meter_allows_exactly_remaining_block_budget() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    meter.charge_opcode(0xf0, schedule.block_limit - 1).expect("prefill");
    meter.commit_transaction().expect("commit");

    assert_eq!(meter.block_zk_gas_used(), schedule.block_limit - 1);

    meter.charge_opcode(0xf0, 1).expect("remaining budget");
    meter.commit_transaction().expect("commit");

    assert_eq!(meter.block_zk_gas_used(), schedule.block_limit);
}

#[test]
fn meter_rejects_block_budget_plus_one() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    meter.charge_opcode(0xf0, schedule.block_limit - 1).expect("prefill");
    meter.commit_transaction().expect("commit");

    assert!(matches!(meter.charge_opcode(0xf0, 2), Err(ZkGasOutcome::LimitExceeded)));
}

#[test]
fn meter_commit_would_exceed_agrees_with_commit_transaction_at_boundaries() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");

    // In-flight usage that lands exactly on the block limit commits.
    let mut at_limit = ZkGasMeter::with_usage_for_tests(schedule, schedule.block_limit - 1, 1);
    assert!(!at_limit.commit_would_exceed_block_limit());
    assert!(at_limit.commit_transaction().is_ok());
    assert_eq!(at_limit.block_zk_gas_used(), schedule.block_limit);

    // One zk gas past the limit is rejected, and the predicate agrees before the commit runs.
    let mut past_limit = ZkGasMeter::with_usage_for_tests(schedule, schedule.block_limit - 1, 2);
    assert!(past_limit.commit_would_exceed_block_limit());
    assert!(matches!(past_limit.commit_transaction(), Err(ZkGasOutcome::LimitExceeded)));

    // A `u64` overflow in the running block total also counts as exceeding the limit.
    let overflow_schedule = ZkGasSchedule { block_limit: u64::MAX, ..UNZEN_ZK_GAS_SCHEDULE };
    let mut overflowing = ZkGasMeter::with_usage_for_tests(&overflow_schedule, u64::MAX, 1);
    assert!(overflowing.commit_would_exceed_block_limit());
    assert!(matches!(overflowing.commit_transaction(), Err(ZkGasOutcome::LimitExceeded)));
}

#[test]
fn meter_returns_limit_exceeded_for_precompile_over_block_budget() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut meter = ZkGasMeter::new(schedule);

    assert!(matches!(
        meter.charge_precompile(&Address::with_last_byte(0x01), schedule.block_limit),
        Err(ZkGasOutcome::LimitExceeded)
    ));
}

#[test]
fn meter_exposes_its_schedule() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let meter = ZkGasMeter::new(schedule);

    assert!(std::ptr::eq(meter.schedule(), schedule));
}

/// Records the raw gas of every step and the gas the identity precompile used.
#[derive(Default, Debug)]
struct StepGasProbeInspector {
    gas_remaining: u64,
    step_costs: Vec<(u8, u64)>,
    precompile_gas_used: Option<u64>,
}

impl Inspector<TaikoEvmTypes> for StepGasProbeInspector {
    fn step(&mut self, interp: &mut Interpreter<'_, '_, TaikoEvmTypes>) {
        self.gas_remaining = interp.gas().remaining();
        self.step_costs.push((interp.opcode(), 0));
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, TaikoEvmTypes>) {
        let remaining = interp.gas().remaining();
        let last = self.step_costs.last_mut().expect("step recorded");
        last.1 = self.gas_remaining.saturating_sub(remaining);
        self.gas_remaining = remaining;
    }

    fn call_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, TaikoEvmTypes>,
        message: &Message<TaikoEvmTypes>,
        result: &mut MessageResult<TaikoEvmTypes>,
    ) {
        if message.call_target == Address::with_last_byte(0x04) {
            self.precompile_gas_used = Some(message.gas_limit.saturating_sub(result.gas.remaining()));
        }
    }
}

/// Inspector that steps every opcode, so the EVM runs its inspected instruction table.
#[derive(Default, Debug)]
struct StepAllInspector;

impl<T: EvmTypesHost> Inspector<T> for StepAllInspector {}

#[test]
fn unzen_metering_uses_spawn_estimate_for_precompile_dispatch() {
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let mut evm = TaikoEvmFactory.create_evm_with_inspector(
        db_with_contract(staticcall_identity_bytecode()),
        evm_env(TaikoSpecId::UNZEN),
        StepGasProbeInspector::default(),
    );

    let _ = evm.transact(&tx(100_000)).expect("Unzen tx should execute").discard();

    let zk_gas_used = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();
    let probe = evm.clear_inspector().expect("probe installed");
    let probe = probe.downcast_ref::<StepGasProbeInspector>().expect("probe type");
    let precompile_gas_used = probe.precompile_gas_used.expect("precompile gas recorded");

    let expected = probe.step_costs.iter().fold(
        u64::from(schedule.precompile_multiplier(&Address::with_last_byte(0x04))) * precompile_gas_used,
        |acc, (opcode, step_gas)| {
            let raw_gas = if *opcode == opcode::STATICCALL { schedule.spawn_estimates.staticcall } else { *step_gas };
            acc + raw_gas * u64::from(schedule.opcode_multipliers[*opcode as usize])
        },
    );
    let naive_expected = probe.step_costs.iter().fold(
        u64::from(schedule.precompile_multiplier(&Address::with_last_byte(0x04))) * precompile_gas_used,
        |acc, (opcode, step_gas)| acc + (*step_gas * u64::from(schedule.opcode_multipliers[*opcode as usize])),
    );

    assert_eq!(zk_gas_used, expected);
    assert_ne!(zk_gas_used, naive_expected);
}

#[test]
fn uninspected_and_inspected_metering_match_for_precompile_dispatch() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(staticcall_identity_bytecode()), evm_env(TaikoSpecId::UNZEN));
    let _ = evm.transact(&tx(100_000)).expect("uninspected path should execute").discard();
    let uninspected_zk_gas = evm.meter().expect("uninspected path should install a meter").tx_zk_gas_used();

    let mut inspector_evm = TaikoEvmFactory.create_evm_with_inspector(
        db_with_contract(staticcall_identity_bytecode()),
        evm_env(TaikoSpecId::UNZEN),
        StepAllInspector,
    );
    let _ = inspector_evm.transact(&tx(100_000)).expect("inspector path should execute").discard();
    let inspector_zk_gas = inspector_evm.meter().expect("inspector path should install a meter").tx_zk_gas_used();

    assert_eq!(uninspected_zk_gas, inspector_zk_gas);
}

#[test]
fn uninspected_and_inspected_metering_match_for_ordinary_opcodes() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(simple_arithmetic_bytecode()), evm_env(TaikoSpecId::UNZEN));
    let _ = evm.transact(&tx(100_000)).expect("uninspected path should execute").discard();
    let uninspected_zk_gas = evm.meter().expect("uninspected path should install a meter").tx_zk_gas_used();

    let mut inspector_evm = TaikoEvmFactory.create_evm_with_inspector(
        db_with_contract(simple_arithmetic_bytecode()),
        evm_env(TaikoSpecId::UNZEN),
        StepAllInspector,
    );
    let _ = inspector_evm.transact(&tx(100_000)).expect("inspector path should execute").discard();
    let inspector_zk_gas = inspector_evm.meter().expect("inspector path should install a meter").tx_zk_gas_used();

    assert_eq!(uninspected_zk_gas, inspector_zk_gas);
}

#[test]
fn transact_meters_each_run_from_zero_on_a_reused_evm() {
    // RPC helpers like `eth_estimateGas` build one EVM and re-run the same transaction many
    // times (initial run, optimistic run, binary search). Every run must meter against a fresh
    // transaction budget instead of inheriting the in-flight zk gas of the previous runs.
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(simple_arithmetic_bytecode()), evm_env(TaikoSpecId::UNZEN));

    let _ = evm.transact(&tx(100_000)).expect("first run should execute").discard();
    let first_run = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();
    assert!(first_run > 0, "the metered run must charge zk gas");

    let _ = evm.transact(&tx(100_000)).expect("second run should execute").discard();
    let second_run = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();

    assert_eq!(second_run, first_run, "a reused EVM must not accumulate in-flight zk gas across transact calls");
}

#[test]
fn inspected_transact_meters_each_run_from_zero_on_a_reused_evm() {
    // Same reused-EVM shape as the uninspected test above, with an inspector installed.
    let mut evm = TaikoEvmFactory.create_evm_with_inspector(
        db_with_contract(simple_arithmetic_bytecode()),
        evm_env(TaikoSpecId::UNZEN),
        StepAllInspector,
    );

    let _ = evm.transact(&tx(100_000)).expect("first run should execute").discard();
    let first_run = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();
    assert!(first_run > 0, "the metered run must charge zk gas");

    let _ = evm.transact(&tx(100_000)).expect("second run should execute").discard();
    let second_run = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();

    assert_eq!(second_run, first_run, "a reused EVM must not accumulate in-flight zk gas across transact calls");
}

#[test]
fn disabled_per_transact_reset_preserves_executor_accumulation_semantics() {
    // The block executor calls `set_per_transact_zk_gas_reset_enabled(false)` and brackets
    // each transaction itself (reset, intrinsic charge, commit); with the entry reset
    // disabled, in-flight usage must keep accumulating across transact calls.
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(simple_arithmetic_bytecode()), evm_env(TaikoSpecId::UNZEN));
    evm.set_per_transact_zk_gas_reset_enabled(false);

    let _ = evm.transact(&tx(100_000)).expect("first run should execute").discard();
    let first_run = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();
    assert!(first_run > 0, "the metered run must charge zk gas");

    let _ = evm.transact(&tx(100_000)).expect("second run should execute").discard();
    let second_run = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();

    assert_eq!(
        second_run,
        first_run * 2,
        "a disabled entry reset must preserve cross-transact accumulation for the executor"
    );
}

#[test]
fn limit_exceeded_nested_call_leaks_no_zk_gas_into_the_next_transaction() {
    // A zk gas limit hit inside a nested call aborts execution with CALL-family steps of the
    // outer frames still in progress. The next transaction on the same EVM must meter exactly
    // like on a fresh EVM.
    let cheap_target = Address::with_last_byte(0xEE);

    assert_no_leak_across_transacts(limit_exceeding_keccak_bytecode(), cheap_target);
}

#[test]
fn limit_exceeded_below_a_spawn_estimate_leaks_no_zk_gas_into_the_next_transaction() {
    // Variant where the budget is ground down by ~250k-zk keccak iterations, so the remaining
    // budget at failure time is below one CALL spawn estimate.
    assert_no_leak_across_transacts(quarter_million_keccak_loop_bytecode(), Address::with_last_byte(0xEF));
}

/// Runs the shared leak scenario: a nested call chain to `buster_bytecode` busts the zk gas
/// limit on a reused EVM, then a cheap unrelated transaction must meter exactly like a fresh EVM
/// would — any difference is leftover state leaking across transacts.
fn assert_no_leak_across_transacts(buster_bytecode: Bytecode, cheap_target: Address) {
    let mut evm = TaikoEvmFactory.create_evm_with_inspector(
        nested_limit_db(cheap_target, buster_bytecode.clone()),
        evm_env(TaikoSpecId::UNZEN),
        StepAllInspector,
    );
    let err = evm.transact(&tx(16_000_000)).expect_err("nested call must bust the limit");
    assert!(err.to_string().contains(ZK_GAS_LIMIT_ERR), "unexpected error: {err}");

    let _ = evm.transact(&cheap_tx(cheap_target)).expect("cheap tx should execute after the failure").discard();
    let reused = evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();

    let mut fresh_evm = TaikoEvmFactory.create_evm_with_inspector(
        nested_limit_db(cheap_target, buster_bytecode),
        evm_env(TaikoSpecId::UNZEN),
        StepAllInspector,
    );
    let _ = fresh_evm.transact(&cheap_tx(cheap_target)).expect("cheap tx should execute").discard();
    let fresh = fresh_evm.meter().expect("Unzen should install a meter").tx_zk_gas_used();

    assert_eq!(reused, fresh, "a failed transaction must not leak zk gas into the next one");
}

#[test]
fn reused_evm_replays_a_heavy_tx_without_tripping_the_block_limit() {
    // Regression for the observed `eth_estimateGas` failure: a transaction whose single run
    // costs ~68M zk gas (under the 100M Unzen block limit) was pushed over the limit by the
    // estimate flow's repeated simulations because the meter carried usage between runs.
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(half_limit_keccak_bytecode()), evm_env(TaikoSpecId::UNZEN));

    for run in 0..4u32 {
        let result = evm
            .transact(&tx(5_000_000))
            .unwrap_or_else(|err| panic!("run {run} must not hit the zk gas limit: {err}"))
            .discard();
        assert!(result.is_success(), "run {run} must succeed: {result:?}");
    }
}

/// Executes `bytecode` on Unzen without and with an inspector, asserting both halt with
/// `expected_halt` and returning the per-tx zk gas charged by each.
fn metered_paths_zk_gas_for_halting_tx(bytecode: Bytecode, gas_limit: u64, expected_halt: InstrStop) -> (u64, u64) {
    let mut evm = TaikoEvmFactory.create_evm(db_with_contract(bytecode.clone()), evm_env(TaikoSpecId::UNZEN));
    let result = evm.transact(&tx(gas_limit)).expect("uninspected path executes").discard();
    assert!(!result.is_success() && result.stop == expected_halt, "uninspected path halted unexpectedly: {result:?}");
    let uninspected_zk_gas = evm.meter().expect("uninspected path installs a meter").tx_zk_gas_used();

    let mut inspector_evm = TaikoEvmFactory.create_evm_with_inspector(
        db_with_contract(bytecode),
        evm_env(TaikoSpecId::UNZEN),
        StepAllInspector,
    );
    let result = inspector_evm.transact(&tx(gas_limit)).expect("inspector path executes").discard();
    assert!(!result.is_success() && result.stop == expected_halt, "inspector path halted unexpectedly: {result:?}");
    let inspector_zk_gas = inspector_evm.meter().expect("inspector path installs a meter").tx_zk_gas_used();

    (uninspected_zk_gas, inspector_zk_gas)
}

#[test]
fn metered_paths_charge_forfeited_gas_for_an_oog_halting_step() {
    // The gas limit admits both `PUSH1` steps (3 gas each) but dies on `ADD`'s table-driven
    // static charge with 1 gas left. An `OutOfGas` halt forfeits all remaining gas (revm's
    // `Interpreter::halt` spends it), and that forfeiture is part of the step's zk gas
    // charge: pre-2.4.0 revm ran `halt_oog()` (spend-all) inside `step` itself, and
    // taiko-geth's zk mirror follows that reference behavior. These committed values feed
    // `header.difficulty` on Unzen, so any drift here is a consensus change.
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let push_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::PUSH1)]);
    let add_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::ADD)]);
    let forfeited_gas = 1;
    let expected = 2 * 3 * push_multiplier + forfeited_gas * add_multiplier;

    let (uninspected_zk_gas, inspector_zk_gas) =
        metered_paths_zk_gas_for_halting_tx(simple_arithmetic_bytecode(), 21_000 + 7, InstrStop::OutOfGas);

    assert_eq!(uninspected_zk_gas, expected, "OOG-halting step must charge the gas it forfeited via spend-all");
    assert_eq!(inspector_zk_gas, expected, "inspector path must charge the OOG-halting step exactly like without one");
}

#[test]
fn metered_paths_charge_static_gas_zk_gas_for_a_stack_underflow_step() {
    // `ADD` on an empty stack: the static charge (3 gas) lands before the stack is validated,
    // so the halting step contributes `3 x multiplier`. Known cross-client divergence:
    // taiko-geth validates the stack before charging gas and meters 0 for this step; the fix is
    // tracked on the geth side, so this pins reth's committed value.
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let add_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::ADD)]);
    let expected = 3 * add_multiplier;

    let (uninspected_zk_gas, inspector_zk_gas) =
        metered_paths_zk_gas_for_halting_tx(stack_underflow_bytecode(), 100_000, InstrStop::StackUnderflow);

    assert_eq!(uninspected_zk_gas, expected, "stack-underflow step must charge its static gas cost");
    assert_eq!(
        inspector_zk_gas, expected,
        "inspector path must charge the underflow-halting step exactly like without one"
    );
}

#[test]
fn metered_paths_undo_the_failed_memory_charge_of_a_memory_oog_step() {
    // `MSTORE` far past the end of memory: the static charge (3 gas) lands, then the memory
    // expansion cannot be paid. revm halted with `MemoryOOG` without spending the failed
    // expansion charge or the remaining gas, so the halting step contributes only its static
    // gas; evm2 records the failed charge, which the metering must undo.
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let push_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::PUSH1)]);
    let push3_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::PUSH3)]);
    let mstore_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::MSTORE)]);
    let expected = 3 * push_multiplier + 3 * push3_multiplier + 3 * mstore_multiplier;

    let bytecode = Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH1,
        0x01, // value
        opcode::PUSH3,
        0xff,
        0xff,
        0xff, // offset 16 MiB: the expansion costs far more than the 100k gas limit
        opcode::MSTORE,
        opcode::STOP,
    ]));
    let (uninspected_zk_gas, inspector_zk_gas) =
        metered_paths_zk_gas_for_halting_tx(bytecode, 100_000, InstrStop::MemoryOOG);

    assert_eq!(uninspected_zk_gas, expected, "a memory-OOG step must charge only the gas spent before the expansion");
    assert_eq!(inspector_zk_gas, expected, "inspector path must charge the memory-OOG step exactly like without one");
}

#[test]
fn metered_paths_keep_earlier_charges_of_a_memory_oog_step() {
    // `KECCAK256` charges its word cost before expanding memory: revm kept that charge when the
    // expansion then failed, so the halting step contributes its static and word gas.
    let schedule = schedule_for(TaikoSpecId::UNZEN).expect("Unzen schedule");
    let push_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::PUSH1)]);
    let push3_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::PUSH3)]);
    let keccak_multiplier = u64::from(schedule.opcode_multipliers[usize::from(opcode::KECCAK256)]);
    // 0x010000 bytes are 2048 words at 6 gas each, on top of the 30 static gas.
    let expected = 3 * push3_multiplier + 3 * push_multiplier + (30 + 6 * 2048) * keccak_multiplier;

    let bytecode = Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH3,
        0x01,
        0x00,
        0x00, // len 64 KiB
        opcode::PUSH1,
        0x00, // offset
        opcode::KECCAK256,
        opcode::STOP,
    ]));
    // Enough gas for the word cost, not for the ~14k gas expansion.
    let (uninspected_zk_gas, inspector_zk_gas) =
        metered_paths_zk_gas_for_halting_tx(bytecode, 21_000 + 15_000, InstrStop::MemoryOOG);

    assert_eq!(uninspected_zk_gas, expected, "a memory-OOG step must keep the charges made before the expansion");
    assert_eq!(inspector_zk_gas, expected, "inspector path must charge the memory-OOG step exactly like without one");
}

#[test]
fn unzen_metering_raises_dedicated_error_when_limit_is_exceeded() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(limit_exceeding_keccak_bytecode()), evm_env(TaikoSpecId::UNZEN));

    let err = evm.transact(&tx(16_000_000)).expect_err("Unzen tx should abort");

    assert!(is_zk_gas_limit_error(&err), "unexpected error: {err:?}");
    assert!(err.to_string().contains(ZK_GAS_LIMIT_ERR));
    assert!(evm.meter().is_some());
}

#[test]
fn unzen_default_create_evm_path_is_metered() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(limit_exceeding_keccak_bytecode()), evm_env(TaikoSpecId::UNZEN));

    assert!(evm.meter().is_some());
    assert!(evm.transact(&tx(16_000_000)).is_err());
}

#[test]
fn metering_stays_on_when_an_inspector_is_installed() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(limit_exceeding_keccak_bytecode()), evm_env(TaikoSpecId::UNZEN));

    evm.set_inspector(StepAllInspector);
    let err = evm.transact(&tx(16_000_000)).expect_err("Unzen tx should stay metered");

    assert!(is_zk_gas_limit_error(&err), "unexpected error: {err:?}");
}

#[test]
fn factory_installs_unzen_schedule() {
    let env = evm_env(TaikoSpecId::UNZEN);
    let evm = TaikoEvmFactory.create_evm(db_with_contract(limit_exceeding_keccak_bytecode()), env);
    let meter = evm.meter().expect("Unzen schedule should install a meter");

    assert!(std::ptr::eq(meter.schedule(), &UNZEN_ZK_GAS_SCHEDULE));
    assert_eq!(meter.schedule().block_limit, 100_000_000);
}

#[test]
fn taiko_zk_gas_evm_charge_tx_intrinsic_adds_intrinsic_to_in_flight_tx() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(staticcall_identity_bytecode()), evm_env(TaikoSpecId::UNZEN));

    evm.charge_tx_intrinsic_zk_gas().expect("intrinsic should fit");
    let meter = evm.meter().expect("Unzen schedule installs a meter");
    assert_eq!(meter.tx_zk_gas_used(), meter.schedule().tx_intrinsic_zk_gas);
}

#[test]
fn taiko_zk_gas_evm_charge_tx_intrinsic_is_ok_when_metering_is_disabled() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(staticcall_identity_bytecode()), evm_env(TaikoSpecId::SHASTA));

    assert!(evm.meter().is_none());
    evm.charge_tx_intrinsic_zk_gas().expect("disabled metering should be a no-op");
}

#[test]
fn non_unzen_default_create_evm_path_keeps_metering_disabled() {
    let mut evm =
        TaikoEvmFactory.create_evm(db_with_contract(simple_arithmetic_bytecode()), evm_env(TaikoSpecId::SHASTA));

    assert!(evm.meter().is_none());
    let _ = evm.transact(&tx(5_000_000)).expect("non-Unzen tx should stay on the base table").discard();
}

#[test]
fn unzen_table_defines_exactly_the_osaka_opcodes() {
    use evm2::{BaseEvmConfig, EvmConfig};

    let base = <BaseEvmConfig<{ SpecId::OSAKA as u32 }> as EvmConfig<TaikoEvmTypes>>::OPCODE_CONFIG;
    let unzen = <UnzenZkGasConfig as EvmConfig<TaikoEvmTypes>>::OPCODE_CONFIG;
    for op in 0..=u8::MAX {
        if super::runtime::NOT_ACTIVATED.contains(&op) {
            // Defined as revm defines them: metered, then halting `NotActivated`.
            assert!(!base.is_defined(op) && unzen.is_defined(op), "opcode {op:#04x}");
            continue;
        }
        assert_eq!(unzen.is_defined(op), base.is_defined(op), "opcode {op:#04x} definition differs from Osaka");
        if op != opcode::INVALID && base.is_defined(op) {
            assert!(unzen.is_overridden(base, op), "opcode {op:#04x} is not metered");
            assert_eq!(unzen.static_gas(op), 0, "opcode {op:#04x} keeps a table static gas");
        }
    }
}

#[test]
fn unzen_table_executes_like_the_base_osaka_table() {
    // The metered table re-lists every Osaka instruction by hand. Random programs must behave on
    // it exactly as on evm2's base Osaka table on the same chain (status, stop, gas and output),
    // and meter the same zk gas with and without an inspector.
    let mut seed = 0x5eed_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let base = <evm2::BaseEvmConfig<{ SpecId::OSAKA as u32 }> as evm2::EvmConfig<BaseEvmTypes>>::OPCODE_CONFIG;
    let defined: Vec<u8> = (0..=u8::MAX).filter(|op| base.is_defined(*op) && *op != opcode::SELFDESTRUCT).collect();

    let mut compared = 0;
    for _ in 0..400 {
        let mut code = Vec::new();
        for _ in 0..8 {
            code.extend_from_slice(&[opcode::PUSH1, (next() % 64) as u8]);
        }
        for _ in 0..(next() % 48) {
            let op = defined[(next() % defined.len() as u64) as usize];
            code.push(op);
            if (opcode::PUSH1..=opcode::PUSH32).contains(&op) {
                code.extend((0..=(op - opcode::PUSH1)).map(|_| next() as u8));
            }
        }
        let program = code.clone();
        let bytecode = Bytecode::new_raw(Bytes::from(code));

        let mut evm = TaikoEvmFactory.create_evm(db_with_contract(bytecode.clone()), evm_env(TaikoSpecId::UNZEN));
        let unzen = match evm.transact(&unsigned_tx(200_000)) {
            Ok(executed) => executed.discard(),
            Err(err) if is_zk_gas_limit_error(&err) => continue,
            Err(err) => panic!("unexpected error: {err}"),
        };
        let zk_gas = evm.meter().expect("Unzen meter").tx_zk_gas_used();

        let mut inspected = TaikoEvmFactory.create_evm_with_inspector(
            db_with_contract(bytecode.clone()),
            evm_env(TaikoSpecId::UNZEN),
            StepAllInspector,
        );
        let _ = inspected.transact(&unsigned_tx(200_000)).expect("inspected run executes").discard();
        assert_eq!(inspected.meter().expect("Unzen meter").tx_zk_gas_used(), zk_gas, "inspected zk gas differs");

        let mut version = Version::new(SpecId::OSAKA);
        version.chain_id = 167;
        let mut osaka_evm = evm2::Evm::<BaseEvmTypes>::new_with_execution_config(
            ExecutionConfig::for_spec_and_version(SpecId::OSAKA, version),
            SpecId::OSAKA,
            BlockEnv::<BaseEvmTypes> { gas_limit: U256::from(30_000_000), ..Default::default() },
            ethereum_tx_registry(SpecId::OSAKA),
            db_with_contract(bytecode),
            Precompiles::<BaseEvmTypes>::base(SpecId::OSAKA),
        );
        let osaka: TxResult<BaseEvmTypes> =
            osaka_evm.transact(&unsigned_tx(200_000)).expect("Osaka run executes").discard();
        assert_eq!(
            (unzen.status, unzen.stop, unzen.tx_gas_used(), &unzen.output),
            (osaka.status, osaka.stop, osaka.tx_gas_used(), &osaka.output),
            "Unzen and Osaka disagree on {program:x?}"
        );
        compared += 1;
    }
    assert!(compared > 300, "too few programs compared: {compared}");
}

fn evm_env(spec: TaikoSpecId) -> TaikoEvmEnv {
    TaikoEvmEnv::new(spec, BlockEnv::<TaikoEvmTypes> { gas_limit: U256::from(30_000_000), ..Default::default() }, 167)
}

/// A call from `BENCH_CALLER` to `BENCH_TARGET`.
fn tx(gas_limit: u64) -> Recovered<TxEnvelope> {
    call_tx(BENCH_TARGET, gas_limit, Some(167))
}

/// A call from `BENCH_CALLER` to `BENCH_TARGET` without a chain id, valid on any chain.
fn unsigned_tx(gas_limit: u64) -> Recovered<TxEnvelope> {
    call_tx(BENCH_TARGET, gas_limit, None)
}

/// A call from `BENCH_CALLER` to `target`.
fn call_tx(target: Address, gas_limit: u64, chain_id: Option<u64>) -> Recovered<TxEnvelope> {
    Recovered::new_unchecked(
        TxEnvelope::Legacy(TxLegacy { chain_id, gas_limit, to: TxKind::Call(target), ..Default::default() }),
        BENCH_CALLER,
    )
}

fn db_with_contract(bytecode: Bytecode) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &BENCH_TARGET,
        AccountInfo::default().with_nonce(1).with_balance(BENCH_BALANCE).with_code(bytecode),
    );
    db.insert_account_info(&BENCH_CALLER, AccountInfo::default().with_balance(BENCH_BALANCE));
    db
}

fn staticcall_identity_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x04,
        opcode::PUSH2,
        0xff,
        0xff,
        opcode::STATICCALL,
        opcode::STOP,
    ]))
}

fn limit_exceeding_keccak_bytecode() -> Bytecode {
    // Hash 0x18_0000 (1.5 MiB) of zero memory from offset 0x20. Sized so the metered KECCAK256
    // cost busts the 100M Unzen block zk gas limit even after the recalibration lowered the
    // keccak256 opcode multiplier (85 -> 31).
    Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH1,
        0x20,
        opcode::PUSH3,
        0x18,
        0x00,
        0x00,
        opcode::KECCAK256,
        opcode::STOP,
    ]))
}

/// Pushes a zero-arg, zero-value `CALL` to `target` forwarding `gas`, then `STOP`.
fn call_into_bytecode(target: Address, gas: u32) -> Bytecode {
    let mut code = vec![
        opcode::PUSH1,
        0x00, // retLen
        opcode::PUSH1,
        0x00, // retOff
        opcode::PUSH1,
        0x00, // argLen
        opcode::PUSH1,
        0x00, // argOff
        opcode::PUSH1,
        0x00, // value
        opcode::PUSH20,
    ];
    code.extend_from_slice(target.as_slice());
    code.push(opcode::PUSH4);
    code.extend_from_slice(&gas.to_be_bytes());
    code.push(opcode::CALL);
    code.push(opcode::STOP);
    Bytecode::new_raw(Bytes::from(code))
}

/// `BENCH_TARGET` -> middle -> buster call chain, so two CALL-family steps are still in progress
/// when the deepest frame busts the block zk gas limit; `cheap_target` holds an unrelated
/// cheap contract for the follow-up transaction.
fn nested_limit_db(cheap_target: Address, buster_bytecode: Bytecode) -> InMemoryDB {
    let middle = Address::with_last_byte(0xCA);
    let buster = Address::with_last_byte(0xDB);
    let mut db = db_with_contract(call_into_bytecode(middle, 15_000_000));
    insert_contract(&mut db, middle, call_into_bytecode(buster, 14_000_000));
    insert_contract(&mut db, buster, buster_bytecode);
    insert_contract(&mut db, cheap_target, simple_arithmetic_bytecode());
    db
}

/// Loops `KECCAK256` over a fixed ~42 KiB span so every iteration charges just under 250k zk
/// gas. When the budget dies, the remaining zk gas is below one CALL spawn estimate (250k).
/// The zk budget is exhausted long before the forwarded EVM gas.
fn quarter_million_keccak_loop_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH2,
        0xA7,
        0x60, // size: 42,848 bytes
        opcode::PUSH1,
        0x00,             // offset
        opcode::JUMPDEST, // pc = 5
        opcode::KECCAK256,
        opcode::POP,
        opcode::PUSH2,
        0xA7,
        0x60,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x05,
        opcode::JUMP,
    ]))
}

fn insert_contract(db: &mut InMemoryDB, address: Address, bytecode: Bytecode) {
    db.insert_account_info(&address, AccountInfo::default().with_nonce(1).with_code(bytecode));
}

/// A 100k-gas call from `BENCH_CALLER` to `target`.
fn cheap_tx(target: Address) -> Recovered<TxEnvelope> {
    call_tx(target, 100_000, Some(167))
}

fn half_limit_keccak_bytecode() -> Bytecode {
    // Same shape as `limit_exceeding_keccak_bytecode`, sized down so the memory expansion stops
    // near 1 MiB: one metered run costs ~68M zk gas — under the 100M Unzen block limit — while
    // two accumulated runs would bust it.
    Bytecode::new_raw(Bytes::from(vec![
        opcode::PUSH1,
        0x20,
        opcode::PUSH3,
        0x10,
        0x00,
        0x00,
        opcode::KECCAK256,
        opcode::STOP,
    ]))
}

fn simple_arithmetic_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![opcode::PUSH1, 0x01, opcode::PUSH1, 0x02, opcode::ADD, opcode::STOP]))
}

/// `ADD` with nothing on the stack: halts with a stack underflow after its static gas charge.
fn stack_underflow_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from(vec![opcode::ADD]))
}

#[test]
fn high_range_precompile_collision_resolves_to_failsafe_not_canonical() {
    // An `L1Sload`-style address whose low byte (0x01) collides with `ecrecover` but whose upper
    // bytes differ. Under the old low-byte keying this was charged `ecrecover`'s multiplier; with
    // full-address keying it must fall back to the fail-safe, since no such precompile exists in
    // the Unzen fork.
    let collider = address!("0x1670000000000000000000000000000000010001");
    let ecrecover = Address::with_last_byte(0x01);

    assert_eq!(
        UNZEN_ZK_GAS_SCHEDULE.precompile_multiplier(&ecrecover),
        47,
        "canonical ecrecover should keep its multiplier"
    );
    assert_eq!(
        UNZEN_ZK_GAS_SCHEDULE.precompile_multiplier(&collider),
        FAILSAFE_MULTIPLIER,
        "high-range collider should resolve to the fail-safe, not ecrecover's multiplier"
    );

    // A second collider on a different low byte (identity, 0x04) — confirms the fix is not a
    // one-off carve-out for 0x01: every canonical precompile had a potential high-range collider.
    let identity_collider = address!("0x1670000000000000000000000000000000010004");
    assert_eq!(
        UNZEN_ZK_GAS_SCHEDULE.precompile_multiplier(&identity_collider),
        FAILSAFE_MULTIPLIER,
        "identity collider should resolve to the fail-safe"
    );
}

#[test]
fn full_address_lookup_preserves_canonical_precompile_multipliers() {
    // The non-BLS precompiles (0x01..=0x0a) keep their pre-fix multipliers; the BLS12 precompiles
    // keep the same values but now sit at their canonical Osaka addresses (0x0b..=0x11), so the
    // stale draft keys 0x12/0x13 fall back to the fail-safe.
    let default_expected: [(u8, u16); 17] = [
        (0x01, 47),
        (0x02, 10),
        (0x03, 4),
        (0x04, 6),
        (0x05, 154),
        (0x06, 19),
        (0x07, 58),
        (0x08, 54),
        (0x09, 166),
        (0x0a, 859),
        (0x0b, 201),
        (0x0c, 93),
        (0x0d, 230),
        (0x0e, 71),
        (0x0f, 365),
        (0x10, 246),
        (0x11, 208),
    ];
    for (byte, multiplier) in default_expected {
        assert_eq!(
            UNZEN_ZK_GAS_SCHEDULE.precompile_multiplier(&Address::with_last_byte(byte)),
            multiplier,
            "default precompile {byte:#04x}"
        );
    }

    // The obsolete draft keys 0x12/0x13 are no longer listed — the spec moved the BLS12
    // precompiles down to their canonical Osaka addresses — and out-of-range bytes fall back to
    // the fail-safe.
    for byte in [0x12_u8, 0x13, 0x14] {
        assert_eq!(
            UNZEN_ZK_GAS_SCHEDULE.precompile_multiplier(&Address::with_last_byte(byte)),
            FAILSAFE_MULTIPLIER,
            "default: unlisted byte {byte:#04x}"
        );
    }
}

#[test]
fn precompile_tables_have_no_duplicate_addresses() {
    let mut seen = std::collections::HashSet::new();
    for (addr, _) in UNZEN_ZK_GAS_SCHEDULE.precompile_multipliers {
        assert!(seen.insert(addr), "default precompile table has duplicate address {addr}");
    }
}

#[test]
fn unzen_schedule_meters_p256verify() {
    // p256verify (RIP-7212) lives at 0x0000…0100 — outside the canonical 0x..XX
    // precompile range. revm's Osaka set (which Unzen maps to) makes it active, so
    // it must carry a real multiplier on the default schedule instead of the
    // fail-safe that would truncate any calling transaction.
    let p256verify = address!("0x0000000000000000000000000000000000000100");

    assert_eq!(
        UNZEN_ZK_GAS_SCHEDULE.precompile_multiplier(&p256verify),
        163,
        "default Unzen schedule must meter p256verify at 163"
    );
}

#[test]
fn unzen_schedule_meters_clz() {
    // CLZ (EIP-7939) is added in Osaka at opcode 0x1e, which Unzen maps to. Without an explicit
    // entry the fail-safe multiplier (u16::MAX) would brick any block using the opcode, so the
    // default schedule must meter it at the spec value.
    assert_eq!(UNZEN_ZK_GAS_SCHEDULE.opcode_multipliers[0x1e], 14, "default Unzen schedule must meter clz at 14");
}
