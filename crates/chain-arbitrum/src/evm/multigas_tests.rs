//! Transactions' per-resource gas (`crate::multigas`) at ArbOS 61, on the dev chain's genesis
//! upgraded in place: the geth fork's own vectors (`core/state_transition_test.go`) and the
//! fork's attribution rules for each opcode the record splits.

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{Header, Signed, TxLegacy};
use alloy_primitives::{Address, Bytes, Signature, TxKind, U256, address};
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::{EthBlockExecutionCtx, EthBlockExecutor, EthBlockRules};
use evm2::evm::{AccountInfo, InMemoryDB};
use reth_evm_ethereum::EvmFactory as _;

use crate::arbos::{ArbosState, Ctx};
use crate::evm::{ArbEvmFactory, ArbEvmTypes, ArbSpecId, configure, precompile_table, tx_registry, version_of};
use crate::executor::{ArbReceiptBuilder, block_env};
use crate::multigas::*;
use crate::tx::ArbTxEnvelope;

const CHAIN: u64 = crate::genesis::DEV_CHAIN_ID;
const SENDER: Address = address!("0x5e0de75e0de75e0de75e0de75e0de75e0de75e0d");
const A: Address = address!("0x000000000000000000000000000000000000aaaa");
const B: Address = address!("0x000000000000000000000000000000000000bbbb");
const EMPTY: Address = address!("0x000000000000000000000000000000000000eeee");

fn genesis() -> InMemoryDB {
    let spec = crate::genesis::dev_spec();
    let mut db = InMemoryDB::default();
    for (address, account) in &spec.inner.genesis.alloc {
        let code = account.code.clone().map(evm2::bytecode::Bytecode::new_raw);
        let code_hash = code.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, |c| c.hash_slow());
        db.insert_account_info(
            address,
            AccountInfo::new(account.balance, account.nonce.unwrap_or_default(), code_hash, code),
        );
        for (slot, value) in account.storage.iter().flatten() {
            db.insert_account_storage(address, &U256::from_be_bytes(slot.0), &U256::from_be_bytes(value.0));
        }
    }
    db
}

fn put(db: &mut InMemoryDB, address: Address, code: &[u8], balance: U256) {
    let code = evm2::bytecode::Bytecode::new_raw(Bytes::copy_from_slice(code));
    db.insert_account_info(&address, AccountInfo::new(balance, 1, code.hash_slow(), Some(code)));
}

struct Outcome {
    record: MultiGas,
    success: bool,
    gas_used: u64,
    sender_balance: U256,
    network_fee_balance: U256,
    multi_backlog: Option<u64>,
}

/// Runs a legacy transaction from [`SENDER`] at ArbOS 61 (base fee `base_fee`), after `setup`'s
/// state changes.
fn run(
    db: InMemoryDB,
    to: TxKind,
    data: &[u8],
    value: U256,
    base_fee: u64,
    setup: impl FnOnce(&mut Ctx<'_>, &mut ArbosState),
) -> Outcome {
    run_from(db, SENDER, 1_000_000, to, data, value, base_fee, setup)
}

/// [`run`] from `sender` (funded if it isn't), with `gas_limit`.
#[allow(clippy::too_many_arguments)]
fn run_from(
    mut db: InMemoryDB,
    sender: Address,
    gas_limit: u64,
    to: TxKind,
    data: &[u8],
    value: U256,
    base_fee: u64,
    setup: impl FnOnce(&mut Ctx<'_>, &mut ArbosState),
) -> Outcome {
    if sender == SENDER {
        db.insert_account_info(
            &SENDER,
            AccountInfo::new(U256::from(10u128.pow(20)), 0, alloy_primitives::KECCAK256_EMPTY, None),
        );
    }
    let arbos = 61;
    let spec = ArbSpecId::of(arbos);
    let header = Header {
        number: 1,
        timestamp: 1_800_000_000,
        base_fee_per_gas: Some(base_fee),
        gas_limit: 1 << 50,
        difficulty: U256::from(1),
        beneficiary: address!("0x0000000000000000000000000000000000000099"),
        ..Default::default()
    };
    let mut evm = evm2::Evm::new_with_execution_config(
        ArbEvmFactory.execution_config(spec, version_of(CHAIN, spec)),
        spec,
        block_env(&header, arbos),
        tx_registry(),
        db,
        precompile_table(spec),
    );
    configure(&mut evm);
    {
        let mut ctx = Ctx::system(&mut evm);
        let mut state = ArbosState::open(&mut ctx).unwrap();
        state.upgrade_to(&mut ctx, arbos, false).unwrap();
        setup(&mut ctx, &mut state);
    }
    evm.state_mut().commit_transaction();
    let ctx = EthBlockExecutionCtx {
        tx_count_hint: Some(1),
        parent_hash: Default::default(),
        parent_beacon_block_root: None,
        ommers: std::borrow::Cow::Borrowed(&[]),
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
    let tx = TxLegacy {
        chain_id: Some(CHAIN),
        nonce: 0,
        gas_price: u128::from(base_fee),
        gas_limit,
        to,
        value,
        input: Bytes::copy_from_slice(data),
    };
    let tx = ArbTxEnvelope::Legacy(Signed::new_unhashed(tx, Signature::new(U256::ZERO, U256::ZERO, false)));
    executor.execute_transaction((Recovered::new_unchecked(tx.clone(), sender), &tx)).unwrap();
    let receipt = executor.receipts.last().unwrap().clone();
    let gas_used = receipt.cumulative_gas_used;
    let record = executor.evm.ext().tx_multigas.expect("ArbOS 61 records");
    let mut ctx = Ctx::system(&mut executor.evm);
    let state = ArbosState::open(&mut ctx).unwrap();
    let network = state.network_fee_account(&mut ctx).unwrap();
    let multi_backlog =
        state.l2_pricing().multi_constraint(&mut ctx, 0).ok().filter(|c| c.target != 0).map(|c| c.backlog);
    let network_fee_balance = ctx.host.balance(network).unwrap();
    let sender_balance = ctx.host.balance(sender).unwrap();
    Outcome { record, success: receipt.success, gas_used, sender_balance, network_fee_balance, multi_backlog }
}

fn gas(pairs: &[(usize, u64)]) -> MultiGas {
    let mut gas = MultiGas::default();
    for (kind, amount) in pairs {
        gas.add(*kind, *amount);
    }
    gas
}

fn push20(code: &mut Vec<u8>, address: Address) {
    code.push(0x73);
    code.extend_from_slice(address.as_slice());
}

/// The fork's `TestApplyMessageReturnsMultiGas`: a cold SSTORE making a slot.
#[test]
fn a_new_slot_is_a_cold_read_and_storage_growth() {
    let mut db = genesis();
    put(&mut db, A, &[0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0x00, 0x55, 0x00], U256::ZERO);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    assert!(out.success);
    assert_eq!(
        out.record,
        gas(&[(COMPUTATION, 21_000 + 3 + 3), (STORAGE_ACCESS_READ, 2_100), (STORAGE_GROWTH, 20_000)])
    );
    assert_eq!(out.record.total(), out.gas_used);
}

/// The fork's `TestApplyMessageCalldataReturnsMultiGas`: the EIP-7623 floor's excess is calldata.
#[test]
fn the_calldata_floor_is_l2_calldata() {
    let data = [1u8, 0, 1].repeat(1_000);
    let out = run(genesis(), TxKind::Call(EMPTY), &data, U256::ZERO, 0, |ctx, state| {
        state.set_features(ctx, U256::from(1)).unwrap()
    });
    let floor = 21_000 + 10 * (1_000 + 4 * 2_000);
    assert_eq!(out.gas_used, floor);
    assert_eq!(out.record, gas(&[(COMPUTATION, 21_000), (L2_CALLDATA, floor - 21_000)]));
}

/// The fork's `TestCreateReturnsMultiGas`, as a transaction: the intrinsic creation and initcode
/// word are computation, its bytes calldata.
#[test]
fn a_creation_records_its_frame() {
    let init = [0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
    let out = run(genesis(), TxKind::Create, &init, U256::ZERO, 0, |_, _| {});
    assert!(out.success);
    assert_eq!(
        out.record,
        gas(&[
            (COMPUTATION, 53_000 + 2 + 6),
            (L2_CALLDATA, 4 * 16 + 2 * 4),
            (STORAGE_ACCESS_READ, 2_100),
            (STORAGE_GROWTH, 20_000)
        ])
    );
}

/// The fork's `TestCallVariantsMultiGas` inside a calling contract: CALLCODE and DELEGATECALL
/// run the callee's SSTORE in the caller's storage; a STATICCALL's SSTORE is charged, then refused,
/// and the rest of its gas is computation.
#[test]
fn call_variants_carry_their_callees_records() {
    let callee = [0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
    let caller = |op: u8, args: usize| {
        let mut code = [0x60, 0x00].repeat(args);
        push20(&mut code, B);
        code.extend([0x62, 0x01, 0x86, 0xa0, op, 0x50, 0x00]);
        code
    };
    for (op, args) in [(0xf2, 5), (0xf4, 4)] {
        let mut db = genesis();
        put(&mut db, B, &callee, U256::ZERO);
        put(&mut db, A, &caller(op, args), U256::ZERO);
        let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
        assert!(out.success);
        let own = 3 * args as u64 + 3 + 3 + 100 + 2;
        assert_eq!(
            out.record,
            gas(&[(COMPUTATION, 21_000 + own + 6), (STORAGE_ACCESS_READ, 2_500 + 2_100), (STORAGE_GROWTH, 20_000)]),
            "opcode {op:#x}"
        );
        assert_eq!(out.record.total(), out.gas_used);
    }
    let mut db = genesis();
    put(&mut db, B, &callee, U256::ZERO);
    put(&mut db, A, &caller(0xfa, 4), U256::ZERO);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    let own = 3 * 4 + 3 + 3 + 100 + 2;
    let total = 21_000 + own + 2_500 + 100_000;
    assert_eq!(out.gas_used, total);
    assert_eq!(
        out.record,
        gas(&[(COMPUTATION, total - 4_600 - 20_000), (STORAGE_ACCESS_READ, 2_500 + 2_100), (STORAGE_GROWTH, 20_000)])
    );
}

/// A CALL with value to a cold, empty account: the cold surcharge a read, the new account growth,
/// and the stipend the empty callee gives back comes off the caller's computation.
#[test]
fn a_value_call_to_a_new_account() {
    let mut code = [0x60, 0x00].repeat(4);
    code.extend([0x60, 0x01]);
    push20(&mut code, EMPTY);
    code.extend([0x62, 0x01, 0x86, 0xa0, 0xf1, 0x50, 0x00]);
    let mut db = genesis();
    put(&mut db, A, &code, U256::from(1));
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    assert!(out.success);
    let computation = 21_000 + 5 * 3 + 3 + 3 + 100 + 9_000 - 2_300 + 2;
    assert_eq!(out.record, gas(&[(COMPUTATION, computation), (STORAGE_ACCESS_READ, 2_500), (STORAGE_GROWTH, 25_000)]));
    assert_eq!(out.record.total(), out.gas_used);
}

/// LOG2 of 40 bytes: each topic's 256 and the data's 8 a byte are history growth.
#[test]
fn a_log_is_history_growth() {
    let code = [0x60, 0x02, 0x60, 0x01, 0x60, 40, 0x60, 0x00, 0xa2, 0x00];
    let mut db = genesis();
    put(&mut db, A, &code, U256::ZERO);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    let (log, memory, history) = (375 + 2 * 375 + 8 * 40, 6, 2 * 256 + 8 * 40);
    assert_eq!(out.record, gas(&[(COMPUTATION, 21_000 + 12 + log + memory - history), (HISTORY_GROWTH, history)]));
}

/// SELFDESTRUCT to a cold, empty beneficiary with a balance to move.
#[test]
fn a_selfdestruct_writes_reads_and_grows() {
    let mut code = Vec::new();
    push20(&mut code, EMPTY);
    code.push(0xff);
    let mut db = genesis();
    put(&mut db, A, &code, U256::from(1));
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    assert!(out.success);
    assert_eq!(
        out.record,
        gas(&[
            (COMPUTATION, 21_000 + 3 + 100),
            (STORAGE_ACCESS_WRITE, 4_900),
            (STORAGE_ACCESS_READ, 2_600),
            (STORAGE_GROWTH, 25_000)
        ])
    );
}

/// Cold account reads: EXTCODECOPY's surcharge and copied words, BALANCE's surcharge, a cold
/// SLOAD's.
#[test]
fn cold_reads_are_storage_reads() {
    let mut code = [0x60, 32, 0x60, 0x00, 0x60, 0x00].to_vec();
    push20(&mut code, B);
    code.extend([0x3c, 0x00]);
    let mut db = genesis();
    put(&mut db, B, &[0x00; 40], U256::ZERO);
    put(&mut db, A, &code, U256::ZERO);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    assert_eq!(out.record, gas(&[(COMPUTATION, 21_000 + 9 + 3 + 100 + 3), (STORAGE_ACCESS_READ, 2_500 + 3)]));

    let mut code = Vec::new();
    push20(&mut code, B);
    code.extend([0x31, 0x50, 0x60, 0x05, 0x54, 0x50, 0x00]);
    let mut db = genesis();
    put(&mut db, B, &[0x00], U256::ZERO);
    put(&mut db, A, &code, U256::ZERO);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    assert_eq!(
        out.record,
        gas(&[(COMPUTATION, 21_000 + 3 + 100 + 2 + 3 + 100 + 2), (STORAGE_ACCESS_READ, 2_500 + 2_000)])
    );
}

/// A static frame's LOG and SELFDESTRUCT are charged before they're refused (the fork, before
/// Amsterdam); the frame's other gas is computation.
#[test]
fn static_frames_keep_what_the_fork_charged() {
    let static_call = |db: &mut InMemoryDB| {
        let mut code = [0x60, 0x00].repeat(4);
        push20(&mut code, B);
        code.extend([0x62, 0x01, 0x86, 0xa0, 0xfa, 0x50, 0x00]);
        put(db, A, &code, U256::ZERO);
    };
    let own = 21_000 + 3 * 4 + 3 + 3 + 100 + 2;
    let mut db = genesis();
    put(&mut db, B, &[0x60, 0x00, 0x60, 0x00, 0xa0, 0x00], U256::ZERO);
    static_call(&mut db);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    // LOG0 of nothing: no history; all computation.
    assert_eq!(out.record, gas(&[(COMPUTATION, own + 100_000), (STORAGE_ACCESS_READ, 2_500)]));

    let mut db = genesis();
    let mut code = Vec::new();
    push20(&mut code, EMPTY);
    code.push(0xff);
    put(&mut db, B, &code, U256::from(1));
    static_call(&mut db);
    let out = run(db, TxKind::Call(A), &[], U256::ZERO, 0, |_, _| {});
    assert_eq!(
        out.record,
        gas(&[
            (COMPUTATION, own + 100_000 - 4_900 - 2_600 - 25_000),
            (STORAGE_ACCESS_READ, 2_500 + 2_600),
            (STORAGE_ACCESS_WRITE, 4_900),
            (STORAGE_GROWTH, 25_000)
        ])
    );
}

/// An ArbOS precompile: its state's version read is a storage read, the result's copy computation.
#[test]
fn a_precompile_records_its_storage_reads() {
    // ArbSys.arbBlockNumber().
    let out =
        run(genesis(), TxKind::Call(crate::precompiles::ARB_SYS), &[0xa3, 0xb1, 0xb3, 0x1d], U256::ZERO, 0, |_, _| {});
    assert!(out.success);
    assert_eq!(out.record, gas(&[(COMPUTATION, 21_000 + 3), (L2_CALLDATA, 64), (STORAGE_ACCESS_READ, 800)]));
}

/// The multi-gas model end to end: the backlog grows by the record's weighted sum, and with a
/// cheaper storage-read fee the sender gets the difference back from the network fee account.
#[test]
fn the_multi_gas_model_grows_its_backlog_and_refunds() {
    use crate::arbos::pricing::MultiConstraint;
    let mut db = genesis();
    put(&mut db, A, &[0x60, 0x05, 0x54, 0x50, 0x00], U256::ZERO);
    let base_fee = 100_000_000u64;
    let read_fee = base_fee / 4;
    let out = run(db.clone(), TxKind::Call(A), &[], U256::ZERO, base_fee, |ctx, state| {
        let mut weights = [0; KINDS];
        weights[COMPUTATION] = 1;
        weights[STORAGE_ACCESS_READ] = 3;
        let constraint = MultiConstraint { target: 1_000_000, window: 10, backlog: 0, weights };
        state.l2_pricing().set_multi_constraints(ctx, &[constraint]).unwrap();
        // The storage-read kind's current fee (offset 9 + kind).
        let fees = state.l2_pricing().space.sub(&[2]);
        fees.set_uint_at(ctx, KINDS as u64 + STORAGE_ACCESS_READ as u64, U256::from(read_fee)).unwrap();
    });
    let record = gas(&[(COMPUTATION, 21_000 + 3 + 100 + 2), (STORAGE_ACCESS_READ, 2_000)]);
    assert_eq!(out.record, record);
    assert_eq!(out.multi_backlog, Some(record.get(COMPUTATION) + 3 * 2_000));
    let refund = U256::from(2_000u64 * (base_fee - read_fee));
    let paid = U256::from(out.gas_used) * U256::from(base_fee);
    assert_eq!(out.sender_balance, U256::from(10u128.pow(20)) - paid + refund);
    // Without the cheaper fee nothing comes back.
    let plain = run(db, TxKind::Call(A), &[], U256::ZERO, base_fee, |_, _| {});
    assert_eq!(plain.sender_balance, U256::from(10u128.pow(20)) - paid);
    assert_eq!(plain.network_fee_balance - out.network_fee_balance, refund);
}

/// A transaction straight to a precompile with exactly `g` gas for it (base fee 0: no poster gas):
/// the precompile frame's record (the transaction's less its intrinsic gas), whether it
/// succeeded, and the gas it used.
fn precompile(sender: Address, to: Address, data: &[u8], g: u64) -> (MultiGas, bool, u64) {
    let intrinsic = crate::multigas::intrinsic(data, None, 0, false, true);
    let out = run_from(genesis(), sender, intrinsic.total() + g, TxKind::Call(to), data, U256::ZERO, 0, |_, _| {});
    let mut frame = out.record;
    for (kind, amount) in intrinsic.0.iter().enumerate() {
        frame.0[kind] -= amount;
    }
    (frame, out.success, out.gas_used - intrinsic.total())
}

fn call_data(selector: [u8; 4], word: u64) -> Vec<u8> {
    let mut data = selector.to_vec();
    data.extend_from_slice(&U256::from(word).to_be_bytes::<32>());
    data
}

/// The failures a transaction can reach directly: the meter's exhaustion as computation, the gates'
/// reads, and an owner's call recording nothing.
#[test]
fn precompile_failures_follow_the_spec_vectors() {
    use crate::precompiles::{ARB_FILTERED_TRANSACTIONS_MANAGER, ARB_WASM, ARBOS_TEST};
    let nobody = SENDER;
    let owner = crate::genesis::DEV_ACCOUNT;
    // ArbWasm.stylusVersion(): the state's read, the parameters' read, the result's copy.
    let version = [0xa9, 0x96, 0xe0, 0xc2];
    for (g, record, ok) in [
        (799, gas(&[(COMPUTATION, 799)]), false),
        (850, gas(&[(STORAGE_ACCESS_READ, 800), (COMPUTATION, 50)]), false),
        (902, gas(&[(STORAGE_ACCESS_READ, 800), (COMPUTATION, 102)]), false),
        (903, gas(&[(STORAGE_ACCESS_READ, 800), (COMPUTATION, 103)]), true),
    ] {
        let (frame, success, used) = precompile(nobody, ARB_WASM, &version, g);
        assert_eq!((frame, success, used), (record, ok, g), "stylusVersion with {g}");
    }
    // ArbOwner.setWasmInitCostScalar(100): a non-owner keeps the gate's reads, an owner pays
    // nothing once past them.
    let set = call_data([0x67, 0xe0, 0x71, 0x8f], 100);
    let owner_precompile = crate::precompiles::ARB_OWNER;
    assert_eq!(
        precompile(nobody, owner_precompile, &set, 100_000),
        (gas(&[(STORAGE_ACCESS_READ, 1_600), (COMPUTATION, 98_400)]), false, 100_000)
    );
    assert_eq!(precompile(owner, owner_precompile, &set, 799), (gas(&[(COMPUTATION, 799)]), false, 799));
    assert_eq!(precompile(owner, owner_precompile, &set, 800), (gas(&[(STORAGE_ACCESS_READ, 800)]), false, 800));
    assert_eq!(
        precompile(owner, owner_precompile, &set, 1_599),
        (gas(&[(STORAGE_ACCESS_READ, 800), (COMPUTATION, 799)]), false, 1_599)
    );
    assert_eq!(precompile(owner, owner_precompile, &set, 1_600), (MultiGas::default(), false, 0));
    assert_eq!(precompile(owner, owner_precompile, &set, 50_000), (MultiGas::default(), true, 0));
    // ArbFilteredTransactionsManager.isTransactionFiltered(1) by a non-filterer: the method runs on
    // the whole gas, and the call costs 1,600.
    let filtered = call_data([0x85, 0xc7, 0x33, 0xa4], 1);
    assert_eq!(
        precompile(nobody, ARB_FILTERED_TRANSACTIONS_MANAGER, &filtered, 1_599),
        (gas(&[(STORAGE_ACCESS_READ, 800), (COMPUTATION, 799)]), false, 1_599)
    );
    assert_eq!(
        precompile(nobody, ARB_FILTERED_TRANSACTIONS_MANAGER, &filtered, 1_600),
        (gas(&[(STORAGE_ACCESS_READ, 1_600)]), false, 1_600)
    );
    assert_eq!(
        precompile(nobody, ARB_FILTERED_TRANSACTIONS_MANAGER, &filtered, 1_605),
        (gas(&[(STORAGE_ACCESS_READ, 1_600)]), false, 1_600)
    );
    assert_eq!(
        precompile(nobody, ARB_FILTERED_TRANSACTIONS_MANAGER, &filtered, 1_606),
        (gas(&[(STORAGE_ACCESS_READ, 1_600)]), true, 1_600)
    );
    // ArbosTest.burnArbGas(10^9): pure, so no state read; it succeeds with all the gas gone.
    let burn = call_data([0xbb, 0x34, 0x80, 0xf9], 1_000_000_000);
    assert_eq!(
        precompile(nobody, ARBOS_TEST, &burn, 100_000),
        (gas(&[(L2_CALLDATA, 3), (COMPUTATION, 99_997)]), true, 100_000)
    );
    // ArbDebug on a chain without debug mode: all computation.
    assert_eq!(
        precompile(nobody, crate::precompiles::ARB_DEBUG, &[0, 0, 0, 0], 100_000),
        (gas(&[(COMPUTATION, 100_000)]), false, 100_000)
    );
}
