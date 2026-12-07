//! op-revm's handler rules, end to end on the evm2 port (megarpc addition).
//!
//! Upstream tests each revm handler step on its own (`validate_against_state_and_deduct_caller`,
//! `last_frame_result`, `reward_beneficiary`, ...). On evm2 the steps are one transaction handler,
//! so these run whole transactions with upstream's numbers, scaled to a real intrinsic gas where
//! upstream's step tests used gas limits too small for a transaction.

use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, bytes};
use evm2::{
    EvmFeatures, Version,
    bytecode::Bytecode,
    env::{BlockEnv, BlockEnvExt},
    ethereum::TxEnvelope,
    evm::{AccountInfo, InMemoryDB},
    registry::HandlerError,
};
use op_alloy_consensus::TxDeposit;
use op_revm::{
    L1BlockInfo, OpEvm, OpEvmExt, OpEvmTypes, OpSpecId, OpTransactionError, OpTx, OpTxEnvelope,
    OpTxResult,
    constants::{
        BASE_FEE_RECIPIENT, BASE_FEE_SCALAR_OFFSET, ECOTONE_L1_BLOB_BASE_FEE_SLOT,
        ECOTONE_L1_FEE_SCALARS_SLOT, L1_BASE_FEE_SLOT, L1_BLOCK_CONTRACT, L1_FEE_RECIPIENT,
        OPERATOR_FEE_RECIPIENT, OPERATOR_FEE_SCALARS_SLOT,
    },
    op_evm,
};

const CALLER: Address = address!("0x00000000000000000000000000000000000c0ffe");
const TARGET: Address = address!("0x0000000000000000000000000000000000000abc");
const COINBASE: Address = address!("0x00000000000000000000000000000000000c01b5");

fn evm(spec: OpSpecId, db: InMemoryDB, basefee: u64, l1: L1BlockInfo) -> OpEvm<'static> {
    let block: BlockEnv<OpEvmTypes> = BlockEnvExt {
        gas_limit: U256::from(60_000_000),
        basefee: U256::from(basefee),
        beneficiary: COINBASE,
        ..Default::default()
    };
    op_evm(spec, Version::new(spec.into_eth_spec()), block, db, OpEvmExt::new(l1))
}

/// L1 block info for block 0, so the handler uses it as is.
const fn l1(info: L1BlockInfo) -> L1BlockInfo {
    L1BlockInfo { l2_block: Some(U256::ZERO), ..info }
}

fn funded(balance: u64) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(&CALLER, AccountInfo::default().with_balance(U256::from(balance)));
    db
}

fn legacy(gas_limit: u64, gas_price: u128, encoded: Bytes) -> Recovered<OpTxEnvelope> {
    let tx = TxLegacy { gas_limit, gas_price, to: TxKind::Call(TARGET), ..Default::default() };
    Recovered::new_unchecked(OpTxEnvelope::new(OpTx::Eth(TxEnvelope::Legacy(tx)), encoded), CALLER)
}

fn deposit(tx: TxDeposit) -> Recovered<OpTxEnvelope> {
    let from = tx.from;
    Recovered::new_unchecked(OpTxEnvelope::deposit(tx), from)
}

fn balance(evm: &mut OpEvm<'_>, address: Address) -> U256 {
    evm.read_account_info(&address).unwrap().unwrap_or_default().balance
}

fn nonce(evm: &mut OpEvm<'_>, address: Address) -> u64 {
    evm.read_account_info(&address).unwrap().unwrap_or_default().nonce
}

fn transact(evm: &mut OpEvm<'_>, tx: &Recovered<OpTxEnvelope>) -> OpTxResult {
    evm.transact(tx).unwrap().commit()
}

/// Regolith's L1 cost of `FACADE` with all three parameters at 1,000 (upstream's
/// `test_remove_l1_cost`).
fn regolith_l1() -> L1BlockInfo {
    l1(L1BlockInfo {
        l1_base_fee: U256::from(1_000),
        l1_fee_overhead: Some(U256::from(1_000)),
        l1_base_fee_scalar: U256::from(1_000),
        ..Default::default()
    })
}

#[test]
fn the_l1_cost_is_charged_and_paid_to_its_vault() {
    let mut evm = evm(OpSpecId::REGOLITH, funded(1049), 0, regolith_l1());
    let result = transact(&mut evm, &legacy(21_000, 0, bytes!("FACADE")));
    assert!(result.status);
    // l1block cost is 1048 fee.
    assert_eq!(balance(&mut evm, CALLER), U256::from(1));
    assert_eq!(balance(&mut evm, L1_FEE_RECIPIENT), U256::from(1048));
}

#[test]
fn a_sender_who_cant_pay_the_l1_cost_is_rejected_with_its_nonce_unchanged() {
    let mut evm = evm(OpSpecId::REGOLITH, funded(48), 0, regolith_l1());
    let error = evm.transact(&legacy(21_000, 0, bytes!("FACADE"))).unwrap_err();
    assert_eq!(
        error.external_ref::<OpTransactionError>(),
        Some(&OpTransactionError::LackOfFundForMaxFee {
            fee: U256::from(1048),
            balance: U256::from(48)
        })
    );
    assert_eq!(nonce(&mut evm, CALLER), 0);
    assert_eq!(balance(&mut evm, CALLER), U256::from(48));
}

#[test]
fn the_l1_cost_comes_before_the_gas_and_value() {
    // 1048 for L1 plus 21,000 gas at 1: one short.
    let mut evm = evm(OpSpecId::REGOLITH, funded(1048 + 21_000 - 1), 0, regolith_l1());
    let error = evm.transact(&legacy(21_000, 1, bytes!("FACADE"))).unwrap_err();
    assert_eq!(
        error.external_ref::<OpTransactionError>(),
        Some(&OpTransactionError::LackOfFundForMaxFee {
            fee: U256::from(21_000),
            balance: U256::from(20_999)
        })
    );
}

#[test]
fn a_transaction_without_its_encoding_is_rejected() {
    let mut evm = evm(OpSpecId::REGOLITH, funded(1_000_000), 0, regolith_l1());
    let mut tx = legacy(21_000, 0, Bytes::new());
    tx.inner_mut().encoded = None;
    let error = evm.transact(&tx).unwrap_err();
    assert_eq!(
        error.external_ref::<OpTransactionError>(),
        Some(&OpTransactionError::MissingEnvelopedTx)
    );
}

/// A simulated call (an RPC request) carries an empty encoding, as upstream's RPC conversion
/// does: it executes, with no L1 data fee for the empty input.
#[test]
fn a_simulated_call_with_an_empty_encoding_executes() {
    let mut evm = evm(OpSpecId::REGOLITH, funded(21_000), 0, regolith_l1());
    let result = transact(&mut evm, &legacy(21_000, 1, Bytes::new()));
    assert!(result.status);
    assert_eq!(result.tx_gas_used(), 21_000);
}

/// The operator fee under Isthmus is `scalar * gas / 1e6 + constant` (upstream's
/// `test_remove_operator_cost_isthmus`, there for a 10 gas limit: 150).
#[test]
fn the_isthmus_operator_fee_is_charged_refunded_and_paid() {
    let info = l1(L1BlockInfo {
        operator_fee_scalar: Some(U256::from(10_000_000)),
        operator_fee_constant: Some(U256::from(50)),
        ..Default::default()
    });
    // Upfront: 50,000 gas limit at 10 per gas + 50 = 500,050; the 21,000 used cost 210,050.
    let mut evm = evm(OpSpecId::ISTHMUS, funded(500_051), 0, info);
    let result = transact(&mut evm, &legacy(50_000, 0, bytes!("FACADE")));
    assert!(result.status);
    assert_eq!(result.tx_gas_used(), 21_000);
    assert_eq!(balance(&mut evm, CALLER), U256::from(500_051 - 210_050));
    assert_eq!(balance(&mut evm, OPERATOR_FEE_RECIPIENT), U256::from(210_050));
}

/// The operator fee under Jovian is `scalar * gas * 100 + constant` (upstream's
/// `test_remove_operator_cost_jovian`, there for a 10 gas limit: 2,050).
#[test]
fn the_jovian_operator_fee_is_charged() {
    let info = l1(L1BlockInfo {
        operator_fee_scalar: Some(U256::from(2)),
        operator_fee_constant: Some(U256::from(50)),
        da_footprint_gas_scalar: Some(0),
        ..Default::default()
    });
    let fee = 21_000 * 2 * 100 + 50;
    let mut evm = evm(OpSpecId::JOVIAN, funded(fee + 1), 0, info);
    let result = transact(&mut evm, &legacy(21_000, 0, bytes!("FACADE")));
    assert!(result.status);
    assert_eq!(balance(&mut evm, CALLER), U256::from(1));
    assert_eq!(balance(&mut evm, OPERATOR_FEE_RECIPIENT), U256::from(fee));
}

#[test]
fn the_base_fee_goes_to_its_vault_and_the_tip_to_the_coinbase() {
    let info = l1(L1BlockInfo {
        operator_fee_scalar: Some(U256::ZERO),
        operator_fee_constant: Some(U256::ZERO),
        ..Default::default()
    });
    let mut evm = evm(OpSpecId::ISTHMUS, funded(1_000_000), 7, info);
    let result = transact(&mut evm, &legacy(30_000, 10, bytes!("FACADE")));
    assert!(result.status);
    assert_eq!(balance(&mut evm, CALLER), U256::from(1_000_000 - 21_000 * 10));
    assert_eq!(balance(&mut evm, BASE_FEE_RECIPIENT), U256::from(21_000 * 7));
    assert_eq!(balance(&mut evm, COINBASE), U256::from(21_000 * 3));
}

/// The block's L1 block info is read from the L1 block predeploy when it is for another block
/// (upstream's `test_reload_l1_block_info_isthmus`).
#[test]
fn the_l1_block_info_is_reloaded_from_the_predeploy() {
    const L1_BASE_FEE: U256 = U256::from_limbs([1, 0, 0, 0]);
    const L1_BLOB_BASE_FEE: U256 = U256::from_limbs([2, 0, 0, 0]);
    const L1_BASE_FEE_SCALAR: u64 = 3;
    const L1_BLOB_BASE_FEE_SCALAR: u64 = 4;
    const L1_FEE_SCALARS: U256 = U256::from_limbs([
        0,
        (L1_BASE_FEE_SCALAR << (64 - BASE_FEE_SCALAR_OFFSET * 2)) | L1_BLOB_BASE_FEE_SCALAR,
        0,
        0,
    ]);
    const OPERATOR_FEE_SCALAR: u64 = 5;
    const OPERATOR_FEE_CONST: u64 = 6;
    const OPERATOR_FEE: U256 = U256::from_limbs([OPERATOR_FEE_CONST, OPERATOR_FEE_SCALAR, 0, 0]);

    let mut db = funded(1_000_000_000_000);
    db.insert_account_info(
        &L1_BLOCK_CONTRACT,
        AccountInfo::default().with_code(Bytecode::new_raw(bytes!("00"))),
    );
    for (slot, value) in [
        (L1_BASE_FEE_SLOT, L1_BASE_FEE),
        (ECOTONE_L1_BLOB_BASE_FEE_SLOT, L1_BLOB_BASE_FEE),
        (ECOTONE_L1_FEE_SCALARS_SLOT, L1_FEE_SCALARS),
        (OPERATOR_FEE_SCALARS_SLOT, OPERATOR_FEE),
    ] {
        db.insert_account_storage(&L1_BLOCK_CONTRACT, &slot, &value);
    }
    // Ahead by one block, as upstream's test has it.
    let stale = L1BlockInfo { l2_block: Some(U256::from(1)), ..Default::default() };
    let mut evm = evm(OpSpecId::ISTHMUS, db, 0, stale);
    let result = transact(&mut evm, &legacy(21_000, 0, bytes!("FACADE")));
    assert!(result.status);
    assert_eq!(
        evm.ext().l1_block_info,
        L1BlockInfo {
            l2_block: Some(U256::ZERO),
            l1_base_fee: L1_BASE_FEE,
            l1_base_fee_scalar: U256::from(L1_BASE_FEE_SCALAR),
            l1_blob_base_fee: Some(L1_BLOB_BASE_FEE),
            l1_blob_base_fee_scalar: Some(U256::from(L1_BLOB_BASE_FEE_SCALAR)),
            empty_ecotone_scalars: false,
            l1_fee_overhead: None,
            operator_fee_scalar: Some(U256::from(OPERATOR_FEE_SCALAR)),
            operator_fee_constant: Some(U256::from(OPERATOR_FEE_CONST)),
            // megarpc: the cache is cleared at the end of the transaction.
            tx_l1_cost: None,
            da_footprint_gas_scalar: None
        }
    );
}

fn deposit_tx(gas_limit: u64) -> TxDeposit {
    TxDeposit {
        source_hash: B256::from([1u8; 32]),
        from: CALLER,
        to: TxKind::Call(TARGET),
        mint: U256::from(10),
        value: U256::ZERO,
        gas_limit,
        is_system_transaction: false,
        input: Bytes::new(),
    }
}

/// The mint is credited (upstream's `test_commit_mint_value`).
#[test]
fn a_deposit_credits_its_mint_and_pays_no_fees() {
    let mut evm = evm(OpSpecId::REGOLITH, funded(1000), 7, regolith_l1());
    let result = transact(&mut evm, &deposit(deposit_tx(100_000)));
    assert!(result.status);
    assert_eq!(result.tx_gas_used(), 21_000);
    assert_eq!(balance(&mut evm, CALLER), U256::from(1010));
    assert_eq!(nonce(&mut evm, CALLER), 1);
    for vault in [L1_FEE_RECIPIENT, BASE_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT, COINBASE] {
        assert_eq!(balance(&mut evm, vault), U256::ZERO, "{vault}");
    }
}

/// A mint that overflows the sender's balance saturates at `U256::MAX`, whether the deposit
/// succeeds (upstream's `test_commit_mint_value` overflow case) or fails (its
/// `failed_deposit_bumps_sender_nonce_and_persists_mint` overflow case).
#[test]
fn an_overflowing_mint_saturates() {
    let near_max = || {
        let mut db = funded(0);
        db.insert_account_info(&CALLER, AccountInfo::default().with_balance(U256::MAX - U256::from(1)));
        db
    };
    let mut evm_ok = evm(OpSpecId::REGOLITH, near_max(), 0, l1(L1BlockInfo::default()));
    let result = transact(&mut evm_ok, &deposit(deposit_tx(100_000)));
    assert!(result.status);
    assert_eq!(balance(&mut evm_ok, CALLER), U256::MAX);

    let mut evm_failed = evm(OpSpecId::REGOLITH, near_max(), 0, l1(L1BlockInfo::default()));
    let system = TxDeposit { is_system_transaction: true, ..deposit_tx(100_000) };
    let result = transact(&mut evm_failed, &deposit(system));
    assert!(result.ext.failed_deposit);
    assert_eq!(balance(&mut evm_failed, CALLER), U256::MAX);
    assert_eq!(nonce(&mut evm_failed, CALLER), 1);
}

/// Before Regolith a deposit reports its gas limit as used (upstream's
/// `test_consume_gas_deposit_tx`), and a system transaction none (`test_consume_gas_sys_deposit_tx`).
#[test]
fn bedrock_deposits_use_their_gas_limit_and_system_transactions_none() {
    let mut evm = evm(OpSpecId::BEDROCK, funded(0), 0, l1(L1BlockInfo::default()));
    let result = transact(&mut evm, &deposit(deposit_tx(100_000)));
    assert!(result.status);
    assert_eq!(result.tx_gas_used(), 100_000);

    let system = TxDeposit { is_system_transaction: true, ..deposit_tx(100_000) };
    let result = transact(&mut evm, &deposit(system));
    assert!(result.status);
    assert_eq!(result.tx_gas_used(), 0);
}

/// From Regolith a system transaction is a failed deposit (upstream's `test_validate_sys_tx`).
#[test]
fn a_regolith_system_transaction_is_a_failed_deposit() {
    let mut evm = evm(OpSpecId::REGOLITH, funded(0), 0, l1(L1BlockInfo::default()));
    let system = TxDeposit { is_system_transaction: true, ..deposit_tx(100_000) };
    let result = transact(&mut evm, &deposit(system));
    assert!(!result.status);
    assert!(result.ext.failed_deposit);
    assert_eq!(result.tx_gas_used(), 100_000);
    assert_eq!(balance(&mut evm, CALLER), U256::from(10));
    assert_eq!(nonce(&mut evm, CALLER), 1);
}

/// A halted deposit keeps only its nonce bump and mint from Regolith on
/// (`test_halted_deposit_tx_post_regolith`), and is a plain halt before.
#[test]
fn a_halted_deposit_keeps_only_its_nonce_and_mint() {
    let halting = |code: &'static [u8]| {
        let mut db = funded(0);
        db.insert_account_info(
            &TARGET,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(code))),
        );
        db
    };
    // Stores 1 at slot 0 (PUSH1 1 PUSH1 0 SSTORE), then halts on an invalid opcode.
    let code: &'static [u8] = &[0x60, 0x01, 0x60, 0x00, 0x55, 0xfe];
    let mut evm_regolith = evm(OpSpecId::REGOLITH, halting(code), 0, l1(L1BlockInfo::default()));
    let result = transact(&mut evm_regolith, &deposit(deposit_tx(100_000)));
    assert!(result.ext.failed_deposit);
    assert_eq!(result.tx_gas_used(), 100_000);
    assert_eq!(balance(&mut evm_regolith, CALLER), U256::from(10));
    assert_eq!(nonce(&mut evm_regolith, CALLER), 1);
    assert_eq!(
        evm_regolith.state_mut().storage_slot_untracked(&TARGET, &U256::ZERO).unwrap(),
        U256::ZERO
    );
    assert!(result.logs.is_empty());

    let mut evm_bedrock = evm(OpSpecId::BEDROCK, halting(code), 0, l1(L1BlockInfo::default()));
    let result = transact(&mut evm_bedrock, &deposit(deposit_tx(100_000)));
    assert!(!result.status);
    assert!(!result.ext.failed_deposit);
    assert_eq!(result.tx_gas_used(), 100_000);
    assert_eq!(balance(&mut evm_bedrock, CALLER), U256::from(10));
    assert_eq!(nonce(&mut evm_bedrock, CALLER), 1);
}

/// A deposit whose value transfer fails reverts (it does not halt), keeping its mint and nonce
/// bump and reporting the gas it used.
#[test]
fn a_deposit_that_cant_transfer_its_value_reverts_and_keeps_its_mint() {
    let mut evm = evm(OpSpecId::HOLOCENE, funded(0), 0, l1(L1BlockInfo::default()));
    let tx = TxDeposit { value: U256::from(1_000), ..deposit_tx(100_000) };
    let result = transact(&mut evm, &deposit(tx));
    assert!(!result.status);
    assert!(!result.ext.failed_deposit);
    assert_eq!(balance(&mut evm, CALLER), U256::from(10));
    assert_eq!(nonce(&mut evm, CALLER), 1);
}

/// A deposit is exempt from EIP-7825's transaction gas limit cap, which binds other transactions
/// from Karst (upstream's `deposit_is_exempt_from_the_tx_gas_limit_cap` and
/// `non_deposit_above_the_tx_gas_limit_cap_is_rejected`).
#[test]
fn only_deposits_may_exceed_the_karst_transaction_gas_cap() {
    let info = l1(L1BlockInfo {
        operator_fee_scalar: Some(U256::ZERO),
        operator_fee_constant: Some(U256::ZERO),
        da_footprint_gas_scalar: Some(0),
        ..Default::default()
    });
    let above_cap = (1 << 24) + 1;
    let mut evm = evm(OpSpecId::KARST, funded(0), 0, info);
    let result = transact(&mut evm, &deposit(deposit_tx(above_cap)));
    assert!(result.status, "{result:?}");

    let error = evm.transact(&legacy(above_cap, 0, bytes!("FACADE"))).unwrap_err();
    assert!(matches!(error, HandlerError::TxGasLimitGreaterThanCap { .. }), "{error:?}");
}

/// With fee charging off (as for `eth_call`), no L1 or operator fee is taken.
#[test]
fn no_fees_without_fee_charging() {
    let mut version = Version::new(OpSpecId::REGOLITH.into_eth_spec());
    version.features.remove(EvmFeatures::FEE_CHARGE | EvmFeatures::BALANCE_CHECK);
    let block: BlockEnv<OpEvmTypes> =
        BlockEnvExt { gas_limit: U256::from(60_000_000), ..Default::default() };
    let mut evm =
        op_evm(OpSpecId::REGOLITH, version, block, funded(0), OpEvmExt::new(regolith_l1()));
    let result = transact(&mut evm, &legacy(21_000, 0, bytes!("FACADE")));
    assert!(result.status);
    assert_eq!(balance(&mut evm, L1_FEE_RECIPIENT), U256::ZERO);
}
