//! OP's revm-ee-tests vectors (`revm-ee-tests/tests/op_revm_testdata`) run on the evm2 port
//! (megarpc addition).
//!
//! Upstream records each vector by running a transaction on op-revm (revm) and saving the
//! serialized result and state. Each test here sets up the same transaction (from
//! `revm-ee-tests/src/op_revm_tests.rs`), with the pre-state each vector records as its accounts'
//! `original_info`, runs it on the evm2 port, and compares what the vector holds: the outcome
//! (success, revert, halt or failed deposit) and its stop, the gas spent, refunded and floor gas,
//! the logs and output, and every recorded account's balance, nonce, code and storage afterwards.
//! revm's serialization details (account status flags, jump tables, transaction ids) are not
//! compared.

use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, hex};
use evm2::{
    Version,
    bytecode::Bytecode,
    env::{BlockEnv, BlockEnvExt},
    ethereum::TxEnvelope,
    evm::{AccountInfo, InMemoryDB},
    interpreter::InstrStop,
};
use op_alloy_consensus::TxDeposit;
use op_revm::{
    L1BlockInfo, OpEvmExt, OpEvmTypes, OpSpecId, OpTx, OpTxEnvelope, OpTxResult, op_evm,
};
use serde_json::Value;
use std::{path::PathBuf, str::FromStr};

/// revm's `BENCH_CALLER`.
const BENCH_CALLER: Address = address!("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
/// revm's `BENCH_TARGET`.
const BENCH_TARGET: Address = address!("0xffffffffffffffffffffffffffffffffffffffff");
/// revm's default transaction gas limit (EIP-7825's cap).
const DEFAULT_GAS_LIMIT: u64 = 1 << 24;

fn corpus_dir() -> PathBuf {
    std::env::var_os("OP_REVM_TESTDATA").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../revm-ee-tests/tests/op_revm_testdata")
        },
        PathBuf::from,
    )
}

/// One upstream test's transaction.
struct Setup {
    spec: OpSpecId,
    /// `Some(mint)` for a deposit.
    deposit: Option<u128>,
    caller: Address,
    to: Address,
    value: U256,
    gas_limit: u64,
    input: Bytes,
}

impl Setup {
    fn call(spec: OpSpecId, to: Address, gas_limit: u64, input: Vec<u8>) -> Self {
        Self {
            spec,
            deposit: None,
            caller: Address::ZERO,
            to,
            value: U256::ZERO,
            gas_limit,
            input: input.into(),
        }
    }

    fn envelope(&self) -> OpTxEnvelope {
        self.deposit.map_or_else(
            || {
                OpTxEnvelope::new(
                    OpTx::Eth(TxEnvelope::Legacy(TxLegacy {
                        chain_id: None,
                        nonce: 0,
                        gas_price: 0,
                        gas_limit: self.gas_limit,
                        to: TxKind::Call(self.to),
                        value: self.value,
                        input: self.input.clone(),
                    })),
                    // revm's `build_fill` default: an enveloped transaction, priced at nothing
                    // here (the L1 block info is all zero).
                    Bytes::from_static(&[0x00]),
                )
            },
            |mint| {
                OpTxEnvelope::deposit(TxDeposit {
                    source_hash: B256::from([1u8; 32]),
                    from: self.caller,
                    to: TxKind::Call(self.to),
                    mint: U256::from(mint),
                    value: self.value,
                    gas_limit: self.gas_limit,
                    is_system_transaction: false,
                    input: self.input.clone(),
                })
            },
        )
    }
}

fn u256(value: &Value) -> U256 {
    U256::from_str(value.as_str().expect("a hex quantity")).expect("a U256")
}

fn code_of(info: &Value) -> Option<Bytecode> {
    let analyzed = &info["code"]["LegacyAnalyzed"];
    let bytes = hex::decode(analyzed["bytecode"].as_str()?).ok()?;
    let len = analyzed["original_len"].as_u64()? as usize;
    (len > 0).then(|| Bytecode::new_raw(Bytes::copy_from_slice(&bytes[..len])))
}

fn pre_state(vector: &Value) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (address, account) in vector["state"].as_object().expect("state") {
        let address = Address::from_str(address).expect("an address");
        let info = &account["original_info"];
        let balance = u256(&info["balance"]);
        let nonce = info["nonce"].as_u64().expect("nonce");
        let code = code_of(info);
        if balance.is_zero() && nonce == 0 && code.is_none() {
            continue;
        }
        let mut account_info = AccountInfo::default().with_balance(balance).with_nonce(nonce);
        if let Some(code) = code {
            account_info = account_info.with_code(code);
        }
        db.insert_account_info(&address, account_info);
        for (slot, value) in account["storage"].as_object().into_iter().flatten() {
            let original = u256(&value["original_value"]);
            if !original.is_zero() {
                db.insert_account_storage(&address, &U256::from_str(slot).unwrap(), &original);
            }
        }
    }
    db
}

/// The outcome a vector records, as evm2 reports it.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Success(InstrStop),
    Revert,
    Halt(InstrStop),
    FailedDeposit,
}

fn expected_outcome(result: &Value) -> Outcome {
    if let Some(success) = result.get("Success") {
        return Outcome::Success(match success["reason"].as_str() {
            Some("Stop") => InstrStop::Stop,
            Some("Return") => InstrStop::Return,
            Some("SelfDestruct") => InstrStop::SelfDestruct,
            other => panic!("success reason {other:?}"),
        });
    }
    if result.get("Revert").is_some() {
        return Outcome::Revert;
    }
    let reason = &result["Halt"]["reason"];
    if reason == "FailedDeposit" {
        return Outcome::FailedDeposit;
    }
    let base = &reason["Base"];
    if base["OutOfGas"] == "Precompile" {
        return Outcome::Halt(InstrStop::PrecompileOOG);
    }
    if base.get("PrecompileErrorWithContext").is_some() || base == "PrecompileError" {
        return Outcome::Halt(InstrStop::PrecompileError);
    }
    panic!("halt reason {reason}")
}

const fn outcome(result: &OpTxResult) -> Outcome {
    if result.ext.failed_deposit {
        Outcome::FailedDeposit
    } else if result.stop.is_success() {
        Outcome::Success(result.stop)
    } else if result.stop.is_revert() {
        Outcome::Revert
    } else {
        Outcome::Halt(result.stop)
    }
}

fn run(name: &str, setup: Setup) {
    let path = corpus_dir().join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let vector: Value = serde_json::from_str(&text).expect("json");
    let expected = &vector["result"];
    let body = expected.as_object().unwrap().values().next().unwrap();
    let gas = &body["gas"];
    assert_eq!(gas["limit"].as_u64(), Some(setup.gas_limit), "{name}: the setup's gas limit");

    let block: BlockEnv<OpEvmTypes> =
        BlockEnvExt { gas_limit: U256::from(30_000_000), ..Default::default() };
    let mut evm = op_evm(
        setup.spec,
        Version::new(setup.spec.into_eth_spec()),
        block,
        pre_state(&vector),
        OpEvmExt::new(L1BlockInfo::default()),
    );
    let tx = Recovered::new_unchecked(setup.envelope(), setup.caller);
    let result = evm.transact(&tx).unwrap_or_else(|e| panic!("{name}: {e}")).commit();

    assert_eq!(outcome(&result), expected_outcome(expected), "{name}: outcome");
    assert_eq!(result.total_gas_spent, gas["gas_spent"].as_u64().unwrap(), "{name}: gas spent");
    assert_eq!(result.refunded, gas["gas_refunded"].as_u64().unwrap(), "{name}: gas refunded");
    assert_eq!(result.floor_gas, gas["floor_gas"].as_u64().unwrap(), "{name}: floor gas");
    let logs = body.get("logs").and_then(Value::as_array).map_or(0, Vec::len);
    assert_eq!(result.logs.len(), logs, "{name}: logs");
    if let Some(output) = body.get("output").and_then(|o| o.get("Call")) {
        assert_eq!(
            result.output,
            Bytes::from_str(output.as_str().unwrap()).unwrap(),
            "{name}: output"
        );
    }

    for (address, account) in vector["state"].as_object().unwrap() {
        let address = Address::from_str(address).unwrap();
        let info = evm.read_account_info(&address).unwrap().unwrap_or_default();
        let want = &account["info"];
        assert_eq!(info.balance, u256(&want["balance"]), "{name}: {address} balance");
        assert_eq!(info.nonce, want["nonce"].as_u64().unwrap(), "{name}: {address} nonce");
        let code_hash = B256::from_str(want["code_hash"].as_str().unwrap()).unwrap();
        assert_eq!(info.code_hash, code_hash, "{name}: {address} code hash");
        for (slot, value) in account["storage"].as_object().into_iter().flatten() {
            let slot = U256::from_str(slot).unwrap();
            let present = evm.state_mut().storage_slot_untracked(&address, &slot).unwrap();
            assert_eq!(present, u256(&value["present_value"]), "{name}: {address} slot {slot}");
        }
    }
}

/// revm's `calculate_initial_tx_gas` for a call with `input` (the vectors record it).
fn intrinsic(input: &[u8]) -> u64 {
    21_000 + input.iter().map(|byte| if *byte == 0 { 4 } else { 16 }).sum::<u64>()
}

#[test]
fn test_deposit_tx() {
    run(
        "test_deposit_tx",
        Setup {
            deposit: Some(100),
            ..Setup::call(OpSpecId::HOLOCENE, Address::ZERO, DEFAULT_GAS_LIMIT, Vec::new())
        },
    );
}

#[test]
fn test_halted_deposit_tx() {
    run(
        "test_halted_deposit_tx",
        Setup {
            deposit: Some(100),
            caller: BENCH_CALLER,
            ..Setup::call(OpSpecId::HOLOCENE, BENCH_TARGET, DEFAULT_GAS_LIMIT, Vec::new())
        },
    );
}

const P256VERIFY: Address = address!("0x0000000000000000000000000000000000000100");

#[test]
fn test_tx_call_p256verify() {
    run(
        "test_tx_call_p256verify",
        Setup::call(OpSpecId::FJORD, P256VERIFY, 21_000 + 3450, Vec::new()),
    );
}

#[test]
fn test_halted_tx_call_p256verify() {
    run(
        "test_halted_tx_call_p256verify",
        Setup::call(OpSpecId::FJORD, P256VERIFY, 21_000 + 3450 - 1, Vec::new()),
    );
}

fn bn254_pair(spec: OpSpecId) -> Setup {
    let input = vec![1u8; op_revm::precompiles::bn254_pair::GRANITE_MAX_INPUT_SIZE + 2];
    let gas_limit = intrinsic(&input);
    Setup::call(spec, address!("0x0000000000000000000000000000000000000008"), gas_limit, input)
}

#[test]
fn test_halted_tx_call_bn254_pair_fjord() {
    run("test_halted_tx_call_bn254_pair_fjord", bn254_pair(OpSpecId::FJORD));
}

#[test]
fn test_halted_tx_call_bn254_pair_granite() {
    run("test_halted_tx_call_bn254_pair_granite", bn254_pair(OpSpecId::GRANITE));
}

/// A BLS12-381 precompile call: `len` bytes of `0x01`, and the gas limit of `gas_len` bytes plus
/// the precompile's `cost` and `extra` (negative for one short).
fn bls(address: u8, len: usize, gas_len: usize, cost: u64, short: bool) -> Setup {
    let mut to = [0u8; 20];
    to[19] = address;
    let gas_limit = intrinsic(&vec![1u8; gas_len]) + cost - u64::from(short);
    Setup::call(OpSpecId::ISTHMUS, Address::from(to), gas_limit, vec![1u8; len])
}

#[test]
fn test_bls12_381_vectors() {
    // (vector, address, input length, gas input length, precompile gas, one short)
    let cases: [(&str, u8, usize, usize, u64, bool); 17] = [
        ("test_halted_tx_call_bls12_381_g1_add_out_of_gas", 0x0b, 0, 0, 375, true),
        ("test_halted_tx_call_bls12_381_g1_add_input_wrong_size", 0x0b, 0, 0, 375, false),
        ("test_halted_tx_call_bls12_381_g1_msm_input_wrong_size", 0x0c, 159, 160, 12_000, false),
        ("test_halted_tx_call_bls12_381_g1_msm_out_of_gas", 0x0c, 160, 160, 12_000, true),
        ("test_halted_tx_call_bls12_381_g1_msm_wrong_input_layout", 0x0c, 160, 160, 12_000, false),
        ("test_halted_tx_call_bls12_381_g2_add_out_of_gas", 0x0d, 0, 0, 600, true),
        ("test_halted_tx_call_bls12_381_g2_add_input_wrong_size", 0x0d, 0, 0, 600, false),
        ("test_halted_tx_call_bls12_381_g2_msm_input_wrong_size", 0x0e, 287, 288, 22_500, false),
        ("test_halted_tx_call_bls12_381_g2_msm_out_of_gas", 0x0e, 288, 288, 22_500, true),
        ("test_halted_tx_call_bls12_381_g2_msm_wrong_input_layout", 0x0e, 288, 288, 22_500, false),
        ("test_halted_tx_call_bls12_381_pairing_input_wrong_size", 0x0f, 383, 384, 70_300, false),
        ("test_halted_tx_call_bls12_381_pairing_out_of_gas", 0x0f, 384, 384, 70_300, true),
        ("test_halted_tx_call_bls12_381_pairing_wrong_input_layout", 0x0f, 384, 384, 70_300, false),
        ("test_halted_tx_call_bls12_381_map_fp_to_g1_out_of_gas", 0x10, 64, 64, 5_500, true),
        ("test_halted_tx_call_bls12_381_map_fp_to_g1_input_wrong_size", 0x10, 63, 64, 5_500, false),
        ("test_halted_tx_call_bls12_381_map_fp2_to_g2_out_of_gas", 0x11, 128, 128, 23_800, true),
        (
            "test_halted_tx_call_bls12_381_map_fp2_to_g2_input_wrong_size",
            0x11,
            127,
            128,
            23_800,
            false,
        ),
    ];
    for (name, address, len, gas_len, cost, short) in cases {
        run(name, bls(address, len, gas_len, cost, short));
    }
}

#[test]
fn test_l1block_load_for_pre_regolith() {
    run(
        "test_l1block_load_for_pre_regolith",
        Setup {
            caller: BENCH_CALLER,
            value: U256::from(1),
            ..Setup::call(
                OpSpecId::REGOLITH,
                address!("0x0000000000000000000000000000000000100000"),
                100_000,
                Vec::new(),
            )
        },
    );
}

#[test]
fn test_log_inspector() {
    // The vector records the transaction's result; the inspector's logs are the same logs. It
    // runs on upstream's default context, which is Bedrock.
    run(
        "test_log_inspector",
        Setup {
            caller: BENCH_CALLER,
            ..Setup::call(OpSpecId::BEDROCK, BENCH_TARGET, DEFAULT_GAS_LIMIT, Vec::new())
        },
    );
}

/// Every vector in the corpus has a test here.
#[test]
fn every_vector_is_run() {
    let source = include_str!("ee_vectors.rs");
    for entry in std::fs::read_dir(corpus_dir()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let name = name.trim_end_matches(".json");
        assert!(source.contains(&format!("\"{name}\"")), "{name} has no test");
    }
}
