//! Taiko's cross-client zk gas vectors, run against this port's evm2 metering (megarpc addition).
//!
//! The corpus is taiko-mono's `testdata/zk_gas_vectors` (vendored with the driver in
//! `vendor/taiko-client-rs/testdata`): Lean-generated meter vectors, and execution vectors whose
//! expectations alethia-reth generated and taiko-geth checks. Two layers run here, after
//! upstream's `zk_gas/{meter_vectors,vectors}.rs` (alethia-reth `f5f9905`):
//!
//! - meter: each vector's actions through the production [`ZkGasMeter`];
//! - harness: one call frame per vector on the Unzen EVM (with the vector's block zk gas limit),
//!   plain and with an inspector, compared on status and the frame's zk gas.
//!
//! The block layer (whole blocks through the executor and payload builder) is not run here.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, Bytes, TxKind, U64, U256};
use evm2::{
    Evm, ExecutionConfig, Inspector, Precompiles,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::TxEnvelope,
    evm::{AccountInfo, InMemoryDB},
    interpreter::Interpreter,
};
use serde::{Deserialize, Deserializer, de};

use super::{
    is_zk_gas_limit_error,
    meter::{ZkGasMeter, ZkGasOutcome, is_spawn_opcode},
    precompile::ZkGasPrecompiles,
    schedule::ZkGasSchedule,
    unzen::UNZEN_ZK_GAS_SCHEDULE,
};
use crate::{
    alloy::TaikoZkGasEvm,
    evm::{TaikoEvmExt, TaikoEvmTypes},
    factory::TaikoEvmEnv,
    handler::taiko_tx_registry,
    spec::TaikoSpecId,
};

/// Chain id of the harness environment (Taiko's devnet).
const HARNESS_CHAIN_ID: u64 = 167_001;

/// Intrinsic gas of a call with empty calldata: the harness tx gas limit is `frame_gas` plus
/// this, so the top frame starts with exactly `frame_gas`.
const EMPTY_CALL_INTRINSIC_GAS: u64 = 21_000;

/// The corpus directory: `TAIKO_ZK_GAS_VECTORS`, or the one vendored with the driver.
fn corpus_dir() -> PathBuf {
    std::env::var_os("TAIKO_ZK_GAS_VECTORS").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../taiko-client-rs/testdata/zk_gas_vectors"),
        PathBuf::from,
    )
}

fn hex_u64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = String::deserialize(deserializer)?;
    let digits = value.strip_prefix("0x").ok_or_else(|| de::Error::custom("expected hex u64"))?;
    u64::from_str_radix(digits, 16).map_err(de::Error::custom)
}

// ---------------------------------------------------------------------------------------------
// Meter layer
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeterCorpus {
    schema_version: u64,
    schedule: String,
    vectors: Vec<MeterVector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeterVector {
    id: String,
    #[serde(deserialize_with = "hex_u64")]
    block_limit: u64,
    actions: Vec<MeterAction>,
    expected: Vec<MeterSnapshot>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum MeterAction {
    Opcode {
        op: u8,
        #[serde(deserialize_with = "hex_u64")]
        gas: u64,
    },
    Spawn {
        op: u8,
    },
    Precompile {
        address: Address,
        #[serde(deserialize_with = "hex_u64")]
        gas: u64,
    },
    Intrinsic {},
    Commit {},
    Reset {},
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeterSnapshot {
    ok: bool,
    #[serde(deserialize_with = "hex_u64")]
    tx_zk: u64,
    #[serde(deserialize_with = "hex_u64")]
    block_zk: u64,
}

#[test]
fn meter_vectors_match_lean() {
    let path = corpus_dir().join("meter-vectors.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let corpus: MeterCorpus = serde_json::from_str(&text).expect("meter corpus parses");
    assert_eq!((corpus.schema_version, corpus.schedule.as_str()), (1, "unzen"));
    assert!(!corpus.vectors.is_empty());
    let mut failures = Vec::new();
    for vector in &corpus.vectors {
        assert_eq!(vector.actions.len(), vector.expected.len(), "{}", vector.id);
        let schedule = ZkGasSchedule { block_limit: vector.block_limit, ..UNZEN_ZK_GAS_SCHEDULE };
        let mut meter = ZkGasMeter::new(&schedule);
        for (index, (action, expected)) in vector.actions.iter().zip(&vector.expected).enumerate() {
            let result = match action {
                MeterAction::Opcode { op, gas } => meter.charge_opcode(*op, *gas),
                MeterAction::Spawn { op } => {
                    assert!(is_spawn_opcode(*op), "{}: {op:#x} is not a spawn opcode", vector.id);
                    meter.charge_spawn_opcode(*op)
                }
                MeterAction::Precompile { address, gas } => meter.charge_precompile(address, *gas),
                MeterAction::Intrinsic {} => meter.charge_tx_intrinsic(),
                MeterAction::Commit {} => meter.commit_transaction(),
                MeterAction::Reset {} => {
                    meter.reset_transaction();
                    Ok(())
                }
            };
            let actual = MeterSnapshot {
                ok: !matches!(result, Err(ZkGasOutcome::LimitExceeded)),
                tx_zk: meter.tx_zk_gas_used(),
                block_zk: meter.block_zk_gas_used(),
            };
            if actual != *expected {
                failures
                    .push(format!("{}: action {index} {action:?}: expected {expected:?}, got {actual:?}", vector.id));
                break;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} meter vectors differ:\n{}",
        failures.len(),
        corpus.vectors.len(),
        failures.join("\n")
    );
    eprintln!("checked {} meter vectors", corpus.vectors.len());
}

// ---------------------------------------------------------------------------------------------
// Harness layer
// ---------------------------------------------------------------------------------------------

/// One harness-layer vector. Metadata fields (`cells`, `description`, ...) are ignored.
#[derive(Debug, Deserialize)]
struct HarnessVector {
    id: String,
    input: HarnessInput,
    expected: HarnessExpected,
}

/// One tx from `caller` to `to` with empty calldata, value 0, gas price 0 and base fee 0.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessInput {
    alloc: BTreeMap<Address, AllocAccount>,
    caller: Address,
    to: Address,
    frame_gas: U64,
    /// Block zk gas limit of the schedule; the intrinsic zk gas is not charged against it.
    zk_block_limit: U64,
    number: U256,
    timestamp: U256,
    coinbase: Address,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllocAccount {
    balance: U256,
    #[serde(default)]
    nonce: U64,
    #[serde(default)]
    code: Bytes,
    #[serde(default)]
    storage: BTreeMap<U256, U256>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessExpected {
    /// Zk gas charged by the frame, excluding the per-tx intrinsic; `None` for `zk_limit`.
    frame_zk_gas: Option<U256>,
    status: HarnessStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HarnessStatus {
    Success,
    Revert,
    Halt,
    ZkLimit,
}

/// An inspector that steps every instruction, so the inspected path differs from the plain one.
#[derive(Debug, Default)]
struct StepEverything;

impl Inspector<TaikoEvmTypes> for StepEverything {
    fn step(&mut self, _interp: &mut Interpreter<'_, '_, TaikoEvmTypes>) {}
    fn step_end(&mut self, _interp: &mut Interpreter<'_, '_, TaikoEvmTypes>) {}
}

/// Runs the vector's frame: an Unzen EVM wired as [`crate::factory::TaikoEvmFactory`] wires it,
/// with the vector's block zk gas limit in place of the schedule's.
fn run_harness(input: &HarnessInput, inspect: bool) -> HarnessExpected {
    let schedule: &'static ZkGasSchedule =
        Box::leak(Box::new(ZkGasSchedule { block_limit: input.zk_block_limit.to(), ..UNZEN_ZK_GAS_SCHEDULE }));
    let spec = TaikoSpecId::UNZEN;
    let mut env = TaikoEvmEnv::new(
        spec,
        BlockEnv::<TaikoEvmTypes> {
            number: input.number,
            beneficiary: input.coinbase,
            timestamp: input.timestamp,
            gas_limit: U256::from(u64::MAX),
            basefee: U256::ZERO,
            ..Default::default()
        },
        HARNESS_CHAIN_ID,
    );
    env.version.tx_gas_limit_cap = u64::MAX;
    let crate::factory::TaikoEvmEnv { spec, version, block } = env;
    let mut evm = Evm::new_with_execution_config_and_ext(
        ExecutionConfig::for_spec_and_version(spec, version),
        spec,
        block,
        taiko_tx_registry(spec),
        harness_db(&input.alloc),
        ZkGasPrecompiles::new(Precompiles::<TaikoEvmTypes>::base(spec.into())),
        TaikoEvmExt::new(Some(schedule)),
    );
    if inspect {
        evm.set_inspector(StepEverything);
    }
    let frame_gas: u64 = input.frame_gas.to();
    let nonce = input.alloc.get(&input.caller).map_or(0, |account| account.nonce.to());
    let tx = Recovered::new_unchecked(
        TxEnvelope::Legacy(TxLegacy {
            chain_id: Some(HARNESS_CHAIN_ID),
            nonce,
            gas_price: 0,
            gas_limit: frame_gas + EMPTY_CALL_INTRINSIC_GAS,
            to: TxKind::Call(input.to),
            value: U256::ZERO,
            input: Bytes::new(),
        }),
        input.caller,
    );
    let status = match evm.transact(&tx) {
        Ok(executed) => {
            let result = executed.discard();
            if result.is_success() {
                HarnessStatus::Success
            } else if result.is_revert() {
                HarnessStatus::Revert
            } else {
                HarnessStatus::Halt
            }
        }
        Err(error) if is_zk_gas_limit_error(&error) => {
            return HarnessExpected { frame_zk_gas: None, status: HarnessStatus::ZkLimit };
        }
        Err(error) => panic!("harness tx failed: {error}"),
    };
    let meter = evm.meter().expect("Unzen installs a meter");
    HarnessExpected { frame_zk_gas: Some(U256::from(meter.tx_zk_gas_used())), status }
}

fn harness_db(alloc: &BTreeMap<Address, AllocAccount>) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (address, account) in alloc {
        let mut info = AccountInfo::default().with_balance(account.balance).with_nonce(account.nonce.to());
        if !account.code.is_empty() {
            info = info.with_code(Bytecode::new_raw(account.code.clone()));
        }
        db.insert_account_info(address, info);
        for (slot, value) in &account.storage {
            db.insert_account_storage(address, slot, value);
        }
    }
    db
}

/// For `zk_limit` only the status is compared: clients record an aborted tx's partial zk gas
/// differently by design.
fn matches(expected: &HarnessExpected, actual: &HarnessExpected) -> bool {
    expected.status == actual.status
        && (expected.status == HarnessStatus::ZkLimit || expected.frame_zk_gas == actual.frame_zk_gas)
}

#[test]
fn harness_vectors_match_the_cross_client_corpus() {
    // Some vectors recurse to the call-depth limit, deeper than a test thread's stack allows in
    // debug builds.
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(check_harness_vectors)
        .expect("spawn harness thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

fn check_harness_vectors() {
    let cases = corpus_dir().join("cases");
    let mut paths: Vec<_> = std::fs::read_dir(&cases)
        .unwrap_or_else(|e| panic!("{}: {e}", cases.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    let (mut checked, mut failures) = (0, Vec::new());
    for path in &paths {
        let text = std::fs::read_to_string(path).expect("vector file");
        let value: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if value["layer"] != "harness" {
            continue;
        }
        let vector: HarnessVector = serde_json::from_value(value).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let (input, expected) = (vector.input, vector.expected);
        let plain = run_harness(&input, false);
        let inspected = run_harness(&input, true);
        if plain != inspected {
            failures.push(format!("{}: plain {plain:?} but inspected {inspected:?}", vector.id));
        } else if !matches(&expected, &plain) {
            failures.push(format!("{}: expected {expected:?}, got {plain:?}", vector.id));
        }
        checked += 1;
    }
    assert!(checked > 0, "no harness vectors in {}", cases.display());
    assert!(failures.is_empty(), "{} of {checked} harness vectors differ:\n{}", failures.len(), failures.join("\n"));
    eprintln!("checked {checked} harness vectors");
}
