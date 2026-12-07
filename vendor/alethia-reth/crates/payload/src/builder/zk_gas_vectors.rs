//! Taiko's cross-client zk gas block vectors, run against this port (megarpc addition).
//!
//! The corpus is taiko-mono's `testdata/zk_gas_vectors` (vendored with the driver in
//! `vendor/taiko-client-rs/testdata`); expectations come from alethia-reth `f5f9905` (after
//! v1.5.0) and are checked by taiko-geth. After upstream's `builder/zk_gas_vectors.rs`, each
//! block-layer vector's txs are signed and built into block 1 on a genesis parent through the
//! production legacy-mode path ([`execute_provided_transactions`], the path derivation uses),
//! then:
//!
//! - the build must commit the expected txs, stop where the block zk gas runs out, report the
//!   expected zk gas after each tx (the header difficulty is the total) and reach the expected
//!   state root;
//! - the built block must import (consensus checks, execution, the difficulty check, the state
//!   root), while the built block plus the truncated tx, and the built block with its difficulty
//!   raised by one, must fail import for zk gas.
//!
//! Upstream also runs prover-mode execution and a traced replay; this port has neither (its
//! `prover` feature was dropped).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use alethia_reth_block::{
    config::{TaikoEvmConfig, TaikoNextBlockEnvAttributes},
    executor::{is_zk_gas_difficulty_mismatch, is_zk_gas_limit_exceeded},
    testutil::unzen_chain_spec,
};
use alethia_reth_chainspec::TAIKO_DEVNET_CHAIN_ID;
use alethia_reth_consensus::validation::{TaikoBeaconConsensus, TaikoBlockReader};
use alethia_reth_evm::alloy::TaikoZkGasEvm;
use alloy_consensus::{
    BlockHeader as _, Header, SignableTransaction, TxEip1559, proofs, transaction::SignerRecoverable,
};
use alloy_eips::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, TxKind, U64, U128, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use evm2::{
    block::BundleState,
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB},
};
use reth_consensus::{Consensus, FullConsensus, HeaderValidator};
use reth_ethereum::{Block, EthPrimitives, TransactionSigned};
use reth_evm::{
    BlockBuilder, BlockBuilderOutcome, BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockValidationError,
    CommitChanges, ConfigureEvm, ExecutorTx, GasOutput,
};
use reth_primitives_traits::{Recovered, SealedBlock, SealedHeader};
use reth_storage_api::{StateProvider, noop::NoopProvider};
use reth_tasks::CancelOnDrop;
use reth_trie_common::{
    TrieAccount,
    root::{state_root_unhashed, storage_root_unhashed},
    updates::TrieUpdates,
};
use serde::{Deserialize, Deserializer, de};

use super::execution::{ExecutionOutcome, execute_provided_transactions};

/// The golden touch key, public by design, which signs every anchor.
const GOLDEN_TOUCH_PRIVATE_KEY: &str = "0x92954368afd3caa1f3ce3ead0069c1af414054aefe1ef9aeacc1bf426222ce38";

const ACCEPT: &str = "accept";
const REJECT: &str = "reject";

/// The corpus directory: `TAIKO_ZK_GAS_VECTORS`, or the one vendored with the driver.
fn corpus_dir() -> PathBuf {
    std::env::var_os("TAIKO_ZK_GAS_VECTORS").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../taiko-client-rs/testdata/zk_gas_vectors"),
        PathBuf::from,
    )
}

#[derive(Debug, Deserialize)]
struct BlockVector {
    id: String,
    input: BlockInput,
    expected: BlockExpected,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockInput {
    env: VectorEnv,
    alloc: BTreeMap<Address, AllocAccount>,
    /// Txs handed to the block builder, in order; `txs[0]` is the anchor.
    txs: Vec<TxInput>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorEnv {
    chain_id: U64,
    number: U64,
    timestamp: U64,
    base_fee: U64,
    coinbase: Address,
    gas_limit: U64,
    prev_randao: B256,
    extra_data: Bytes,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TxInput {
    signer: Signer,
    nonce: U64,
    to: Option<Address>,
    gas: U64,
    max_fee: U128,
    max_priority_fee: U128,
    value: U256,
    data: Bytes,
}

/// `"golden_touch"` or a private key number `k` in `1..2^32`.
#[derive(Debug, Clone, Copy)]
enum Signer {
    GoldenTouch,
    Key(u32),
}

impl<'de> Deserialize<'de> for Signer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Name(String),
            Key(u64),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Name(name) if name == "golden_touch" => Ok(Self::GoldenTouch),
            Repr::Name(name) => Err(de::Error::custom(format!("unknown signer {name:?}"))),
            Repr::Key(key) => u32::try_from(key)
                .ok()
                .filter(|key| *key != 0)
                .map(Self::Key)
                .ok_or_else(|| de::Error::custom(format!("signer key {key} is outside 1..2^32"))),
        }
    }
}

impl Signer {
    fn private_key_signer(self) -> PrivateKeySigner {
        match self {
            Self::GoldenTouch => GOLDEN_TOUCH_PRIVATE_KEY.parse().expect("golden touch key"),
            Self::Key(key) => PrivateKeySigner::from_bytes(&B256::from(U256::from(key))).expect("nonzero key"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockExpected {
    raw_txs: Vec<Bytes>,
    included: Vec<usize>,
    truncated_at: Option<usize>,
    cumulative_zk_gas: Vec<U64>,
    block_zk_gas: U64,
    state_root: B256,
    import_built: String,
    import_extended: Option<String>,
    import_wrong_difficulty: String,
}

/// What the builder did with one executed tx.
#[derive(Debug)]
enum TxOutcome {
    /// Committed; the finalized block zk gas after it.
    Committed(u64),
    /// Skipped as invalid; the builder went on.
    Skipped,
    /// Exceeded the block zk gas limit; the builder stopped.
    ZkGasLimit,
}

/// A block builder that records what happened to each tx it executed.
struct RecordingBuilder<B> {
    inner: B,
    outcomes: Vec<TxOutcome>,
}

impl<'a, B> BlockBuilder for RecordingBuilder<B>
where
    B: BlockBuilder<Primitives = EthPrimitives>,
    B::Executor: BlockExecutor<Evm = alethia_reth_evm::evm::TaikoEvm<'a>>,
{
    type Primitives = EthPrimitives;
    type Executor = B::Executor;
    type EvmEnv = B::EvmEnv;

    fn evm_env(&self) -> &Self::EvmEnv {
        self.inner.evm_env()
    }

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        self.inner.apply_pre_execution_changes()
    }

    fn execute_transaction_with_commit_condition(
        &mut self,
        tx: impl ExecutorTx<Self::Executor>,
        f: impl FnOnce(
            &evm2::TxResult<<<Self::Executor as BlockExecutor>::Evm as reth_evm::Evm>::EvmTypes>,
            evm2::TxStateChanges<'_>,
        ) -> CommitChanges,
    ) -> Result<Option<GasOutput>, BlockExecutionError> {
        let result = self.inner.execute_transaction_with_commit_condition(tx, f);
        match &result {
            Ok(Some(_)) => {
                let meter = self.inner.executor().evm().meter().expect("Unzen installs a zk gas meter");
                self.outcomes.push(TxOutcome::Committed(meter.block_zk_gas_used()));
            }
            Ok(None) => self.outcomes.push(TxOutcome::Skipped),
            Err(error) if is_zk_gas_limit_exceeded(error) => self.outcomes.push(TxOutcome::ZkGasLimit),
            Err(BlockExecutionError::Validation(
                BlockValidationError::InvalidTx { .. }
                | BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas { .. },
            )) => self.outcomes.push(TxOutcome::Skipped),
            Err(_) => {}
        }
        result
    }

    fn execute_transaction_with_result_closure(
        &mut self,
        tx: impl ExecutorTx<Self::Executor>,
        f: impl FnOnce(&<Self::Executor as BlockExecutor>::TransactionResultWithState),
    ) -> Result<GasOutput, BlockExecutionError> {
        self.inner.execute_transaction_with_result_closure(tx, f)
    }

    fn finish_with_state_root(
        self,
        state_provider: impl StateProvider,
        state_root: impl FnOnce(
            &BlockExecutionOutput<reth_ethereum::Receipt>,
        ) -> Result<Option<(B256, TrieUpdates)>, BlockExecutionError>,
    ) -> Result<BlockBuilderOutcome<Self::Primitives>, BlockExecutionError> {
        self.inner.finish_with_state_root(state_provider, state_root)
    }

    fn executor_mut(&mut self) -> &mut Self::Executor {
        self.inner.executor_mut()
    }

    fn executor(&self) -> &Self::Executor {
        self.inner.executor()
    }

    fn into_executor(self) -> Self::Executor {
        self.inner.into_executor()
    }
}

fn evm_config() -> TaikoEvmConfig {
    TaikoEvmConfig::new(Arc::new(unzen_chain_spec()))
}

/// The vector's pre-state accounts, as the state trie holds them.
type Accounts = BTreeMap<Address, (u64, U256, B256, BTreeMap<U256, U256>)>;

fn alloc_accounts(alloc: &BTreeMap<Address, AllocAccount>) -> Accounts {
    alloc
        .iter()
        .map(|(address, account)| {
            let code_hash = if account.code.is_empty() {
                KECCAK256_EMPTY
            } else {
                Bytecode::new_raw(account.code.clone()).hash_slow()
            };
            let storage = account.storage.iter().filter(|(_, v)| !v.is_zero()).map(|(k, v)| (*k, *v)).collect();
            (*address, (account.nonce.to(), account.balance, code_hash, storage))
        })
        .collect()
}

/// The state root of `accounts` after `bundle`.
fn state_root(mut accounts: Accounts, bundle: Option<&BundleState>) -> B256 {
    if let Some(bundle) = bundle {
        for (address, account) in &bundle.state {
            let Some(info) = &account.info else {
                accounts.remove(address);
                continue;
            };
            let entry = accounts.entry(*address).or_insert_with(|| (0, U256::ZERO, KECCAK256_EMPTY, BTreeMap::new()));
            if account.was_destroyed() {
                entry.3.clear();
            }
            entry.0 = info.nonce;
            entry.1 = info.balance;
            entry.2 = info.code_hash;
            for (slot, value) in &account.storage {
                if value.present_value().is_zero() {
                    entry.3.remove(slot);
                } else {
                    entry.3.insert(*slot, value.present_value());
                }
            }
        }
    }
    state_root_unhashed(accounts.into_iter().map(|(address, (nonce, balance, code_hash, storage))| {
        let storage_root = storage_root_unhashed(storage.into_iter().map(|(k, v)| (B256::from(k), v)));
        (address, TrieAccount { nonce, balance, storage_root, code_hash, ..Default::default() })
    }))
}

/// The genesis parent: number 0, timestamp 0, holding the vector's alloc.
fn parent_header(input: &BlockInput) -> SealedHeader {
    SealedHeader::seal_slow(Header {
        number: 0,
        timestamp: 0,
        gas_limit: input.env.gas_limit.to(),
        base_fee_per_gas: Some(input.env.base_fee.to()),
        state_root: state_root(alloc_accounts(&input.alloc), None),
        ..Default::default()
    })
}

/// The pre-state, with `BLOCKHASH(0)` resolving to the parent hash.
fn vector_db(input: &BlockInput, parent: &SealedHeader) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (address, account) in &input.alloc {
        let mut info = AccountInfo::default().with_balance(account.balance).with_nonce(account.nonce.to());
        if !account.code.is_empty() {
            info = info.with_code(Bytecode::new_raw(account.code.clone()));
        }
        db.insert_account_info(address, info);
        for (slot, value) in &account.storage {
            db.insert_account_storage(address, slot, value);
        }
    }
    db.insert_block_hash(&U256::ZERO, &parent.hash());
    db
}

fn sign_txs(input: &BlockInput) -> Vec<Recovered<TransactionSigned>> {
    let chain_id = input.env.chain_id.to();
    input
        .txs
        .iter()
        .map(|tx| {
            let signer = tx.signer.private_key_signer();
            let unsigned = TxEip1559 {
                chain_id,
                nonce: tx.nonce.to(),
                gas_limit: tx.gas.to(),
                max_fee_per_gas: tx.max_fee.to(),
                max_priority_fee_per_gas: tx.max_priority_fee.to(),
                to: tx.to.map_or(TxKind::Create, TxKind::Call),
                value: tx.value,
                access_list: Default::default(),
                input: tx.data.clone(),
            };
            let signature = signer.sign_hash_sync(&unsigned.signature_hash()).expect("signs");
            let signed: TransactionSigned = unsigned.into_signed(signature).into();
            signed.try_into_recovered().expect("recovers")
        })
        .collect()
}

/// Builds block 1 through the legacy-mode path and returns it with each executed tx's outcome.
fn build(input: &BlockInput, txs: &[Recovered<TransactionSigned>]) -> (SealedBlock<Block>, Vec<TxOutcome>) {
    let evm_config = evm_config();
    let parent = parent_header(input);
    let mut db = vector_db(input, &parent);
    let env = &input.env;
    let builder = evm_config
        .builder_for_next_block(
            &mut db,
            &parent,
            TaikoNextBlockEnvAttributes {
                timestamp: env.timestamp.to(),
                suggested_fee_recipient: env.coinbase,
                prev_randao: env.prev_randao,
                gas_limit: env.gas_limit.to(),
                extra_data: env.extra_data.clone(),
                base_fee_per_gas: env.base_fee.to(),
                parent_beacon_block_root: Some(B256::ZERO),
            },
        )
        .unwrap_or_else(|e| panic!("next block builder: {e:?}"));
    let mut builder = RecordingBuilder { inner: builder, outcomes: Vec::new() };
    builder.apply_pre_execution_changes().expect("pre-execution changes");
    match execute_provided_transactions(&mut builder, txs, env.base_fee.to(), &CancelOnDrop::default()) {
        Ok(ExecutionOutcome::Completed(_)) => {}
        Ok(ExecutionOutcome::Cancelled) => panic!("build cancelled"),
        Err(e) => panic!("build: {e}"),
    }
    let outcomes = std::mem::take(&mut builder.outcomes);
    let accounts = alloc_accounts(&input.alloc);
    let BlockBuilderOutcome { block, .. } = builder
        .finish_with_state_root(NoopProvider::default(), |output| {
            Ok(Some((state_root(accounts, Some(&output.state)), TrieUpdates::default())))
        })
        .expect("finish");
    (block.into_sealed_block(), outcomes)
}

/// Knows the genesis parent only.
#[derive(Debug)]
struct GenesisReader {
    hash: B256,
}

impl TaikoBlockReader for GenesisReader {
    fn block_timestamp_by_hash(&self, hash: B256) -> Option<u64> {
        (hash == self.hash).then_some(0)
    }
}

/// Imports `block` on the vector's parent and pre-state as a node does: header and
/// pre-execution checks, every tx, the executor's finish (which checks the difficulty), the
/// state root and the post-execution checks. A zk gas rejection is prefixed `zk gas`.
fn import(input: &BlockInput, block: &SealedBlock<Block>) -> Result<(), String> {
    let chain_spec = Arc::new(unzen_chain_spec());
    let evm_config = TaikoEvmConfig::new(chain_spec.clone());
    let parent = parent_header(input);
    let consensus = TaikoBeaconConsensus::new(chain_spec, Arc::new(GenesisReader { hash: parent.hash() }));
    HeaderValidator::validate_header(&consensus, block.sealed_header()).map_err(|e| format!("header: {e}"))?;
    HeaderValidator::validate_header_against_parent(&consensus, block.sealed_header(), &parent)
        .map_err(|e| format!("header against parent: {e}"))?;
    Consensus::validate_block_pre_execution(&consensus, block).map_err(|e| format!("pre-execution: {e}"))?;
    let recovered = block.clone().try_recover().map_err(|e| format!("sender recovery: {e}"))?;

    let rejection = |stage: &str, error: &BlockExecutionError| {
        if is_zk_gas_limit_exceeded(error) {
            format!("zk gas limit: {stage}: {error}")
        } else if is_zk_gas_difficulty_mismatch(error) {
            format!("zk gas difficulty: {stage}: {error}")
        } else {
            format!("{stage}: {error}")
        }
    };
    let mut db = vector_db(input, &parent);
    let mut executor = evm_config.executor_for_block(&mut db, block).map_err(|e| format!("executor: {e:?}"))?;
    executor.apply_pre_execution_changes().map_err(|e| rejection("pre-execution changes", &e))?;
    for (index, tx) in recovered.transactions_recovered().enumerate() {
        executor.execute_transaction(tx).map_err(|e| rejection(&format!("tx {index}"), &e))?;
    }
    let output = executor.finish().map_err(|e| rejection("finish", &e))?;
    let root = state_root(alloc_accounts(&input.alloc), Some(&output.state));
    if root != block.header().state_root() {
        return Err(format!("state root: header {}, execution {root}", block.header().state_root()));
    }
    FullConsensus::<EthPrimitives>::validate_block_post_execution(&consensus, &recovered, &output.result, None, None)
        .map_err(|e| format!("post-execution: {e}"))
}

fn with_extra_tx(block: &SealedBlock<Block>, tx: &Recovered<TransactionSigned>) -> SealedBlock<Block> {
    let mut block = block.clone().into_block();
    block.body.transactions.push(tx.inner().clone());
    block.header.transactions_root = proofs::calculate_transaction_root(&block.body.transactions);
    SealedBlock::seal_slow(block)
}

fn with_difficulty_plus_one(block: &SealedBlock<Block>) -> SealedBlock<Block> {
    let mut block = block.clone().into_block();
    block.header.difficulty += U256::from(1);
    SealedBlock::seal_slow(block)
}

/// Runs one vector and returns what differs from its expectations.
fn check(vector: &BlockVector) -> Vec<String> {
    let input = &vector.input;
    let expected = &vector.expected;
    assert_eq!(input.env.chain_id.to::<u64>(), TAIKO_DEVNET_CHAIN_ID, "{}", vector.id);
    assert_eq!(input.env.number.to::<u64>(), 1, "{}", vector.id);
    let mut problems = Vec::new();
    let txs = sign_txs(input);
    let raw: Vec<Bytes> = txs.iter().map(|tx| tx.inner().encoded_2718().into()).collect();
    if raw != expected.raw_txs {
        problems.push("signed txs differ".to_owned());
    }

    let (block, outcomes) = build(input, &txs);
    let mut included = Vec::new();
    let mut cumulative = Vec::new();
    let mut truncated_at = None;
    for (index, outcome) in outcomes.iter().enumerate() {
        match outcome {
            TxOutcome::Committed(zk_gas) => {
                included.push(index);
                cumulative.push(U64::from(*zk_gas));
            }
            TxOutcome::Skipped => {}
            TxOutcome::ZkGasLimit => truncated_at = Some(index),
        }
    }
    if included != expected.included {
        problems.push(format!("included {included:?} (expected {:?})", expected.included));
    }
    if truncated_at != expected.truncated_at {
        problems.push(format!("truncated at {truncated_at:?} (expected {:?})", expected.truncated_at));
    }
    if cumulative != expected.cumulative_zk_gas {
        problems.push(format!("cumulative zk gas {cumulative:?} (expected {:?})", expected.cumulative_zk_gas));
    }
    if block.header().difficulty != U256::from(expected.block_zk_gas) {
        problems.push(format!(
            "difficulty {} (expected block zk gas {})",
            block.header().difficulty,
            expected.block_zk_gas
        ));
    }
    if block.header().state_root != expected.state_root {
        problems.push(format!("state root {} (expected {})", block.header().state_root, expected.state_root));
    }

    let verdict = |result: &Result<(), String>| if result.is_ok() { ACCEPT } else { REJECT };
    let built = import(input, &block);
    if verdict(&built) != expected.import_built {
        problems.push(format!("import of the built block: {built:?} (expected {})", expected.import_built));
    }
    let extended = truncated_at.map(|index| import(input, &with_extra_tx(&block, &txs[index])));
    match (&extended, &expected.import_extended) {
        (None, None) => {}
        (Some(result), Some(want)) if verdict(result) == want => {
            if let Err(reason) = result
                && !reason.starts_with("zk gas limit")
            {
                problems.push(format!("the extended block failed for another reason: {reason}"));
            }
        }
        (got, want) => problems.push(format!("import of the extended block: {got:?} (expected {want:?})")),
    }
    let wrong = import(input, &with_difficulty_plus_one(&block));
    if verdict(&wrong) != expected.import_wrong_difficulty {
        problems.push(format!("import with difficulty + 1: {wrong:?} (expected {})", expected.import_wrong_difficulty));
    } else if let Err(reason) = &wrong
        && !reason.starts_with("zk gas difficulty")
    {
        problems.push(format!("difficulty + 1 failed for another reason: {reason}"));
    }
    problems
}

#[test]
fn block_vectors_match_the_cross_client_corpus() {
    // Some vectors recurse to the call-depth limit, deeper than a test thread's stack allows in
    // debug builds.
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(check_block_vectors)
        .expect("spawn")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

fn check_block_vectors() {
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
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        if value["layer"] != "block" {
            continue;
        }
        let vector: BlockVector = serde_json::from_value(value).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let problems = check(&vector);
        if !problems.is_empty() {
            failures.push(format!("{}: {}", vector.id, problems.join("; ")));
        }
        checked += 1;
    }
    assert!(checked > 0, "no block vectors in {}", cases.display());
    assert!(failures.is_empty(), "{} of {checked} block vectors differ:\n{}", failures.len(), failures.join("\n"));
    eprintln!("checked {checked} block vectors");
}

/// The runner is not vacuous: each altered expectation of a real vector is reported.
#[test]
fn block_vectors_report_altered_expectations() {
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(|| {
            let path = corpus_dir().join("cases/metering.block.opcode_reaches_limit.json");
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let vector: BlockVector = serde_json::from_str(&text).expect("vector");
            assert!(check(&vector).is_empty(), "the unaltered vector passes");
            let alterations: [fn(&mut BlockExpected); 5] = [
                |e| e.state_root = B256::repeat_byte(1),
                |e| e.block_zk_gas = U64::from(e.block_zk_gas.to::<u64>() + 1),
                |e| e.cumulative_zk_gas[0] = U64::from(e.cumulative_zk_gas[0].to::<u64>() + 1),
                |e| e.included.pop().map(drop).unwrap_or_default(),
                |e| e.import_wrong_difficulty = ACCEPT.to_owned(),
            ];
            for (index, alter) in alterations.iter().enumerate() {
                let mut altered = BlockVector {
                    id: vector.id.clone(),
                    input: vector.input.clone(),
                    expected: vector.expected.clone(),
                };
                alter(&mut altered.expected);
                assert!(!check(&altered).is_empty(), "alteration {index} went unnoticed");
            }
        })
        .expect("spawn")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}
