//! The built-in precompiles' prices under V1 and V2: a system transaction sent straight to a
//! precompile gives the callee its gas limit less intrinsic gas, and its receipt says what the call
//! used.

use std::sync::Arc;

use alloy_consensus::{Header, TxLegacy};
use alloy_primitives::{Address, Bytes, TxKind};
use megarpc_chain_hyperevm::executor::{
    CollectedOutcomes, HyperBlockExecutorFactory, HyperBlockInput, HyperExecutionCtx, SystemReceipt, SystemTx,
};
use megarpc_chain_hyperevm::precompiles::ReadPrecompiles;
use megarpc_chain_hyperevm::spec::{HYPE_SYSTEM, Network};
use megarpc_node_core::replay::{FixtureState, StateFixture};
use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm};
use reth_evm_ethereum::EthEvmConfig;

const V1_BLOCK: u64 = 50_000_000;
const V2_BLOCK: u64 = 51_000_000;
const INTRINSIC: u64 = 21_000;

fn precompile(n: u8) -> Address {
    Address::with_last_byte(n)
}

/// Calls `to` with `input` and the callee gas `g` at block `number`.
fn call(number: u64, to: Address, input: &[u8], g: u64) -> SystemReceipt {
    // calldata gas: 4 per zero byte, 16 per other
    let calldata: u64 = input.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum();
    let tx = TxLegacy {
        chain_id: Some(999),
        nonce: 0,
        gas_price: 0,
        gas_limit: INTRINSIC + calldata + g,
        to: TxKind::Call(to),
        value: Default::default(),
        input: Bytes::copy_from_slice(input),
    };
    let input = HyperBlockInput {
        system_txs: vec![SystemTx { sender: HYPE_SYSTEM, tx }],
        reads: Arc::new(ReadPrecompiles::new(number, Default::default(), None)),
        recorded: None,
    };
    let outcomes = CollectedOutcomes::default();
    let factory = HyperBlockExecutorFactory::new(Network::MAINNET).with_outcomes(outcomes.sink());
    let header = Header {
        number,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(100_000_000),
        timestamp: 1_790_000_000,
        ..Default::default()
    };
    let env = EthEvmConfig::new(factory.chain_spec().clone()).evm_env(&header).unwrap();
    let evm = factory.evm_with_database(FixtureState::new(StateFixture::default()), env);
    let ctx = HyperExecutionCtx { hash: Default::default(), parent_hash: Default::default(), number, input: Arc::new(input) };
    let mut executor = factory.create_executor(evm, ctx);
    executor.apply_pre_execution_changes().unwrap();
    executor.finish().unwrap();
    let mut block = outcomes.take().pop().unwrap();
    block.system.pop().unwrap().1
}

/// What the call itself used: the receipt's gas less intrinsic and calldata gas.
fn used(number: u64, to: Address, input: &[u8], g: u64) -> (bool, u64) {
    let calldata: u64 = input.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum();
    let r = call(number, to, input, g);
    (r.success, r.gas_used - INTRINSIC - calldata)
}

#[test]
fn ecrecover_costs_five_times_as_much() {
    // a 128-byte input that recovers nothing still succeeds, now charging 15,000
    let input = [0u8; 128];
    assert_eq!(used(V1_BLOCK, precompile(1), &input, 100_000), (true, 3_000));
    assert_eq!(used(V2_BLOCK, precompile(1), &input, 100_000), (true, 15_000));
    assert_eq!(used(V2_BLOCK, precompile(1), &input, 15_000), (true, 15_000));
    // with g = 14,999 it fails and uses all 14,999
    assert_eq!(used(V2_BLOCK, precompile(1), &input, 14_999), (false, 14_999));
}

#[test]
fn an_empty_pairing_costs_450000() {
    assert_eq!(used(V1_BLOCK, precompile(8), &[], 1_000_000), (true, 45_000));
    assert_eq!(used(V2_BLOCK, precompile(8), &[], 1_000_000), (true, 450_000));
    assert_eq!(used(V2_BLOCK, precompile(8), &[], 449_999), (false, 449_999));
}

#[test]
fn the_cheapest_modexp_costs_5000() {
    // Osaka's minimum of 500, ten times over (Cancun's minimum is 200)
    assert_eq!(used(V1_BLOCK, precompile(5), &[], 100_000), (true, 200));
    assert_eq!(used(V2_BLOCK, precompile(5), &[], 100_000), (true, 5_000));
}

#[test]
fn modexp_rejects_long_operands_from_v2() {
    // EIP-7823: a 1,025-byte base fails, using all g; under Cancun it's merely priced
    let mut input = vec![0u8; 96];
    input[30..32].copy_from_slice(&1_025u16.to_be_bytes());
    input[95] = 1;
    input.extend(std::iter::repeat_n(0u8, 1_025));
    input.push(0);
    assert!(used(V1_BLOCK, precompile(5), &input, 1_000_000).0);
    assert_eq!(used(V2_BLOCK, precompile(5), &input, 1_000_000), (false, 1_000_000));
}

#[test]
fn sha256_ripemd_and_identity_are_unchanged() {
    for p in [2, 3, 4] {
        assert_eq!(used(V1_BLOCK, precompile(p), &[1; 32], 100_000), used(V2_BLOCK, precompile(p), &[1; 32], 100_000));
    }
    // IDENTITY of 288 bytes: 15 + 3 × 9 = 42, as the archive charges in V2 block 52,691,466
    assert_eq!(used(V2_BLOCK, precompile(4), &[1; 288], 100_000), (true, 42));
}
