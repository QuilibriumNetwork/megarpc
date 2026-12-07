//! BLOCKHASH in early mainnet blocks, checked against mainnet's answers: a contract creation whose
//! init code `0x62 ‖ k ‖ 405f5260205ff3` returns BLOCKHASH(k) leaves that hash as the new
//! contract's code.

use std::sync::Arc;

use alloy_consensus::{Header, TxLegacy};
use alloy_primitives::{B256, Bytes, TxKind, b256, keccak256};
use megarpc_chain_hyperevm::executor::{HyperBlockExecutorFactory, HyperBlockInput, HyperExecutionCtx, SystemTx};
use megarpc_chain_hyperevm::precompiles::ReadPrecompiles;
use megarpc_chain_hyperevm::spec::{HYPE_SYSTEM, Network};
use megarpc_node_core::replay::{FixtureState, StateFixture};
use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm};
use reth_evm_ethereum::EthEvmConfig;

/// BLOCKHASH(k) at block `n`, with `known` the real hashes the state can give.
fn blockhash(n: u64, k: u64, known: &[(u64, B256)]) -> B256 {
    let mut init = vec![0x62];
    init.extend_from_slice(&k.to_be_bytes()[5..]);
    init.extend_from_slice(&[0x40, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    let tx = TxLegacy {
        chain_id: Some(999),
        nonce: 0,
        gas_price: 0,
        gas_limit: 100_000,
        to: TxKind::Create,
        value: Default::default(),
        input: Bytes::from(init),
    };
    let input = HyperBlockInput {
        system_txs: vec![SystemTx { sender: HYPE_SYSTEM, tx }],
        reads: Arc::new(ReadPrecompiles::new(n, Default::default(), None)),
        recorded: None,
    };
    let pre = StateFixture { block_hashes: known.iter().copied().collect(), ..Default::default() };
    let factory = HyperBlockExecutorFactory::new(Network::MAINNET);
    let header = Header {
        number: n,
        gas_limit: 2_000_000,
        base_fee_per_gas: Some(100_000_000),
        timestamp: 1_740_000_000,
        ..Default::default()
    };
    let env = EthEvmConfig::new(factory.chain_spec().clone()).evm_env(&header).unwrap();
    let evm = factory.evm_with_database(FixtureState::new(pre), env);
    let ctx = HyperExecutionCtx { hash: B256::ZERO, parent_hash: B256::ZERO, number: n, input: Arc::new(input) };
    let mut executor = factory.create_executor(evm, ctx);
    executor.apply_pre_execution_changes().unwrap();
    let output = executor.finish().unwrap();
    let created = HYPE_SYSTEM.create(0);
    let account = output.state.state.get(&created).and_then(|a| a.info.as_ref()).expect("the contract was created");
    let code = output.state.contracts.get(&account.code_hash).expect("its code").original_bytes();
    assert_eq!(code.len(), 32);
    assert_eq!(account.code_hash, keccak256(&code));
    B256::from_slice(&code)
}

#[test]
fn early_mainnet_blocks_answer_with_placeholders() {
    // at 243,000, k = 242,990 gives the placeholder (no real hash is read)
    assert_eq!(
        blockhash(243_000, 242_990, &[]),
        b256!("f85000b88006dc75f813446be7e09a37a2602c18a73a25e643656581afd2fea0")
    );
    assert_eq!(blockhash(2, 1, &[]), b256!("c89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6"));
}

#[test]
fn from_block_243538_every_hash_is_real() {
    // at 243,600, k = 243,537 (below 243,538) and k = 243,540 both give the real hashes
    let real_243537 = b256!("c7ac163364d419d7d9ef84f93e6741abca04ba3bb4d81c739ee7b943283ca170");
    let real_243540 = b256!("c7069e2f25007505402c1073711add4faf411366feea53db89622ed22f243d4b");
    let known = [(243_537, real_243537), (243_540, real_243540)];
    assert_eq!(blockhash(243_600, 243_537, &known), real_243537);
    assert_eq!(blockhash(243_600, 243_540, &known), real_243540);
}

#[test]
fn outside_the_window_is_zero() {
    assert_eq!(blockhash(243_000, 242_000, &[]), B256::ZERO);
    assert_eq!(blockhash(243_000, 243_000, &[]), B256::ZERO);
}
