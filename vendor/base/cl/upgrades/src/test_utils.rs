//! Test utilities for the `base-consensus-upgrades` crate.
//!
//! megarpc: runs on op-revm ported to evm2 (upstream builds a revm context with base-common-evm),
//! at Jovian as upstream does.

use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, U256};
use base_common_consensus::TxDeposit;
use evm2::{Version, env::BlockEnvExt, evm::InMemoryDB};
use op_revm::{OpEvmExt, OpSpecId, OpTxEnvelope, op_evm};

/// Runs an upgrade deposit transaction that deploys a contract in an in-memory EVM, and checks that
/// the contract deploys to the expected address and with the expected codehash.
pub fn check_deployment_code(deployment_tx: TxDeposit, expected_address: Address, expected_code_hash: B256) {
    let spec = OpSpecId::JOVIAN;
    let block = BlockEnvExt { gas_limit: U256::from(u64::MAX), ..Default::default() };
    let mut evm = op_evm(spec, Version::new(spec.into_eth_spec()), block, InMemoryDB::default(), OpEvmExt::default());
    let from = deployment_tx.from;
    let deposit = op_alloy::consensus::TxDeposit {
        source_hash: deployment_tx.source_hash,
        from: deployment_tx.from,
        to: deployment_tx.to,
        mint: alloy_primitives::U256::from(deployment_tx.mint),
        value: deployment_tx.value,
        gas_limit: deployment_tx.gas_limit,
        is_system_transaction: deployment_tx.is_system_transaction,
        input: deployment_tx.input,
    };
    let tx = Recovered::new_unchecked(OpTxEnvelope::deposit(deposit), from);
    let res = evm.transact(&tx).expect("Failed to run deployment transaction").commit();
    assert!(res.status, "Failed to deploy contract: {res:?}");

    let address = res.created_address.expect("Contract deployed to the zero address");
    assert_eq!(address, expected_address, "Contract deployed to an unexpected address");

    let account = evm.read_account_info(&address).unwrap().expect("Account does not exist");
    assert_eq!(account.code_hash, expected_code_hash);
}
