//! Test utilities for the `kona-hardforks` crate.
//!
//! megarpc: runs on op-revm ported to evm2 (upstream builds a revm context).

use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, U256};
use evm2::{Version, env::BlockEnvExt, evm::InMemoryDB};
use op_alloy_consensus::TxDeposit;
use op_revm::{OpEvmExt, OpSpecId, OpTxEnvelope, op_evm};

/// Runs an upgrade deposit transaction that deploys a contract in an in-memory EVM, and checks that
/// the contract deploys to the expected address and with the expected codehash.
pub(crate) fn check_deployment_code(
    deployment_tx: TxDeposit,
    expected_address: Address,
    expected_code_hash: B256,
) {
    let spec = OpSpecId::LAGOON;
    let block = BlockEnvExt { gas_limit: U256::from(u64::MAX), ..Default::default() };
    let mut evm = op_evm(
        spec,
        Version::new(spec.into_eth_spec()),
        block,
        InMemoryDB::default(),
        OpEvmExt::default(),
    );
    let from = deployment_tx.from;
    let tx = Recovered::new_unchecked(OpTxEnvelope::deposit(deployment_tx), from);
    let res = evm.transact(&tx).expect("Failed to run deployment transaction").commit();
    assert!(res.status, "Failed to deploy contract: {res:?}");

    let address = res.created_address.expect("Contract deployed to the zero address");
    assert_eq!(address, expected_address, "Contract deployed to an unexpected address");

    let account = evm.read_account_info(&address).unwrap().expect("Account does not exist");
    assert_eq!(account.code_hash, expected_code_hash);
}
