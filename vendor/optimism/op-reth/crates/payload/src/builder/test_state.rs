//! megarpc: reth-revm's `StateProviderTest` is gone in reth v2.11; reth-provider's mock provider,
//! which implements the same state provider traits, stands in for it.

use alloy_primitives::{Address, B256, Bytes, U256, map::HashMap};
use reth_primitives_traits::Account;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};

/// The state provider the payload tests build on.
pub(super) type StateProviderTest = MockEthProvider;

/// Upstream's `StateProviderTest::insert_account` on the mock provider.
pub(super) trait InsertAccount {
    /// Inserts `account` with its code and storage.
    fn insert_account(
        &mut self,
        address: Address,
        account: Account,
        bytecode: Option<Bytes>,
        storage: HashMap<B256, U256>,
    );
}

impl InsertAccount for StateProviderTest {
    fn insert_account(
        &mut self,
        address: Address,
        account: Account,
        bytecode: Option<Bytes>,
        storage: HashMap<B256, U256>,
    ) {
        let mut extended =
            ExtendedAccount::new(account.nonce, account.balance).extend_storage(storage);
        if let Some(bytecode) = bytecode {
            extended = extended.with_bytecode(bytecode);
        }
        self.add_account(address, extended);
    }
}
