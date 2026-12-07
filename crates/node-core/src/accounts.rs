//! A node's account state in bulk, for the private query tables ([`AccountSource`]).

use alloy_primitives::{Address, B256};
use megarpc_types::{AccountSource, AccountView, BackendError, ScanEnd};
use reth_db::cursor::DbCursorRO;
use reth_db::tables;
use reth_db::transaction::DbTx;
use reth_primitives_traits::Account;
use reth_storage_api::errors::provider::ProviderError;
use reth_storage_api::{BlockNumReader, ChangeSetReader, DBProvider, DatabaseProviderFactory, StateProviderFactory};

/// Accounts read per database transaction while scanning, so no read transaction stays open long.
const SCAN_CHUNK: usize = 1_000_000;

/// The keccak-256 of empty code: an account with it has no code.
const KECCAK_EMPTY: B256 = alloy_primitives::b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

/// A reth node's accounts.
pub struct RethAccounts<P> {
    provider: P,
}

impl<P> RethAccounts<P> {
    pub const fn new(provider: P) -> Self {
        Self { provider }
    }
}

fn internal(e: impl std::fmt::Display) -> BackendError {
    BackendError::Internal(e.to_string())
}

fn view(a: Account) -> AccountView {
    AccountView {
        nonce: a.nonce,
        balance: a.balance,
        code_hash: a.bytecode_hash.filter(|h| *h != KECCAK_EMPTY && *h != B256::ZERO),
    }
}

impl<P> AccountSource for RethAccounts<P>
where
    P: DatabaseProviderFactory<Provider: BlockNumReader> + ChangeSetReader + StateProviderFactory + Send + Sync,
{
    fn scan(
        &self,
        after: Option<B256>,
        visit: &mut dyn FnMut(B256, AccountView) -> bool,
    ) -> Result<ScanEnd, BackendError> {
        let mut first_block = None;
        // the walk starts at `next` (inclusive); `skip` is a key already visited
        let (mut next, mut skip) = (after, after);
        loop {
            let provider = self.provider.database_provider_ro().map_err(internal)?;
            let block = provider.best_block_number().map_err(internal)?;
            let first_block = *first_block.get_or_insert(block);
            let mut cursor = provider.tx_ref().cursor_read::<tables::HashedAccounts>().map_err(internal)?;
            let mut last = None;
            for (read, entry) in cursor.walk(next).map_err(internal)?.enumerate() {
                let (key, account) = entry.map_err(internal)?;
                if skip.take() == Some(key) {
                    continue;
                }
                if read >= SCAN_CHUNK {
                    // resume here in a fresh transaction
                    last = Some(key);
                    break;
                }
                if !visit(key, view(account)) {
                    return Ok(ScanEnd { first_block, finished: false });
                }
            }
            match last {
                Some(key) => next = Some(key),
                None => return Ok(ScanEnd { first_block, finished: true }),
            }
        }
    }

    fn state_block(&self) -> Result<u64, BackendError> {
        self.provider.database_provider_ro().map_err(internal)?.best_block_number().map_err(internal)
    }

    fn changed(&self, number: u64) -> Result<Option<Vec<Address>>, BackendError> {
        match self.provider.account_block_changeset(number) {
            Ok(changes) => Ok(Some(changes.into_iter().map(|c| c.address).collect())),
            Err(ProviderError::StateAtBlockPruned(_)) => Ok(None),
            Err(e) => Err(internal(e)),
        }
    }

    fn account(&self, address: Address, at: B256) -> Result<Option<AccountView>, BackendError> {
        let state = self.provider.state_by_block_hash(at).map_err(|e| BackendError::Unavailable(e.to_string()))?;
        Ok(state.basic_account(&address).map_err(internal)?.map(view))
    }
}
