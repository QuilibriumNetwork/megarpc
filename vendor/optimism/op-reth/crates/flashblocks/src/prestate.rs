//! megarpc: a database that reads a bundle of changes not yet in the node's state (a speculative
//! parent's, or a cached prefix's) over the state beneath it. Upstream builds on revm's `State`
//! with that bundle as its prestate; reth v2.11's executors take a plain database, so the bundle
//! is read through here and the block's own changes are appended to it afterwards
//! (`BundleState::extend`).

use alloy_primitives::{Address, B256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, Database},
    interpreter::Word,
};
use reth_evm::BundleState;

/// `db` with `bundle`'s changes on top.
#[derive(Debug)]
pub(crate) struct PrestateDb<'b, DB> {
    bundle: Option<&'b BundleState>,
    db: DB,
}

impl<'b, DB> PrestateDb<'b, DB> {
    pub(crate) const fn new(bundle: Option<&'b BundleState>, db: DB) -> Self {
        Self { bundle, db }
    }
}

impl<DB: Database> Database for PrestateDb<'_, DB> {
    type Error = DB::Error;

    fn is_fatal(error: &Self::Error) -> bool {
        DB::is_fatal(error)
    }

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        match self.bundle.and_then(|b| b.account(address)) {
            Some(account) => Ok(account.account_info()),
            None => self.db.get_account(address),
        }
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        match self.bundle.and_then(|b| b.bytecode(code_hash)) {
            Some(code) => Ok(code),
            None => self.db.get_code_by_hash(code_hash),
        }
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        match self.bundle.and_then(|b| b.storage(address, *key)) {
            Some(value) => Ok(value),
            None => self.db.get_storage(address, key),
        }
    }

    fn get_block_hash(&mut self, number: &Word) -> Result<B256, Self::Error> {
        self.db.get_block_hash(number)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, map::U256Map};
    use evm2::block::bundle_state::AccountStatus;
    use reth_evm::cached::CachedReads;

    use super::*;

    #[derive(Debug, Default)]
    struct Below(CachedReads);

    impl Database for Below {
        type Error = std::convert::Infallible;

        fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
            Ok(self.0.accounts.get(address).and_then(|a| a.info.clone()))
        }

        fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
            Ok(self.0.contracts.get(code_hash).cloned().unwrap_or_default())
        }

        fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
            Ok(self
                .0
                .accounts
                .get(address)
                .and_then(|a| a.storage.get(key).copied())
                .unwrap_or_default())
        }

        fn get_block_hash(&mut self, _number: &Word) -> Result<B256, Self::Error> {
            Ok(B256::repeat_byte(7))
        }
    }

    fn info(balance: u64) -> AccountInfo {
        AccountInfo { balance: U256::from(balance), ..AccountInfo::empty() }
    }

    #[test]
    fn the_bundle_reads_over_the_state_beneath() {
        let (changed, untouched, created) =
            (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let mut below = Below::default();
        below.0.insert_account(
            changed,
            info(10),
            [(U256::from(1), U256::from(5)), (U256::from(2), U256::from(6))].into_iter().collect(),
        );
        below.0.insert_account(untouched, info(20), U256Map::default());
        below.0.insert_account(
            created,
            info(0),
            std::iter::once((U256::from(1), U256::from(9))).collect(),
        );
        let bundle = BundleState::builder(0..=0)
            .state_present_account_info(changed, info(11))
            .state_original_account_info(changed, info(10))
            .state_storage(
                changed,
                std::iter::once((U256::from(1), (U256::from(5), U256::from(50)))).collect(),
            )
            .state_present_account_info(created, info(3))
            .build();
        let mut bundle = bundle;
        // an account created anew: its earlier storage is gone
        bundle.state.get_mut(&created).unwrap().status = AccountStatus::InMemoryChange;
        let mut db = PrestateDb::new(Some(&bundle), below);
        assert_eq!(db.get_account(&changed).unwrap(), Some(info(11)));
        assert_eq!(
            db.get_storage(&changed, &U256::from(1)).unwrap(),
            U256::from(50),
            "the bundle's slot"
        );
        assert_eq!(
            db.get_storage(&changed, &U256::from(2)).unwrap(),
            U256::from(6),
            "a slot it didn't change"
        );
        assert_eq!(db.get_account(&untouched).unwrap(), Some(info(20)));
        assert_eq!(
            db.get_storage(&created, &U256::from(1)).unwrap(),
            U256::ZERO,
            "a created account's old slot"
        );
        assert_eq!(db.get_block_hash(&U256::from(1)).unwrap(), B256::repeat_byte(7));
        let mut plain = PrestateDb::new(None, Below::default());
        assert_eq!(plain.get_account(&changed).unwrap(), None);
    }
}
