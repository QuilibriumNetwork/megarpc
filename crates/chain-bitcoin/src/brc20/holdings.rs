//! BRC-20 balances served from the state's balance rows: a script holds its overall balance of
//! each ticker (what it can spend, and what its transfer inscriptions hold until they move),
//! and, as `brc20prog` assets, what BRC2.0's token contracts hold for its EVM address there.

use std::sync::Arc;

use alloy_primitives::U256;
use megarpc_store::{HoldingsStore, StateHoldings};
use megarpc_types::{AccountId, AssetId, Holding, Ticker};

use super::state::{BALANCE, account_key, balance_key, decode_balance};
use super::tokens::{self, WALLET, wallet_of};

pub struct Brc20Holdings;

impl Brc20Holdings {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl StateHoldings for Brc20Holdings {
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> megarpc_store::Result<Vec<Holding>> {
        let prefix = [BALANCE, &account_key(account.as_bytes())].concat();
        let mut out = Vec::new();
        store.scan_state(&prefix, |key, value| {
            let balance = decode_balance(value)?;
            if let (Ok(ticker), true) = (std::str::from_utf8(&key[prefix.len()..]), balance.overall > 0)
                && let Some(ticker) = Ticker::new(ticker)
            {
                out.push(Holding { asset: AssetId::Brc20(ticker), amount: U256::from(balance.overall) });
            }
            Ok(true)
        })?;
        let wallet = [WALLET, wallet_of(account.as_bytes()).as_slice()].concat();
        store.scan_state(&wallet, |key, value| {
            let amount = tokens::decode_balance(value)?;
            if let (Ok(ticker), true) = (std::str::from_utf8(&key[wallet.len()..]), amount > 0)
                && let Some(ticker) = Ticker::new(ticker)
            {
                out.push(Holding { asset: AssetId::Brc20Prog(ticker), amount: U256::from(amount) });
            }
            Ok(true)
        })?;
        Ok(out)
    }

    fn balance(
        &self,
        store: &HoldingsStore,
        account: &AccountId,
        asset: &AssetId,
    ) -> megarpc_store::Result<Option<U256>> {
        match asset {
            AssetId::Brc20(ticker) => {
                let row = store.state(&balance_key(account.as_bytes(), ticker.as_str()))?;
                Ok(Some(row.map(|v| decode_balance(&v)).transpose()?.map_or(U256::ZERO, |b| U256::from(b.overall))))
            }
            AssetId::Brc20Prog(ticker) => {
                let key = [WALLET, wallet_of(account.as_bytes()).as_slice(), ticker.as_str().as_bytes()].concat();
                let row = store.state(&key)?;
                Ok(Some(U256::from(row.map(|v| tokens::decode_balance(&v)).transpose()?.unwrap_or_default())))
            }
            _ => Ok(None),
        }
    }
}
