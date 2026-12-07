//! BRC-20 tickers inside BRC2.0: each wallet's balance of the token contracts BRC2.0's
//! controller creates, read from each block's engine logs by OPI's rules (ported from
//! opi-brc20's `database/prog_balances.rs`, OPI v4.2.0, Apache-2.0; its rules are those of
//! bestinslot-xyz/brc20-prog-balance-tracker).
//!
//! A `BRC20Created(bytes ticker, address contract)` log from the controller registers the
//! contract under the ticker its `name()` returns. An ERC-20 `Transfer(from, to, value)` log
//! from a registered contract moves `value` between wallets: from the zero address it is a
//! mint, to the zero address a burn, and a zero value changes nothing. Wallets are EVM
//! addresses; a Bitcoin script's is the last 20 bytes of its keccak-256 (BRC2.0's own
//! mapping), so a script's tickers in BRC2.0 are holdings of it ([`super::holdings`]).
//!
//! Rows (prefix `b`): `bK` ‖ contract → its ticker; `bW` ‖ wallet ‖ ticker → the balance (an
//! integer of 18 decimals).

use alloy_primitives::keccak256;
use megarpc_store::StoreError;
use megarpc_types::{AssetId, AssetInfo, Ticker};

use super::engine::{Engine, Log};
use super::indexer::{Brc20Error, Result};
use super::state::Brc20Rows;

/// BRC2.0's controller, at the same address on every network.
pub const CONTROLLER: [u8; 20] = alloy_primitives::hex!("c54dd4581af2dbf18e4d90840226756e9d2b3cdb");
const CONTRACT: &[u8] = b"bK";
pub(crate) const WALLET: &[u8] = b"bW";

/// BRC2.0's EVM address for a Bitcoin script.
pub fn wallet_of(script: &[u8]) -> [u8; 20] {
    keccak256(script)[12..].try_into().expect("20 bytes")
}

/// A `string` an ABI call returned: its offset, its length, its bytes.
pub fn abi_string(output: &[u8]) -> Option<String> {
    let word = |at: usize| -> Option<usize> {
        let w = output.get(at..at.checked_add(32)?)?;
        w[..24].iter().all(|b| *b == 0).then(|| u64::from_be_bytes(w[24..].try_into().expect("8 bytes")) as usize)
    };
    let offset = word(0)?;
    let len = word(offset)?;
    let start = offset.checked_add(32)?;
    let bytes = output.get(start..start.checked_add(len)?)?;
    String::from_utf8(bytes.to_vec()).ok()
}

fn wallet_key(wallet: &[u8; 20], ticker: &str) -> Vec<u8> {
    [WALLET, wallet.as_slice(), ticker.as_bytes()].concat()
}

fn decode<T: for<'de> serde::Deserialize<'de>>(what: &'static str, bytes: &[u8]) -> Result<T, StoreError> {
    postcard::from_bytes(bytes).map_err(|e| StoreError::Corrupt { what, detail: e.to_string() })
}

/// A wallet balance row's value.
pub(crate) fn decode_balance(bytes: &[u8]) -> Result<u128, StoreError> {
    decode("BRC2.0 balance", bytes)
}

impl Brc20Rows<'_, '_> {
    fn token(&self, contract: &[u8; 20]) -> Result<Option<String>, StoreError> {
        self.view.get(&[CONTRACT, contract.as_slice()].concat())?.map(|b| decode("BRC2.0 token", &b)).transpose()
    }

    fn set_token(&mut self, contract: &[u8; 20], ticker: &str) {
        self.view.set([CONTRACT, contract.as_slice()].concat(), Some(postcard::to_stdvec(ticker).expect("a Vec")));
    }

    pub fn wallet_balance(&self, wallet: &[u8; 20], ticker: &str) -> Result<u128, StoreError> {
        self.view.get(&wallet_key(wallet, ticker))?.map_or(Ok(0), |b| decode_balance(&b))
    }

    fn set_wallet_balance(&mut self, wallet: &[u8; 20], ticker: &str, amount: u128) {
        let value = (amount != 0).then(|| postcard::to_stdvec(&amount).expect("a Vec"));
        self.view.set(wallet_key(wallet, ticker), value);
    }
}

fn address(topic: &[u8; 32]) -> [u8; 20] {
    topic[12..].try_into().expect("20 bytes")
}

/// A `Transfer` log's value: its data's first word, at most 128 bits.
fn amount(data: &[u8]) -> Result<u128, String> {
    let word = data.get(..32).ok_or_else(|| format!("Transfer data is {} bytes, expected 32", data.len()))?;
    if word[..16].iter().any(|b| *b != 0) {
        return Err(format!("Transfer value 0x{} exceeds 128 bits", alloy_primitives::hex::encode(word)));
    }
    Ok(u128::from_be_bytes(word[16..].try_into().expect("16 bytes")))
}

/// Applies a BRC2.0 block's token logs; tickers registered are added to `assets`.
pub fn index_block(
    rows: &mut Brc20Rows<'_, '_>,
    engine: &mut dyn Engine,
    height: u64,
    assets: &mut Vec<(AssetId, AssetInfo)>,
) -> Result<()> {
    let created = keccak256(b"BRC20Created(bytes,address)").0;
    let transfer = keccak256(b"Transfer(address,address,uint256)").0;
    let bad = |what: String| Brc20Error::Inconsistent(format!("BRC2.0 block {height}: {what}"));
    for Log { address: emitter, topics, data } in engine.logs(height)? {
        let Some(topic0) = topics.first() else { continue };
        if emitter == CONTROLLER {
            if *topic0 != created {
                continue;
            }
            let [_, _, contract, ..] = topics.as_slice() else {
                return Err(bad(format!("BRC20Created log with {} topics, expected 3", topics.len())));
            };
            let contract = address(contract);
            if rows.token(&contract)?.is_some() {
                continue;
            }
            let ticker = engine.token_name(contract)?;
            rows.set_token(&contract, &ticker);
            if let Some(t) = Ticker::new(&ticker) {
                assets.push((AssetId::Brc20Prog(t), AssetInfo { name: ticker.clone(), symbol: ticker, decimals: 18 }));
            }
            continue;
        }
        if *topic0 != transfer {
            continue;
        }
        let Some(ticker) = rows.token(&emitter)? else { continue };
        let [_, from, to, ..] = topics.as_slice() else {
            return Err(bad(format!("{ticker}: Transfer log with {} topics, expected 3", topics.len())));
        };
        let value = amount(&data).map_err(|e| bad(format!("{ticker}: {e}")))?;
        if value == 0 {
            continue;
        }
        let (from, to) = (address(from), address(to));
        let zero = [0u8; 20];
        if from != zero {
            let left = rows.wallet_balance(&from, &ticker)?.checked_sub(value).ok_or_else(|| {
                bad(format!("{ticker}: 0x{} has less than {value}", alloy_primitives::hex::encode(from)))
            })?;
            rows.set_wallet_balance(&from, &ticker, left);
        }
        if from == zero || to != zero {
            let got = rows
                .wallet_balance(&to, &ticker)?
                .checked_add(value)
                .ok_or_else(|| bad(format!("{ticker}: 0x{} overflows", alloy_primitives::hex::encode(to))))?;
            rows.set_wallet_balance(&to, &ticker, got);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_as_the_abi_returns_them() {
        let mut out = vec![0u8; 96];
        out[31] = 32;
        out[63] = 4;
        out[64..68].copy_from_slice(b"ordi");
        assert_eq!(abi_string(&out).as_deref(), Some("ordi"));
        assert_eq!(abi_string(&out[..60]), None);
        out[63] = 40;
        assert_eq!(abi_string(&out), None, "longer than the output");
    }

    #[test]
    fn wallets_are_brc2s_addresses_for_scripts() {
        // keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470.
        assert_eq!(alloy_primitives::hex::encode(wallet_of(&[])), "dcc703c0e500b653ca82273b7bfad8045d85a470");
    }
}
