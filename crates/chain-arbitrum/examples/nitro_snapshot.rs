//! Checks an extracted Nitro database before importing it: walks its flat state as the import
//! does (`snapshot::state`), rebuilds every account's storage root from its slots and the state
//! root from the accounts, and compares them with the accounts' own and the root the database
//! names (Nitro's genesis header's, for Arbitrum One). The code of every contract is read and
//! hash-checked too.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example nitro_snapshot -- <l2chaindata>

use std::time::Instant;

use alloy_primitives::map::B256Set;
use alloy_trie::{HashBuilder, Nibbles, TrieAccount};
use eyre::{Result, bail, eyre};
use megarpc_chain_arbitrum::snapshot::state::FlatState;

fn main() -> Result<()> {
    let dir = std::env::args().nth(1).ok_or_else(|| eyre!("usage: nitro_snapshot <l2chaindata>"))?;
    let started = Instant::now();
    let state = FlatState::open(std::path::Path::new(&dir))?;
    let root = state.root()?;
    println!("flat state of root {root}, complete; opened in {:?}", started.elapsed());

    let mut accounts = state.accounts()?;
    let mut builder = HashBuilder::default();
    let (mut count, mut slots, mut contracts, mut bad) = (0u64, 0u64, 0u64, 0u64);
    let mut codes = B256Set::default();
    while let Some((hash, account)) = accounts.next_account()? {
        let mut storage = HashBuilder::default();
        while let Some((slot, value)) = accounts.next_slot(hash)? {
            storage.add_leaf(Nibbles::unpack(slot), &alloy_rlp::encode(value));
            slots += 1;
        }
        let storage_root = storage.root();
        if storage_root != account.storage_root {
            bad += 1;
            if bad <= 20 {
                println!("account {hash}: its slots make storage root {storage_root}, not {}", account.storage_root);
            }
        }
        if account.has_code() {
            contracts += 1;
            if codes.insert(account.code_hash) {
                state.code(account.code_hash)?;
            }
        }
        // Defaults fill what features add (Avalanche's `account-ext`, in a workspace build).
        #[allow(clippy::needless_update)]
        let leaf = TrieAccount {
            nonce: account.nonce,
            balance: account.balance,
            storage_root: account.storage_root,
            code_hash: account.code_hash,
            ..Default::default()
        };
        builder.add_leaf(Nibbles::unpack(hash), &alloy_rlp::encode(leaf));
        count += 1;
        if count.is_multiple_of(1_000_000) {
            println!(
                "{count} accounts, {slots} slots, {contracts} contracts, {} codes, at {hash} ({:?})",
                codes.len(),
                started.elapsed()
            );
        }
    }
    let computed = builder.root();
    println!(
        "{count} accounts, {slots} slots, {contracts} contracts, {} codes; {} orphan slots, {} odd keys; {:?}",
        codes.len(),
        accounts.orphan_slots,
        accounts.odd_keys,
        started.elapsed()
    );
    if bad > 0 {
        bail!("{bad} accounts' slots don't make their storage roots");
    }
    if computed != root {
        bail!("the accounts make state root {computed}, not {root}");
    }
    println!("state root {computed} matches");
    Ok(())
}
