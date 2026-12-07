//! Checks Celo's cutover state before an import: reads Celo L1's final-state dump through the
//! merge the import applies (`node::cel2::Cel2Dump`: the L2's accounts, the treasury's balance),
//! rebuilds every account's storage root and the state root, and compares the root with the
//! cutover header's. Nothing is written.
//!
//!   cargo run --release -p megarpc-chain-celo --example cel2_root -- <l1-final-state.json[.zst]>

use std::io::BufRead;
use std::time::Instant;

use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, keccak256};
use alloy_trie::{HashBuilder, Nibbles, TrieAccount};
use eyre::{Result, bail, eyre};
use megarpc_chain_celo::node::cel2::{self, CEL2_HEADER};
use serde::Deserialize;

#[derive(Deserialize)]
struct DumpAccount {
    #[serde(flatten)]
    account: GenesisAccount,
    address: Address,
}

fn storage_root(account: &GenesisAccount) -> (B256, usize) {
    let Some(storage) = &account.storage else { return (alloy_trie::EMPTY_ROOT_HASH, 0) };
    let mut slots: Vec<(B256, U256)> = storage
        .iter()
        .map(|(slot, value)| (keccak256(slot), U256::from_be_bytes(value.0)))
        .filter(|(_, value)| !value.is_zero())
        .collect();
    slots.sort_unstable_by_key(|(hashed, _)| *hashed);
    let mut builder = HashBuilder::default();
    for (hashed, value) in &slots {
        builder.add_leaf(Nibbles::unpack(hashed), &alloy_rlp::encode(value));
    }
    (builder.root(), slots.len())
}

fn main() -> Result<()> {
    let path = std::env::args().nth(1).ok_or_else(|| eyre!("usage: cel2_root <l1-final-state.json[.zst]>"))?;
    let started = Instant::now();
    let mut dump = cel2::open(std::path::Path::new(&path))?;
    let mut line = String::new();
    dump.read_line(&mut line)?;
    println!("root line {}", line.trim());

    let mut leaves: Vec<(B256, Vec<u8>)> = Vec::with_capacity(40_000_000);
    let (mut slots, mut contracts) = (0usize, 0usize);
    let mut seen = std::collections::HashSet::new();
    loop {
        line.clear();
        if dump.read_line(&mut line)? == 0 {
            break;
        }
        let DumpAccount { account, address } =
            serde_json::from_str(&line).map_err(|e| eyre!("line {}: {e}", leaves.len() + 2))?;
        if !seen.insert(address) {
            bail!("account {address} twice in the dump");
        }
        let (root, n) = storage_root(&account);
        slots += n;
        let code_hash = match account.code.as_ref().filter(|code| !code.is_empty()) {
            Some(code) => {
                contracts += 1;
                keccak256(code)
            }
            None => KECCAK256_EMPTY,
        };
        // Defaults fill what features add (Avalanche's `account-ext`, in a workspace build).
        #[allow(clippy::needless_update)]
        let leaf = TrieAccount {
            nonce: account.nonce.unwrap_or_default(),
            balance: account.balance,
            storage_root: root,
            code_hash,
            ..Default::default()
        };
        leaves.push((keccak256(address), alloy_rlp::encode(leaf)));
        if leaves.len().is_multiple_of(1_000_000) {
            println!("{} accounts, {slots} slots, {contracts} contracts ({:?})", leaves.len(), started.elapsed());
        }
    }
    println!("{} accounts, {slots} slots, {contracts} contracts read ({:?}); sorting", leaves.len(), started.elapsed());
    leaves.sort_unstable_by_key(|(hashed, _)| *hashed);
    let mut builder = HashBuilder::default();
    for (hashed, leaf) in &leaves {
        builder.add_leaf(Nibbles::unpack(hashed), leaf);
    }
    let root = builder.root();
    println!("state root {root} ({:?})", started.elapsed());
    if root != CEL2_HEADER.state_root {
        bail!("the merged accounts make state root {root}, not the cutover's {}", CEL2_HEADER.state_root);
    }
    println!("matches the cutover header's state root");
    Ok(())
}
