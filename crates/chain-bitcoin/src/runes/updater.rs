//! Runes through a block, by ord's rules: ported from ord 0.29.1's
//! `index/updater/rune_updater.rs` (`index_runes`, `etched`, `mint`, `tx_commits_to_rune`,
//! `update`) and its per-block loop in `index/updater.rs`; CC0-1.0. Runestones are deciphered
//! by ord's `ordinals` crate.
//!
//! Each transaction's inputs bring the runes on the outputs they spend; a runestone mints,
//! etches (a name committed to in a taproot input at least six blocks old, at or above the
//! height's minimum) and allocates by edicts; what is left goes to the pointer's output, or the
//! first output that isn't OP_RETURN, or is burned; a cenotaph burns it all. A commitment's
//! input is checked from the outputs the block spends (the kernel's undo data: each one's
//! script and height), where ord asks bitcoind.
//!
//! Each output's runes are held by its script, as fungible balances in the holdings store.

use std::collections::{BTreeMap, HashMap};

use alloy_primitives::{B256, I256, U256};
use bitcoin::hashes::Hash;
use megarpc_store::StoreError;
use megarpc_types::{AccountId, Activity, AssetId, AssetInfo, HoldingChange, HoldingsBlock, RuneId};
use ordinals::{Artifact, Edict, Height, Rune, Runestone};

use super::state::{Balances, RuneEntry, RuneRows};
use crate::convert::unspendable;
use crate::kernel::{ConnectedBlock, SpentCoin};

fn rid(id: ordinals::RuneId) -> RuneId {
    RuneId { block: id.block, tx: id.tx }
}

fn txid_of(tx: &bitcoin::Transaction) -> B256 {
    B256::from(tx.compute_txid().to_byte_array())
}

fn add(a: u128, b: u128) -> u128 {
    a.checked_add(b).expect("rune amounts stay within their supply")
}

/// The first height ord indexes runes at, per network.
pub fn first_rune_height(network: bitcoin::Network) -> u64 {
    u64::from(Rune::first_rune_height(network))
}

/// A block's rune changes, applied to `rows` and added to `out` (holdings changes, activity,
/// and each etched rune's name, symbol and divisibility).
pub fn index_block(
    connected: &ConnectedBlock,
    network: bitcoin::Network,
    rows: &mut RuneRows<'_, '_>,
    out: &mut HoldingsBlock,
) -> Result<(), StoreError> {
    let height = connected.height;
    if height < first_rune_height(network) {
        return Ok(());
    }
    let mut u = Updater {
        block_time: connected.block.header.time,
        burned: BTreeMap::new(),
        height,
        minimum: Rune::minimum_at_height(network, Height(height as u32)),
        counters: rows.counters()?,
        rows,
        moves: BTreeMap::new(),
        out,
    };
    for (i, tx) in connected.block.txdata.iter().enumerate() {
        let coins = if i == 0 { &[][..] } else { connected.spent[i - 1].as_slice() };
        u.index_runes(i as u32, tx, coins)?;
    }
    for (id, burned) in std::mem::take(&mut u.burned) {
        let mut entry = u.rows.entry(&id)?.ok_or_else(|| missing(&id))?;
        entry.burned = add(entry.burned, burned);
        u.rows.set_entry(&id, &entry);
    }
    let counters = u.counters;
    u.rows.set_counters(&counters);
    let txs = &connected.block.txdata;
    for ((tx_index, account, id), (received, sent)) in std::mem::take(&mut u.moves) {
        if received == sent {
            continue;
        }
        u.out.activity.push(Activity {
            txid: txid_of(&txs[tx_index as usize]),
            tx_index,
            account,
            asset: AssetId::Rune(id),
            received: U256::from(received),
            sent: U256::from(sent),
        });
    }
    Ok(())
}

struct Updater<'r, 'v, 'a, 'o> {
    block_time: u32,
    burned: BTreeMap<RuneId, u128>,
    height: u64,
    minimum: Rune,
    counters: super::state::Counters,
    rows: &'r mut RuneRows<'v, 'a>,
    /// Per transaction, account and rune: received, sent.
    moves: BTreeMap<(u32, AccountId, RuneId), (u128, u128)>,
    out: &'o mut HoldingsBlock,
}

impl Updater<'_, '_, '_, '_> {
    fn moved(&mut self, tx_index: u32, script: &[u8], id: RuneId, amount: u128, received: bool) {
        let account = AccountId::new(script.to_vec());
        let delta = I256::from_raw(U256::from(amount));
        self.out.changes.push(HoldingChange::Delta {
            account: account.clone(),
            asset: AssetId::Rune(id),
            delta: if received { delta } else { -delta },
        });
        let m = self.moves.entry((tx_index, account, id)).or_default();
        if received {
            m.0 = add(m.0, amount);
        } else {
            m.1 = add(m.1, amount);
        }
    }

    fn index_runes(&mut self, tx_index: u32, tx: &bitcoin::Transaction, coins: &[SpentCoin]) -> Result<(), StoreError> {
        let txid = txid_of(tx);
        let artifact = Runestone::decipher(tx);
        let mut unallocated = self.unallocated(tx_index, tx, coins)?;
        let mut allocated: Vec<BTreeMap<RuneId, u128>> = vec![BTreeMap::new(); tx.output.len()];

        if let Some(artifact) = &artifact {
            if let Some(id) = artifact.mint()
                && let Some(amount) = self.mint(rid(id))?
            {
                let e = unallocated.entry(rid(id)).or_default();
                *e = add(*e, amount);
            }
            let etched = self.etched(tx_index, tx, coins, artifact)?;
            if let Artifact::Runestone(runestone) = artifact {
                if let Some((id, ..)) = etched {
                    let premine = runestone.etching.and_then(|e| e.premine).unwrap_or_default();
                    let e = unallocated.entry(id).or_default();
                    *e = add(*e, premine);
                }
                for Edict { id, amount, output } in runestone.edicts.iter().copied() {
                    let output = output as usize;
                    assert!(output <= tx.output.len(), "the edict parser bounds outputs");
                    let id = if id == ordinals::RuneId::default() {
                        let Some((id, ..)) = etched else { continue };
                        id
                    } else {
                        rid(id)
                    };
                    let Some(balance) = unallocated.get_mut(&id) else { continue };
                    let mut allocate = |balance: &mut u128, amount: u128, output: usize| {
                        if amount > 0 {
                            *balance -= amount;
                            let a = allocated[output].entry(id).or_default();
                            *a = add(*a, amount);
                        }
                    };
                    if output == tx.output.len() {
                        let destinations: Vec<usize> = tx
                            .output
                            .iter()
                            .enumerate()
                            .filter_map(|(o, txout)| (!txout.script_pubkey.is_op_return()).then_some(o))
                            .collect();
                        if !destinations.is_empty() {
                            if amount == 0 {
                                let each = *balance / destinations.len() as u128;
                                let remainder = (*balance % destinations.len() as u128) as usize;
                                for (i, o) in destinations.iter().enumerate() {
                                    allocate(balance, if i < remainder { each + 1 } else { each }, *o);
                                }
                            } else {
                                for o in destinations {
                                    let a = amount.min(*balance);
                                    allocate(balance, a, o);
                                }
                            }
                        }
                    } else {
                        let amount = if amount == 0 { *balance } else { amount.min(*balance) };
                        allocate(balance, amount, output);
                    }
                }
            }
            if let Some((id, rune)) = etched {
                self.create_rune_entry(txid, artifact, id, rune)?;
            }
        }

        let mut burned: BTreeMap<RuneId, u128> = BTreeMap::new();
        if let Some(Artifact::Cenotaph(_)) = artifact {
            for (id, balance) in unallocated {
                let b = burned.entry(id).or_default();
                *b = add(*b, balance);
            }
        } else {
            let pointer = match &artifact {
                Some(Artifact::Runestone(r)) => r.pointer,
                _ => None,
            };
            let default = pointer
                .map(|p| p as usize)
                .inspect(|&p| assert!(p < allocated.len(), "the runestone parser bounds the pointer"))
                .or_else(|| tx.output.iter().position(|o| !o.script_pubkey.is_op_return()));
            match default {
                Some(vout) => {
                    for (id, balance) in unallocated {
                        if balance > 0 {
                            let a = allocated[vout].entry(id).or_default();
                            *a = add(*a, balance);
                        }
                    }
                }
                None => {
                    for (id, balance) in unallocated {
                        if balance > 0 {
                            let b = burned.entry(id).or_default();
                            *b = add(*b, balance);
                        }
                    }
                }
            }
        }

        for (vout, balances) in allocated.into_iter().enumerate() {
            if balances.is_empty() {
                continue;
            }
            let script = tx.output[vout].script_pubkey.as_bytes();
            if tx.output[vout].script_pubkey.is_op_return() {
                for (id, balance) in balances {
                    let b = burned.entry(id).or_default();
                    *b = add(*b, balance);
                }
                continue;
            }
            let list: Balances = balances.into_iter().collect();
            self.rows.set_balances(&txid, vout as u32, &list);
            if !unspendable(script) {
                for (id, amount) in &list {
                    self.moved(tx_index, script, *id, *amount, true);
                }
            }
        }
        for (id, amount) in burned {
            let b = self.burned.entry(id).or_default();
            *b = add(*b, amount);
        }
        Ok(())
    }

    /// The runes on the outputs `tx` spends (their rows removed, and their holders' balances
    /// lowered).
    fn unallocated(
        &mut self,
        tx_index: u32,
        tx: &bitcoin::Transaction,
        coins: &[SpentCoin],
    ) -> Result<HashMap<RuneId, u128>, StoreError> {
        let mut unallocated: HashMap<RuneId, u128> = HashMap::new();
        for (i, input) in tx.input.iter().enumerate() {
            if input.previous_output.is_null() {
                continue;
            }
            let prev = B256::from(input.previous_output.txid.to_byte_array());
            let balances = self.rows.take_balances(&prev, input.previous_output.vout)?;
            for (id, amount) in balances {
                let e = unallocated.entry(id).or_default();
                *e = add(*e, amount);
                if !unspendable(&coins[i].script) {
                    self.moved(tx_index, &coins[i].script, id, amount, false);
                }
            }
        }
        Ok(unallocated)
    }

    fn mint(&mut self, id: RuneId) -> Result<Option<u128>, StoreError> {
        let Some(mut entry) = self.rows.entry(&id)? else { return Ok(None) };
        let Some(amount) = entry.mintable(self.height) else { return Ok(None) };
        entry.mints += 1;
        self.rows.set_entry(&id, &entry);
        Ok(Some(amount))
    }

    fn etched(
        &mut self,
        tx_index: u32,
        tx: &bitcoin::Transaction,
        coins: &[SpentCoin],
        artifact: &Artifact,
    ) -> Result<Option<(RuneId, Rune)>, StoreError> {
        let rune = match artifact {
            Artifact::Runestone(r) => match r.etching {
                Some(etching) => etching.rune,
                None => return Ok(None),
            },
            Artifact::Cenotaph(c) => match c.etching {
                Some(rune) => Some(rune),
                None => return Ok(None),
            },
        };
        let rune = match rune {
            Some(rune) => {
                if rune < self.minimum
                    || rune.is_reserved()
                    || self.rows.id_of(rune.0)?.is_some()
                    || !self.tx_commits_to_rune(tx, coins, rune)
                {
                    return Ok(None);
                }
                rune
            }
            None => {
                self.counters.reserved += 1;
                Rune::reserved(self.height, tx_index)
            }
        };
        Ok(Some((RuneId { block: self.height, tx: tx_index }, rune)))
    }

    /// Whether an input reveals the rune's commitment in its tapscript, spending a taproot
    /// output confirmed at least [`Runestone::COMMIT_CONFIRMATIONS`] blocks ago.
    fn tx_commits_to_rune(&self, tx: &bitcoin::Transaction, coins: &[SpentCoin], rune: Rune) -> bool {
        let commitment = rune.commitment();
        for (i, input) in tx.input.iter().enumerate() {
            #[allow(deprecated)]
            let Some(tapscript) = input.witness.tapscript() else { continue };
            for instruction in tapscript.instructions() {
                let Ok(instruction) = instruction else { break };
                let Some(push) = instruction.push_bytes() else { continue };
                if push.as_bytes() != commitment {
                    continue;
                }
                let Some(coin) = coins.get(i) else { continue };
                if !bitcoin::Script::from_bytes(&coin.script).is_p2tr() {
                    continue;
                }
                let confirmations = self.height.checked_sub(coin.height).expect("spent outputs are older") + 1;
                if confirmations >= u64::from(Runestone::COMMIT_CONFIRMATIONS) {
                    return true;
                }
            }
        }
        false
    }

    fn create_rune_entry(&mut self, txid: B256, artifact: &Artifact, id: RuneId, rune: Rune) -> Result<(), StoreError> {
        self.rows.set_id_of(rune.0, &id);
        let number = self.counters.runes;
        self.counters.runes += 1;
        let entry = match artifact {
            Artifact::Cenotaph(_) => RuneEntry {
                block: id.block,
                etching: txid,
                number,
                rune: rune.0,
                timestamp: u64::from(self.block_time),
                ..Default::default()
            },
            Artifact::Runestone(Runestone { etching, .. }) => {
                let e = etching.expect("an etched runestone has an etching");
                RuneEntry {
                    block: id.block,
                    burned: 0,
                    divisibility: e.divisibility.unwrap_or_default(),
                    etching: txid,
                    mints: 0,
                    number,
                    premine: e.premine.unwrap_or_default(),
                    rune: rune.0,
                    spacers: e.spacers.unwrap_or_default(),
                    symbol: e.symbol,
                    terms: e.terms.map(Into::into),
                    timestamp: u64::from(self.block_time),
                    turbo: e.turbo,
                }
            }
        };
        self.out.assets.push((
            AssetId::Rune(id),
            AssetInfo {
                name: entry.spaced().to_string(),
                symbol: entry.symbol.map(String::from).unwrap_or_default(),
                decimals: entry.divisibility,
            },
        ));
        self.rows.set_entry(&id, &entry);
        Ok(())
    }
}

fn missing(id: &RuneId) -> StoreError {
    StoreError::Corrupt { what: "rune entry", detail: format!("{}:{} isn't indexed", id.block, id.tx) }
}
