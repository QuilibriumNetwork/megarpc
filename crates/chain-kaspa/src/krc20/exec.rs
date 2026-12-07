//! Running prepared operations, as Kasplex's node does (its `operation/init.go`, `ExecuteBatch`,
//! and go-lyncs's scheduling, which runs calls as if one after another), ported from go-krc20d
//! (github.com/kasplex/go-krc20d, 6d21c86); Copyright (c) 2024 Kasplex, MIT license.
//!
//! Each of an operation's calls runs its contract's `run` with the state rows its `init`
//! declared. A call may write only the rows it declared `w`. The operation is accepted if any
//! call is; an accepted operation's rows (those its calls list in `exData.keyList`) become the
//! state, and move the state commitment and the checkpoint chain:
//! - the commitment is a MuHash over every row as `key=json`: each row's form before the
//!   operation is removed, its form after added;
//! - the checkpoint is BLAKE2b-256 over the last checkpoint, the hash of the operation's header
//!   (`score,txid,block,p,op`) and the hash of the commitment, all in hex.
//!
//! Kasplex's node runs operations in batches of blocks and, inside a batch, lets a later call
//! read what an earlier one wrote before it is stored. Here the state after each operation is
//! what Kasplex stores; the two agree for every contract that writes only what it lists and
//! only when it succeeds (Kasplex's do).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use alloy_primitives::hex;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use bstr::{BString, ByteSlice};
use kaspa_muhash::MuHash;

use super::Error;
use super::lua::{Contracts, Fields, Session};
use super::ops::Op;
use super::state;

fn blake2b_hex(data: &[u8]) -> String {
    hex::encode(Blake2b::<U32>::digest(data))
}

/// Reads state rows as they were before the step.
pub(crate) trait Rows {
    fn row(&self, key: &[u8]) -> Result<Option<Fields>, Error>;
}

/// The rows a step has changed so far, kept across its blocks.
#[derive(Default)]
pub(crate) struct Changes {
    rows: HashMap<BString, Option<Fields>>,
}

/// The state while a block runs: the step's changes over the stored rows (`base`).
pub(crate) struct View<'a> {
    base: &'a dyn Rows,
    changed: &'a mut Changes,
    /// The rows this block changed.
    block: BTreeSet<BString>,
}

impl<'a> View<'a> {
    pub(crate) fn new(base: &'a dyn Rows, changed: &'a mut Changes) -> Self {
        Self { base, changed, block: BTreeSet::new() }
    }

    pub(crate) fn get(&self, key: &[u8]) -> Result<Option<Fields>, Error> {
        match self.changed.rows.get(key.as_bstr()) {
            Some(row) => Ok(row.clone()),
            None => self.base.row(key),
        }
    }

    /// Sets a row directly (the replay tests roll Kasplex's snapshot back with it).
    #[cfg(test)]
    pub(crate) fn set_for_test(&mut self, key: &[u8], row: Option<Fields>) {
        self.set(BString::from(key), row);
    }

    fn set(&mut self, key: BString, row: Option<Fields>) {
        self.block.insert(key.clone());
        self.changed.rows.insert(key, row);
    }

    /// The rows the block changed, as they are now.
    pub(crate) fn take_block(self) -> Vec<(BString, Option<Fields>)> {
        let View { changed, block, .. } = self;
        block.into_iter().map(|k| (k.clone(), changed.rows[&k].clone())).collect()
    }
}

/// The state commitment and checkpoint chain, as they stand.
pub(crate) struct Commitments {
    pub muhash: MuHash,
    /// Hex; empty before any operation.
    pub checkpoint: String,
}

impl Commitments {
    /// Kasplex's `stCommitment` form: the serialized MuHash in hex.
    pub(crate) fn serialized(&mut self) -> [u8; 384] {
        self.muhash.serialize()
    }
}

/// What running an operation did.
#[derive(Debug, Default)]
pub(crate) struct Executed {
    pub accepted: bool,
    /// The rows it changed: each before and after, as stored.
    pub rows: Vec<(BString, Option<Fields>, Option<Fields>)>,
}

fn get<'a>(f: &'a Fields, k: &str) -> &'a [u8] {
    f.get(k.as_bytes()).map_or(&[], |v| v.as_slice())
}

/// Runs one operation.
pub(crate) fn execute(
    op: &Op,
    contracts: &Contracts,
    view: &mut View<'_>,
    commitments: &mut Commitments,
) -> Result<Executed, Error> {
    // What the operation's calls changed, to settle at its end: each row's value before.
    let mut touched: BTreeMap<BString, Option<Fields>> = BTreeMap::new();
    let mut befores: Vec<(usize, BString, Vec<u8>)> = Vec::new();
    let mut afters: Vec<(usize, BString, Vec<u8>)> = Vec::new();
    let mut params: Vec<Fields> = Vec::with_capacity(op.scripts.len());
    let mut first_accepted = None;
    for (position, script) in op.scripts.iter().enumerate() {
        let mut session_op = op.op.clone();
        session_op.insert("index".into(), script.index.to_string().into());
        let mut state = BTreeMap::new();
        for key in script.key_rules.keys() {
            state.insert(key.clone(), view.get(key)?);
        }
        let session = Session {
            block: op.block.clone(),
            tx: op.tx.clone(),
            tx_inputs: op.inputs.clone(),
            tx_outputs: op.outputs.clone(),
            op: session_op,
            op_params: script.params.clone(),
            ex_data: Fields::new(),
            state,
        };
        let name = [get(&script.params, "p"), b"_", get(&script.params, "op")].concat();
        let mut merged = script.params.clone();
        let result = contracts.get(&name).ok_or_else(|| "empty pool".to_owned()).and_then(|c| c.call("run", &session));
        let Ok(r) = result else {
            params.push(merged);
            continue;
        };
        // A call may write only what it declared it writes.
        let writes: BTreeMap<BString, Option<Fields>> = r
            .state
            .unwrap_or_default()
            .into_iter()
            .map(|(k, f)| {
                let writable = script.key_rules.get(&k).is_some_and(|m| m == "w");
                (k, writable.then_some(f))
            })
            .collect();
        let key_list = r.ex_data.as_ref().map_or(&[][..], |e| get(e, "keyList"));
        for key in key_list.split_str(",").filter(|k| !k.is_empty()) {
            let key = BString::from(key);
            let Some(after) = writes.get(&key) else { continue };
            let before = session.state.get(&key).cloned().flatten();
            if let Some(row) = state::encode(&key, before.as_ref()) {
                befores.push((script.index, key.clone(), row));
            }
            if let Some(row) = state::encode(&key, after.as_ref()) {
                afters.push((script.index, key, row));
            }
        }
        // What the call wrote, for the operation's later calls.
        for (key, row) in writes {
            let Some(row) = row else { continue };
            if !touched.contains_key(&key) {
                touched.insert(key.clone(), view.get(&key)?);
            }
            view.set(key, (!row.is_empty()).then_some(row));
        }
        for (k, v) in r.op_params.unwrap_or_default() {
            if v.is_empty() {
                merged.remove(&k);
            } else {
                merged.insert(k, v);
            }
        }
        params.push(merged);
        if r.op.as_ref().is_some_and(|o| get(o, "accept") == b"1") && first_accepted.is_none() {
            first_accepted = Some(position);
        }
    }

    let Some(accepted) = first_accepted else {
        for (key, row) in touched {
            view.set(key, row);
        }
        return Ok(Executed::default());
    };

    // Each row's first form before the operation, and its last after, in call order.
    let mut order: Vec<usize> = (0..befores.len()).collect();
    order.sort_by_key(|&i| befores[i].0);
    let mut before_rows: BTreeMap<BString, Vec<u8>> = BTreeMap::new();
    for i in order {
        let (_, key, row) = &befores[i];
        before_rows.entry(key.clone()).or_insert_with(|| row.clone());
    }
    let mut order: Vec<usize> = (0..afters.len()).collect();
    order.sort_by_key(|&i| afters[i].0);
    let mut after_rows: BTreeMap<BString, Vec<u8>> = BTreeMap::new();
    for i in order {
        let (_, key, row) = &afters[i];
        after_rows.insert(key.clone(), row.clone());
    }

    for (key, row) in &before_rows {
        if !row.is_empty() {
            commitments.muhash.remove_element(&state::commitment_element(key, row));
        }
    }
    for (key, row) in &after_rows {
        if !row.is_empty() {
            commitments.muhash.add_element(&state::commitment_element(key, row));
        }
    }
    let serialized = commitments.serialized();
    let st_commitment = blake2b_hex(&serialized);
    let first = &params[accepted];
    let header = format!(
        "{},{},{},{},{}",
        get(&op.op, "score").as_bstr(),
        op.tx_id,
        get(&op.block, "hash").as_bstr(),
        get(first, "p").as_bstr(),
        get(first, "op").as_bstr()
    );
    let header = blake2b_hex(header.as_bytes());
    let checkpoint = blake2b_hex(format!("{}{header}{st_commitment}", commitments.checkpoint).as_bytes());
    commitments.checkpoint = checkpoint;

    // The state is what Kasplex stores: the listed rows as written, read back; anything else
    // the calls wrote goes back to how it was.
    let mut rows = Vec::new();
    let mut stored: BTreeMap<BString, Option<Fields>> = BTreeMap::new();
    for (key, row) in &after_rows {
        let fields = if row.is_empty() { None } else { Some(state::decode(key, row)?) };
        stored.insert(key.clone(), fields);
    }
    for (key, before) in &touched {
        if !stored.contains_key(key) {
            view.set(key.clone(), before.clone());
        }
    }
    for (key, after) in stored {
        let before = match touched.get(&key) {
            Some(b) => b.clone(),
            None => view.get(&key)?,
        };
        if before != after {
            rows.push((key.clone(), before, after.clone()));
        }
        view.set(key, after);
    }
    Ok(Executed { accepted: true, rows })
}
