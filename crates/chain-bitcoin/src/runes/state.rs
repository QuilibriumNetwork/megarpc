//! Runes' rows in the chain's state keyspace (prefix `r`):
//!
//! | key | value |
//! |---|---|
//! | `rH` | the counters: runes etched, reserved runes |
//! | `rE` ‖ rune id | the rune's entry (ord's `RuneEntry`) |
//! | `rN` ‖ rune (u128) | its id, so a name is etched once |
//! | `rB` ‖ txid ‖ index | the rune balances of an unspent output |
//!
//! A rune id is its etching's block (u64) then transaction index (u32), big-endian; numbers
//! are big-endian too.

use alloy_primitives::B256;
use megarpc_store::StoreError;
use megarpc_types::RuneId;
use serde::{Deserialize, Serialize};

use crate::state::StateView;

const COUNTERS: &[u8] = b"rH";
const ENTRY: &[u8] = b"rE";
const NAME: &[u8] = b"rN";
const BALANCES: &[u8] = b"rB";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub runes: u64,
    pub reserved: u64,
}

/// A rune's mint terms (ordinals' `Terms`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terms {
    pub amount: Option<u128>,
    pub cap: Option<u128>,
    pub height: (Option<u64>, Option<u64>),
    pub offset: (Option<u64>, Option<u64>),
}

impl From<ordinals::Terms> for Terms {
    fn from(t: ordinals::Terms) -> Self {
        Self { amount: t.amount, cap: t.cap, height: t.height, offset: t.offset }
    }
}

/// A rune as indexed (ord's `RuneEntry`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuneEntry {
    pub block: u64,
    pub burned: u128,
    pub divisibility: u8,
    pub etching: B256,
    pub mints: u128,
    pub number: u64,
    pub premine: u128,
    pub rune: u128,
    pub spacers: u32,
    pub symbol: Option<char>,
    pub terms: Option<Terms>,
    pub timestamp: u64,
    pub turbo: bool,
}

impl RuneEntry {
    /// ord's `RuneEntry::mintable`: the amount a mint at `height` gets, if it can mint.
    pub fn mintable(&self, height: u64) -> Option<u128> {
        let terms = self.terms?;
        if self.start().is_some_and(|start| height < start) {
            return None;
        }
        if self.end().is_some_and(|end| height >= end) {
            return None;
        }
        if self.mints >= terms.cap.unwrap_or_default() {
            return None;
        }
        Some(terms.amount.unwrap_or_default())
    }

    pub fn start(&self) -> Option<u64> {
        let terms = self.terms?;
        let relative = terms.offset.0.map(|offset| self.block.saturating_add(offset));
        let absolute = terms.height.0;
        relative.zip(absolute).map(|(r, a)| r.max(a)).or(relative).or(absolute)
    }

    pub fn end(&self) -> Option<u64> {
        let terms = self.terms?;
        let relative = terms.offset.1.map(|offset| self.block.saturating_add(offset));
        let absolute = terms.height.1;
        relative.zip(absolute).map(|(r, a)| r.min(a)).or(relative).or(absolute)
    }

    pub fn spaced(&self) -> ordinals::SpacedRune {
        ordinals::SpacedRune { rune: ordinals::Rune(self.rune), spacers: self.spacers }
    }
}

/// An output's balances: each rune and amount, by id.
pub type Balances = Vec<(RuneId, u128)>;

fn id_key(prefix: &[u8], id: &RuneId) -> Vec<u8> {
    [prefix, &id.block.to_be_bytes(), &id.tx.to_be_bytes()].concat()
}

fn outpoint_key(txid: &B256, vout: u32) -> Vec<u8> {
    [BALANCES, txid.as_slice(), &vout.to_be_bytes()].concat()
}

fn decode<T: for<'de> Deserialize<'de>>(what: &'static str, bytes: &[u8]) -> Result<T, StoreError> {
    postcard::from_bytes(bytes).map_err(|e| StoreError::Corrupt { what, detail: e.to_string() })
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_stdvec(value).expect("encoding to a Vec")
}

/// Reads and writes Runes' rows through a step's view.
pub struct RuneRows<'v, 'a> {
    pub view: &'v mut StateView<'a>,
}

impl RuneRows<'_, '_> {
    pub fn counters(&self) -> Result<Counters, StoreError> {
        self.view.get(COUNTERS)?.map_or(Ok(Counters::default()), |b| decode("runes counters", &b))
    }

    pub fn set_counters(&mut self, c: &Counters) {
        self.view.set(COUNTERS.to_vec(), Some(encode(c)));
    }

    pub fn entry(&self, id: &RuneId) -> Result<Option<RuneEntry>, StoreError> {
        self.view.get(&id_key(ENTRY, id))?.map(|b| decode("rune entry", &b)).transpose()
    }

    pub fn set_entry(&mut self, id: &RuneId, e: &RuneEntry) {
        self.view.set(id_key(ENTRY, id), Some(encode(e)));
    }

    pub fn id_of(&self, rune: u128) -> Result<Option<RuneId>, StoreError> {
        self.view.get(&[NAME, &rune.to_be_bytes()].concat())?.map(|b| decode("rune name", &b)).transpose()
    }

    pub fn set_id_of(&mut self, rune: u128, id: &RuneId) {
        self.view.set([NAME, &rune.to_be_bytes()].concat(), Some(encode(id)));
    }

    /// An output's balances, removing the row (the output is being spent).
    pub fn take_balances(&mut self, txid: &B256, vout: u32) -> Result<Balances, StoreError> {
        let key = outpoint_key(txid, vout);
        let Some(bytes) = self.view.get(&key)? else { return Ok(Vec::new()) };
        self.view.set(key, None);
        decode("rune balances", &bytes)
    }

    pub fn set_balances(&mut self, txid: &B256, vout: u32, balances: &Balances) {
        self.view.set(outpoint_key(txid, vout), Some(encode(balances)));
    }
}
