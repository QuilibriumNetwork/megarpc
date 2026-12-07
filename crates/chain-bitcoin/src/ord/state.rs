//! Ordinals' rows in the chain's state keyspace (prefix `o`):
//!
//! | key | value |
//! |---|---|
//! | `oH` | the counters: blessed and cursed inscriptions, the next sequence number, unbound inscriptions, lost sats |
//! | `oE` ‖ inscription id | the inscription's entry (number, sequence number, height, fee, charms, content type, ...) |
//! | `oS` ‖ inscription id | where it is: an outpoint and an offset into it (ord's satpoint) |
//! | `oL` ‖ txid ‖ index | the inscriptions on an unspent output: sequence number, id, offset |
//!
//! An inscription id is its reveal txid then its index (big-endian). Outputs that can never be
//! spent (OP_RETURN, the null and unbound outpoints) get no `oL` row: nothing will read it.

use alloy_primitives::B256;
use megarpc_store::StoreError;
use megarpc_types::InscriptionId;
use serde::{Deserialize, Serialize};

use crate::state::StateView;

const COUNTERS: &[u8] = b"oH";
const ENTRY: &[u8] = b"oE";
const SATPOINT: &[u8] = b"oS";
const LOCATED: &[u8] = b"oL";

/// ord's statistics an indexed block moves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub blessed: u64,
    pub cursed: u64,
    pub next_sequence: u32,
    pub unbound: u64,
    pub lost_sats: u64,
}

/// An inscription as indexed (ord's `InscriptionEntry`, without the sat: megarpc keeps no sat
/// index, as ord doesn't by default).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub sequence: u32,
    /// Negative for cursed inscriptions.
    pub number: i32,
    pub height: u64,
    pub fee: u64,
    pub timestamp: u32,
    pub charms: u16,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub content_length: Option<u64>,
    pub metaprotocol: Option<String>,
    pub delegate: Option<InscriptionId>,
    pub parents: Vec<InscriptionId>,
}

/// An inscription's location: an output and an offset into its value (ord's satpoint).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SatPoint {
    pub txid: B256,
    pub vout: u32,
    pub offset: u64,
}

impl SatPoint {
    /// The null outpoint: sats lost to fees no coinbase claimed.
    pub fn is_null(&self) -> bool {
        self.txid == B256::ZERO && self.vout == u32::MAX
    }

    /// ord's unbound outpoint (txid zero, index zero).
    pub fn is_unbound(&self) -> bool {
        self.txid == B256::ZERO && self.vout == 0
    }
}

/// An inscription on an output: its sequence number, id and offset.
pub type Located = (u32, InscriptionId, u64);

fn id_key(prefix: &[u8], id: &InscriptionId) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + 36);
    k.extend_from_slice(prefix);
    k.extend_from_slice(id.txid.as_slice());
    k.extend_from_slice(&id.index.to_be_bytes());
    k
}

fn outpoint_key(txid: &B256, vout: u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(LOCATED.len() + 36);
    k.extend_from_slice(LOCATED);
    k.extend_from_slice(txid.as_slice());
    k.extend_from_slice(&vout.to_be_bytes());
    k
}

fn decode<T: for<'de> Deserialize<'de>>(what: &'static str, bytes: &[u8]) -> Result<T, StoreError> {
    postcard::from_bytes(bytes).map_err(|e| StoreError::Corrupt { what, detail: e.to_string() })
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_stdvec(value).expect("encoding to a Vec")
}

/// Reads and writes Ordinals' rows through a step's view.
pub struct OrdRows<'v, 'a> {
    pub view: &'v mut StateView<'a>,
}

impl OrdRows<'_, '_> {
    pub fn counters(&self) -> Result<Counters, StoreError> {
        self.view.get(COUNTERS)?.map_or(Ok(Counters::default()), |b| decode("ordinals counters", &b))
    }

    pub fn set_counters(&mut self, c: &Counters) {
        self.view.set(COUNTERS.to_vec(), Some(encode(c)));
    }

    pub fn entry(&self, id: &InscriptionId) -> Result<Option<Entry>, StoreError> {
        self.view.get(&id_key(ENTRY, id))?.map(|b| decode("inscription entry", &b)).transpose()
    }

    pub fn set_entry(&mut self, id: &InscriptionId, e: &Entry) {
        self.view.set(id_key(ENTRY, id), Some(encode(e)));
    }

    pub fn satpoint(&self, id: &InscriptionId) -> Result<Option<SatPoint>, StoreError> {
        self.view.get(&id_key(SATPOINT, id))?.map(|b| decode("inscription satpoint", &b)).transpose()
    }

    pub fn set_satpoint(&mut self, id: &InscriptionId, s: &SatPoint) {
        self.view.set(id_key(SATPOINT, id), Some(encode(s)));
    }

    /// The inscriptions on an output, removing the row (the output is being spent).
    pub fn take_located(&mut self, txid: &B256, vout: u32) -> Result<Vec<Located>, StoreError> {
        let key = outpoint_key(txid, vout);
        let Some(bytes) = self.view.get(&key)? else { return Ok(Vec::new()) };
        self.view.set(key, None);
        decode("inscribed output", &bytes)
    }

    pub fn push_located(&mut self, txid: &B256, vout: u32, located: Located) -> Result<(), StoreError> {
        let key = outpoint_key(txid, vout);
        let mut list: Vec<Located> =
            self.view.get(&key)?.map(|b| decode("inscribed output", &b)).transpose()?.unwrap_or_default();
        list.push(located);
        self.view.set(key, Some(encode(&list)));
        Ok(())
    }
}

/// An inscription's entry as the store has it (outside a step).
pub fn stored_entry(store: &megarpc_store::HoldingsStore, id: &InscriptionId) -> Result<Option<Entry>, StoreError> {
    store.state(&id_key(ENTRY, id))?.map(|b| decode("inscription entry", &b)).transpose()
}
