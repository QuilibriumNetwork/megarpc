//! BRC-20's rows in the chain's state keyspace (prefix `b`):
//!
//! | key | value |
//! |---|---|
//! | `bH` | the block hash chain OPI nodes compare: the last block's event and trace hashes and their cumulative hashes |
//! | `bT` ‖ ticker | a deployed ticker (lowercase): its supply, limit, decimals, self-mint flag and deploy |
//! | `bB` ‖ sha256(script) ‖ ticker | a script's balance of a ticker: overall and available (overall less what its transfer inscriptions hold) |
//! | `bP` ‖ inscription id | an inscription whose inscribe event awaits its first transfer: a BRC-20 transfer, a BRC2.0 deploy, call or transact, a withdraw |
//! | `bD` ‖ inscription id | a predeploy: its script, hash and height, which a six-byte ticker's deploy names as its parent |
//!
//! OPI acts on an inscription only when it is inscribed and on its first transfer; an
//! inscription with a `bP` row has an inscribe event waiting for that transfer, which removes
//! the row whatever it does. A script's balances are under the hash of the script, as the
//! holdings store keys accounts.

use alloy_primitives::B256;
use megarpc_store::StoreError;
use megarpc_types::InscriptionId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::state::StateView;

pub(crate) const HEAD: &[u8] = b"bH";
const TICKER: &[u8] = b"bT";
pub(crate) const BALANCE: &[u8] = b"bB";
const PENDING: &[u8] = b"bP";
const PREDEPLOY: &[u8] = b"bD";

/// The hashes OPI nodes report for a block: of its events and of its BRC2.0 traces, and the
/// running hash of each since the first inscription height.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub height: u64,
    /// sha256 (lowercase hex) of the block's event string.
    pub block_events: String,
    /// sha256(previous cumulative + block events), or the block's own hash for the first.
    pub cumulative_events: String,
    /// The BRC2.0 engine's trace hash of the block; empty before BRC2.0.
    pub block_traces: String,
    /// sha256(previous cumulative + block traces); empty before BRC2.0.
    pub cumulative_traces: String,
}

/// A deployed ticker (OPI's `Ticker`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticker {
    /// Lowercase.
    pub ticker: String,
    /// As deployed.
    pub original: String,
    pub max_supply: u128,
    pub remaining_supply: u128,
    pub burned_supply: u128,
    pub limit_per_mint: u128,
    pub decimals: u8,
    pub self_mint: bool,
    pub deploy_height: u64,
    pub deploy_inscription: String,
}

/// A script's balance of a ticker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Balance {
    pub overall: u128,
    pub available: u128,
}

/// What an inscription's inscribe event was, while it awaits its first transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingKind {
    /// A BRC-20 `transfer` that held its amount.
    Transfer,
    ProgDeploy,
    ProgCall,
    ProgTransact,
    /// A brc20-module `withdraw` from BRC2.0.
    Withdraw,
}

/// An inscribe event awaiting its inscription's first transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub kind: PendingKind,
    /// The script the inscription was inscribed to (the event's source).
    pub source: Vec<u8>,
    /// The inscription's content, read again at the transfer as OPI reads it.
    pub body: Vec<u8>,
}

/// A predeploy inscription (OPI's `PreDeployInscribeEvent`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Predeploy {
    pub script: Vec<u8>,
    pub hash: String,
    pub height: u64,
}

/// The key part for an account: the sha256 of its script.
pub fn account_key(script: &[u8]) -> [u8; 32] {
    Sha256::digest(script).into()
}

fn id_key(prefix: &[u8], id: &InscriptionId) -> Vec<u8> {
    [prefix, id.txid.as_slice(), &id.index.to_be_bytes()].concat()
}

pub(crate) fn balance_key(script: &[u8], ticker: &str) -> Vec<u8> {
    [BALANCE, &account_key(script), ticker.as_bytes()].concat()
}

fn decode<T: for<'de> Deserialize<'de>>(what: &'static str, bytes: &[u8]) -> Result<T, StoreError> {
    postcard::from_bytes(bytes).map_err(|e| StoreError::Corrupt { what, detail: e.to_string() })
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_stdvec(value).expect("encoding to a Vec")
}

/// A stored balance row's value.
pub(crate) fn decode_balance(bytes: &[u8]) -> Result<Balance, StoreError> {
    decode("BRC-20 balance", bytes)
}

/// Reads and writes BRC-20's rows through a step's view.
pub struct Brc20Rows<'v, 'a> {
    pub view: &'v mut StateView<'a>,
}

impl Brc20Rows<'_, '_> {
    pub fn head(&self) -> Result<Option<Head>, StoreError> {
        self.view.get(HEAD)?.map(|b| decode("BRC-20 head", &b)).transpose()
    }

    pub fn set_head(&mut self, head: &Head) {
        self.view.set(HEAD.to_vec(), Some(encode(head)));
    }

    pub fn ticker(&self, ticker: &str) -> Result<Option<Ticker>, StoreError> {
        self.view.get(&[TICKER, ticker.as_bytes()].concat())?.map(|b| decode("BRC-20 ticker", &b)).transpose()
    }

    pub fn set_ticker(&mut self, t: &Ticker) {
        self.view.set([TICKER, t.ticker.as_bytes()].concat(), Some(encode(t)));
    }

    pub fn balance(&self, ticker: &str, script: &[u8]) -> Result<Balance, StoreError> {
        self.view.get(&balance_key(script, ticker))?.map_or(Ok(Balance::default()), |b| decode_balance(&b))
    }

    /// Sets a balance; a zero balance (overall and available) deletes its row.
    pub fn set_balance(&mut self, ticker: &str, script: &[u8], balance: Balance) {
        let value = (balance != Balance::default()).then(|| encode(&balance));
        self.view.set(balance_key(script, ticker), value);
    }

    pub fn pending(&self, id: &InscriptionId) -> Result<Option<Pending>, StoreError> {
        self.view.get(&id_key(PENDING, id))?.map(|b| decode("BRC-20 pending inscription", &b)).transpose()
    }

    pub fn set_pending(&mut self, id: &InscriptionId, pending: Option<&Pending>) {
        self.view.set(id_key(PENDING, id), pending.map(encode));
    }

    pub fn predeploy(&self, id: &InscriptionId) -> Result<Option<Predeploy>, StoreError> {
        self.view.get(&id_key(PREDEPLOY, id))?.map(|b| decode("BRC-20 predeploy", &b)).transpose()
    }

    pub fn set_predeploy(&mut self, id: &InscriptionId, p: &Predeploy) {
        self.view.set(id_key(PREDEPLOY, id), Some(encode(p)));
    }
}

/// An inscription id as ord prints it: the txid (in its display order) and `i` and the index.
pub fn id_string(id: &InscriptionId) -> String {
    let mut txid = id.txid.0;
    txid.reverse();
    format!("{}i{}", alloy_primitives::hex::encode(txid), id.index)
}

/// A txid in its display order, lowercase hex.
pub fn txid_string(txid: &B256) -> String {
    let mut bytes = txid.0;
    bytes.reverse();
    alloy_primitives::hex::encode(bytes)
}
