//! KRC-20 on Kaspa, as Kasplex defines it: token state that lives outside consensus, in the
//! operations transactions reveal, executed by Kasplex's own contracts.
//!
//! megarpc starts from Kasplex's snapshot of the state (its node's Initial State Download),
//! checked against the state commitment it carries and against Kasplex's public API, then
//! applies each chain block's operations after the snapshot's block as Kasplex's node does:
//! the same parsing (`ops`, `script`), the same contracts on the same VM (`lua`), the same state
//! rows (`state`) and the same commitment and checkpoint chain (`exec`), so megarpc's
//! checkpoints are Kasplex's. Balances (balance plus what is locked in listings) are served from
//! the state's balance rows; each accepted operation's balance changes are activity.
//!
//! Ported from Kasplex's go-krc20d and go-lyncs (MIT); see each module.

mod address;
pub mod audit;
mod exec;
pub mod isd;
mod json;
mod lua;
mod ops;
mod script;
mod state;

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_primitives::{B256, Bytes, U256, hex};
use bstr::ByteSlice;
use kaspa_consensus_core::header::Header;
use kaspa_consensus_core::tx::{ScriptPublicKey, SignableTransaction};
use kaspa_muhash::MuHash;
use kaspa_txscript::script_class::ScriptClass;
use megarpc_store::{HoldingsStore, StateHoldings, StoreError};
use megarpc_types::{AccountId, Activity, AssetId, AssetInfo, ChainId, Holding, HoldingsBlock, StateWrite, Ticker};
use serde::{Deserialize, Serialize};

use self::address::Prefix;
use self::exec::{Commitments, Rows, View};
use self::lua::{Contracts, Fields};
use self::ops::{BlockInfo, Numbering};
use self::state::stored;

pub use self::lua::LuaError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Row(#[from] state::DecodeError),
    #[error(transparent)]
    Lua(#[from] LuaError),
    #[error("KRC-20 head: {0}")]
    Head(String),
    #[error("KRC-20 snapshot: {0}")]
    Snapshot(String),
}

/// Where Kasplex's snapshot and API are, for one network.
#[derive(Clone, Debug)]
pub struct Krc20Config {
    pub chain_id: ChainId,
    /// The snapshot seed: an http(s) URL answering with a snapshot node's address, or the
    /// node's ws(s) URL.
    pub seed: String,
    /// Kasplex's public API, to check the snapshot's checkpoint against; empty to skip.
    pub api: String,
}

impl Krc20Config {
    /// Kasplex's endpoints for a Kaspa network it serves.
    pub fn kasplex(chain_id: ChainId) -> Option<Self> {
        let (seed, api) = match chain_id {
            ChainId::KASPA => ("https://seed-krc20.kasplex.org", "https://api.kasplex.org"),
            ChainId::KASPA_TESTNET_10 => ("https://seed-krc20-tn10.kasplex.org", "https://tn10api.kasplex.org"),
            _ => return None,
        };
        Some(Self { chain_id, seed: seed.to_owned(), api: api.to_owned() })
    }

    pub(crate) fn prefix(&self) -> Prefix {
        Prefix { testnet: self.chain_id != ChainId::KASPA }
    }
}

/// The chain block Kasplex's snapshot is the state after.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPoint {
    pub daa_score: u64,
    pub hash: B256,
    pub op_score: u64,
    pub checkpoint: String,
}

/// Where KRC-20 stands, kept in the store with each block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub snapshot: SnapshotPoint,
    /// Whether the store's chain has reached the snapshot's block (operations apply after it).
    pub active: bool,
    /// The last accepted operation's checkpoint, in hex.
    pub checkpoint: String,
    /// The state commitment: the MuHash of every row, serialized.
    pub commitment: Vec<u8>,
    /// The last operation's score and transaction (accepted or not).
    pub op_score: u64,
    pub op_tx: String,
    /// The last accepted operation's score (whose checkpoint `checkpoint` is), if known.
    pub accepted_score: Option<u64>,
    pub(crate) numbering: Numbering,
}

impl Head {
    fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("a head encodes")
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        postcard::from_bytes(bytes).map_err(|e| Error::Head(e.to_string()))
    }

    /// The head as stored, if KRC-20 has been imported.
    pub fn load(store: &HoldingsStore) -> Result<Option<Self>, Error> {
        store.state(stored::HEAD_KEY)?.map(|b| Self::decode(&b)).transpose()
    }

    /// Kasplex's form of the commitment: the serialized MuHash in hex.
    pub fn commitment_hex(&self) -> String {
        hex::encode(&self.commitment)
    }
}

/// Reads the store's KRC-20 rows.
struct StoreRows<'a> {
    store: &'a HoldingsStore,
    prefix: Prefix,
}

impl Rows for StoreRows<'_> {
    fn row(&self, key: &[u8]) -> Result<Option<Fields>, Error> {
        let stored_key = stored::key(self.prefix, key);
        match self.store.state(&stored_key)? {
            Some(value) => Ok(Some(stored::fields(self.prefix, &stored_key, &value)?)),
            None => Ok(None),
        }
    }
}

/// The KRC-20 engine: Kasplex's contracts, loaded once.
pub struct Krc20 {
    config: Krc20Config,
    contracts: Contracts,
}

impl Krc20 {
    pub fn new(config: Krc20Config) -> Result<Self, Error> {
        Ok(Self { contracts: Contracts::genesis()?, config })
    }

    pub fn config(&self) -> &Krc20Config {
        &self.config
    }

    /// Starts applying a step's chain blocks to the store's state.
    pub fn begin<'a>(&'a self, store: &'a HoldingsStore) -> Result<Step<'a>, Error> {
        let head = Head::load(store)?.ok_or_else(|| Error::Head("the store has no KRC-20 state".to_owned()))?;
        let commitment: [u8; 384] =
            head.commitment.as_slice().try_into().map_err(|_| Error::Head("a malformed commitment".to_owned()))?;
        let muhash = MuHash::deserialize(commitment).map_err(|e| Error::Head(e.to_string()))?;
        Ok(Step {
            engine: self,
            rows: StoreRows { store, prefix: self.config.prefix() },
            changed: exec::Changes::default(),
            commitments: Commitments { muhash, checkpoint: head.checkpoint.clone() },
            head,
            ops: 0,
            accepted: 0,
        })
    }
}

/// A step's KRC-20 state, block by block.
pub struct Step<'a> {
    engine: &'a Krc20,
    rows: StoreRows<'a>,
    changed: exec::Changes,
    commitments: Commitments,
    head: Head,
    /// Operations run, and accepted, in this step.
    pub ops: u64,
    pub accepted: u64,
}

impl Step<'_> {
    pub fn head(&self) -> &Head {
        &self.head
    }

    /// Applies a chain block's operations, adding their state rows, activity and new tokens to
    /// its holdings block. Before the snapshot's block nothing applies; a chain that passes the
    /// snapshot's DAA score without its block isn't the snapshot's chain.
    pub fn block(
        &mut self,
        header: &Header,
        txs: &[SignableTransaction],
        out: &mut HoldingsBlock,
    ) -> Result<(), Error> {
        let prefix = self.engine.config.prefix();
        if !self.head.active {
            if B256::from(header.hash.as_bytes()) == self.head.snapshot.hash {
                self.head.active = true;
                self.write_head(out);
            } else if header.daa_score > self.head.snapshot.daa_score {
                return Err(Error::Snapshot(format!(
                    "the chain passed DAA score {} without the snapshot's block {}",
                    self.head.snapshot.daa_score, self.head.snapshot.hash
                )));
            }
            return Ok(());
        }
        let block =
            BlockInfo { daa_score: header.daa_score, hash: header.hash.to_string(), timestamp: header.timestamp };
        let txs: Vec<ops::Tx> = txs.iter().enumerate().map(|(i, t)| convert(i as u32, t, prefix)).collect();
        let prepared = ops::prepare(&block, &txs, &self.engine.contracts, prefix, &mut self.head.numbering);
        if prepared.is_empty() {
            return Ok(());
        }
        let mut view = View::new(&self.rows, &mut self.changed);
        for op in &prepared {
            let executed = exec::execute(op, &self.engine.contracts, &mut view, &mut self.commitments)?;
            self.ops += 1;
            self.head.op_score = state::go_parse_uint(get(&op.op, "score"));
            self.head.op_tx = op.tx_id.clone();
            if executed.accepted {
                self.accepted += 1;
                self.head.accepted_score = Some(self.head.op_score);
                effects(op, &executed, prefix, out);
            }
        }
        for (key, row) in view.take_block() {
            let stored_key = stored::key(prefix, &key);
            let value = row.as_ref().and_then(|f| stored::value(prefix, &key, f));
            out.state.push(StateWrite { key: Bytes::from(stored_key), value: value.map(Bytes::from) });
        }
        self.head.checkpoint = self.commitments.checkpoint.clone();
        self.head.commitment = self.commitments.serialized().to_vec();
        self.write_head(out);
        Ok(())
    }

    fn write_head(&self, out: &mut HoldingsBlock) {
        out.state
            .push(StateWrite { key: Bytes::from_static(stored::HEAD_KEY), value: Some(self.head.encode().into()) });
    }
}

fn get<'a>(f: &'a Fields, k: &str) -> &'a [u8] {
    f.get(k.as_bytes()).map_or(&[], |v| v.as_slice())
}

/// A balance row's amount held: its balance and what is locked.
fn held(fields: Option<&Fields>) -> U256 {
    fields.map_or(U256::ZERO, |f| {
        state::decimal(get(f, "balance"))
            .unwrap_or_default()
            .saturating_add(state::decimal(get(f, "locked")).unwrap_or_default())
    })
}

/// A token row's display metadata.
fn asset_info(token: &Fields) -> AssetInfo {
    let name = if get(token, "mod") == b"issue" && !get(token, "name").is_empty() {
        get(token, "name")
    } else {
        get(token, "tick")
    };
    let name = String::from_utf8_lossy(name).into_owned();
    AssetInfo { symbol: name.clone(), name, decimals: state::go_parse_int(get(token, "dec")).clamp(0, 255) as u8 }
}

/// A tick as megarpc's asset.
fn asset(tick: &[u8]) -> Option<AssetId> {
    Some(AssetId::Krc20(Ticker::new(tick.to_str().ok()?)?))
}

/// An accepted operation's activity (each balance it changed) and the tokens it created.
fn effects(op: &ops::Op, executed: &exec::Executed, prefix: Prefix, out: &mut HoldingsBlock) {
    let txid = B256::from_slice(&hex::decode(&op.tx_id).unwrap_or_else(|_| vec![0; 32]));
    for (key, before, after) in &executed.rows {
        match state::kind(key) {
            state::BALANCE => {
                let Some((version, payload, tick)) = balance_parts(prefix, key) else { continue };
                let (Some(account), Some(asset)) = (address::account(version, &payload), asset(&tick)) else {
                    continue;
                };
                let (b, a) = (held(before.as_ref()), held(after.as_ref()));
                if a == b {
                    continue;
                }
                out.activity.push(Activity {
                    txid,
                    tx_index: op.tx_index,
                    account,
                    asset,
                    received: a.saturating_sub(b),
                    sent: b.saturating_sub(a),
                });
            }
            state::TOKEN if before.is_none() => {
                if let (Some(token), Some(asset)) = (after, asset(&key[state::TOKEN.len() + 1..])) {
                    out.assets.push((asset, asset_info(token)));
                }
            }
            _ => {}
        }
    }
}

/// A balance key's address version, payload and tick.
fn balance_parts(prefix: Prefix, key: &[u8]) -> Option<(u8, Vec<u8>, Vec<u8>)> {
    let stored_key = stored::key(prefix, key);
    let rest = stored_key.strip_prefix(stored::BALANCE_KEY)?;
    let (&version, rest) = rest.split_first()?;
    let len = if version == address::VERSION_ECDSA { 33 } else { 32 };
    Some((version, rest.get(..len)?.to_vec(), rest.get(len..)?.to_vec()))
}

fn script_class(spk: &ScriptPublicKey) -> &'static str {
    match ScriptClass::from_script(spk) {
        ScriptClass::NonStandard => "nonstandard",
        ScriptClass::PubKey => "pubkey",
        ScriptClass::PubKeyECDSA => "pubkeyecdsa",
        ScriptClass::ScriptHash => "scripthash",
    }
}

/// The address Kaspa's RPC shows for a script public key ("" for a non-standard one).
fn script_address(spk: &ScriptPublicKey, prefix: Prefix) -> String {
    let class = ScriptClass::from_script(spk);
    if spk.version() > class.version() {
        return String::new();
    }
    let script = spk.script();
    match class {
        ScriptClass::NonStandard => String::new(),
        ScriptClass::PubKey => prefix.encode(address::VERSION_SCHNORR, &script[1..33]),
        ScriptClass::PubKeyECDSA => prefix.encode(address::VERSION_ECDSA, &script[1..34]),
        ScriptClass::ScriptHash => prefix.encode(address::VERSION_SCRIPT_HASH, &script[2..34]),
    }
}

/// An accepted transaction as Kasplex reads it from Kaspa's RPC.
fn convert(index: u32, populated: &SignableTransaction, prefix: Prefix) -> ops::Tx {
    let tx = &populated.tx;
    let inputs = tx
        .inputs
        .iter()
        .zip(&populated.entries)
        .map(|(input, entry)| {
            let (amount, spk) = match entry {
                Some(e) => (e.amount, e.script_public_key.clone()),
                None => (0, ScriptPublicKey::default()),
            };
            ops::Input {
                prev_tx_id: input.previous_outpoint.transaction_id.to_string(),
                prev_index: input.previous_outpoint.index,
                signature_script: hex::encode(&input.signature_script),
                amount,
                spk_version: spk.version(),
                spk: hex::encode(spk.script()),
                spk_type: script_class(&spk),
                address: script_address(&spk, prefix),
            }
        })
        .collect();
    let outputs = tx
        .outputs
        .iter()
        .map(|o| ops::Output {
            amount: o.value,
            spk: hex::encode(o.script_public_key.script()),
            spk_type: script_class(&o.script_public_key),
            address: script_address(&o.script_public_key, prefix),
        })
        .collect();
    ops::Tx {
        index,
        id: tx.id().to_string(),
        hash: kaspa_consensus_core::hashing::tx::hash(tx).to_string(),
        inputs,
        outputs,
        payload: tx.payload.clone(),
    }
}

/// Serves KRC-20 balances from the store's balance rows (keyed by address bytes, so the same
/// on any network).
pub struct Krc20Holdings;

impl Krc20Holdings {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

/// A ticker in Kasplex's form: a transaction id as is, a tick upper-cased.
fn kasplex_tick(t: &Ticker) -> Vec<u8> {
    let s = t.as_str();
    if s.len() == 64 { s.as_bytes().to_vec() } else { s.to_ascii_uppercase().into_bytes() }
}

impl StateHoldings for Krc20Holdings {
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> megarpc_store::Result<Vec<Holding>> {
        let Some((version, payload)) = address::of_account(account) else { return Ok(Vec::new()) };
        let prefix = [stored::BALANCE_KEY, &[version], &payload].concat();
        let mut out = Vec::new();
        store.scan_state(&prefix, |key, value| {
            let tick = &key[prefix.len()..];
            if let (Some(asset), Some(amount)) = (asset(tick), stored::held(value))
                && !amount.is_zero()
            {
                out.push(Holding { asset, amount });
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
        let AssetId::Krc20(ticker) = asset else { return Ok(None) };
        let Some((version, payload)) = address::of_account(account) else { return Ok(Some(U256::ZERO)) };
        let key = [stored::BALANCE_KEY, &[version], &payload, &kasplex_tick(ticker)].concat();
        Ok(Some(store.state(&key)?.and_then(|v| stored::held(&v)).unwrap_or_default()))
    }
}

/// Counts what a snapshot import wrote.
#[derive(Clone, Copy, Debug, Default)]
pub struct Imported {
    pub rows: u64,
    pub balances: u64,
    pub tokens: u64,
}

/// Writes a snapshot's state rows into the store, compactly, with the tokens' asset info,
/// in batches; returns the head to record once the rest of the start is in.
pub(crate) struct Importer<'a> {
    store: &'a HoldingsStore,
    prefix: Prefix,
    batch: Vec<(Vec<u8>, Vec<u8>)>,
    assets: BTreeMap<Vec<u8>, AssetInfo>,
    pub counts: Imported,
}

impl<'a> Importer<'a> {
    const BATCH: usize = 20_000;

    pub(crate) fn new(store: &'a HoldingsStore, config: &Krc20Config) -> Self {
        Self { store, prefix: config.prefix(), batch: Vec::new(), assets: BTreeMap::new(), counts: Imported::default() }
    }

    pub(crate) fn row(&mut self, key: &[u8], json: &[u8]) -> Result<(), Error> {
        let fields = state::decode(key, json)?;
        let kind = state::kind(key);
        if kind == state::BALANCE {
            self.counts.balances += 1;
        } else if kind == state::TOKEN {
            self.counts.tokens += 1;
            self.assets.insert(key[state::TOKEN.len() + 1..].to_vec(), asset_info(&fields));
        }
        if let Some(value) = stored::value(self.prefix, key, &fields) {
            self.batch.push((stored::key(self.prefix, key), value));
            self.counts.rows += 1;
        }
        if self.batch.len() >= Self::BATCH {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if !self.batch.is_empty() {
            self.store.import_state(&std::mem::take(&mut self.batch))?;
        }
        Ok(())
    }

    /// Writes the rest, the tokens' asset info and the head.
    pub(crate) fn finish(mut self, head: &Head) -> Result<Imported, Error> {
        self.flush()?;
        let assets: Vec<(AssetId, AssetInfo)> =
            self.assets.iter().filter_map(|(tick, info)| Some((asset(tick)?, info.clone()))).collect();
        self.store.import_assets(&assets)?;
        self.store.import_state(&[(stored::HEAD_KEY.to_vec(), head.encode())])?;
        Ok(self.counts)
    }
}

#[cfg(test)]
mod tests;
