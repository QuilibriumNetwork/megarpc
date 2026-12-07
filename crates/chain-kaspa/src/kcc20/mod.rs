//! KCC-20: fungible tokens on Toccata's covenants (kaspanet/kccs `kcc-0020.md`, Final; on
//! KCC-1's covenant ABI and KCC-2's authority schemes, and KIP-20's covenant ids).
//!
//! A token is a covenant lineage (its KIP-20 covenant id) and an extension commitment; its
//! balances are the amounts of its live KCC-20 outputs, by owner. An output's state shows only
//! when it is created (in the creating invocation's arguments) and when it is spent (in the
//! program the spender pushes), so:
//!
//! - **Created:** a state is taken as an output's when a template's program carrying it hashes
//!   to the output's script ([`state`]); the candidates come from the transaction's
//!   invocations. An output no invocation describes (a genesis output made with its state
//!   already in it) is left out until it is spent, and is never counted.
//! - **Spent:** what the output was credited with, from its row, is debited.
//! - **Before the store:** the pruning point's UTXO set has the covenant outputs of the months
//!   before it, whose creating transactions the node no longer has. Their states are taken from
//!   those transactions as an archive serves them (Kaspa's REST API, [`backfill`]), checked the
//!   same way against the outputs' scripts in megarpc's own UTXO set (checked against the
//!   header's UTXO commitment), so the archive can withhold states but not forge them.
//!
//! Owners (KCC-2): a Schnorr public key's tokens are its P2PK address's, a P2SH commitment's
//! its P2SH address's. A public key's hash, an ECDSA key's hash and a covenant id have no
//! address; their tokens are kept under an alias account ([`alias`]), and a P2PK address's
//! holdings include its key's hash's.

pub mod abi;
pub mod backfill;
pub mod state;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use alloy_primitives::{B256, Bytes, U256};
use kaspa_consensus_core::tx::SignableTransaction;
use megarpc_store::{HoldingsStore, StateHoldings};
use megarpc_types::{AccountId, Activity, AssetId, Holding, HoldingsBlock, OutPoint, StateWrite};

pub use state::State;

/// KCC-2's authority schemes.
pub mod scheme {
    pub const P2PK_SCHNORR: u8 = 0x00;
    pub const P2PKH_SCHNORR: u8 = 0x01;
    pub const P2PKH_ECDSA: u8 = 0x02;
    pub const P2SH: u8 = 0x03;
    pub const COVENANT_ID: u8 = 0x04;
}

/// The state rows KCC-20 keeps.
mod rows {
    /// An account's balance of a token: `cB` ‖ account length ‖ account ‖ covenant ‖ extension
    /// → amount (16 bytes, big-endian).
    pub(super) const BALANCE: &[u8] = b"cB";
    /// A live KCC-20 output: `cO` ‖ txid ‖ index (big-endian) → covenant ‖ extension ‖ amount
    /// (8 bytes) ‖ owner's account.
    pub(super) const OUTPUT: &[u8] = b"cO";
    /// Where the store's KCC-20 state starts (`Head`).
    pub(super) const HEAD: &[u8] = b"cH";
    /// Every KCC-20 row.
    pub(super) const ALL: &[u8] = b"c";
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] megarpc_store::StoreError),
    #[error("KCC-20's archive ({api}): {why}")]
    Archive { api: String, why: String },
}

/// Where KCC-20's starting states come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kcc20Config {
    /// A Kaspa REST API (kaspa-rest-server's) with the transactions before the pruning point;
    /// empty to start without them.
    pub api: String,
}

impl Kcc20Config {
    /// The public API for a network.
    pub fn public(chain: megarpc_types::ChainId) -> Option<Self> {
        let api = match chain {
            megarpc_types::ChainId::KASPA => "https://api.kaspa.org",
            megarpc_types::ChainId::KASPA_TESTNET_10 => "https://api-tn10.kaspa.org",
            _ => return None,
        };
        Some(Self { api: api.to_owned() })
    }
}

/// The account a KCC-2 authority is.
pub fn account(owner_scheme: u8, owner: &[u8; 32]) -> AccountId {
    match owner_scheme {
        // OP_DATA_32 <key> OP_CHECKSIG, version 0.
        scheme::P2PK_SCHNORR => AccountId::new([&[0, 0, 0x20][..], owner, &[0xac]].concat()),
        // OP_BLAKE2B OP_DATA_32 <hash> OP_EQUAL, version 0.
        scheme::P2SH => AccountId::new([&[0, 0, 0xaa, 0x20][..], owner, &[0x87]].concat()),
        _ => alias(owner_scheme, owner),
    }
}

/// An authority without an address: script version `0xffff` (no Kaspa script has it), the
/// scheme, the 32-byte value.
pub fn alias(owner_scheme: u8, owner: &[u8; 32]) -> AccountId {
    AccountId::new([&[0xff, 0xff, owner_scheme][..], owner].concat())
}

/// The alias whose tokens a P2PK account (Schnorr or ECDSA) also holds: its key's hash's.
fn hash_alias(account: &AccountId) -> Option<AccountId> {
    match account.as_bytes() {
        // OP_DATA_32 <key> OP_CHECKSIG.
        [0, 0, 0x20, key @ .., 0xac] if key.len() == 32 => Some(alias(scheme::P2PKH_SCHNORR, &abi::hash(key))),
        // OP_DATA_33 <key> OP_CHECKSIGECDSA.
        [0, 0, 0x21, key @ .., 0xab] if key.len() == 33 => Some(alias(scheme::P2PKH_ECDSA, &abi::hash(key))),
        _ => None,
    }
}

/// A token, as megarpc's assets name it.
pub fn asset(covenant: &[u8; 32], state: &State) -> AssetId {
    AssetId::Kcc20 { covenant: B256::from(*covenant), extension: B256::from(state.extension) }
}

/// A transaction output, as the analysis needs it.
pub struct Output<'a> {
    pub index: u32,
    pub version: u16,
    pub script: &'a [u8],
    pub covenant: Option<[u8; 32]>,
}

/// The KCC-20 states a transaction's covenant outputs carry, by output index: those its
/// inputs' invocations describe, each checked against the output's script.
pub fn created<'a>(signature_scripts: impl IntoIterator<Item = &'a [u8]>, outputs: &[Output<'_>]) -> Vec<(u32, State)> {
    let targets: HashMap<&[u8], &Output<'_>> = outputs
        .iter()
        .filter(|o| o.covenant.is_some() && o.version == 0 && o.script.len() == 35)
        .map(|o| (o.script, o))
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    for script in signature_scripts {
        if let Some(pushes) = abi::pushes(script) {
            State::candidates(&pushes, &mut candidates);
        }
    }
    candidates.sort_by_key(|s| (s.amount, s.owner, s.owner_scheme, s.borrow_scheme, s.borrow_guard, s.extension));
    candidates.dedup();
    let mut out = BTreeMap::new();
    for candidate in &candidates {
        for template in state::TEMPLATES.iter() {
            if let Some(o) = targets.get(template.script(candidate).as_slice()) {
                out.entry(o.index).or_insert(*candidate);
            }
        }
    }
    out.into_iter().collect()
}

/// A live KCC-20 output's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credited {
    pub covenant: [u8; 32],
    pub extension: [u8; 32],
    pub amount: u64,
    pub account: AccountId,
}

impl Credited {
    fn of(covenant: [u8; 32], state: &State) -> Option<Self> {
        Some(Self {
            covenant,
            extension: state.extension,
            amount: u64::try_from(state.amount).ok()?,
            account: account(state.owner_scheme, &state.owner),
        })
    }

    fn asset(&self) -> AssetId {
        AssetId::Kcc20 { covenant: B256::from(self.covenant), extension: B256::from(self.extension) }
    }

    fn encode(&self) -> Vec<u8> {
        [&self.covenant[..], &self.extension, &self.amount.to_be_bytes(), self.account.as_bytes()].concat()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (covenant, rest) = bytes.split_first_chunk::<32>()?;
        let (extension, rest) = rest.split_first_chunk::<32>()?;
        let (amount, account) = rest.split_first_chunk::<8>()?;
        Some(Self {
            covenant: *covenant,
            extension: *extension,
            amount: u64::from_be_bytes(*amount),
            account: AccountId::new(account.to_vec()),
        })
    }
}

fn output_key(outpoint: &OutPoint) -> Vec<u8> {
    [rows::OUTPUT, outpoint.txid.as_slice(), &outpoint.index.to_be_bytes()].concat()
}

fn balance_key(account: &AccountId, asset_key: &[u8; 64]) -> Vec<u8> {
    let a = account.as_bytes();
    [rows::BALANCE, &[a.len() as u8], a, asset_key].concat()
}

fn asset_key(covenant: &[u8; 32], extension: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(covenant);
    out[32..].copy_from_slice(extension);
    out
}

fn read_amount(value: &[u8]) -> U256 {
    U256::from_be_slice(value)
}

/// What the store's KCC-20 state starts from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    /// Covenant outputs in the starting UTXO set, and how many of them were KCC-20 outputs
    /// whose states the archive gave.
    pub covenant_outputs: u64,
    pub backfilled: u64,
    /// Their creating transactions the archive didn't have.
    pub missing: u64,
}

impl Head {
    fn encode(&self) -> Vec<u8> {
        [self.covenant_outputs.to_be_bytes(), self.backfilled.to_be_bytes(), self.missing.to_be_bytes()].concat()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let n = |i: usize| bytes.get(8 * i..8 * i + 8).map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")));
        Some(Self { covenant_outputs: n(0)?, backfilled: n(1)?, missing: n(2)? })
    }

    pub fn load(store: &HoldingsStore) -> megarpc_store::Result<Option<Self>> {
        Ok(store.state(rows::HEAD)?.and_then(|b| Self::decode(&b)))
    }
}

/// KCC-20 for one chain.
pub struct Kcc20 {
    config: Kcc20Config,
}

impl Kcc20 {
    pub fn new(config: Kcc20Config) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &Kcc20Config {
        &self.config
    }

    /// Starts the store's KCC-20 state from its imported UTXO set: each covenant output's state,
    /// from its creating transaction (see [`backfill`]).
    pub fn start(&self, store: &HoldingsStore) -> Result<Head, Error> {
        store.delete_state_prefix(rows::ALL)?;
        let head = backfill::run(store, &self.config)?;
        store.import_state(&[(rows::HEAD.to_vec(), head.encode())])?;
        Ok(head)
    }

    /// Starts applying a step's chain blocks.
    pub fn begin<'a>(&'a self, store: &'a HoldingsStore) -> Step<'a> {
        Step { store, pending: HashMap::new(), transfers: 0 }
    }
}

/// A step's KCC-20 state, block by block: rows written in it, over the store's.
pub struct Step<'a> {
    store: &'a HoldingsStore,
    pending: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// Transactions that moved KCC-20 states in this step.
    pub transfers: u64,
}

impl Step<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        match self.pending.get(key) {
            Some(v) => Ok(v.clone()),
            None => Ok(self.store.state(key)?),
        }
    }

    fn put(&mut self, key: Vec<u8>, value: Option<Vec<u8>>, out: &mut HoldingsBlock) {
        out.state.push(StateWrite { key: Bytes::from(key.clone()), value: value.clone().map(Bytes::from) });
        self.pending.insert(key, value);
    }

    fn add(
        &mut self,
        account: &AccountId,
        asset_key: &[u8; 64],
        delta: i128,
        out: &mut HoldingsBlock,
    ) -> Result<(), Error> {
        let key = balance_key(account, asset_key);
        let before = self.get(&key)?.map_or(U256::ZERO, |v| read_amount(&v));
        let magnitude = U256::from(delta.unsigned_abs());
        let after = if delta >= 0 { before.saturating_add(magnitude) } else { before.saturating_sub(magnitude) };
        let value = (!after.is_zero()).then(|| after.to_be_bytes::<32>()[16..].to_vec());
        self.put(key, value, out);
        Ok(())
    }

    /// Applies a chain block's accepted transactions' KCC-20 transitions to its holdings block.
    pub fn block(&mut self, txs: &[SignableTransaction], out: &mut HoldingsBlock) -> Result<(), Error> {
        for (i, tx) in txs.iter().enumerate() {
            let covenant_in = tx.entries.iter().any(|e| e.as_ref().is_some_and(|e| e.covenant_id.is_some()));
            let covenant_out = tx.tx.outputs.iter().any(|o| o.covenant.is_some());
            if !covenant_in && !covenant_out {
                continue;
            }
            let txid = B256::from(tx.tx.id().as_bytes());
            let mut moved: BTreeMap<(AccountId, AssetId), (U256, U256)> = BTreeMap::new();
            // Spent: what each output was credited with.
            for (input, entry) in tx.tx.inputs.iter().zip(&tx.entries) {
                if !entry.as_ref().is_some_and(|e| e.covenant_id.is_some()) {
                    continue;
                }
                let prev = &input.previous_outpoint;
                let outpoint = OutPoint { txid: B256::from(prev.transaction_id.as_bytes()), index: prev.index };
                let key = output_key(&outpoint);
                let Some(row) = self.get(&key)?.and_then(|v| Credited::decode(&v)) else { continue };
                self.add(&row.account, &asset_key(&row.covenant, &row.extension), -i128::from(row.amount), out)?;
                self.put(key, None, out);
                moved.entry((row.account.clone(), row.asset())).or_default().1 += U256::from(row.amount);
            }
            // Created: the states the invocations describe.
            let outputs: Vec<Output<'_>> = tx
                .tx
                .outputs
                .iter()
                .enumerate()
                .map(|(j, o)| Output {
                    index: j as u32,
                    version: o.script_public_key.version(),
                    script: o.script_public_key.script(),
                    covenant: o.covenant.map(|c| c.covenant_id.as_bytes()),
                })
                .collect();
            let made = created(tx.tx.inputs.iter().map(|i| i.signature_script.as_slice()), &outputs);
            for (index, state) in made {
                let covenant = outputs[index as usize].covenant.expect("a covenant output");
                let Some(row) = Credited::of(covenant, &state) else { continue };
                self.add(&row.account, &asset_key(&row.covenant, &row.extension), i128::from(row.amount), out)?;
                moved.entry((row.account.clone(), row.asset())).or_default().0 += U256::from(row.amount);
                self.put(output_key(&OutPoint { txid, index }), Some(row.encode()), out);
            }
            if moved.is_empty() {
                continue;
            }
            self.transfers += 1;
            for ((account, asset), (received, sent)) in moved {
                out.activity.push(Activity { txid, tx_index: i as u32, account, asset, received, sent });
            }
        }
        Ok(())
    }
}

/// Serves KCC-20 balances from the store's rows, a P2PK account's with its key hash's.
pub struct Kcc20Holdings;

impl Kcc20Holdings {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }

    fn scan(
        store: &HoldingsStore,
        account: &AccountId,
        out: &mut BTreeMap<AssetId, U256>,
    ) -> megarpc_store::Result<()> {
        let a = account.as_bytes();
        let prefix = [rows::BALANCE, &[a.len() as u8], a].concat();
        store.scan_state(&prefix, |key, value| {
            if let Some(k) = key.get(prefix.len()..).and_then(|k| <&[u8; 64]>::try_from(k).ok()) {
                let asset =
                    AssetId::Kcc20 { covenant: B256::from_slice(&k[..32]), extension: B256::from_slice(&k[32..]) };
                *out.entry(asset).or_default() += read_amount(value);
            }
            Ok(true)
        })
    }
}

impl StateHoldings for Kcc20Holdings {
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> megarpc_store::Result<Vec<Holding>> {
        let mut out = BTreeMap::new();
        Self::scan(store, account, &mut out)?;
        if let Some(alias) = hash_alias(account) {
            Self::scan(store, &alias, &mut out)?;
        }
        Ok(out.into_iter().filter(|(_, a)| !a.is_zero()).map(|(asset, amount)| Holding { asset, amount }).collect())
    }

    fn balance(
        &self,
        store: &HoldingsStore,
        account: &AccountId,
        asset: &AssetId,
    ) -> megarpc_store::Result<Option<U256>> {
        let AssetId::Kcc20 { covenant, extension } = asset else { return Ok(None) };
        let key = asset_key(&covenant.0, &extension.0);
        let mut total = store.state(&balance_key(account, &key))?.map_or(U256::ZERO, |v| read_amount(&v));
        if let Some(alias) = hash_alias(account) {
            total += store.state(&balance_key(&alias, &key))?.map_or(U256::ZERO, |v| read_amount(&v));
        }
        Ok(Some(total))
    }
}

/// Holdings kept in the chain's state by more than one protocol.
pub struct Combined(pub Vec<Arc<dyn StateHoldings>>);

impl StateHoldings for Combined {
    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> megarpc_store::Result<Vec<Holding>> {
        let mut out = Vec::new();
        for h in &self.0 {
            out.extend(h.holdings(store, account)?);
        }
        Ok(out)
    }

    fn balance(
        &self,
        store: &HoldingsStore,
        account: &AccountId,
        asset: &AssetId,
    ) -> megarpc_store::Result<Option<U256>> {
        for h in &self.0 {
            if let Some(amount) = h.balance(store, account, asset)? {
                return Ok(Some(amount));
            }
        }
        Ok(None)
    }

    fn asset_info(
        &self,
        store: &HoldingsStore,
        asset: &AssetId,
    ) -> megarpc_store::Result<Option<megarpc_types::AssetInfo>> {
        for h in &self.0 {
            if let Some(info) = h.asset_info(store, asset)? {
                return Ok(Some(info));
            }
        }
        Ok(None)
    }
}

/// Rows for states the backfill credits.
fn credit_rows(credits: &[(OutPoint, Credited)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut balances: BTreeMap<Vec<u8>, U256> = BTreeMap::new();
    let mut out = Vec::with_capacity(credits.len() * 2);
    for (outpoint, row) in credits {
        out.push((output_key(outpoint), row.encode()));
        *balances.entry(balance_key(&row.account, &asset_key(&row.covenant, &row.extension))).or_default() +=
            U256::from(row.amount);
    }
    for (key, amount) in balances {
        if !amount.is_zero() {
            out.push((key, amount.to_be_bytes::<32>()[16..].to_vec()));
        }
    }
    out
}

#[cfg(test)]
mod tests;
