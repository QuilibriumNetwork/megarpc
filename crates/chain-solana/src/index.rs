//! Solana holdings as rows of the chain's state in megarpc's holdings store, from the accounts
//! Agave writes: every token account holding something (SPL Token and Token-2022), every mint, and
//! every Metaplex metadata account. Nothing else is kept: SOL is read from the node's root bank
//! when asked, and there is no history or activity.
//!
//! Rows:
//! - `sT` ‖ token account → mint ‖ owner ‖ amount, for the account's next write;
//! - `sO` ‖ owner ‖ mint ‖ token account → amount, so an owner's holdings are one scan;
//! - `sM` ‖ mint → decimals, supply and Token-2022's metadata names;
//! - `sD` ‖ mint → Metaplex's names and token standard, and `sd` ‖ metadata account → its mint;
//! - compressed NFTs' rows ([`crate::cnft`]), whose asset ids share the mints' id space.
//!
//! A mint is an NFT (`nft:<mint>`) when Metaplex's token standard says it is unique, or, for
//! metadata from before token standards, when it has no decimals and a supply of one; any other
//! is a token (`token:<mint>`). It is decided when asked, so the order accounts come in doesn't
//! matter.

use std::collections::{BTreeMap, HashMap};

use alloy_primitives::{B256, Bytes, U256};
use megarpc_store::HoldingsStore;
use megarpc_types::{AccountId, AssetId, AssetInfo, Holding, StateWrite};

use crate::token::{self, METADATA_PROGRAM, Mint, Names, Standard, TOKEN_2022_PROGRAM, TOKEN_PROGRAM, TokenState};

mod rows {
    pub(super) const TOKEN: &[u8] = b"sT";
    pub(super) const OWNED: &[u8] = b"sO";
    pub(super) const MINT: &[u8] = b"sM";
    pub(super) const METAPLEX: &[u8] = b"sD";
    pub(super) const METADATA_ACCOUNT: &[u8] = b"sd";
}

/// An account as Agave wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub pubkey: [u8; 32],
    /// The program that owns it.
    pub program: [u8; 32],
    pub lamports: u64,
    pub data: Vec<u8>,
}

impl Write {
    /// Whether the index reads it: a token program's or Metaplex's account, or one emptied (a
    /// closed account, which may have been one of theirs).
    pub fn relevant(program: &[u8; 32], lamports: u64) -> bool {
        lamports == 0 || *program == TOKEN_PROGRAM || *program == TOKEN_2022_PROGRAM || *program == METADATA_PROGRAM
    }
}

fn token_key(account: &[u8; 32]) -> Vec<u8> {
    [rows::TOKEN, account].concat()
}

fn owned_key(owner: &[u8; 32], mint: &[u8; 32], account: &[u8; 32]) -> Vec<u8> {
    [rows::OWNED, owner, mint, account].concat()
}

fn encode_token(a: &token::TokenAccount) -> Vec<u8> {
    [&a.mint[..], &a.owner, &a.amount.to_le_bytes()].concat()
}

fn decode_token(v: &[u8]) -> Option<token::TokenAccount> {
    Some(token::TokenAccount {
        mint: v.get(..32)?.try_into().ok()?,
        owner: v.get(32..64)?.try_into().ok()?,
        amount: u64::from_le_bytes(v.get(64..72)?.try_into().ok()?),
    })
}

fn put_str(s: &str, out: &mut Vec<u8>) {
    let b = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

fn get_str(v: &[u8], at: &mut usize) -> Option<String> {
    let len = usize::from(u16::from_le_bytes(v.get(*at..*at + 2)?.try_into().ok()?));
    let s = String::from_utf8_lossy(v.get(*at + 2..*at + 2 + len)?).into_owned();
    *at += 2 + len;
    Some(s)
}

fn encode_mint(m: &Mint) -> Vec<u8> {
    let mut out = vec![m.decimals];
    out.extend_from_slice(&m.supply.to_le_bytes());
    if let Some(n) = &m.metadata {
        put_str(&n.name, &mut out);
        put_str(&n.symbol, &mut out);
    }
    out
}

fn decode_mint(v: &[u8]) -> Option<Mint> {
    let decimals = *v.first()?;
    let supply = u64::from_le_bytes(v.get(1..9)?.try_into().ok()?);
    let mut at = 9;
    let metadata =
        if v.len() > 9 { Some(Names { name: get_str(v, &mut at)?, symbol: get_str(v, &mut at)? }) } else { None };
    Some(Mint { supply, decimals, metadata })
}

fn encode_metaplex(m: &token::Metadata) -> Vec<u8> {
    let mut out = vec![m.standard.map_or(0xff, Standard::code)];
    put_str(&m.names.name, &mut out);
    put_str(&m.names.symbol, &mut out);
    out
}

fn decode_metaplex(v: &[u8]) -> Option<Metaplex> {
    let standard = match *v.first()? {
        0xff => None,
        b => Some(Standard::from_code(b)),
    };
    let mut at = 1;
    Some((standard, Names { name: get_str(v, &mut at)?, symbol: get_str(v, &mut at)? }))
}

/// The rows a snapshot's account starts the store with (no earlier state to change).
pub fn startup_rows(w: &Write) -> Vec<(Vec<u8>, Vec<u8>)> {
    if w.lamports == 0 {
        return Vec::new();
    }
    if w.program == METADATA_PROGRAM {
        return token::metadata(&w.data)
            .map(|m| {
                vec![
                    ([rows::METAPLEX, &m.mint].concat(), encode_metaplex(&m)),
                    ([rows::METADATA_ACCOUNT, &w.pubkey].concat(), m.mint.to_vec()),
                ]
            })
            .unwrap_or_default();
    }
    match token::parse(&w.program, &w.data) {
        TokenState::Account(a) if a.amount > 0 => {
            vec![
                (token_key(&w.pubkey), encode_token(&a)),
                (owned_key(&a.owner, &a.mint, &w.pubkey), a.amount.to_le_bytes().to_vec()),
            ]
        }
        TokenState::Mint(m) => vec![([rows::MINT, &w.pubkey].concat(), encode_mint(&m))],
        _ => Vec::new(),
    }
}

/// A rooted slot's writes, applied over the store's rows (and the ones written before it in
/// the same step).
pub struct Step<'a> {
    store: &'a HoldingsStore,
    pending: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a> Step<'a> {
    pub fn new(store: &'a HoldingsStore) -> Self {
        Self { store, pending: HashMap::new() }
    }

    pub(crate) fn get(&self, key: &[u8]) -> megarpc_store::Result<Option<Vec<u8>>> {
        match self.pending.get(key) {
            Some(v) => Ok(v.clone()),
            None => self.store.state(key),
        }
    }

    pub(crate) fn put(&mut self, key: Vec<u8>, value: Option<Vec<u8>>, out: &mut Vec<StateWrite>) {
        out.push(StateWrite { key: Bytes::from(key.clone()), value: value.clone().map(Bytes::from) });
        self.pending.insert(key, value);
    }

    /// One account's write, as rows changed.
    pub fn write(&mut self, w: &Write, out: &mut Vec<StateWrite>) -> megarpc_store::Result<()> {
        let tkey = token_key(&w.pubkey);
        let old = self.get(&tkey)?.and_then(|v| decode_token(&v));
        let new = match (w.lamports, token::parse(&w.program, &w.data)) {
            (0, _) => None,
            (_, TokenState::Account(a)) if a.amount > 0 => Some(a),
            _ => None,
        };
        if old != new {
            if let Some(o) = &old {
                self.put(owned_key(&o.owner, &o.mint, &w.pubkey), None, out);
            }
            match &new {
                Some(n) => {
                    self.put(owned_key(&n.owner, &n.mint, &w.pubkey), Some(n.amount.to_le_bytes().to_vec()), out);
                    self.put(tkey, Some(encode_token(n)), out);
                }
                None => self.put(tkey, None, out),
            }
        }
        // A mint (or a mint closed).
        let mkey = [rows::MINT, &w.pubkey[..]].concat();
        match (w.lamports, token::parse(&w.program, &w.data)) {
            (l, TokenState::Mint(m)) if l > 0 => {
                let value = encode_mint(&m);
                if self.get(&mkey)?.as_deref() != Some(value.as_slice()) {
                    self.put(mkey, Some(value), out);
                }
            }
            _ => {
                if self.get(&mkey)?.is_some() {
                    self.put(mkey, None, out);
                }
            }
        }
        // Metaplex's metadata (or its account closed).
        let akey = [rows::METADATA_ACCOUNT, &w.pubkey[..]].concat();
        let parsed = (w.lamports > 0 && w.program == METADATA_PROGRAM).then(|| token::metadata(&w.data)).flatten();
        match parsed {
            Some(m) => {
                self.put([rows::METAPLEX, &m.mint].concat(), Some(encode_metaplex(&m)), out);
                self.put(akey, Some(m.mint.to_vec()), out);
            }
            None => {
                if let Some(mint) = self.get(&akey)? {
                    self.put([rows::METAPLEX, &mint[..]].concat(), None, out);
                    self.put(akey, None, out);
                }
            }
        }
        Ok(())
    }
}

/// A mint's Metaplex metadata: its token standard (if it has one) and names.
pub type Metaplex = (Option<Standard>, Names);

/// A mint's info, as its rows have it.
pub fn mint_info(store: &HoldingsStore, mint: &[u8; 32]) -> megarpc_store::Result<(Option<Mint>, Option<Metaplex>)> {
    let m = store.state(&[rows::MINT, &mint[..]].concat())?.and_then(|v| decode_mint(&v));
    let d = store.state(&[rows::METAPLEX, &mint[..]].concat())?.and_then(|v| decode_metaplex(&v));
    Ok((m, d))
}

/// Whether a mint's holdings are one unique item.
pub fn is_nft(store: &HoldingsStore, mint: &[u8; 32]) -> megarpc_store::Result<bool> {
    let (m, d) = mint_info(store, mint)?;
    if m.is_none() && d.is_none() && crate::cnft::asset(store, mint)?.is_some() {
        return Ok(true);
    }
    Ok(match d.as_ref().and_then(|(s, _)| *s) {
        Some(standard) => standard.is_unique(),
        None => d.is_some() && m.is_some_and(|m| m.decimals == 0 && m.supply == 1),
    })
}

fn asset(store: &HoldingsStore, mint: &[u8; 32]) -> megarpc_store::Result<AssetId> {
    let key = B256::from(*mint);
    Ok(if is_nft(store, mint)? { AssetId::SplNft(key) } else { AssetId::SplToken(key) })
}

/// An owner's token holdings, by mint.
pub fn holdings(store: &HoldingsStore, owner: &[u8; 32]) -> megarpc_store::Result<Vec<Holding>> {
    let prefix = [rows::OWNED, &owner[..]].concat();
    let mut by_mint: BTreeMap<[u8; 32], U256> = BTreeMap::new();
    store.scan_state(&prefix, |key, value| {
        if let (Some(mint), Ok(amount)) = (key.get(prefix.len()..prefix.len() + 32), <[u8; 8]>::try_from(value)) {
            *by_mint.entry(mint.try_into().expect("32 bytes")).or_default() += U256::from(u64::from_le_bytes(amount));
        }
        Ok(true)
    })?;
    let mut out: Vec<Holding> =
        by_mint.into_iter().map(|(mint, amount)| Ok(Holding { asset: asset(store, &mint)?, amount })).collect::<megarpc_store::Result<_>>()?;
    // compressed NFTs share SPL NFTs' id space: a decompressed one's mint is its asset id
    out.extend(crate::cnft::held(store, owner)?.into_iter().map(|id| Holding { asset: AssetId::SplNft(B256::from(id)), amount: U256::from(1) }));
    Ok(out)
}

/// An owner's balance of one mint (or compressed NFT).
pub fn balance(store: &HoldingsStore, owner: &[u8; 32], mint: &[u8; 32]) -> megarpc_store::Result<U256> {
    let prefix = [rows::OWNED, &owner[..], &mint[..]].concat();
    let mut total = U256::ZERO;
    if crate::cnft::asset(store, mint)?.is_some_and(|a| a.held() && a.owner == *owner) {
        total += U256::from(1);
    }
    store.scan_state(&prefix, |_, value| {
        if let Ok(amount) = <[u8; 8]>::try_from(value) {
            total += U256::from(u64::from_le_bytes(amount));
        }
        Ok(true)
    })?;
    Ok(total)
}

/// A mint's display info: Metaplex's names, else Token-2022's, with the mint's decimals.
pub fn asset_info(store: &HoldingsStore, mint: &[u8; 32]) -> megarpc_store::Result<Option<AssetInfo>> {
    let (m, d) = mint_info(store, mint)?;
    let names = d.map(|(_, n)| n).or_else(|| m.as_ref().and_then(|m| m.metadata.clone()));
    Ok(match (m, names) {
        (None, None) => crate::cnft::asset(store, mint)?.map(|a| {
            let names = a.names.unwrap_or_else(|| crate::cnft::Names {
                name: String::new(),
                symbol: String::new(),
                uri: String::new(),
                collection: None,
            });
            AssetInfo { name: names.name, symbol: names.symbol, decimals: 0 }
        }),
        (m, names) => {
            let names = names.unwrap_or_default();
            Some(AssetInfo { name: names.name, symbol: names.symbol, decimals: m.map_or(0, |m| m.decimals) })
        }
    })
}

/// A Solana account id's key.
pub fn key_of(account: &AccountId) -> Option<[u8; 32]> {
    account.as_bytes().try_into().ok()
}

#[cfg(test)]
mod tests;
