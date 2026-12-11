//! What the private tables hold and where each record lives.
//!
//! - **Accounts**: key `keccak256(address)` (the node's own hashed-state key), value an
//!   [`AccountRecord`].
//! - **Holdings**: key the first [`OWNER_BYTES`] of `keccak256(owner)` then the page number, value
//!   a [`HoldingsPage`] of up to [`HOLDINGS_PER_PAGE`] token holdings, each token's metadata and
//!   the owner's page count.
//!
//! A table says how its records are laid out ([`TableKind::records`], published in its params).
//!
//! A key's bucket is where its top 32 bits fall among the table's buckets (the only thing a lookup
//! reveals about it, about log2(buckets) bits). Inside a bucket, records are placed as the table's
//! [`Placement`] says:
//!
//! - **Bins** (accounts): a salted hash of the key picks a bin, one PIR record; a lookup reads it.
//! - **Rows** (holdings): an owner's records share a row of the owner's bucket (a PIR row: every
//!   bin of one first-dimension index), owners in key order, and a lookup reads the whole row. The
//!   bucket's row index ([`row_of`]) says which row an owner is in. An owner's bucket is its
//!   account's bucket, narrowed (the holdings table has a multiple of the accounts table's
//!   buckets), so looking both up reveals no more than looking up the holdings. An owner whose
//!   records don't fit a row keeps its first page there with a [`TailPointer`], and the rest in
//!   rows of their own ([`crate::wire::TailTier`]).
//!
//! Records that don't fit their bin (or row) go to the bucket's stash, which every answer for the
//! bucket carries in the clear (it is the same for everyone asking about that bucket).

use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Keccak256, Sha3_256};

use crate::{Error, Result};

/// A record's key.
pub type Key = [u8; 32];

/// Which table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TableKind {
    Accounts,
    Holdings,
}

/// How accounts records are laid out.
pub const ACCOUNTS_RECORDS: u8 = 1;
/// How holdings pages are laid out: 1 lists holdings alone, 2 also each token's decimals, symbol
/// and name and each NFT's URI.
pub const HOLDINGS_RECORDS: u8 = 2;

/// How a table places records in its buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Placement {
    /// A record's bin is a salted hash of its key ([`bin_of`]): a lookup reads that bin.
    Bins,
    /// An owner's records (keys sharing their first [`OWNER_BYTES`]) share a row, owners in key
    /// order ([`row_of`]): a lookup reads the whole row.
    Rows,
}

impl TableKind {
    pub const ALL: [Self; 2] = [Self::Accounts, Self::Holdings];

    /// How a table of this kind built now lays out its records.
    pub const fn records(self) -> u8 {
        match self {
            Self::Accounts => ACCOUNTS_RECORDS,
            Self::Holdings => HOLDINGS_RECORDS,
        }
    }

    /// How a table of this kind built now places its records.
    pub const fn placement(self) -> Placement {
        match self {
            Self::Accounts => Placement::Bins,
            Self::Holdings => Placement::Rows,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accounts => "accounts",
            Self::Holdings => "holdings",
        }
    }
}

pub fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

/// An account's key: the node's hashed-state key.
pub fn account_key(address: &[u8; 20]) -> Key {
    keccak(address)
}

/// Bytes of a key that name its owner in a table laid out in rows: the rest number the owner's
/// records.
pub const OWNER_BYTES: usize = 30;

/// The part of a key naming its owner.
pub fn owner_of(key: &Key) -> [u8; OWNER_BYTES] {
    let mut out = [0u8; OWNER_BYTES];
    out.copy_from_slice(&key[..OWNER_BYTES]);
    out
}

/// Record `n` of the owner whose key starts `owner`.
fn owned_key(owner: &[u8], n: u16) -> Key {
    let mut key = [0u8; 32];
    key[..OWNER_BYTES].copy_from_slice(&owner[..OWNER_BYTES]);
    key[OWNER_BYTES..].copy_from_slice(&n.to_be_bytes());
    key
}

/// The key of page `page` of `owner`'s holdings: the owner's account key, so its holdings share
/// its account's bucket (narrowed), and the page number after it.
pub fn holdings_key(owner: &[u8; 20], page: u16) -> Key {
    owned_key(&account_key(owner), page)
}

/// The key a table laid out in rows keeps an owner's [`TailPointer`] under: a page number no
/// page has ([`MAX_HOLDINGS_PAGES`] pages at most, numbered from 0).
pub fn tail_key(owner: &[u8]) -> Key {
    owned_key(owner, u16::MAX)
}

/// The bucket a key is in.
pub fn bucket_of(key: &Key, buckets: u32) -> u32 {
    let top = u64::from(u32::from_be_bytes([key[0], key[1], key[2], key[3]]));
    ((top * u64::from(buckets.max(1))) >> 32) as u32
}

/// Where a key falls in a row index: its first 8 bytes, big-endian.
pub fn row_position(key: &Key) -> u64 {
    u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]])
}

/// The row a key's owner is in, given its bucket's row index (each row's first position, rising;
/// rows no owner is in start at `u64::MAX`).
pub fn row_of(rows: &[u64], key: &Key) -> usize {
    let at = row_position(key);
    rows.partition_point(|&start| start <= at).saturating_sub(1)
}

/// Where an owner's records past its row are, in a table laid out in rows: what an owner whose
/// records don't fit a row keeps there under [`tail_key`], beside its first page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailPointer {
    /// Rows the rest takes (a tail tier's, [`crate::wire::TailTier::rows`]); 0 if it isn't kept.
    pub rows: u8,
    /// The tier's group: its rows are in that group's buckets, one row in each.
    pub group: u32,
    /// The row of each of the group's buckets the owner has.
    pub slot: u16,
    /// The owner has more than the table keeps: the rest is read in the clear.
    pub truncated: bool,
}

impl TailPointer {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        out.push(u8::from(self.truncated));
        out.push(self.rows);
        out.extend_from_slice(&self.group.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { bytes };
        let flags = r.u8()?;
        if flags > 1 {
            return Err(Error::Encoding("unknown tail flags"));
        }
        let rows = r.u8()?;
        let group = u32::from_le_bytes(r.array()?);
        let slot = r.u16()?;
        if !r.bytes.is_empty() {
            return Err(Error::Encoding("trailing bytes"));
        }
        Ok(Self { rows, group, slot, truncated: flags == 1 })
    }
}

/// The bin a key is in, inside its bucket, for a bucket layout (`seed`, `generation`) of `bins`
/// bins (a power of two).
pub fn bin_of(seed: &[u8; 32], bucket: u32, generation: u32, key: &Key, bins: usize) -> usize {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/bin/v1");
    h.update(seed);
    h.update(bucket.to_be_bytes());
    h.update(generation.to_be_bytes());
    h.update(key);
    let d = h.finalize();
    let v = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
    (v as usize) & (bins - 1)
}

/// An account as the accounts table holds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountRecord {
    pub nonce: u64,
    /// Big-endian, no leading zeros.
    pub balance: Vec<u8>,
    /// For accounts with code.
    pub code_hash: Option<[u8; 32]>,
}

fn put_number(out: &mut Vec<u8>, be: &[u8]) -> Result<()> {
    let trimmed = trim(be);
    if trimmed.len() > 32 {
        return Err(Error::Encoding("a number of more than 256 bits"));
    }
    out.push(trimmed.len() as u8);
    out.extend_from_slice(trimmed);
    Ok(())
}

fn trim(be: &[u8]) -> &[u8] {
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    &be[start..]
}

/// `text` (at most `max` bytes) after its length.
fn put_text(out: &mut Vec<u8>, text: &str, max: usize) -> Result<()> {
    if text.len() > max {
        return Err(Error::Encoding("text longer than its field"));
    }
    out.push(text.len() as u8);
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.bytes.len() < n {
            return Err(Error::Encoding("truncated"));
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn number(&mut self) -> Result<Vec<u8>> {
        let n = self.u8()? as usize;
        if n > 32 {
            return Err(Error::Encoding("a number of more than 256 bits"));
        }
        let b = self.take(n)?;
        if b.first() == Some(&0) {
            return Err(Error::Encoding("a number with a leading zero"));
        }
        Ok(b.to_vec())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn text(&mut self, max: usize) -> Result<String> {
        let n = self.u8()? as usize;
        if n > max {
            return Err(Error::Encoding("text longer than its field"));
        }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| Error::Encoding("text that isn't UTF-8"))
    }

    fn kind(&mut self) -> Result<HoldingKind> {
        Ok(match self.u8()? {
            1 => HoldingKind::Erc20,
            2 => HoldingKind::Erc721,
            3 => HoldingKind::Erc1155,
            _ => return Err(Error::Encoding("unknown holding kind")),
        })
    }
}

impl AccountRecord {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(1 + 8 + 33 + 32);
        out.push(u8::from(self.code_hash.is_some()));
        out.extend_from_slice(&self.nonce.to_le_bytes());
        put_number(&mut out, &self.balance)?;
        if let Some(h) = &self.code_hash {
            out.extend_from_slice(h);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { bytes };
        let flags = r.u8()?;
        if flags > 1 {
            return Err(Error::Encoding("unknown account flags"));
        }
        let nonce = u64::from_le_bytes(r.array()?);
        let balance = r.number()?;
        let code_hash = if flags == 1 { Some(r.array()?) } else { None };
        if !r.bytes.is_empty() {
            return Err(Error::Encoding("trailing bytes"));
        }
        Ok(Self { nonce, balance, code_hash })
    }
}

/// Holdings an owner's page lists at most.
pub const HOLDINGS_PER_PAGE: usize = 16;
/// Bytes a page takes at most (encoded), so two pages always fit a bin (3,072 bytes, each entry
/// with its key and length): a page lists fewer holdings when theirs are long.
pub const PAGE_BYTES: usize = 1500;
/// The longest NFT URI a page carries, in bytes (a longer one, as a `data:` URI holding the
/// metadata itself is, isn't carried).
pub const URI_MAX: usize = 200;

/// Pages an owner has at most: page numbers are 16 bits, and the last is [`tail_key`]'s.
pub const MAX_HOLDINGS_PAGES: usize = u16::MAX as usize;

/// A token standard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HoldingKind {
    Erc20 = 1,
    Erc721 = 2,
    Erc1155 = 3,
}

/// The longest symbol a holdings page carries, in bytes.
pub const SYMBOL_MAX: usize = 16;
/// The longest name a holdings page carries, in bytes.
pub const NAME_MAX: usize = 32;

/// A token contract's metadata, as a holdings page carries it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenMeta {
    pub decimals: u8,
    /// At most [`SYMBOL_MAX`] bytes.
    pub symbol: String,
    /// At most [`NAME_MAX`] bytes.
    pub name: String,
}

impl TokenMeta {
    /// A contract's metadata as a page carries it: control characters left out, surrounding
    /// whitespace trimmed, and the symbol and name cut to [`SYMBOL_MAX`] and [`NAME_MAX`] bytes
    /// at a character.
    pub fn new(decimals: u8, symbol: &str, name: &str) -> Self {
        Self { decimals, symbol: clean(symbol, SYMBOL_MAX), name: clean(name, NAME_MAX) }
    }
}

/// `s` without control characters or surrounding whitespace, cut to `max` bytes at a character.
fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.trim().chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out.trim_end().to_owned()
}

/// One holding.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Holding {
    pub kind: HoldingKind,
    pub token: [u8; 20],
    /// The token id (ERC-721 and ERC-1155), big-endian without leading zeros.
    pub id: Vec<u8>,
    /// The amount (ERC-20 and ERC-1155; an ERC-721 holding is one), big-endian without leading
    /// zeros.
    pub amount: Vec<u8>,
    /// The block an ERC-721 token was acquired at (0 for the others).
    pub acquired: u64,
    /// The token contract's metadata, if known (never in a table laid out before pages carried
    /// it). Every holding of one token on a page has the same.
    pub meta: Option<TokenMeta>,
    /// An NFT's URI as its contract gives it (ERC-721 `tokenURI`, ERC-1155 `uri`, whose `{id}`
    /// the reader fills in), if it has one of at most [`URI_MAX`] bytes.
    pub uri: Option<String>,
}

/// An NFT URI as a page carries it: surrounding whitespace trimmed, and none at all if it's empty,
/// longer than [`URI_MAX`] bytes or holds control characters (cutting it would point elsewhere).
pub fn clean_uri(uri: &str) -> Option<String> {
    let uri = uri.trim();
    (!uri.is_empty() && uri.len() <= URI_MAX && !uri.chars().any(char::is_control)).then(|| uri.to_owned())
}

/// The part of `a` and `b` they share at the start, cut at a character.
fn common_prefix<'a>(a: &'a str, b: &str) -> &'a str {
    let mut end = 0;
    for ((i, x), y) in a.char_indices().zip(b.chars()) {
        if x != y {
            break;
        }
        end = i + x.len_utf8();
    }
    &a[..end]
}

/// A page of an owner's holdings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HoldingsPage {
    /// The owner's pages in all.
    pub pages: u16,
    pub holdings: Vec<Holding>,
}

impl HoldingsPage {
    /// The page laid out as [`HOLDINGS_RECORDS`] says: the page count, the tokens on the page
    /// with their metadata, then the holdings, each naming its token by its place in that list.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.holdings.len() > HOLDINGS_PER_PAGE {
            return Err(Error::Encoding("too many holdings for a page"));
        }
        // each token once, with the start its NFTs' URIs on the page share
        let mut tokens: Vec<(&[u8; 20], &Option<TokenMeta>, Option<&str>)> = Vec::new();
        let mut index = Vec::with_capacity(self.holdings.len());
        for h in &self.holdings {
            let i = match tokens.iter().position(|(t, _, _)| **t == h.token) {
                Some(i) => i,
                None => {
                    tokens.push((&h.token, &h.meta, None));
                    tokens.len() - 1
                }
            };
            if let Some(uri) = &h.uri {
                let prefix = &mut tokens[i].2;
                *prefix = Some(prefix.map_or(uri.as_str(), |p| common_prefix(p, uri)));
            }
            index.push(i as u8);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.pages.to_le_bytes());
        out.push(tokens.len() as u8);
        for (token, meta, prefix) in &tokens {
            out.extend_from_slice(*token);
            match meta {
                Some(m) => {
                    out.push(1);
                    out.push(m.decimals);
                    put_text(&mut out, &m.symbol, SYMBOL_MAX)?;
                    put_text(&mut out, &m.name, NAME_MAX)?;
                }
                None => out.push(0),
            }
            put_text(&mut out, prefix.unwrap_or_default(), URI_MAX)?;
        }
        out.push(self.holdings.len() as u8);
        for (h, i) in self.holdings.iter().zip(index) {
            out.push(i);
            out.push(h.kind as u8);
            put_number(&mut out, &h.id)?;
            match h.kind {
                HoldingKind::Erc721 => out.extend_from_slice(&h.acquired.to_le_bytes()),
                _ => put_number(&mut out, &h.amount)?,
            }
            if h.kind != HoldingKind::Erc20 {
                // none, or the rest of the URI after the token's shared start (one more than its
                // length)
                match &h.uri {
                    Some(uri) => {
                        let rest = &uri[tokens[usize::from(i)].2.unwrap_or_default().len()..];
                        if uri.len() > URI_MAX {
                            return Err(Error::Encoding("a URI longer than its field"));
                        }
                        out.push(rest.len() as u8 + 1);
                        out.extend_from_slice(rest.as_bytes());
                    }
                    None => out.push(0),
                }
            }
        }
        Ok(out)
    }

    /// A page laid out as `records` says (a table's [`crate::wire::TableParams::records`]).
    pub fn decode(bytes: &[u8], records: u8) -> Result<Self> {
        match records {
            1 => Self::decode_bare(bytes),
            HOLDINGS_RECORDS => Self::decode_with_meta(bytes),
            _ => Err(Error::Encoding("an unknown holdings layout")),
        }
    }

    fn decode_with_meta(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { bytes };
        let pages = r.u16()?;
        let n_tokens = r.u8()? as usize;
        if n_tokens > HOLDINGS_PER_PAGE {
            return Err(Error::Encoding("too many tokens for a page"));
        }
        let mut tokens = Vec::with_capacity(n_tokens);
        for _ in 0..n_tokens {
            let token: [u8; 20] = r.array()?;
            let meta = match r.u8()? {
                0 => None,
                1 => Some(TokenMeta { decimals: r.u8()?, symbol: r.text(SYMBOL_MAX)?, name: r.text(NAME_MAX)? }),
                _ => return Err(Error::Encoding("unknown token metadata")),
            };
            let prefix = r.text(URI_MAX)?;
            tokens.push((token, meta, prefix));
        }
        let n = r.u8()? as usize;
        if n > HOLDINGS_PER_PAGE {
            return Err(Error::Encoding("too many holdings for a page"));
        }
        let mut holdings = Vec::with_capacity(n);
        for _ in 0..n {
            let (token, meta, prefix) =
                tokens.get(r.u8()? as usize).ok_or(Error::Encoding("a token not on the page"))?;
            let kind = r.kind()?;
            let id = r.number()?;
            let (amount, acquired) = match kind {
                HoldingKind::Erc721 => (Vec::new(), u64::from_le_bytes(r.array()?)),
                _ => (r.number()?, 0),
            };
            let uri = match kind {
                HoldingKind::Erc20 => None,
                _ => match r.u8()? {
                    0 => None,
                    n => {
                        let rest = std::str::from_utf8(r.take(usize::from(n - 1))?)
                            .map_err(|_| Error::Encoding("text that isn't UTF-8"))?;
                        let uri = format!("{prefix}{rest}");
                        if uri.len() > URI_MAX {
                            return Err(Error::Encoding("a URI longer than its field"));
                        }
                        Some(uri)
                    }
                },
            };
            holdings.push(Holding { kind, token: *token, id, amount, acquired, meta: meta.clone(), uri });
        }
        if !r.bytes.is_empty() {
            return Err(Error::Encoding("trailing bytes"));
        }
        Ok(Self { pages, holdings })
    }

    /// A page laid out before pages carried token metadata.
    fn decode_bare(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { bytes };
        let pages = r.u16()?;
        let n = r.u8()? as usize;
        if n > HOLDINGS_PER_PAGE {
            return Err(Error::Encoding("too many holdings for a page"));
        }
        let mut holdings = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = r.kind()?;
            let token = r.array()?;
            let id = r.number()?;
            let (amount, acquired) = match kind {
                HoldingKind::Erc721 => (Vec::new(), u64::from_le_bytes(r.array()?)),
                _ => (r.number()?, 0),
            };
            holdings.push(Holding { kind, token, id, amount, acquired, meta: None, uri: None });
        }
        if !r.bytes.is_empty() {
            return Err(Error::Encoding("trailing bytes"));
        }
        Ok(Self { pages, holdings })
    }

    /// Splits an owner's holdings (sorted) into pages of at most [`HOLDINGS_PER_PAGE`] holdings
    /// and [`PAGE_BYTES`] bytes, [`MAX_HOLDINGS_PAGES`] at most: an owner with more has the first
    /// that many pages' worth listed, where a page number past 16 bits would wrap onto page 0,
    /// which holds the page count.
    pub fn paginate(mut holdings: Vec<Holding>) -> Result<Vec<Self>> {
        holdings.sort();
        let mut out: Vec<Self> = Vec::new();
        let mut page = Self::default();
        for h in holdings {
            page.holdings.push(h);
            if page.holdings.len() > HOLDINGS_PER_PAGE || page.encode()?.len() > PAGE_BYTES {
                let h = page.holdings.pop().expect("just pushed");
                if page.holdings.is_empty() {
                    return Err(Error::Encoding("a holding too large for a page"));
                }
                if out.len() + 1 == MAX_HOLDINGS_PAGES {
                    break;
                }
                out.push(std::mem::take(&mut page));
                page.holdings.push(h);
            }
        }
        out.push(page);
        let pages = u16::try_from(out.len()).expect("at most MAX_HOLDINGS_PAGES");
        for p in &mut out {
            p.pages = pages;
        }
        Ok(out)
    }
}

/// An entry in a bin or a stash: a key and its value.
pub type Entry = (Key, Vec<u8>);

/// Bytes an entry takes in a bin.
pub fn entry_bytes(value_len: usize) -> usize {
    32 + 2 + value_len
}

/// Encodes a bin's entries; `None` if they don't fit `capacity` bytes.
pub fn encode_bin(entries: &[Entry], capacity: usize) -> Option<Vec<u8>> {
    let total = 2 + entries.iter().map(|(_, v)| entry_bytes(v.len())).sum::<usize>();
    if total > capacity || entries.len() > usize::from(u16::MAX) {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(&(v.len() as u16).to_le_bytes());
        out.extend_from_slice(v);
    }
    Some(out)
}

/// Decodes a bin (or a stash), ignoring the zero padding after its entries.
pub fn decode_bin(bytes: &[u8]) -> Result<Vec<Entry>> {
    let mut r = Reader { bytes };
    let n = r.u16()? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let key: Key = r.array()?;
        let len = r.u16()? as usize;
        out.push((key, r.take(len)?.to_vec()));
    }
    Ok(out)
}

/// The value stored under `key` in a decoded bin and stash.
pub fn find<'a>(key: &Key, bin: &'a [Entry], stash: &'a [Entry]) -> Option<&'a [u8]> {
    bin.iter().chain(stash).find(|(k, _)| k == key).map(|(_, v)| v.as_slice())
}

/// Bin hashes a digest record holds (32 bytes each in a 3,072-byte record).
pub const DIGEST_ARITY: usize = 96;

/// Where a bin's hash is: its digest record and its slot there. Bins tables keep
/// [`DIGEST_ARITY`] bins in index order to a record; rows tables a row's bins (one per column) to
/// a record, so one record checks a whole row.
pub fn digest_place(placement: Placement, rows: usize, bin: usize) -> (usize, usize) {
    match placement {
        Placement::Bins => (bin / DIGEST_ARITY, bin % DIGEST_ARITY),
        Placement::Rows => (bin % rows, bin / rows),
    }
}

/// Digest records a bucket of `bins` bins in `rows` rows has.
pub fn digest_count(placement: Placement, bins: usize, rows: usize) -> usize {
    match placement {
        Placement::Bins => digest_records(bins),
        Placement::Rows => rows,
    }
}

/// A bin's hash: SHA3-256 of its whole PIR record (3,072 bytes, padding included).
pub fn bin_hash(record: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/bin-hash/v1");
    h.update(record);
    h.finalize().into()
}

/// Digest records a bucket of `bins` bins has.
pub fn digest_records(bins: usize) -> usize {
    bins.div_ceil(DIGEST_ARITY)
}

/// A digest record's hash.
pub fn digest_hash(record: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/digest-hash/v1");
    h.update(record);
    h.finalize().into()
}

/// A stash's hash (its bytes as answers carry them, padding included).
pub fn stash_hash(stash: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/stash-hash/v1");
    h.update(stash);
    h.finalize().into()
}

/// A bucket's root: its number and generation, its stash and every digest record.
pub fn bucket_root(bucket: u32, generation: u32, stash: &[u8; 32], digests: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/bucket-root/v1");
    h.update(bucket.to_be_bytes());
    h.update(generation.to_be_bytes());
    h.update(stash);
    h.update((digests.len() as u32).to_be_bytes());
    for d in digests {
        h.update(d);
    }
    h.finalize().into()
}

/// A row-laid bucket's root: [`bucket_root`]'s, and its row index.
pub fn row_bucket_root(bucket: u32, generation: u32, stash: &[u8; 32], rows: &[u64], digests: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/row-bucket-root/v1");
    h.update(bucket_root(bucket, generation, stash, digests));
    h.update((rows.len() as u32).to_be_bytes());
    for r in rows {
        h.update(r.to_be_bytes());
    }
    h.finalize().into()
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"megarpc-private/node/v1");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The Merkle tree over `leaves` (padded with zeros to a power of two), as its levels, leaves
/// first.
fn levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    level.resize(leaves.len().max(1).next_power_of_two(), [0; 32]);
    let mut out = vec![level];
    while out.last().is_some_and(|l| l.len() > 1) {
        let below = out.last().expect("a level");
        out.push(below.chunks(2).map(|p| node(&p[0], &p[1])).collect());
    }
    out
}

/// The Merkle root over `leaves`.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    levels(leaves).last().expect("a root")[0]
}

/// Leaf `index`'s siblings, bottom up.
pub fn merkle_path(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let levels = levels(leaves);
    levels[..levels.len() - 1].iter().enumerate().map(|(depth, level)| level[(index >> depth) ^ 1]).collect()
}

/// Whether `path` leads from `leaf` at `index` to `root`.
pub fn verify_path(leaf: &[u8; 32], index: usize, path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    let mut acc = *leaf;
    for (depth, sibling) in path.iter().enumerate() {
        acc = if (index >> depth) & 1 == 1 { node(sibling, &acc) } else { node(&acc, sibling) };
    }
    acc == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_paths_verify() {
        for n in [1usize, 2, 3, 5, 8, 1430] {
            let leaves: Vec<[u8; 32]> = (0..n as u32).map(|i| keccak(&i.to_be_bytes())).collect();
            let root = merkle_root(&leaves);
            for i in [0, n / 2, n - 1] {
                let path = merkle_path(&leaves, i);
                assert!(verify_path(&leaves[i], i, &path, &root), "{n} {i}");
                assert!(!verify_path(&leaves[i], i ^ 1, &path, &root) || n == 1);
                assert!(!verify_path(&[7; 32], i, &path, &root));
            }
        }
    }

    #[test]
    fn records_round_trip() {
        let a = AccountRecord { nonce: 7, balance: vec![1, 0, 0], code_hash: Some([9; 32]) };
        assert_eq!(AccountRecord::decode(&a.encode().unwrap()).unwrap(), a);
        let eoa = AccountRecord { nonce: 0, balance: vec![], code_hash: None };
        assert_eq!(eoa.encode().unwrap().len(), 10);
        assert_eq!(AccountRecord::decode(&eoa.encode().unwrap()).unwrap(), eoa);
        // leading zeros are trimmed on the way in and refused on the way back
        let padded = AccountRecord { nonce: 1, balance: vec![0, 0, 5], code_hash: None };
        assert_eq!(AccountRecord::decode(&padded.encode().unwrap()).unwrap().balance, vec![5]);

        let holdings: Vec<Holding> = (0..20u8)
            .map(|i| Holding {
                kind: if i % 3 == 0 { HoldingKind::Erc721 } else { HoldingKind::Erc20 },
                token: [i; 20],
                id: if i % 3 == 0 { vec![i + 1] } else { vec![] },
                amount: if i % 3 == 0 { vec![] } else { vec![i, 1] },
                acquired: if i % 3 == 0 { u64::from(i) * 7 } else { 0 },
                meta: (i % 2 == 0).then(|| TokenMeta::new(i, &format!("T{i}"), &format!("Token {i}"))),
                uri: (i % 3 == 0).then(|| format!("https://t{i}.example/{}", i + 1)),
            })
            .collect();
        let pages = HoldingsPage::paginate(holdings.clone()).unwrap();
        assert_eq!(pages.len(), 2);
        assert!(pages.iter().all(|p| p.pages == 2));
        let mut back = Vec::new();
        for p in &pages {
            let decoded = HoldingsPage::decode(&p.encode().unwrap(), HOLDINGS_RECORDS).unwrap();
            assert_eq!(&decoded, p);
            back.extend(decoded.holdings);
        }
        let mut sorted = holdings;
        sorted.sort();
        assert_eq!(back, sorted);
        assert_eq!(HoldingsPage::paginate(vec![]).unwrap(), vec![HoldingsPage { pages: 1, holdings: vec![] }]);
    }

    #[test]
    fn a_pages_tokens_carry_their_metadata_once() {
        let meta = TokenMeta::new(0, "BAYC", "BoredApeYachtClub");
        let holdings: Vec<Holding> = (1..=12u8)
            .map(|i| Holding {
                kind: HoldingKind::Erc721,
                token: [7; 20],
                id: vec![i],
                amount: vec![],
                acquired: 100,
                meta: Some(meta.clone()),
                uri: Some(format!("ipfs://QmBayc/{i}")),
            })
            .collect();
        let page = HoldingsPage { pages: 1, holdings };
        let bytes = page.encode().unwrap();
        // the collection's address, metadata and the start its URIs share once, then twelve
        // holdings naming it by its place, each with the rest of its URI
        let token = 20 + 1 + 1 + (1 + 4) + (1 + 17) + (1 + "ipfs://QmBayc/".len());
        let holding = 1 + 1 + 2 + 8 + 1;
        let rests = 9 + 3 * 2;
        assert_eq!(bytes.len(), 2 + 1 + token + 1 + 12 * holding + rests);
        assert_eq!(HoldingsPage::decode(&bytes, HOLDINGS_RECORDS).unwrap(), page);
        // a holding naming a token not on the page is refused
        let mut bad = bytes.clone();
        bad[2 + 1 + token + 1] = 1;
        assert!(HoldingsPage::decode(&bad, HOLDINGS_RECORDS).is_err());
    }

    #[test]
    fn pages_list_fewer_holdings_when_theirs_are_long() {
        // NFTs of 40 collections, each with a long URI of its own and a full name and symbol
        let holdings: Vec<Holding> = (0..40u8)
            .map(|i| Holding {
                kind: HoldingKind::Erc721,
                token: [i; 20],
                id: vec![1, i, i, i],
                amount: vec![],
                acquired: 1,
                meta: Some(TokenMeta::new(0, &"S".repeat(SYMBOL_MAX), &"N".repeat(NAME_MAX))),
                uri: Some(format!("https://collection-{i}.example/{}", "x".repeat(URI_MAX - 40))),
            })
            .collect();
        let pages = HoldingsPage::paginate(holdings.clone()).unwrap();
        assert!(pages.len() > 40usize.div_ceil(HOLDINGS_PER_PAGE), "{} pages", pages.len());
        let mut back = Vec::new();
        for p in &pages {
            let bytes = p.encode().unwrap();
            assert!(bytes.len() <= PAGE_BYTES, "{} bytes", bytes.len());
            assert_eq!(usize::from(p.pages), pages.len());
            back.extend(HoldingsPage::decode(&bytes, HOLDINGS_RECORDS).unwrap().holdings);
        }
        assert_eq!(back, holdings);
    }

    #[test]
    fn nft_uris_are_carried_whole_or_not_at_all() {
        assert_eq!(clean_uri("  ipfs://Qm/1.json \n").as_deref(), Some("ipfs://Qm/1.json"));
        assert_eq!(clean_uri("https://x.example/{id}.json").as_deref(), Some("https://x.example/{id}.json"));
        assert_eq!(clean_uri(""), None);
        assert_eq!(clean_uri("ipfs://Qm/\u{0}1"), None, "control characters");
        let data = format!("data:application/json;base64,{}", "A".repeat(URI_MAX));
        assert_eq!(clean_uri(&data), None, "too long to carry, and never cut");
    }

    #[test]
    fn pages_laid_out_before_metadata_still_read() {
        // as layout 1 wrote a page: count, then kind, token, id, amount per holding
        let mut bytes = vec![1, 0, 2];
        bytes.extend([1]);
        bytes.extend([5; 20]);
        bytes.extend([0, 1, 9]);
        bytes.extend([2]);
        bytes.extend([6; 20]);
        bytes.extend([1, 4]);
        bytes.extend(77u64.to_le_bytes());
        let page = HoldingsPage::decode(&bytes, 1).unwrap();
        assert_eq!(
            page.holdings,
            vec![
                Holding {
                    kind: HoldingKind::Erc20,
                    token: [5; 20],
                    id: vec![],
                    amount: vec![9],
                    acquired: 0,
                    meta: None,
                    uri: None
                },
                Holding {
                    kind: HoldingKind::Erc721,
                    token: [6; 20],
                    id: vec![4],
                    amount: vec![],
                    acquired: 77,
                    meta: None,
                    uri: None
                },
            ]
        );
        assert!(HoldingsPage::decode(&bytes, 3).is_err());
    }

    #[test]
    fn symbols_and_names_are_cleaned_and_capped() {
        let m = TokenMeta::new(18, "  USDC\u{0}\n ", "Visit https://claim-your-airdrop.example to claim");
        assert_eq!(m.symbol, "USDC");
        assert_eq!(m.name, "Visit https://claim-your-airdrop");
        assert!(m.name.len() <= NAME_MAX);
        // cut at a character, never inside one
        let m = TokenMeta::new(0, "ΑΒΓΔΕΖΗΘΙ", "");
        assert_eq!(m.symbol, "ΑΒΓΔΕΖΗΘ");
        assert_eq!(m.symbol.len(), 16);
        // a page carrying a longer one (not made by TokenMeta::new) isn't encoded
        let long = TokenMeta { decimals: 0, symbol: "S".repeat(SYMBOL_MAX + 1), name: String::new() };
        let holding = Holding {
            kind: HoldingKind::Erc20,
            token: [1; 20],
            id: vec![],
            amount: vec![1],
            acquired: 0,
            meta: Some(long),
            uri: None,
        };
        assert!(HoldingsPage { pages: 1, holdings: vec![holding] }.encode().is_err());
    }

    #[test]
    fn an_owner_past_the_page_numbers_keeps_its_first_pages() {
        let n = MAX_HOLDINGS_PAGES * HOLDINGS_PER_PAGE + 1;
        let holdings: Vec<Holding> = (0..n as u32)
            .map(|i| {
                let mut token = [0; 20];
                token[..4].copy_from_slice(&i.to_be_bytes());
                Holding {
                    kind: HoldingKind::Erc20,
                    token,
                    id: vec![],
                    amount: vec![1],
                    acquired: 0,
                    meta: None,
                    uri: None,
                }
            })
            .collect();
        let pages = HoldingsPage::paginate(holdings).unwrap();
        assert_eq!(pages.len(), MAX_HOLDINGS_PAGES);
        assert!(pages.iter().all(|p| usize::from(p.pages) == MAX_HOLDINGS_PAGES));
        // the last listed holding is the last of the first pages, in order
        assert_eq!(pages.last().unwrap().holdings.last().unwrap().token[..4], ((n - 2) as u32).to_be_bytes());
    }

    #[test]
    fn bins_hold_what_fits_and_keys_spread() {
        let entries: Vec<Entry> = (0..10u8).map(|i| ([i; 32], vec![i; 40])).collect();
        let bin = encode_bin(&entries, 3072).unwrap();
        let mut padded = bin.clone();
        padded.resize(3072, 0);
        assert_eq!(decode_bin(&padded).unwrap(), entries);
        assert_eq!(find(&[3; 32], &entries, &[]), Some(&[3u8; 40][..]));
        assert!(find(&[200; 32], &entries, &[]).is_none());
        assert!(encode_bin(&entries, bin.len() - 1).is_none());
        // buckets take the key's top bits; bins spread keys evenly
        assert_eq!(bucket_of(&[0xff; 32], 8), 7);
        assert_eq!(bucket_of(&[0x20; 32], 8), 1);
        assert_eq!(bucket_of(&[0xff; 32], 1), 0);
        assert_eq!(bucket_of(&[0xff; 32], 1430), 1429);
        assert_eq!(bucket_of(&[0; 32], 1430), 0);
        // keys spread evenly over any number of buckets
        let mut counts = vec![0usize; 5];
        for i in 0..10_000u32 {
            counts[bucket_of(&keccak(&i.to_be_bytes()), 5) as usize] += 1;
        }
        assert!(counts.iter().all(|&c| (1800..2200).contains(&c)), "{counts:?}");
        let mut counts = vec![0usize; 16];
        for i in 0..16_000u32 {
            counts[bin_of(&[1; 32], 0, 0, &keccak(&i.to_be_bytes()), 16)] += 1;
        }
        assert!(counts.iter().all(|&c| (800..1200).contains(&c)), "{counts:?}");
        assert_ne!(bin_of(&[1; 32], 0, 0, &[5; 32], 1 << 20), bin_of(&[1; 32], 0, 1, &[5; 32], 1 << 20));
        assert_ne!(holdings_key(&[1; 20], 0), holdings_key(&[1; 20], 1));
    }
}
