//! What the private tables hold and where each record lives.
//!
//! - **Accounts**: key `keccak256(address)` (the node's own hashed-state key), value an
//!   [`AccountRecord`].
//! - **Holdings**: key `keccak256("megarpc-private/holdings" ‖ owner ‖ page)`, value a
//!   [`HoldingsPage`] of up to [`HOLDINGS_PER_PAGE`] token holdings and the owner's page count.
//!
//! A key's bucket is where its top 32 bits fall among the table's buckets (the only thing a lookup
//! reveals about it, about log2(buckets) bits). Inside
//! a bucket, records are grouped into bins by a salted hash; a bin is one PIR record. Records that
//! don't fit their bin go to the bucket's stash, which every answer for the bucket carries in the
//! clear (it is the same for everyone asking about that bucket).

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

impl TableKind {
    pub const ALL: [Self; 2] = [Self::Accounts, Self::Holdings];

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

/// The key of page `page` of `owner`'s holdings.
pub fn holdings_key(owner: &[u8; 20], page: u16) -> Key {
    let mut input = Vec::with_capacity(24 + 20 + 2);
    input.extend_from_slice(b"megarpc-private/holdings");
    input.extend_from_slice(owner);
    input.extend_from_slice(&page.to_be_bytes());
    keccak(&input)
}

/// The bucket a key is in.
pub fn bucket_of(key: &Key, buckets: u32) -> u32 {
    let top = u64::from(u32::from_be_bytes([key[0], key[1], key[2], key[3]]));
    ((top * u64::from(buckets.max(1))) >> 32) as u32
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

/// Pages an owner has at most: page numbers are 16 bits.
pub const MAX_HOLDINGS_PAGES: usize = u16::MAX as usize;

/// A token standard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HoldingKind {
    Erc20 = 1,
    Erc721 = 2,
    Erc1155 = 3,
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
}

/// A page of an owner's holdings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HoldingsPage {
    /// The owner's pages in all.
    pub pages: u16,
    pub holdings: Vec<Holding>,
}

impl HoldingsPage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.holdings.len() > HOLDINGS_PER_PAGE {
            return Err(Error::Encoding("too many holdings for a page"));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.pages.to_le_bytes());
        out.push(self.holdings.len() as u8);
        for h in &self.holdings {
            out.push(h.kind as u8);
            out.extend_from_slice(&h.token);
            put_number(&mut out, &h.id)?;
            match h.kind {
                HoldingKind::Erc721 => out.extend_from_slice(&h.acquired.to_le_bytes()),
                _ => put_number(&mut out, &h.amount)?,
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { bytes };
        let pages = r.u16()?;
        let n = r.u8()? as usize;
        if n > HOLDINGS_PER_PAGE {
            return Err(Error::Encoding("too many holdings for a page"));
        }
        let mut holdings = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = match r.u8()? {
                1 => HoldingKind::Erc20,
                2 => HoldingKind::Erc721,
                3 => HoldingKind::Erc1155,
                _ => return Err(Error::Encoding("unknown holding kind")),
            };
            let token = r.array()?;
            let id = r.number()?;
            let (amount, acquired) = match kind {
                HoldingKind::Erc721 => (Vec::new(), u64::from_le_bytes(r.array()?)),
                _ => (r.number()?, 0),
            };
            holdings.push(Holding { kind, token, id, amount, acquired });
        }
        if !r.bytes.is_empty() {
            return Err(Error::Encoding("trailing bytes"));
        }
        Ok(Self { pages, holdings })
    }

    /// Splits an owner's holdings (sorted) into pages, [`MAX_HOLDINGS_PAGES`] at most: an owner with
    /// more has the first that many pages' worth listed, where a page number past 16 bits would
    /// wrap onto page 0, which holds the page count.
    pub fn paginate(mut holdings: Vec<Holding>) -> Vec<Self> {
        holdings.sort();
        holdings.truncate(MAX_HOLDINGS_PAGES * HOLDINGS_PER_PAGE);
        let pages = holdings.len().div_ceil(HOLDINGS_PER_PAGE).max(1);
        let pages = u16::try_from(pages).expect("at most MAX_HOLDINGS_PAGES");
        let mut out: Vec<Self> =
            holdings.chunks(HOLDINGS_PER_PAGE).map(|c| Self { pages, holdings: c.to_vec() }).collect();
        if out.is_empty() {
            out.push(Self { pages: 1, holdings: Vec::new() });
        }
        out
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
            })
            .collect();
        let pages = HoldingsPage::paginate(holdings.clone());
        assert_eq!(pages.len(), 2);
        assert!(pages.iter().all(|p| p.pages == 2));
        let mut back = Vec::new();
        for p in &pages {
            let decoded = HoldingsPage::decode(&p.encode().unwrap()).unwrap();
            assert_eq!(&decoded, p);
            back.extend(decoded.holdings);
        }
        let mut sorted = holdings;
        sorted.sort();
        assert_eq!(back, sorted);
        assert_eq!(HoldingsPage::paginate(vec![]), vec![HoldingsPage { pages: 1, holdings: vec![] }]);
    }

    #[test]
    fn an_owner_past_the_page_numbers_keeps_its_first_pages() {
        let n = MAX_HOLDINGS_PAGES * HOLDINGS_PER_PAGE + 1;
        let holdings: Vec<Holding> = (0..n as u32)
            .map(|i| {
                let mut token = [0; 20];
                token[..4].copy_from_slice(&i.to_be_bytes());
                Holding { kind: HoldingKind::Erc20, token, id: vec![], amount: vec![1], acquired: 0 }
            })
            .collect();
        let pages = HoldingsPage::paginate(holdings);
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
