//! Bubblegum's encodings: Borsh values, metadata and its hashes, leaf schemas and their hashes,
//! asset ids, and the account-compression events.

use alloy_primitives::{B256, keccak256};

/// A cursor over Borsh-encoded bytes; every read fails (`None`) past the end.
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub const fn position(&self) -> usize {
        self.at
    }

    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(out)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    pub fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_le_bytes(b.try_into().expect("2 bytes")))
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.bytes(4).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.bytes(8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    pub fn key(&mut self) -> Option<[u8; 32]> {
        self.bytes(32).map(|b| b.try_into().expect("32 bytes"))
    }

    pub fn option<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.u8()? {
            0 => Some(None),
            1 => read(self).map(Some),
            _ => None,
        }
    }

    pub fn string(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        // a name is UTF-8 by the program's rules; keep exactly what was minted either way
        Some(String::from_utf8_lossy(self.bytes(n)?).into_owned())
    }

    /// A string's raw bytes (its hash covers exactly these, NUL padding included).
    pub fn string_bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.bytes(n)?.to_vec())
    }

    pub fn vec<T>(&mut self, mut read: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let n = self.u32()? as usize;
        // each element takes at least a byte: a count past the data is malformed
        if n > self.data.len().saturating_sub(self.at) {
            return None;
        }
        (0..n).map(|_| read(self)).collect()
    }
}

/// Borsh output.
#[derive(Default)]
pub(super) struct Writer(pub(super) Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn string(&mut self, s: &[u8]) {
        self.u32(s.len() as u32);
        self.bytes(s);
    }
    fn option<T>(&mut self, v: Option<&T>, write: impl FnOnce(&mut Self, &T)) {
        match v {
            None => self.u8(0),
            Some(x) => {
                self.u8(1);
                write(self, x);
            }
        }
    }
}

/// A creator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Creator {
    pub address: [u8; 32],
    pub verified: bool,
    pub share: u8,
}

fn read_creator(r: &mut Reader<'_>) -> Option<Creator> {
    Some(Creator { address: r.key()?, verified: r.bool()?, share: r.u8()? })
}

fn write_creators(w: &mut Writer, creators: &[Creator]) {
    w.u32(creators.len() as u32);
    for c in creators {
        w.bytes(&c.address);
        w.bool(c.verified);
        w.u8(c.share);
    }
}

/// `Uses`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uses {
    pub method: u8,
    pub remaining: u64,
    pub total: u64,
}

/// A compressed NFT's metadata, V1's `MetadataArgs` or V2's `MetadataArgsV2`. The fields only one
/// version has are `None`/empty in the other; strings keep their raw bytes, which the data hash
/// covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub name: Vec<u8>,
    pub symbol: Vec<u8>,
    pub uri: Vec<u8>,
    pub seller_fee_basis_points: u16,
    pub primary_sale_happened: bool,
    pub is_mutable: bool,
    /// V1 only.
    pub edition_nonce: Option<u8>,
    pub token_standard: Option<u8>,
    /// V1: (key, verified); V2: (key, true) for a collection.
    pub collection: Option<([u8; 32], bool)>,
    /// V1 only.
    pub uses: Option<Uses>,
    /// V1 only (0 Original, 1 Token2022).
    pub token_program_version: u8,
    pub creators: Vec<Creator>,
}

/// A tree's schema version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    V1,
    V2,
}

impl Metadata {
    /// Reads V1's `MetadataArgs`.
    pub fn read_v1(r: &mut Reader<'_>) -> Option<Self> {
        let name = r.string_bytes()?;
        let symbol = r.string_bytes()?;
        let uri = r.string_bytes()?;
        let seller_fee_basis_points = r.u16()?;
        let primary_sale_happened = r.bool()?;
        let is_mutable = r.bool()?;
        let edition_nonce = r.option(Reader::u8)?;
        let token_standard = r.option(Reader::u8)?;
        let collection = r.option(|r| {
            let verified = r.bool()?;
            Some((r.key()?, verified))
        })?;
        let uses = r.option(|r| Some(Uses { method: r.u8()?, remaining: r.u64()?, total: r.u64()? }))?;
        let token_program_version = r.u8()?;
        let creators = r.vec(read_creator)?;
        Some(Self {
            name,
            symbol,
            uri,
            seller_fee_basis_points,
            primary_sale_happened,
            is_mutable,
            edition_nonce,
            token_standard,
            collection,
            uses,
            token_program_version,
            creators,
        })
    }

    /// Reads V2's `MetadataArgsV2`.
    pub fn read_v2(r: &mut Reader<'_>) -> Option<Self> {
        let name = r.string_bytes()?;
        let symbol = r.string_bytes()?;
        let uri = r.string_bytes()?;
        let seller_fee_basis_points = r.u16()?;
        let primary_sale_happened = r.bool()?;
        let is_mutable = r.bool()?;
        let token_standard = r.option(Reader::u8)?;
        let creators = r.vec(read_creator)?;
        let collection = r.option(Reader::key)?.map(|k| (k, true));
        Some(Self {
            name,
            symbol,
            uri,
            seller_fee_basis_points,
            primary_sale_happened,
            is_mutable,
            edition_nonce: None,
            token_standard,
            collection,
            uses: None,
            token_program_version: 0,
            creators,
        })
    }

    pub fn read(version: Version, r: &mut Reader<'_>) -> Option<Self> {
        match version {
            Version::V1 => Self::read_v1(r),
            Version::V2 => Self::read_v2(r),
        }
    }

    /// The Borsh encoding the data hash covers.
    pub fn encode(&self, version: Version) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(&self.name);
        w.string(&self.symbol);
        w.string(&self.uri);
        w.u16(self.seller_fee_basis_points);
        w.bool(self.primary_sale_happened);
        w.bool(self.is_mutable);
        match version {
            Version::V1 => {
                w.option(self.edition_nonce.as_ref(), |w, v| w.u8(*v));
                w.option(self.token_standard.as_ref(), |w, v| w.u8(*v));
                w.option(self.collection.as_ref(), |w, (key, verified)| {
                    w.bool(*verified);
                    w.bytes(key);
                });
                w.option(self.uses.as_ref(), |w, u| {
                    w.u8(u.method);
                    w.u64(u.remaining);
                    w.u64(u.total);
                });
                w.u8(self.token_program_version);
                write_creators(&mut w, &self.creators);
            }
            Version::V2 => {
                w.option(self.token_standard.as_ref(), |w, v| w.u8(*v));
                write_creators(&mut w, &self.creators);
                w.option(self.collection.as_ref(), |w, (key, _)| w.bytes(key));
            }
        }
        w.0
    }

    /// The leaf's `data_hash` of this metadata.
    pub fn data_hash(&self, version: Version) -> B256 {
        let inner = keccak256(self.encode(version));
        let mut buf = inner.to_vec();
        buf.extend_from_slice(&self.seller_fee_basis_points.to_le_bytes());
        keccak256(buf)
    }

    /// The leaf's `creator_hash` of this metadata's creators.
    pub fn creator_hash(&self) -> B256 {
        creator_hash(&self.creators)
    }

    /// `update_args` applied.
    pub fn updated(&self, update: &UpdateArgs) -> Self {
        let mut m = self.clone();
        if let Some(v) = &update.name {
            m.name.clone_from(v);
        }
        if let Some(v) = &update.symbol {
            m.symbol.clone_from(v);
        }
        if let Some(v) = &update.uri {
            m.uri.clone_from(v);
        }
        if let Some(v) = &update.creators {
            m.creators.clone_from(v);
        }
        if let Some(v) = update.seller_fee_basis_points {
            m.seller_fee_basis_points = v;
        }
        if let Some(v) = update.primary_sale_happened {
            m.primary_sale_happened = v;
        }
        if let Some(v) = update.is_mutable {
            m.is_mutable = v;
        }
        m
    }
}

pub fn creator_hash(creators: &[Creator]) -> B256 {
    let mut buf = Vec::with_capacity(creators.len() * 34);
    for c in creators {
        buf.extend_from_slice(&c.address);
        buf.push(u8::from(c.verified));
        buf.push(c.share);
    }
    keccak256(buf)
}

/// `UpdateArgs`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateArgs {
    pub name: Option<Vec<u8>>,
    pub symbol: Option<Vec<u8>>,
    pub uri: Option<Vec<u8>>,
    pub creators: Option<Vec<Creator>>,
    pub seller_fee_basis_points: Option<u16>,
    pub primary_sale_happened: Option<bool>,
    pub is_mutable: Option<bool>,
}

impl UpdateArgs {
    pub fn read(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            name: r.option(Reader::string_bytes)?,
            symbol: r.option(Reader::string_bytes)?,
            uri: r.option(Reader::string_bytes)?,
            creators: r.option(|r| r.vec(read_creator))?,
            seller_fee_basis_points: r.option(Reader::u16)?,
            primary_sale_happened: r.option(Reader::bool)?,
            is_mutable: r.option(Reader::bool)?,
        })
    }
}

/// K(empty input): an empty creator list's hash and V2's default asset data hash.
#[cfg(test)]
pub(super) fn empty_hash() -> B256 {
    keccak256([])
}

/// A V2 leaf's `collection_hash`.
pub(super) fn collection_hash(collection: Option<&[u8; 32]>) -> B256 {
    keccak256(collection.copied().unwrap_or([0; 32]))
}

/// A leaf schema. V1 leaves carry no collection hash, asset data hash or flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub version: Version,
    pub id: [u8; 32],
    pub owner: [u8; 32],
    pub delegate: [u8; 32],
    pub nonce: u64,
    pub data_hash: B256,
    pub creator_hash: B256,
    pub collection_hash: B256,
    pub asset_data_hash: B256,
    pub flags: u8,
}

impl Leaf {
    /// The leaf's hash, as the tree stores it.
    pub fn hash(&self) -> B256 {
        let mut buf = Vec::with_capacity(234);
        buf.push(match self.version {
            Version::V1 => 1,
            Version::V2 => 2,
        });
        buf.extend_from_slice(&self.id);
        buf.extend_from_slice(&self.owner);
        buf.extend_from_slice(&self.delegate);
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(self.data_hash.as_slice());
        buf.extend_from_slice(self.creator_hash.as_slice());
        if self.version == Version::V2 {
            buf.extend_from_slice(self.collection_hash.as_slice());
            buf.extend_from_slice(self.asset_data_hash.as_slice());
            buf.push(self.flags);
        }
        keccak256(buf)
    }

    /// Reads a Borsh `LeafSchema`: a version tag, then the fields.
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let version = match r.u8()? {
            0 => Version::V1,
            1 => Version::V2,
            _ => return None,
        };
        let id = r.key()?;
        let owner = r.key()?;
        let delegate = r.key()?;
        let nonce = r.u64()?;
        let data_hash = B256::from(r.key()?);
        let creator_hash = B256::from(r.key()?);
        let (collection_hash, asset_data_hash, flags) = match version {
            Version::V1 => (B256::ZERO, B256::ZERO, 0),
            Version::V2 => (B256::from(r.key()?), B256::from(r.key()?), r.u8()?),
        };
        Some(Self { version, id, owner, delegate, nonce, data_hash, creator_hash, collection_hash, asset_data_hash, flags })
    }
}

/// Bubblegum's leaf schema event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafEvent {
    pub leaf: Leaf,
    pub leaf_hash: B256,
}

/// A change log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeLog {
    pub tree: [u8; 32],
    /// The new nodes from the leaf up to the root.
    pub path: Vec<B256>,
    pub seq: u64,
    pub index: u32,
}

impl ChangeLog {
    /// The new leaf (path entry 0).
    pub fn leaf(&self) -> Option<B256> {
        self.path.first().copied()
    }
}

/// An account-compression event, as a noop instruction carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    ChangeLog(ChangeLog),
    Leaf(LeafEvent),
    /// Application data that isn't Bubblegum's leaf schema event.
    OtherApplicationData,
}

impl Event {
    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader::new(data);
        let variant = r.u8()?;
        if r.u8()? != 0 {
            return None; // only version V1 of either variant exists
        }
        match variant {
            0 => {
                let tree = r.key()?;
                let path = r.vec(|r| {
                    let node = B256::from(r.key()?);
                    r.u32()?; // the node's number, derivable from the index
                    Some(node)
                })?;
                let seq = r.u64()?;
                let index = r.u32()?;
                Some(Self::ChangeLog(ChangeLog { tree, path, seq, index }))
            }
            1 => {
                let n = r.u32()? as usize;
                let app = r.bytes(n)?;
                let mut a = Reader::new(app);
                if a.u8()? != 1 {
                    return Some(Self::OtherApplicationData); // not a LeafSchemaEvent
                }
                let version = a.u8()?;
                let Some(leaf) = Leaf::read(&mut a) else { return Some(Self::OtherApplicationData) };
                if version > 1 {
                    return Some(Self::OtherApplicationData);
                }
                let leaf_hash = B256::from(a.key()?);
                Some(Self::Leaf(LeafEvent { leaf, leaf_hash }))
            }
            _ => None,
        }
    }
}

/// A program address, as Solana derives one.
pub(super) fn program_address(seeds: &[&[u8]], program: &[u8; 32]) -> [u8; 32] {
    solana_pubkey::Pubkey::find_program_address(seeds, &solana_pubkey::Pubkey::new_from_array(*program)).0.to_bytes()
}

/// A compressed NFT's asset id: the program address of `"asset"`, its tree and its nonce.
pub fn asset_id(tree: &[u8; 32], nonce: u64) -> [u8; 32] {
    program_address(&[b"asset", tree, &nonce.to_le_bytes()], &super::BUBBLEGUM_PROGRAM)
}
