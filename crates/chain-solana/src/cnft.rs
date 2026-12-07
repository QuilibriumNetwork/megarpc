//! Compressed NFTs (Metaplex Bubblegum), indexed from transactions. Their leaves live in concurrent
//! Merkle trees, not accounts, so the index reads them from the transactions that change them.
//! Agave hands the plugin each transaction a bank executes ([`Transaction::from_replica`] keeps the
//! successful ones that involve Bubblegum's program); they wait, as account writes do, until their
//! bank is rooted, then [`apply`] runs over each rooted slot's transactions in block order.
//!
//! Rows (beside the token rows of [`crate::index`]):
//! - `sC` ‖ asset id → the asset (leaf fields, status, tree and nonce, and its metadata's names
//!   and collection as far as transactions have shown them);
//! - `sc` ‖ owner ‖ asset id → nothing: the assets an owner holds (not burnt or decompressed);
//! - `sQ` ‖ tree → its schema version, the last change log's sequence number applied, and whether
//!   a change was missed.
//!
//! Coverage: the store starts at the node's snapshot, and only transactions say who holds a
//! compressed NFT, so an asset appears once a transaction after the start touches it (a mint,
//! transfer, delegation, metadata change, burn...); one untouched since the start isn't known.

mod decode;

use agave_geyser_plugin_interface::geyser_plugin_interface::ReplicaTransactionInfoV4;
use alloy_primitives::{B256, hex};
use megarpc_types::StateWrite;

pub use decode::{ChangeLog, Creator, Event, Leaf, LeafEvent, Metadata, UpdateArgs, Version, asset_id, creator_hash};
use decode::{Reader, collection_hash};

use crate::index::Step;

/// Bubblegum's program id (`BGUMAp9Gq7iTEuizy4pqaxsTyUCBK68MDfK752saRPUY`).
pub const BUBBLEGUM_PROGRAM: [u8; 32] = hex!("988b80eb79352869b224745f59ddbf8a2658ca13dc68812126351cae07c1a5a5");

mod rows {
    pub(super) const ASSET: &[u8] = b"sC";
    pub(super) const HELD: &[u8] = b"sc";
    pub(super) const TREE: &[u8] = b"sQ";
}

// --- what the plugin keeps of a transaction --------------------------------------------------------

/// An instruction as its transaction compiles it: the program and accounts as indexes into the
/// transaction's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub program: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
    /// Its invocation depth (1 for a top-level instruction); `None` for an inner instruction of a
    /// transaction recorded before the runtime kept them.
    pub stack_height: Option<u32>,
}

impl Instruction {
    fn from_compiled(ix: &solana_message::compiled_instruction::CompiledInstruction, stack_height: Option<u32>) -> Self {
        Self { program: ix.program_id_index, accounts: ix.accounts.clone(), data: ix.data.clone(), stack_height }
    }
}

/// A successful transaction that involved Bubblegum, as the index reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// Its position in its block.
    pub index: usize,
    pub signature: [u8; 64],
    /// Its account keys in the order its instructions index them: the message's own, then (version
    /// 0) those loaded from lookup tables, writable before read-only.
    pub keys: Vec<[u8; 32]>,
    /// Its top-level instructions.
    pub instructions: Vec<Instruction>,
    /// The instructions each top-level instruction invoked (by the top-level instruction's
    /// index), in the order they ran.
    pub inner: Vec<(u8, Vec<Instruction>)>,
}

impl Transaction {
    /// What the index needs of a transaction Agave executed, if it succeeded and involved
    /// Bubblegum (any instruction, top-level or invoked, names its program among the keys).
    pub fn from_replica(info: &ReplicaTransactionInfoV4<'_>) -> Option<Self> {
        if info.is_vote || info.transaction_status_meta.status.is_err() {
            return None;
        }
        let message = &info.transaction.message;
        let loaded = info.transaction_status_meta.loaded_addresses;
        let keys: Vec<[u8; 32]> = message
            .static_account_keys()
            .iter()
            .chain(&loaded.writable)
            .chain(&loaded.readonly)
            .map(|k| k.to_bytes())
            .collect();
        if !keys.contains(&BUBBLEGUM_PROGRAM) {
            return None;
        }
        let inner = info
            .transaction_status_meta
            .inner_instructions
            .unwrap_or_default()
            .iter()
            .map(|set| {
                let ixs = set.instructions.iter().map(|i| Instruction::from_compiled(i.instruction, i.stack_height)).collect();
                (set.index, ixs)
            })
            .collect();
        Some(Self {
            index: info.index,
            signature: <[u8; 64]>::from(*info.signature),
            keys,
            instructions: message.instructions().iter().map(|i| Instruction::from_compiled(i, Some(1))).collect(),
            inner,
        })
    }
}

// --- instructions ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    MintV1,
    MintToCollectionV1,
    MintV2,
    Transfer,
    TransferV2,
    Delegate,
    DelegateV2,
    DelegateAndFreezeV2,
    ThawAndRevokeV2,
    FreezeV2,
    ThawV2,
    SetNonTransferableV2,
    Burn,
    BurnV2,
    Redeem,
    CancelRedeem,
    DecompressV1,
    VerifyCreator,
    UnverifyCreator,
    VerifyCreatorV2,
    UnverifyCreatorV2,
    VerifyCollection,
    UnverifyCollection,
    SetAndVerifyCollection,
    SetCollectionV2,
    UpdateMetadata,
    UpdateMetadataV2,
    UpdateAssetDataV2,
    CreateTree,
    CreateTreeV2,
    CloseTreeV2,
}

/// An instruction the index reads: its discriminator, kind, and the account positions of its tree,
/// log wrapper (noop) and compression program.
type InstructionShape = ([u8; 8], Kind, Option<usize>, usize, Option<usize>);

/// Each instruction the index reads.
const INSTRUCTIONS: &[InstructionShape] = &[
    (hex!("9162c076b8937668"), Kind::MintV1, Some(3), 6, Some(7)),
    (hex!("9912b22fc59e560f"), Kind::MintToCollectionV1, Some(3), 12, Some(13)),
    (hex!("78791792ad6ec7cd"), Kind::MintV2, Some(6), 9, Some(10)),
    (hex!("a334c8e78c0345ba"), Kind::Transfer, Some(4), 5, Some(6)),
    (hex!("772806ebeaddf831"), Kind::TransferV2, Some(6), 8, Some(9)),
    (hex!("5a934bb255580489"), Kind::Delegate, Some(4), 5, Some(6)),
    (hex!("5f577d8cb58380e3"), Kind::DelegateV2, Some(5), 6, Some(7)),
    (hex!("11e523dabef1fa7b"), Kind::DelegateAndFreezeV2, Some(5), 6, Some(7)),
    (hex!("56d6be25a7041c74"), Kind::ThawAndRevokeV2, Some(4), 5, Some(6)),
    (hex!("c897f46610c3ff03"), Kind::FreezeV2, Some(5), 7, Some(8)),
    (hex!("6085655d52dc92bf"), Kind::ThawV2, Some(5), 7, Some(8)),
    (hex!("b58dce3af2c798a8"), Kind::SetNonTransferableV2, Some(5), 7, Some(8)),
    (hex!("746e1d386bdb2a5d"), Kind::Burn, Some(3), 4, Some(5)),
    (hex!("73d222f0e88fb710"), Kind::BurnV2, Some(5), 8, Some(9)),
    (hex!("b80c569546c461e1"), Kind::Redeem, Some(3), 5, Some(6)),
    (hex!("6f4ce83227af30f2"), Kind::CancelRedeem, Some(2), 4, Some(5)),
    (hex!("36554c46e4faa451"), Kind::DecompressV1, None, 12, None),
    (hex!("34116084470455c2"), Kind::VerifyCreator, Some(3), 6, Some(7)),
    (hex!("6bb2392769737098"), Kind::UnverifyCreator, Some(3), 6, Some(7)),
    (hex!("558a8c2a16f17666"), Kind::VerifyCreatorV2, Some(5), 6, Some(7)),
    (hex!("ae701d8ee664ef07"), Kind::UnverifyCreatorV2, Some(5), 6, Some(7)),
    (hex!("387165fd4f377aa9"), Kind::VerifyCollection, Some(3), 12, Some(13)),
    (hex!("fafb2a6a2989baa8"), Kind::UnverifyCollection, Some(3), 12, Some(13)),
    (hex!("ebf279d89eeab4ea"), Kind::SetAndVerifyCollection, Some(3), 12, Some(13)),
    (hex!("e5233d5b0f0e63a0"), Kind::SetCollectionV2, Some(6), 10, Some(11)),
    (hex!("aab62bef614ee1ba"), Kind::UpdateMetadata, Some(8), 9, Some(10)),
    (hex!("2b67592a79f23e48"), Kind::UpdateMetadataV2, Some(5), 7, Some(8)),
    (hex!("3b386f2b5f0e0b3d"), Kind::UpdateAssetDataV2, Some(5), 7, Some(8)),
    (hex!("a553888e59ca2fdc"), Kind::CreateTree, Some(1), 4, Some(5)),
    (hex!("37635fd78ecbe3cd"), Kind::CreateTreeV2, Some(1), 4, Some(5)),
    (hex!("2dac065e1c5a9d46"), Kind::CloseTreeV2, Some(2), 6, Some(5)),
];

impl Kind {
    const fn version(self) -> Version {
        match self {
            Self::MintV1
            | Self::MintToCollectionV1
            | Self::Transfer
            | Self::Delegate
            | Self::Burn
            | Self::Redeem
            | Self::CancelRedeem
            | Self::DecompressV1
            | Self::VerifyCreator
            | Self::UnverifyCreator
            | Self::VerifyCollection
            | Self::UnverifyCollection
            | Self::SetAndVerifyCollection
            | Self::UpdateMetadata
            | Self::CreateTree => Version::V1,
            _ => Version::V2,
        }
    }

    /// Whether it appends a new leaf.
    const fn is_mint(self) -> bool {
        matches!(self, Self::MintV1 | Self::MintToCollectionV1 | Self::MintV2)
    }

    /// Whether it empties its leaf (and emits no leaf schema event).
    const fn empties(self) -> bool {
        matches!(self, Self::Burn | Self::BurnV2 | Self::Redeem)
    }
}

/// An instruction's account, `None` for an optional one passed as absent (the Bubblegum id).
fn optional(accounts: &[[u8; 32]], at: usize) -> Option<[u8; 32]> {
    accounts.get(at).copied().filter(|k| *k != BUBBLEGUM_PROGRAM)
}

/// A decoded Bubblegum invocation's arguments, as far as the index uses them.
#[derive(Debug, Default)]
struct Args {
    nonce: Option<u64>,
    /// The current (or, for mints, new) metadata the instruction carries.
    metadata: Option<Metadata>,
    update: Option<UpdateArgs>,
    /// `set_and_verify_collection`'s collection.
    collection: Option<[u8; 32]>,
}

fn leaf_proof_block(r: &mut Reader<'_>) -> Option<u64> {
    r.key()?; // root
    r.key()?; // data_hash
    r.key()?; // creator_hash
    let nonce = r.u64()?;
    r.u32()?; // index (= nonce)
    Some(nonce)
}

fn v2_leaf_block(r: &mut Reader<'_>, with_collection_hash: bool) -> Option<u64> {
    r.key()?;
    r.key()?;
    r.key()?;
    if with_collection_hash {
        r.option(Reader::key)?;
    }
    r.option(Reader::key)?; // asset_data_hash
    r.option(Reader::u8)?; // flags
    let nonce = r.u64()?;
    r.u32()?;
    Some(nonce)
}

/// `root`, `asset_data_hash`, `flags`, `nonce`, `index`: the V2 creator, collection and metadata
/// instructions' leading arguments.
fn v2_short_block(r: &mut Reader<'_>) -> Option<u64> {
    r.key()?;
    r.option(Reader::key)?;
    r.option(Reader::u8)?;
    let nonce = r.u64()?;
    r.u32()?;
    Some(nonce)
}

fn decode_args(kind: Kind, data: &[u8]) -> Option<Args> {
    let mut r = Reader::new(data);
    let mut a = Args::default();
    let v = kind.version();
    match kind {
        Kind::MintV1 | Kind::MintToCollectionV1 | Kind::MintV2 | Kind::DecompressV1 => a.metadata = Some(Metadata::read(v, &mut r)?),
        Kind::Transfer | Kind::Delegate | Kind::Burn | Kind::Redeem => a.nonce = Some(leaf_proof_block(&mut r)?),
        Kind::TransferV2 | Kind::FreezeV2 | Kind::ThawV2 | Kind::SetNonTransferableV2 | Kind::BurnV2 => {
            a.nonce = Some(v2_leaf_block(&mut r, false)?);
        }
        Kind::DelegateV2 | Kind::DelegateAndFreezeV2 | Kind::ThawAndRevokeV2 => a.nonce = Some(v2_leaf_block(&mut r, true)?),
        Kind::CancelRedeem => {
            r.key()?;
        }
        Kind::VerifyCreator | Kind::UnverifyCreator | Kind::VerifyCollection | Kind::UnverifyCollection => {
            a.nonce = Some(leaf_proof_block(&mut r)?);
            a.metadata = Some(Metadata::read_v1(&mut r)?);
        }
        Kind::SetAndVerifyCollection => {
            a.nonce = Some(leaf_proof_block(&mut r)?);
            a.metadata = Some(Metadata::read_v1(&mut r)?);
            a.collection = Some(r.key()?);
        }
        Kind::VerifyCreatorV2 | Kind::UnverifyCreatorV2 | Kind::SetCollectionV2 => {
            a.nonce = Some(v2_short_block(&mut r)?);
            a.metadata = Some(Metadata::read_v2(&mut r)?);
        }
        Kind::UpdateMetadata => {
            r.key()?;
            a.nonce = Some(r.u64()?);
            r.u32()?;
            a.metadata = Some(Metadata::read_v1(&mut r)?);
            a.update = Some(UpdateArgs::read(&mut r)?);
        }
        Kind::UpdateMetadataV2 => {
            a.nonce = Some(v2_short_block(&mut r)?);
            a.metadata = Some(Metadata::read_v2(&mut r)?);
            a.update = Some(UpdateArgs::read(&mut r)?);
        }
        Kind::UpdateAssetDataV2 => {
            r.key()?;
            r.key()?;
            r.key()?;
            r.option(Reader::key)?;
            r.option(Reader::u8)?;
            a.nonce = Some(r.u64()?);
        }
        Kind::CreateTree | Kind::CreateTreeV2 | Kind::CloseTreeV2 => {}
    }
    Some(a)
}

// --- locating invocations and their events -------------------------------------------

/// An instruction with its program and accounts resolved.
struct Entry<'a> {
    program: [u8; 32],
    accounts: Vec<[u8; 32]>,
    data: &'a [u8],
    height: Option<u32>,
}

fn resolve<'a>(keys: &[[u8; 32]], ix: &'a Instruction) -> Option<Entry<'a>> {
    Some(Entry {
        program: *keys.get(usize::from(ix.program))?,
        accounts: ix.accounts.iter().map(|a| keys.get(usize::from(*a)).copied()).collect::<Option<_>>()?,
        data: &ix.data,
        height: ix.stack_height,
    })
}

/// A Bubblegum invocation and the events that belong to it.
struct Invocation<'a> {
    kind: Kind,
    accounts: Vec<[u8; 32]>,
    args: &'a [u8],
    leaf: Option<LeafEvent>,
    change: Option<ChangeLog>,
}

/// Bubblegum's invocations in one top-level instruction's group (the instruction, then what it
/// invoked), each with its events.
fn invocations<'a>(group: &[Entry<'a>]) -> Vec<Invocation<'a>> {
    let with_heights = group.iter().skip(1).all(|e| e.height.is_some());
    let mut out = Vec::new();
    for (p, e) in group.iter().enumerate() {
        if e.program != BUBBLEGUM_PROGRAM || e.data.len() < 8 {
            continue;
        }
        let Some(&(_, kind, tree_at, wrapper_at, compression_at)) =
            INSTRUCTIONS.iter().find(|(d, ..)| *d == e.data[..8])
        else {
            continue; // an instruction that changes no leaf, or an unknown one
        };
        let wrapper = e.accounts.get(wrapper_at).copied();
        let compression = compression_at.and_then(|at| e.accounts.get(at).copied());
        let tree = tree_at.and_then(|at| e.accounts.get(at).copied());
        let decodes = |d: &Entry<'_>| (Some(d.program) == wrapper).then(|| Event::decode(d.data)).flatten();
        let (mut leaf, mut change) = (None, None);
        if with_heights {
            let h = if p == 0 { 1 } else { e.height.unwrap_or(1) };
            let mut parent = None;
            for d in group[p + 1..].iter().take_while(|d| d.height.unwrap_or(0) > h) {
                let dh = d.height.unwrap_or(0);
                if dh == h + 1 {
                    parent = Some(d.program);
                    if leaf.is_none()
                        && let Some(Event::Leaf(l)) = decodes(d)
                    {
                        leaf = Some(l);
                    }
                } else if dh == h + 2
                    && change.is_none()
                    && parent.is_some()
                    && parent == compression
                    && let Some(Event::ChangeLog(c)) = decodes(d)
                {
                    change = Some(c);
                }
            }
        } else {
            let window = if p == 0 {
                &group[1..]
            } else {
                let end = group[p + 1..].iter().position(|d| d.program == BUBBLEGUM_PROGRAM).map_or(group.len(), |i| p + 1 + i);
                &group[p + 1..end]
            };
            for d in window {
                match decodes(d) {
                    Some(Event::Leaf(l)) if leaf.is_none() => leaf = Some(l),
                    Some(Event::ChangeLog(c)) if change.is_none() && Some(c.tree) == tree => change = Some(c),
                    _ => {}
                }
            }
        }
        out.push(Invocation { kind, accounts: e.accounts.clone(), args: &e.data[8..], leaf, change });
    }
    out
}

// --- rows -------------------------------------------------------------------------------------------

const BURNT: u8 = 1;
const REDEEMED: u8 = 2;
const DECOMPRESSED: u8 = 4;

/// The names and collection of an asset's metadata, as far as the index has seen it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names {
    pub name: String,
    pub symbol: String,
    pub uri: String,
    /// The collection, and whether it is verified (a V2 collection always is).
    pub collection: Option<([u8; 32], bool)>,
}

impl From<&Metadata> for Names {
    fn from(m: &Metadata) -> Self {
        let s = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches('\0').to_owned();
        Self { name: s(&m.name), symbol: s(&m.symbol), uri: s(&m.uri), collection: m.collection }
    }
}

/// A compressed NFT as the store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub version: Version,
    pub tree: [u8; 32],
    pub nonce: u64,
    pub owner: [u8; 32],
    /// The leaf's delegate (equal to the owner for none).
    pub delegate: [u8; 32],
    pub burnt: bool,
    pub redeemed: bool,
    pub decompressed: bool,
    /// V2's leaf flags (bit 0 or 1 frozen, bit 2 non-transferable).
    pub flags: u8,
    pub data_hash: B256,
    pub creator_hash: B256,
    pub collection_hash: B256,
    pub asset_data_hash: B256,
    pub leaf_hash: B256,
    /// The change log sequence number of the asset's last change.
    pub seq: u64,
    /// Its metadata's names, once a transaction has shown them.
    pub names: Option<Names>,
}

impl Asset {
    /// Whether it is held: neither burnt nor decompressed (a redeemed one is still its owner's).
    pub const fn held(&self) -> bool {
        !self.burnt && !self.decompressed
    }

    pub const fn frozen(&self) -> bool {
        self.flags & 0b11 != 0
    }

    pub const fn non_transferable(&self) -> bool {
        self.flags & 0b100 != 0
    }

    fn from_leaf(leaf: &Leaf, tree: [u8; 32]) -> Self {
        Self {
            version: leaf.version,
            tree,
            nonce: leaf.nonce,
            owner: leaf.owner,
            delegate: leaf.delegate,
            burnt: false,
            redeemed: false,
            decompressed: false,
            flags: leaf.flags,
            data_hash: leaf.data_hash,
            creator_hash: leaf.creator_hash,
            collection_hash: leaf.collection_hash,
            asset_data_hash: leaf.asset_data_hash,
            leaf_hash: leaf.hash(),
            seq: 0,
            names: None,
        }
    }

    fn set_leaf(&mut self, leaf: &Leaf) {
        self.owner = leaf.owner;
        self.delegate = leaf.delegate;
        self.flags = leaf.flags;
        self.data_hash = leaf.data_hash;
        self.creator_hash = leaf.creator_hash;
        self.collection_hash = leaf.collection_hash;
        self.asset_data_hash = leaf.asset_data_hash;
        self.leaf_hash = leaf.hash();
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![
            u8::from(self.version == Version::V2),
            (if self.burnt { BURNT } else { 0 }) | (if self.redeemed { REDEEMED } else { 0 }) | (if self.decompressed { DECOMPRESSED } else { 0 }),
            self.flags,
        ];
        out.extend_from_slice(&self.tree);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.owner);
        out.extend_from_slice(&self.delegate);
        for h in [self.data_hash, self.creator_hash, self.collection_hash, self.asset_data_hash, self.leaf_hash] {
            out.extend_from_slice(h.as_slice());
        }
        out.extend_from_slice(&self.seq.to_le_bytes());
        if let Some(n) = &self.names {
            out.push(1);
            for s in [&n.name, &n.symbol, &n.uri] {
                let b = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
                out.extend_from_slice(&(b.len() as u16).to_le_bytes());
                out.extend_from_slice(b);
            }
            match n.collection {
                Some((key, verified)) => {
                    out.push(1);
                    out.extend_from_slice(&key);
                    out.push(u8::from(verified));
                }
                None => out.push(0),
            }
        }
        out
    }

    fn decode(v: &[u8]) -> Option<Self> {
        let mut r = Reader::new(v);
        let version = if r.u8()? == 1 { Version::V2 } else { Version::V1 };
        let status = r.u8()?;
        let flags = r.u8()?;
        let tree = r.key()?;
        let nonce = r.u64()?;
        let owner = r.key()?;
        let delegate = r.key()?;
        let mut h = || r.key().map(B256::from);
        let (data_hash, creator_hash, collection_hash, asset_data_hash, leaf_hash) = (h()?, h()?, h()?, h()?, h()?);
        let seq = r.u64()?;
        let names = match r.u8() {
            Some(1) => {
                let mut s = || {
                    let n = usize::from(r.u16()?);
                    Some(String::from_utf8_lossy(r.bytes(n)?).into_owned())
                };
                let (name, symbol, uri) = (s()?, s()?, s()?);
                let collection = match r.u8()? {
                    1 => Some((r.key()?, r.bool()?)),
                    _ => None,
                };
                Some(Names { name, symbol, uri, collection })
            }
            _ => None,
        };
        Some(Self {
            version,
            tree,
            nonce,
            owner,
            delegate,
            burnt: status & BURNT != 0,
            redeemed: status & REDEEMED != 0,
            decompressed: status & DECOMPRESSED != 0,
            flags,
            data_hash,
            creator_hash,
            collection_hash,
            asset_data_hash,
            leaf_hash,
            seq,
            names,
        })
    }
}

/// A tree as the store keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tree {
    pub version: Version,
    /// The last change log's sequence number applied.
    pub seq: u64,
    /// Whether the index has followed it since its creation.
    pub from_creation: bool,
    /// Whether a change to it was missed (its assets may be stale).
    pub gap: bool,
}

impl Tree {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![u8::from(self.version == Version::V2), u8::from(self.from_creation), u8::from(self.gap)];
        out.extend_from_slice(&self.seq.to_le_bytes());
        out
    }

    fn decode(v: &[u8]) -> Option<Self> {
        let mut r = Reader::new(v);
        let version = if r.u8()? == 1 { Version::V2 } else { Version::V1 };
        let from_creation = r.bool()?;
        let gap = r.bool()?;
        Some(Self { version, seq: r.u64()?, from_creation, gap })
    }
}

fn asset_key(id: &[u8; 32]) -> Vec<u8> {
    [rows::ASSET, id].concat()
}

fn held_key(owner: &[u8; 32], id: &[u8; 32]) -> Vec<u8> {
    [rows::HELD, owner, id].concat()
}

fn tree_key(tree: &[u8; 32]) -> Vec<u8> {
    [rows::TREE, tree].concat()
}

/// An asset, as the store holds it.
pub fn asset(store: &megarpc_store::HoldingsStore, id: &[u8; 32]) -> megarpc_store::Result<Option<Asset>> {
    Ok(store.state(&asset_key(id))?.and_then(|v| Asset::decode(&v)))
}

/// A tree, as the store holds it.
pub fn tree(store: &megarpc_store::HoldingsStore, tree: &[u8; 32]) -> megarpc_store::Result<Option<Tree>> {
    Ok(store.state(&tree_key(tree))?.and_then(|v| Tree::decode(&v)))
}

/// The compressed NFTs an owner holds.
pub fn held(store: &megarpc_store::HoldingsStore, owner: &[u8; 32]) -> megarpc_store::Result<Vec<[u8; 32]>> {
    let prefix = [rows::HELD, &owner[..]].concat();
    let mut out = Vec::new();
    store.scan_state(&prefix, |key, _| {
        if let Some(id) = key.get(prefix.len()..prefix.len() + 32) {
            out.push(id.try_into().expect("32 bytes"));
        }
        Ok(true)
    })?;
    Ok(out)
}

// --- applying -------------------------------------------------------------------------------

/// Why an invocation wasn't applied (logged; the rest of the transaction still applies).
#[derive(Debug, thiserror::Error)]
pub enum Skipped {
    #[error("its arguments don't decode")]
    Arguments,
    #[error("an account it names is missing")]
    Accounts,
    #[error("its events are missing or inconsistent: {0}")]
    Events(&'static str),
}

struct Applier<'s, 'a> {
    step: &'s mut Step<'a>,
    out: &'s mut Vec<StateWrite>,
}

impl Applier<'_, '_> {
    fn get_asset(&self, id: &[u8; 32]) -> megarpc_store::Result<Option<Asset>> {
        Ok(self.step.get(&asset_key(id))?.and_then(|v| Asset::decode(&v)))
    }

    /// Stores an asset, keeping the owner rows in step with who holds it.
    fn put_asset(&mut self, id: &[u8; 32], before: Option<&Asset>, after: &Asset) {
        let was = before.filter(|a| a.held()).map(|a| a.owner);
        let now = after.held().then_some(after.owner);
        if was != now {
            if let Some(o) = was {
                self.step.put(held_key(&o, id), None, self.out);
            }
            if let Some(o) = now {
                self.step.put(held_key(&o, id), Some(Vec::new()), self.out);
            }
        }
        self.step.put(asset_key(id), Some(after.encode()), self.out);
    }

    /// Records a change log against its tree, noting a missed change.
    fn note_change(&mut self, version: Version, change: &ChangeLog, creation: bool) -> megarpc_store::Result<()> {
        let key = tree_key(&change.tree);
        let tree = match (creation, self.step.get(&key)?.and_then(|v| Tree::decode(&v))) {
            (true, _) => Tree { version, seq: change.seq, from_creation: true, gap: false },
            (false, None) => Tree { version, seq: change.seq, from_creation: false, gap: false },
            (false, Some(t)) => {
                let gap = t.gap || change.seq != t.seq + 1;
                if change.seq != t.seq + 1 {
                    tracing::warn!(
                        tree = %bs58::encode(change.tree).into_string(),
                        last = t.seq,
                        seq = change.seq,
                        "a compressed NFT tree's change was missed: its assets may be stale"
                    );
                }
                Tree { version, seq: change.seq, from_creation: t.from_creation, gap }
            }
        };
        self.step.put(key, Some(tree.encode()), self.out);
        Ok(())
    }

    fn apply(&mut self, inv: &Invocation<'_>) -> megarpc_store::Result<Result<(), Skipped>> {
        let kind = inv.kind;
        let version = kind.version();
        let Some(args) = decode_args(kind, inv.args) else { return Ok(Err(Skipped::Arguments)) };
        let accounts = &inv.accounts;
        let at = |i: usize| accounts.get(i).copied();

        if kind == Kind::DecompressV1 {
            // no tree, no events: the asset becomes an SPL token whose mint is its id
            let (Some(id), Some(owner)) = (at(3), at(1)) else { return Ok(Err(Skipped::Accounts)) };
            let before = self.get_asset(&id)?;
            let mut a = match before.clone() {
                Some(a) => a,
                None => return Ok(Ok(())), // an asset the index never saw: the token index has it now
            };
            a.decompressed = true;
            a.redeemed = false;
            a.owner = owner;
            if let Some(m) = &args.metadata
                && m.data_hash(Version::V1) == a.data_hash
            {
                a.names = Some(m.into());
            }
            self.put_asset(&id, before.as_ref(), &a);
            return Ok(Ok(()));
        }

        let Some(change) = &inv.change else { return Ok(Err(Skipped::Events("no change log"))) };
        let tree = match accounts.get(INSTRUCTIONS.iter().find(|i| i.1 == kind).and_then(|i| i.2).unwrap_or(usize::MAX)) {
            Some(t) => *t,
            None => return Ok(Err(Skipped::Accounts)),
        };
        if change.tree != tree {
            return Ok(Err(Skipped::Events("the change log is another tree's")));
        }

        match kind {
            Kind::CreateTree | Kind::CreateTreeV2 => {
                self.note_change(version, change, true)?;
                return Ok(Ok(()));
            }
            Kind::CloseTreeV2 => {
                self.step.put(tree_key(&tree), None, self.out);
                return Ok(Ok(()));
            }
            _ => {}
        }

        // the asset: from the event for mints and cancel_redeem, else from the tree and nonce
        let id = match (&inv.leaf, args.nonce) {
            (Some(l), _) if kind.is_mint() || kind == Kind::CancelRedeem => l.leaf.id,
            (_, Some(nonce)) => asset_id(&tree, nonce),
            _ => return Ok(Err(Skipped::Arguments)),
        };

        if kind.empties() {
            if inv.leaf.is_some() || change.leaf() != Some(B256::ZERO) {
                return Ok(Err(Skipped::Events("an emptied leaf isn't empty")));
            }
            if u64::from(change.index) != args.nonce.unwrap_or(u64::MAX) {
                return Ok(Err(Skipped::Events("the change log's index isn't the nonce")));
            }
            self.note_change(version, change, false)?;
            let before = self.get_asset(&id)?;
            let mut a = before.clone().unwrap_or_else(|| {
                // an asset the index hadn't seen: what the instruction proves of it
                let owner_at = if kind == Kind::BurnV2 { 3 } else { 1 };
                let owner = at(owner_at).unwrap_or_default();
                let leaf = Leaf {
                    version,
                    id,
                    owner,
                    delegate: owner,
                    nonce: args.nonce.unwrap_or_default(),
                    data_hash: B256::ZERO,
                    creator_hash: B256::ZERO,
                    collection_hash: B256::ZERO,
                    asset_data_hash: B256::ZERO,
                    flags: 0,
                };
                Asset::from_leaf(&leaf, tree)
            });
            if kind == Kind::Redeem {
                a.redeemed = true;
            } else {
                a.burnt = true;
            }
            a.leaf_hash = B256::ZERO;
            a.seq = change.seq;
            self.put_asset(&id, before.as_ref(), &a);
            return Ok(Ok(()));
        }

        // every other leaf change carries the leaf as it now is
        let Some(event) = &inv.leaf else { return Ok(Err(Skipped::Events("no leaf schema event"))) };
        let leaf = &event.leaf;
        if leaf.version != version {
            return Ok(Err(Skipped::Events("the leaf's version isn't the instruction's")));
        }
        if leaf.hash() != event.leaf_hash || change.leaf() != Some(event.leaf_hash) {
            return Ok(Err(Skipped::Events("the leaf hash doesn't check")));
        }
        if leaf.id != id || asset_id(&tree, leaf.nonce) != id || u64::from(change.index) != leaf.nonce {
            return Ok(Err(Skipped::Events("the asset id doesn't check")));
        }
        self.note_change(version, change, false)?;

        // a mint replaces any record of its id (one of an earlier creation of the tree)
        let before = self.get_asset(&id)?;
        let mut a = match (&before, kind.is_mint()) {
            (Some(a), false) => {
                let mut a = a.clone();
                a.set_leaf(leaf);
                a
            }
            _ => Asset::from_leaf(leaf, tree),
        };
        a.seq = change.seq;
        if kind == Kind::CancelRedeem {
            a.redeemed = false;
        }

        // the metadata the instruction carries, as the program stores it for this kind
        let metadata = args.metadata.as_ref().map(|m| {
            let mut m = m.clone();
            match kind {
                Kind::MintToCollectionV1 => {
                    let key = at(8).unwrap_or_default();
                    m.collection = Some((key, true));
                }
                Kind::VerifyCreator | Kind::UnverifyCreator | Kind::VerifyCreatorV2 | Kind::UnverifyCreatorV2 => {
                    let creator = match kind {
                        Kind::VerifyCreator | Kind::UnverifyCreator => at(5),
                        _ => optional(accounts, 2).or_else(|| at(1)),
                    };
                    let verified = matches!(kind, Kind::VerifyCreator | Kind::VerifyCreatorV2);
                    for c in &mut m.creators {
                        if Some(c.address) == creator {
                            c.verified = verified;
                        }
                    }
                }
                Kind::VerifyCollection => m.collection = m.collection.map(|(k, _)| (k, true)),
                Kind::UnverifyCollection => m.collection = m.collection.map(|(k, _)| (k, false)),
                Kind::SetAndVerifyCollection => m.collection = args.collection.map(|k| (k, true)),
                Kind::SetCollectionV2 => m.collection = optional(accounts, 8).map(|k| (k, true)),
                Kind::UpdateMetadata | Kind::UpdateMetadataV2 => {
                    if let Some(u) = &args.update {
                        m = m.updated(u);
                    }
                }
                _ => {}
            }
            m
        });
        match metadata {
            // the event's data hash is the stored metadata's: keep names only when it checks
            Some(m) if m.data_hash(version) == leaf.data_hash => a.names = Some((&m).into()),
            Some(_) => {
                tracing::warn!(asset = %bs58::encode(id).into_string(), "a compressed NFT's metadata doesn't hash to its leaf");
                a.names = None;
            }
            None => {
                // a V2 instruction naming the asset's collection reveals it
                if version == Version::V2
                    && let Some(names) = &mut a.names
                {
                    names.collection =
                        if leaf.collection_hash == collection_hash(None) { None } else { names.collection };
                }
            }
        }
        self.put_asset(&id, before.as_ref(), &a);
        Ok(Ok(()))
    }
}

/// Applies a rooted transaction's Bubblegum invocations, in execution order, and says how many it
/// skipped (each logged with why).
pub fn apply(step: &mut Step<'_>, tx: &Transaction, out: &mut Vec<StateWrite>) -> megarpc_store::Result<usize> {
    let mut applier = Applier { step, out };
    let mut skipped = 0;
    for (i, outer) in tx.instructions.iter().enumerate() {
        let mut group: Vec<Entry<'_>> = Vec::new();
        let Some(e) = resolve(&tx.keys, outer) else { continue };
        group.push(e);
        if let Some((_, inner)) = tx.inner.iter().find(|(index, _)| usize::from(*index) == i) {
            for ix in inner {
                match resolve(&tx.keys, ix) {
                    Some(e) => group.push(e),
                    // an index past the keys: the transaction isn't what Agave executed
                    None => return Ok(skipped + 1),
                }
            }
        }
        for inv in invocations(&group) {
            if let Err(why) = applier.apply(&inv)? {
                skipped += 1;
                tracing::warn!(
                    signature = %bs58::encode(tx.signature).into_string(),
                    instruction = ?inv.kind,
                    %why,
                    "a Bubblegum instruction wasn't indexed"
                );
            }
        }
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests;
