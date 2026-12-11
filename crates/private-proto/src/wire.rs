//! The private endpoint's messages (postcard-encoded, inside an [`crate::envelope`]).

use megarpc_pq_token::{Digest, Path, SpendProof};
use serde::{Deserialize, Serialize};

use crate::signed::Signed;
use crate::tables::{Key, TableKind, bin_of, bucket_of};
use crate::{Error, Result};

/// The private endpoint's protocol version.
pub const PROTOCOL_VERSION: u16 = 3;
/// Bytes per upload chunk of a registered query (the last chunk is zero-padded).
pub const UPLOAD_CHUNK: usize = 256 * 1024;
/// A pseudonym: random, chosen by the client per registration.
pub type Pseudonym = [u8; 32];

/// megarpc's settings for its private endpoint (signed, [`crate::signed::Context::ServerInfo`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub protocol: u16,
    /// The sntrup761 key requests are sealed to.
    pub kem_key: Vec<u8>,
    /// Unix seconds: fetch this again by then (the key rotates; the old one is still accepted
    /// for one more period).
    pub kem_valid_until: u64,
    /// Unix seconds.
    pub issued_at: u64,
    /// How long a registration lasts, in seconds.
    pub registration_ttl: u64,
    /// Lookups a registration allows.
    pub lookups_per_registration: u64,
    /// Leaves an issuance request carries (exactly).
    pub issuance_batch: u16,
    /// How long an issuance epoch stays open, in seconds.
    pub issuance_epoch_secs: u64,
    /// How long a token stays spendable after its epoch closes, in seconds.
    pub token_validity_secs: u64,
    /// The chains with private tables.
    pub chains: Vec<u64>,
}

/// A table's layout at an epoch (signed, [`crate::signed::Context::TableParams`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableParams {
    pub chain_id: u64,
    pub table: TableKind,
    /// Bumped when the table is laid out anew (a new shape or seed); every registration for it
    /// ends.
    pub epoch: u64,
    /// How many buckets.
    pub buckets: u32,
    /// The PIR parameters' header.
    pub pir: Vec<u8>,
    /// The digest databases' PIR parameters' header (each bucket's bin hashes,
    /// [`crate::tables::DIGEST_ARITY`] to a record).
    pub digest_pir: Vec<u8>,
    /// What bins are salted with.
    pub seed: [u8; 32],
    /// Each bucket's generation, bumped when that bucket alone is laid out anew (its bins
    /// overflowed its stash); registrations for that bucket end.
    pub generations: Vec<u32>,
    /// Bytes of stash an answer carries, padded.
    pub stash_bytes: u32,
    /// How its records are laid out ([`crate::tables::TableKind::records`] when it was built).
    pub records: u8,
}

/// Where a key is in a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    pub bucket: u32,
    pub generation: u32,
    pub bin: usize,
}

impl TableParams {
    pub fn pir_params(&self) -> Result<megarpc_pir::Params> {
        megarpc_pir::Query::params_from_header(&self.pir).map_err(|e| Error::Decode(e.to_string()))
    }

    pub fn buckets(&self) -> usize {
        self.buckets as usize
    }

    pub fn digest_params(&self) -> Result<megarpc_pir::Params> {
        megarpc_pir::Query::params_from_header(&self.digest_pir).map_err(|e| Error::Decode(e.to_string()))
    }

    /// Bytes of a registered item's query: the bin's, then its digest record's.
    pub fn query_bytes(&self) -> Result<usize> {
        Ok(self.pir_params()?.query_bytes() + self.digest_params()?.query_bytes())
    }

    /// Where `key` is.
    pub fn locate(&self, key: &Key) -> Result<Location> {
        let bins = self.pir_params()?.records();
        let bucket = bucket_of(key, self.buckets);
        let generation =
            *self.generations.get(bucket as usize).ok_or(Error::Decode("a generation per bucket".to_owned()))?;
        Ok(Location { bucket, generation, bin: bin_of(&self.seed, bucket, generation, key, bins) })
    }

    /// The registration item for `key`.
    pub fn item(&self, key: &Key) -> Result<ItemSpec> {
        let at = self.locate(key)?;
        Ok(ItemSpec { table: self.table, epoch: self.epoch, bucket: at.bucket, generation: at.generation })
    }
}

/// A table's state at a block (signed, [`crate::signed::Context::TableRoot`]): the Merkle root
/// over its buckets' roots. An answer carries the one for its block, and a path to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRoot {
    pub chain_id: u64,
    pub table: TableKind,
    pub epoch: u64,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub buckets: u32,
    pub root: [u8; 32],
}

/// What lets a client check an answer against the signed table root: its bin's digest record
/// (by PIR), the bucket's digest hashes and its path to the root (in the clear: the same for
/// everyone asking about the bucket), and the signed root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerProof {
    pub digest_response: Vec<u8>,
    pub digest_hashes: Vec<[u8; 32]>,
    pub bucket_path: Vec<[u8; 32]>,
    pub root: Signed,
}

/// One issuance epoch's root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootEntry {
    pub epoch: u64,
    pub root: Digest,
    /// Unix seconds.
    pub closed_at: u64,
    /// Unix seconds; spends against this root are refused after.
    pub expires_at: u64,
}

/// The roots tokens can be spent against (signed, [`crate::signed::Context::Roots`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roots {
    pub roots: Vec<RootEntry>,
}

/// A registered query's target: which table, epoch, bucket and bucket generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ItemSpec {
    pub table: TableKind,
    pub epoch: u64,
    pub bucket: u32,
    pub generation: u32,
}

/// A request to the private endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// The signed [`ServerInfo`].
    Info,
    /// A table's signed [`TableParams`].
    Params { chain_id: u64, table: TableKind },
    /// The signed [`Roots`].
    Roots,
    /// Issues tokens for `leaves` (exactly the issuance batch).
    Issue { api_key: String, leaves: Vec<Digest> },
    /// Paths for issued leaves, once their epoch has closed.
    Paths { api_key: String, epoch: u64, indices: Vec<u32> },
    /// Registers queries under a pseudonym, spending a token; their bytes follow in uploads.
    Register { token: SpendProof, pseudonym: Pseudonym, chain_id: u64, items: Vec<ItemSpec> },
    /// A chunk of an item's query.
    Upload { pseudonym: Pseudonym, item: u16, chunk: u32, data: Vec<u8> },
    /// Answers a registered item.
    Lookup { pseudonym: Pseudonym, item: u16 },
    /// Forgets a registration.
    Unregister { pseudonym: Pseudonym },
    /// Answers a query sent whole, unregistered (no linkage between lookups; the full query's
    /// upload every time).
    OneShot { token: SpendProof, chain_id: u64, item: ItemSpec, query: Vec<u8> },
    /// A JSON-RPC request answered in the clear (megarpc sees it, not who sent it).
    Rpc { token: SpendProof, chain_id: u64, body: String },
    /// A JSON-RPC request for public data everyone gets the same answer to ([`PUBLIC_METHODS`]),
    /// without a token.
    Public { chain_id: u64, body: String },
}

/// Methods [`Request::Public`] answers: the same for every caller, so asking reveals nothing.
pub const PUBLIC_METHODS: &[&str] = &["eth_chainId", "eth_blockNumber", "net_version", "megarpc_listChains"];

/// The private endpoint's reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Info(Signed),
    Params(Signed),
    Roots(Signed),
    Issued { epoch: u64, indices: Vec<u32> },
    Paths(Vec<Path>),
    Registered { expires_at: u64, lookups: u64 },
    Uploaded { item: u16, chunks_received: u32, complete: bool },
    Answer(Answer),
    Unregistered,
    Rpc(String),
    Error { kind: ErrorKind, message: String },
}

/// A PIR answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// The block the bucket's records are at.
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub epoch: u64,
    pub generation: u32,
    /// The PIR response (fixed size for the table's parameters).
    pub response: Vec<u8>,
    /// The bucket's stash, zero-padded to the table's stash size.
    pub stash: Vec<u8>,
    pub proof: AnswerProof,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorKind {
    BadRequest,
    /// The table isn't built yet.
    NotReady,
    UnknownChain,
    /// The item's table epoch or bucket generation has passed: register again.
    EpochGone,
    UnknownPseudonym,
    /// The item's query isn't fully uploaded.
    Incomplete,
    /// The registration's lookups are used up.
    Quota,
    TokenInvalid,
    TokenSpent,
    /// The token's root isn't one megarpc published, or it has expired.
    TokenRootUnknown,
    Unauthorized,
    /// The issuance epoch hasn't closed yet.
    IssuanceOpen,
    Internal,
}

pub fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    postcard::to_allocvec(v).map_err(|e| Error::Encode(e.to_string()))
}

pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    postcard::from_bytes(bytes).map_err(|e| Error::Decode(e.to_string()))
}
