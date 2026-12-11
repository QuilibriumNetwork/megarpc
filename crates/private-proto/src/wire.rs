//! The private endpoint's messages (postcard-encoded, inside an [`crate::envelope`]).

use megarpc_pq_token::{Digest, Path, SpendProof};
use serde::{Deserialize, Serialize};

use crate::signed::Signed;
use crate::tables::{Key, Placement, TableKind, TailPointer, bin_of, bucket_of};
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
    /// How its records are placed in a bucket.
    pub placement: Placement,
    /// The buckets owners' rows are in (the first ones; laid out in bins, every bucket).
    pub owner_buckets: u32,
    /// Laid out in rows: where owners' records past their row are, a tier per row count, in the
    /// buckets after the owners'.
    pub tail: Vec<TailTier>,
}

/// Owners whose records past their row take `rows` rows (or fewer): groups of `rows` buckets from
/// `first_bucket` on, each owner holding one row (its slot) in each of its group's buckets, so
/// every owner of a group reads the same buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailTier {
    pub rows: u8,
    pub first_bucket: u32,
    pub groups: u32,
}

/// Where a key is in a table: its bucket, and its bin (laid out in bins) or row (in rows).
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

    /// The parameters a lookup's main query is made with: a bin's, or (laid out in rows) a whole
    /// row's, folding nothing.
    pub fn query_params(&self) -> Result<megarpc_pir::Params> {
        let pir = self.pir_params()?;
        Ok(match self.placement {
            Placement::Bins => pir,
            Placement::Rows => megarpc_pir::Params { nu2: 0, ..pir },
        })
    }

    /// Bytes of a registered item's query: the bin's (or row's), then its digest record's.
    pub fn query_bytes(&self) -> Result<usize> {
        Ok(self.query_params()?.query_bytes() + self.digest_params()?.query_bytes())
    }

    /// Bucket `bucket`'s generation.
    pub fn generation(&self, bucket: u32) -> Result<u32> {
        self.generations.get(bucket as usize).copied().ok_or(Error::Decode("a generation per bucket".to_owned()))
    }

    /// Where `key` is (laid out in bins).
    pub fn locate(&self, key: &Key) -> Result<Location> {
        if self.placement != Placement::Bins {
            return Err(Error::Decode("a table laid out in rows locates owners by their row index".to_owned()));
        }
        let bins = self.pir_params()?.records();
        let bucket = bucket_of(key, self.buckets);
        let generation = self.generation(bucket)?;
        Ok(Location { bucket, generation, bin: bin_of(&self.seed, bucket, generation, key, bins) })
    }

    /// The bucket the owner whose keys start as `key` does has its row in (laid out in rows).
    pub fn owner_bucket(&self, key: &Key) -> u32 {
        bucket_of(key, self.owner_buckets)
    }

    /// The registration item for a bucket.
    pub fn item_at(&self, bucket: u32) -> Result<ItemSpec> {
        Ok(ItemSpec { table: self.table, epoch: self.epoch, bucket, generation: self.generation(bucket)? })
    }

    /// The registration item for `key` (laid out in bins).
    pub fn item(&self, key: &Key) -> Result<ItemSpec> {
        self.item_at(self.locate(key)?.bucket)
    }

    /// Where an owner's records past its row are: each row's bucket, and the row in it.
    pub fn tail_rows(&self, pointer: &TailPointer) -> Result<Vec<Location>> {
        let tier = self
            .tail
            .iter()
            .find(|t| t.rows == pointer.rows && pointer.group < t.groups)
            .ok_or(Error::Decode("a tail pointer to no tier of the table".to_owned()))?;
        let first = tier.first_bucket + pointer.group * u32::from(tier.rows);
        let rows = self.pir_params()?.rows();
        if usize::from(pointer.slot) >= rows || first + u32::from(tier.rows) > self.buckets {
            return Err(Error::Decode("a tail pointer outside the table".to_owned()));
        }
        (first..first + u32::from(tier.rows))
            .map(|bucket| Ok(Location { bucket, generation: self.generation(bucket)?, bin: pointer.slot.into() }))
            .collect()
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
    /// A bucket's row index (a table laid out in rows): which row each owner is in, the same for
    /// everyone asking (and checked against the signed root by every answer from the bucket).
    Rows { chain_id: u64, table: TableKind, bucket: u32 },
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
    /// A bucket's row index, as of its generation.
    Rows {
        epoch: u64,
        generation: u32,
        rows: Vec<u64>,
    },
    Roots(Signed),
    Issued {
        epoch: u64,
        indices: Vec<u32>,
    },
    Paths(Vec<Path>),
    Registered {
        expires_at: u64,
        lookups: u64,
    },
    Uploaded {
        item: u16,
        chunks_received: u32,
        complete: bool,
    },
    Answer(Answer),
    Unregistered,
    Rpc(String),
    Error {
        kind: ErrorKind,
        message: String,
    },
}

/// A PIR answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// The block the bucket's records are at.
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub epoch: u64,
    pub generation: u32,
    /// The PIR response (fixed size for the table's parameters): laid out in rows, one per
    /// column, one after the other.
    pub response: Vec<u8>,
    /// The bucket's stash, zero-padded to the table's stash size.
    pub stash: Vec<u8>,
    /// The bucket's row index (laid out in rows; empty for a bucket of tails).
    pub rows: Vec<u64>,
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
