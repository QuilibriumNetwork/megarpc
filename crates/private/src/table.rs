//! A private table: buckets of bins, each bucket a PIR database kept in a file.
//!
//! A bucket's file holds its bins encoded for PIR (8 bytes per coefficient, `megarpc-pir`'s
//! tiled layout): about 5.3 times the bins' bytes, on disk rather than in memory. Answering reads
//! the bucket a column at a time; changing a record rewrites its bin in place. What stays in
//! memory per bucket is its stash (a few KiB), its digest hashes, its generation and its block, so
//! a table's memory doesn't grow with its records; the operating system's page cache keeps busy
//! buckets in whatever memory is free.
//!
//! A record's bin is a salted hash of its key ([`bin_of`]), so finding one needs no index: read
//! the bin, then the stash. Tables are built by [`TableBuilder`], which spills entries to disk and
//! lays buckets out one group at a time, so building doesn't hold the table in memory either.
//!
//! **Integrity.** Each bucket also keeps its bins' hashes, [`DIGEST_ARITY`] to a digest record,
//! in a small second PIR database at the end of its file; its root commits to its stash and every
//! digest record, and the table's root is the Merkle root over its buckets' roots, signed for each
//! block ([`Table::update`]). An answer carries the bin's digest record (by PIR), the bucket's
//! digest hashes and path, and the signed root, so a client can check what it got is what everyone
//! asking about that bin at that block gets.
//!
//! **Durability.** A table's directory holds its bucket files and a manifest (each bucket's
//! generation, stash and digest hashes, the block, and its follower's position), so after a
//! restart a table is opened ([`Table::open`]), not built again. An update collects its record
//! writes in memory, writes them with the new manifest to a journal (synced), then into the bucket
//! files, then the manifest: a crash at any point leaves the old table, or a journal that
//! [`Table::open`] finishes. A build saves its progress at checkpoints and resumes from the last
//! one ([`TableBuilder::resume`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use megarpc_private_proto::pir::{self, Answerer, N, Params, Query, TILE};
use megarpc_private_proto::signed::Signed;
use megarpc_private_proto::tables::{
    DIGEST_ARITY, Entry, Key, TableKind, bin_hash, bin_of, bucket_of, bucket_root, decode_bin, digest_hash,
    digest_records, encode_bin, entry_bytes, merkle_path, merkle_root, stash_hash,
};
use megarpc_private_proto::wire::{Answer, AnswerProof, TableParams, TableRoot};
use parking_lot::{Mutex, RwLock};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// The fill a fresh layout aims at: half of every bin's bytes, so updates have room.
const TARGET_FILL: f64 = 0.5;
/// The fewest bins a bucket has (a 4 x 4 database).
const MIN_BINS_LOG2: u32 = 4;
/// Times a bucket is laid out with a new generation before the whole table needs a larger shape.
const RELAYOUT_TRIES: u32 = 8;
/// Entries a builder lays out at once, at most (in bytes): a group of buckets.
const GROUP_BYTES: usize = 256 << 20;
/// Groups a builder partitions into at most (each an open file while partitioning).
const MAX_GROUPS: usize = 128;
/// A table directory's manifest and journal.
const MANIFEST: &str = "manifest";
const JOURNAL: &str = "journal";
/// A build directory's state and spilled entries.
const BUILD_STATE: &str = "state";
const SPILL: &str = "spill";
/// The format of manifests, journals and build states (1: manifests without their records'
/// layout, read as [`TableKind::records`] 1).
const FORMAT: u8 = 2;
/// Threads writing and syncing bucket files at once when an update commits.
const SYNC_THREADS: usize = 8;

fn io(e: std::io::Error) -> Error {
    Error::Storage(e.to_string())
}

/// `value` with a format byte before it and a SHA-256 checksum after, so a damaged file is told
/// from a whole one.
fn encode_checked<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    encode_as(FORMAT, value)
}

fn encode_as<T: Serialize>(format: u8, value: &T) -> Result<Vec<u8>> {
    let mut out = vec![format];
    out.extend(postcard::to_stdvec(value).map_err(|e| Error::Storage(format!("encoding: {e}")))?);
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    Ok(out)
}

fn decode_checked<T: DeserializeOwned>(bytes: &[u8], what: &str) -> Result<T> {
    match checked_body(bytes, what)? {
        (FORMAT, rest) => decode_body(rest, what),
        (v, _) => Err(Error::Storage(format!("{what}: unknown format {v}"))),
    }
}

/// A checksummed file's format byte and what follows it.
fn checked_body<'a>(bytes: &'a [u8], what: &str) -> Result<(u8, &'a [u8])> {
    let Some(split) = bytes.len().checked_sub(32).filter(|&n| n > 0) else {
        return Err(Error::Storage(format!("{what} is truncated")));
    };
    let (body, sum) = bytes.split_at(split);
    if Sha256::digest(body)[..] != *sum {
        return Err(Error::Storage(format!("{what} fails its checksum")));
    }
    Ok((body[0], &body[1..]))
}

fn decode_body<T: DeserializeOwned>(body: &[u8], what: &str) -> Result<T> {
    postcard::from_bytes(body).map_err(|e| Error::Storage(format!("{what}: {e}")))
}

/// A manifest, of this format or the one before (whose records were laid out as 1).
fn decode_manifest(bytes: &[u8], what: &str) -> Result<Manifest> {
    match checked_body(bytes, what)? {
        (FORMAT, rest) => decode_body(rest, what),
        (1, rest) => Ok(decode_body::<ManifestBefore>(rest, what)?.into()),
        (v, _) => Err(Error::Storage(format!("{what}: unknown format {v}"))),
    }
}

/// A journal, of this format or the one before (the same but for its manifest).
fn decode_journal(bytes: &[u8], what: &str) -> Result<Journal> {
    match checked_body(bytes, what)? {
        (FORMAT | 1, rest) => decode_body(rest, what),
        (v, _) => Err(Error::Storage(format!("{what}: unknown format {v}"))),
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io)
}

/// Writes `bytes` to `path` durably, so it holds the old contents or the new, never a mix.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, path).map_err(io)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(e)),
    }
}

fn bucket_file(bucket: u32, generation: u32) -> String {
    format!("bucket-{bucket}-{generation}.pir")
}

/// How a table is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub buckets: u32,
    pub pir: Params,
}

impl Shape {
    /// The shape for `entries_bytes` bytes of entries, with buckets of at most 2^max_bins_log2
    /// bins (the per-lookup budget), scaled up `growth` times for room.
    pub fn for_bytes(entries_bytes: usize, max_bins_log2: u32, growth: usize) -> Result<Self> {
        let probe = Params::new(MIN_BINS_LOG2 / 2, MIN_BINS_LOG2 / 2)?;
        let usable = (probe.record_bytes() - 2) as f64 * TARGET_FILL;
        let bins_needed = ((entries_bytes * growth.max(1)) as f64 / usable).ceil() as usize;
        let max_log2 = max_bins_log2.max(MIN_BINS_LOG2);
        if bins_needed <= 1 << max_log2 {
            // one bucket, as many bins as needed (a power of two)
            let log2 = bins_needed.max(1).next_power_of_two().trailing_zeros().max(MIN_BINS_LOG2);
            return Ok(Self { buckets: 1, pir: params_for(log2)? });
        }
        // buckets at the budget, as many as needed
        let buckets = bins_needed.div_ceil(1 << max_log2) as u32;
        Ok(Self { buckets, pir: params_for(max_log2)? })
    }

    /// A larger shape: twice the bins per bucket below the budget, a quarter more buckets at it.
    pub fn larger(&self, max_bins_log2: u32) -> Result<Self> {
        let log2 = self.pir.nu1 + self.pir.nu2;
        if log2 < max_bins_log2 {
            Ok(Self { buckets: self.buckets, pir: params_for(log2 + 1)? })
        } else {
            Ok(Self { buckets: self.buckets + self.buckets.div_ceil(4), pir: self.pir })
        }
    }

    /// The shape a manifest or a build's state records.
    fn from_header(buckets: u32, header: &[u8]) -> Result<Self> {
        Ok(Self { buckets, pir: Query::params_from_header(header)? })
    }

    pub fn buckets(&self) -> usize {
        self.buckets as usize
    }

    /// The digest database's parameters: enough records for every bin's hash.
    pub fn digest(&self) -> Params {
        let records = digest_records(self.pir.records());
        let log2 = records.next_power_of_two().trailing_zeros().max(MIN_BINS_LOG2);
        params_for(log2).expect("small shapes are valid")
    }

    /// Values in a bucket's main database (the digest database follows them).
    fn main_values(&self) -> usize {
        self.pir.records() * N
    }

    /// Bytes a bucket's file takes.
    pub fn bucket_bytes(&self) -> u64 {
        ((self.pir.records() + self.digest().records()) * N * 8) as u64
    }

    /// A record's database: its parameters and its value offset in the bucket's file.
    fn database(&self, digest: bool) -> (Params, usize) {
        if digest { (self.digest(), self.main_values()) } else { (self.pir, 0) }
    }
}

/// PIR parameters for 2^log2 bins: at most 2^6 folded columns, the rest rows (the measured
/// sweet spot: a wider first dimension grows the registration, more folds the answer time).
fn params_for(log2: u32) -> Result<Params> {
    let nu2 = (log2 / 2).min(6).max(log2.saturating_sub(12));
    Ok(Params::new(log2 - nu2, nu2)?)
}

/// Reads `buf.len()` values at value offset `offset`.
fn read_values(file: &File, offset: usize, buf: &mut [u64]) -> Result<()> {
    file.read_exact_at(bytemuck::cast_slice_mut(buf), (offset * 8) as u64).map_err(io)
}

fn write_values(file: &File, offset: usize, values: &[u64]) -> Result<()> {
    file.write_all_at(bytemuck::cast_slice(values), (offset * 8) as u64).map_err(io)
}

/// Record `index` of the database at value offset `base` of a bucket's file.
fn read_record(file: &File, params: &Params, base: usize, index: usize) -> Result<Vec<u8>> {
    let mut poly = vec![0u64; N];
    for (offset, k) in pir::record_runs(params, index) {
        read_values(file, base + offset, &mut poly[k..k + TILE])?;
    }
    Ok(pir::decode(params, &poly)?)
}

fn write_record(file: &File, params: &Params, base: usize, index: usize, record: &[u8]) -> Result<()> {
    let poly = pir::encode(params, record)?;
    for (offset, k) in pir::record_runs(params, index) {
        write_values(file, base + offset, &poly[k..k + TILE])?;
    }
    Ok(())
}

/// A bin's record: its entries, zero-padded.
fn bin_record(params: &Params, entries: &[Entry]) -> Result<Vec<u8>> {
    let mut record = encode_bin(entries, params.record_bytes()).ok_or(Error::Internal("a bin outgrew itself"))?;
    record.resize(params.record_bytes(), 0);
    Ok(record)
}

/// A stash as answers carry it: encoded and zero-padded.
fn stash_record(stash: &[Entry], size: usize) -> Result<Vec<u8>> {
    let mut out = encode_bin(stash, size).ok_or(Error::Internal("the stash outgrew itself"))?;
    out.resize(size, 0);
    Ok(out)
}

struct Bucket {
    generation: u32,
    /// Opened for each use, so a table of thousands of buckets holds no file open.
    path: PathBuf,
    stash: Vec<Entry>,
    entries: usize,
    block: (u64, [u8; 32]),
    /// Each digest record's hash.
    digests: Vec<[u8; 32]>,
    /// The bucket's root: its stash and digests.
    root: [u8; 32],
}

impl Bucket {
    fn open(&self) -> Result<File> {
        OpenOptions::new().read(true).write(true).open(&self.path).map_err(io)
    }

    fn stash_used(&self) -> usize {
        2 + self.stash.iter().map(|(_, v)| entry_bytes(v.len())).sum::<usize>()
    }

    fn reroot(&mut self, bucket: u32, stash_size: usize) -> Result<()> {
        let stash = stash_record(&self.stash, stash_size)?;
        self.root = bucket_root(bucket, self.generation, &stash_hash(&stash), &self.digests);
        Ok(())
    }

    fn state(&self) -> BucketState {
        BucketState {
            generation: self.generation,
            entries: self.entries as u64,
            stash: self.stash.clone(),
            digests: self.digests.clone(),
        }
    }
}

/// What a manifest keeps of a bucket (its bins are in its file).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct BucketState {
    generation: u32,
    entries: u64,
    stash: Vec<Entry>,
    digests: Vec<[u8; 32]>,
}

/// A bucket as a manifest describes it, its file checked.
fn bucket_from_state(
    dir: &Path,
    shape: &Shape,
    stash_bytes: usize,
    bucket: u32,
    state: BucketState,
    block: (u64, [u8; 32]),
) -> Result<Bucket> {
    let path = dir.join(bucket_file(bucket, state.generation));
    let len = std::fs::metadata(&path).map_err(io)?.len();
    if len != shape.bucket_bytes() {
        return Err(Error::Storage(format!("{} is {len} bytes, not {}", path.display(), shape.bucket_bytes())));
    }
    if state.digests.len() != digest_records(shape.pir.records()) {
        return Err(Error::Storage(format!("bucket {bucket} has {} digest hashes", state.digests.len())));
    }
    let mut b = Bucket {
        generation: state.generation,
        path,
        stash: state.stash,
        entries: state.entries as usize,
        block,
        digests: state.digests,
        root: [0; 32],
    };
    b.reroot(bucket, stash_bytes)?;
    Ok(b)
}

/// A table directory's manifest: everything about the table but its bins.
#[derive(Serialize, Deserialize)]
struct Manifest {
    kind: TableKind,
    chain_id: u64,
    epoch: u64,
    buckets: u32,
    /// The bins' PIR parameters, as their header.
    pir: Vec<u8>,
    stash_bytes: u32,
    seed: [u8; 32],
    block: (u64, [u8; 32]),
    states: Vec<BucketState>,
    /// Where the table's follower is, its own encoding.
    follower: Vec<u8>,
    /// How its records are laid out.
    records: u8,
}

/// A manifest as format 1 wrote it.
#[derive(Serialize, Deserialize)]
struct ManifestBefore {
    kind: TableKind,
    chain_id: u64,
    epoch: u64,
    buckets: u32,
    pir: Vec<u8>,
    stash_bytes: u32,
    seed: [u8; 32],
    block: (u64, [u8; 32]),
    states: Vec<BucketState>,
    follower: Vec<u8>,
}

/// How many buckets the table in `dir` has, from its manifest.
pub fn manifest_buckets(dir: &Path) -> Result<u32> {
    Ok(decode_manifest(&std::fs::read(dir.join(MANIFEST)).map_err(io)?, "a table's manifest")?.buckets)
}

/// Writes the manifest in `dir` again as format 1 wrote it, without its records' layout: a table
/// laid out before tables recorded it.
#[cfg(any(test, feature = "testing"))]
pub fn write_manifest_as_before(dir: &Path) -> Result<()> {
    let m = decode_manifest(&std::fs::read(dir.join(MANIFEST)).map_err(io)?, "a table's manifest")?;
    let before = ManifestBefore {
        kind: m.kind,
        chain_id: m.chain_id,
        epoch: m.epoch,
        buckets: m.buckets,
        pir: m.pir,
        stash_bytes: m.stash_bytes,
        seed: m.seed,
        block: m.block,
        states: m.states,
        follower: m.follower,
    };
    write_atomic(&dir.join(MANIFEST), &encode_as(1, &before)?)
}

impl From<ManifestBefore> for Manifest {
    fn from(m: ManifestBefore) -> Self {
        Self {
            kind: m.kind,
            chain_id: m.chain_id,
            epoch: m.epoch,
            buckets: m.buckets,
            pir: m.pir,
            stash_bytes: m.stash_bytes,
            seed: m.seed,
            block: m.block,
            states: m.states,
            follower: m.follower,
            records: 1,
        }
    }
}

/// A record an update writes.
#[derive(Serialize, Deserialize)]
struct RecordWrite {
    bucket: u32,
    generation: u32,
    /// In the digest database (else the bins').
    digest: bool,
    index: u32,
    record: Vec<u8>,
}

/// An update, written before it goes into the bucket files.
#[derive(Serialize, Deserialize)]
struct Journal {
    writes: Vec<RecordWrite>,
    /// The manifest after the update (checksummed).
    manifest: Vec<u8>,
    /// Files of buckets laid out anew, deleted once the manifest no longer names them.
    retired: Vec<String>,
}

/// Puts a journal's writes into the bucket files, then its manifest, then drops it: what
/// committing an update finishes with, and what opening a table does with a journal it finds.
/// Writing it twice changes nothing.
fn finish_journal(dir: &Path, journal: &Journal) -> Result<()> {
    let manifest = decode_manifest(&journal.manifest, "a journal's manifest")?;
    let shape = Shape::from_header(manifest.buckets, &manifest.pir)?;
    let mut by_file: BTreeMap<(u32, u32), Vec<&RecordWrite>> = BTreeMap::new();
    for w in &journal.writes {
        by_file.entry((w.bucket, w.generation)).or_default().push(w);
    }
    let files: Vec<((u32, u32), Vec<&RecordWrite>)> = by_file.into_iter().collect();
    let per_thread = files.len().div_ceil(SYNC_THREADS).max(1);
    std::thread::scope(|scope| -> Result<()> {
        let workers: Vec<_> = files
            .chunks(per_thread)
            .map(|part| {
                scope.spawn(move || -> Result<()> {
                    for ((bucket, generation), writes) in part {
                        let file = OpenOptions::new()
                            .write(true)
                            .open(dir.join(bucket_file(*bucket, *generation)))
                            .map_err(io)?;
                        for w in writes {
                            let (params, base) = shape.database(w.digest);
                            write_record(&file, &params, base, w.index as usize, &w.record)?;
                        }
                        file.sync_data().map_err(io)?;
                    }
                    Ok(())
                })
            })
            .collect();
        for worker in workers {
            worker.join().map_err(|_| Error::Internal("a bucket writer panicked"))??;
        }
        Ok(())
    })?;
    write_atomic(&dir.join(MANIFEST), &journal.manifest)?;
    for name in &journal.retired {
        remove_if_present(&dir.join(name))?;
    }
    remove_if_present(&dir.join(JOURNAL))?;
    sync_dir(dir)
}

/// What a table is and how it's laid out.
#[derive(Clone, Copy, Debug)]
pub struct TableSpec {
    pub kind: TableKind,
    pub chain_id: u64,
    pub epoch: u64,
    pub shape: Shape,
    pub stash_bytes: usize,
    /// What bins are salted with.
    pub seed: [u8; 32],
    /// How its records are laid out.
    pub records: u8,
}

/// An update's record writes, held until it commits.
#[derive(Default)]
struct Pending {
    /// The newest record by (bucket, generation, in the digest database, index).
    records: HashMap<(u32, u32, bool, u32), Vec<u8>>,
    /// Files of buckets laid out anew during the update.
    retired: Vec<PathBuf>,
}

/// A table of one chain, its files in its directory. They stay when the table is dropped (it is
/// opened again after a restart) unless it was [retired](Table::retire).
pub struct Table {
    pub kind: TableKind,
    pub chain_id: u64,
    pub epoch: u64,
    /// How its records are laid out ([`TableKind::records`] when it was built).
    pub records: u8,
    shape: Shape,
    seed: [u8; 32],
    stash_bytes: usize,
    dir: PathBuf,
    buckets: Vec<RwLock<Bucket>>,
    /// Held for writing while a block's changes go in, so an answer always matches the signed
    /// root it carries.
    consistency: RwLock<()>,
    /// The signed root of the table as it is.
    root: RwLock<Option<Signed>>,
    /// The running update's writes.
    pending: Mutex<Option<Pending>>,
    /// Replaced by another table: its files go when it's dropped.
    retired: AtomicBool,
    /// An update failed to reach the disk: what's in memory isn't what's on disk.
    broken: AtomicBool,
}

impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Table")
            .field("kind", &self.kind)
            .field("chain_id", &self.chain_id)
            .field("epoch", &self.epoch)
            .field("shape", &self.shape)
            .finish_non_exhaustive()
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        if self.retired.load(Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// What an update did to the table's layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdateReport {
    /// A bucket was laid out anew (its generation bumped): the published parameters change.
    pub relaid: bool,
    /// A bucket couldn't hold its entries in any layout: the table needs a larger shape.
    pub needs_larger: bool,
}

/// Lays a bucket's entries out into a new file (synced); `None` if they overflow its bins and
/// stash.
fn layout(
    spec: &TableSpec,
    dir: &Path,
    bucket: u32,
    generation: u32,
    mut entries: Vec<Entry>,
    block: (u64, [u8; 32]),
) -> Result<Option<Bucket>> {
    let params = spec.shape.pir;
    let capacity = params.record_bytes();
    entries.sort();
    let mut bins: Vec<Vec<Entry>> = vec![Vec::new(); params.records()];
    let mut used = vec![2usize; params.records()];
    let mut stash = Vec::new();
    let mut stash_used = 2;
    let count = entries.len();
    for (key, value) in entries {
        let bin = bin_of(&spec.seed, bucket, generation, &key, params.records());
        let size = entry_bytes(value.len());
        if used[bin] + size <= capacity {
            used[bin] += size;
            bins[bin].push((key, value));
        } else if stash_used + size <= spec.stash_bytes {
            stash_used += size;
            stash.push((key, value));
        } else {
            return Ok(None);
        }
    }
    let digest = spec.shape.digest();
    let main = spec.shape.main_values();
    let mut values = vec![0u64; main + digest.records() * N];
    let empty_hash = bin_hash(&bin_record(&params, &[])?);
    let mut hashes = vec![empty_hash; params.records()];
    for (i, bin) in bins.iter().enumerate() {
        if bin.is_empty() {
            continue;
        }
        let record = bin_record(&params, bin)?;
        hashes[i] = bin_hash(&record);
        let poly = pir::encode(&params, &record)?;
        for (offset, k) in pir::record_runs(&params, i) {
            values[offset..offset + TILE].copy_from_slice(&poly[k..k + TILE]);
        }
    }
    let mut digests = Vec::with_capacity(digest_records(params.records()));
    for (r, chunk) in hashes.chunks(DIGEST_ARITY).enumerate() {
        let mut record = chunk.concat();
        record.resize(digest.record_bytes(), 0);
        digests.push(digest_hash(&record));
        let poly = pir::encode(&digest, &record)?;
        for (offset, k) in pir::record_runs(&digest, r) {
            values[main + offset..main + offset + TILE].copy_from_slice(&poly[k..k + TILE]);
        }
    }
    let path = dir.join(bucket_file(bucket, generation));
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).map_err(io)?;
    write_values(&file, 0, &values)?;
    file.sync_all().map_err(io)?;
    let mut b = Bucket { generation, path, stash, entries: count, block, digests, root: [0; 32] };
    b.reroot(bucket, spec.stash_bytes)?;
    Ok(Some(b))
}

impl Table {
    /// A table over buckets already laid out in `dir`.
    fn from_states(spec: &TableSpec, dir: &Path, states: Vec<BucketState>, block: (u64, [u8; 32])) -> Result<Self> {
        if states.len() != spec.shape.buckets() {
            return Err(Error::Storage(format!("{} buckets for a table of {}", states.len(), spec.shape.buckets)));
        }
        let mut buckets = Vec::with_capacity(states.len());
        for (i, state) in states.into_iter().enumerate() {
            buckets.push(RwLock::new(bucket_from_state(dir, &spec.shape, spec.stash_bytes, i as u32, state, block)?));
        }
        Ok(Self {
            kind: spec.kind,
            chain_id: spec.chain_id,
            epoch: spec.epoch,
            records: spec.records,
            shape: spec.shape,
            seed: spec.seed,
            stash_bytes: spec.stash_bytes,
            dir: dir.to_owned(),
            buckets,
            consistency: RwLock::new(()),
            root: RwLock::new(None),
            pending: Mutex::new(None),
            retired: AtomicBool::new(false),
            broken: AtomicBool::new(false),
        })
    }

    /// Opens the table in `dir` as its last committed update left it (finishing that update if
    /// it was interrupted), with its follower's position. Its root isn't signed until
    /// [`Self::seal`].
    pub fn open(dir: &Path) -> Result<(Self, Vec<u8>)> {
        match std::fs::read(dir.join(JOURNAL)) {
            Ok(bytes) => finish_journal(dir, &decode_journal(&bytes, "a table's journal")?)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        let manifest = decode_manifest(&std::fs::read(dir.join(MANIFEST)).map_err(io)?, "a table's manifest")?;
        let spec = TableSpec {
            kind: manifest.kind,
            chain_id: manifest.chain_id,
            epoch: manifest.epoch,
            shape: Shape::from_header(manifest.buckets, &manifest.pir)?,
            stash_bytes: manifest.stash_bytes as usize,
            seed: manifest.seed,
            records: manifest.records,
        };
        let table = Self::from_states(&spec, dir, manifest.states, manifest.block)?;
        // anything else is left from an update that never committed (a journal being written, a
        // bucket laid out anew)
        let keep: HashSet<PathBuf> = table.buckets.iter().map(|b| b.read().path.clone()).collect();
        for entry in std::fs::read_dir(dir).map_err(io)? {
            let path = entry.map_err(io)?.path();
            if path.file_name().is_some_and(|n| n != MANIFEST) && !keep.contains(&path) {
                remove_if_present(&path)?;
            }
        }
        Ok((table, manifest.follower))
    }

    pub fn shape(&self) -> Shape {
        self.shape
    }

    /// The table's directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Marks the table replaced: its files go when it's dropped.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Relaxed);
    }

    /// Whether an update failed to reach the disk (the table should be opened again from it).
    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    fn spec(&self) -> TableSpec {
        TableSpec {
            kind: self.kind,
            chain_id: self.chain_id,
            epoch: self.epoch,
            shape: self.shape,
            stash_bytes: self.stash_bytes,
            seed: self.seed,
            records: self.records,
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.read().entries).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes the table's files take on disk.
    pub fn disk_bytes(&self) -> u64 {
        self.shape.bucket_bytes() * self.buckets.len() as u64
    }

    /// The published layout.
    pub fn params(&self) -> TableParams {
        TableParams {
            chain_id: self.chain_id,
            table: self.kind,
            epoch: self.epoch,
            buckets: self.shape.buckets,
            pir: self.shape.pir.header().to_vec(),
            digest_pir: self.shape.digest().header().to_vec(),
            seed: self.seed,
            generations: self.buckets.iter().map(|b| b.read().generation).collect(),
            stash_bytes: self.stash_bytes as u32,
            records: self.records,
        }
    }

    fn manifest(&self, follower: &[u8]) -> Manifest {
        Manifest {
            kind: self.kind,
            chain_id: self.chain_id,
            epoch: self.epoch,
            buckets: self.shape.buckets,
            pir: self.shape.pir.header().to_vec(),
            stash_bytes: self.stash_bytes as u32,
            seed: self.seed,
            block: self.block(),
            states: self.buckets.iter().map(|b| b.read().state()).collect(),
            follower: follower.to_vec(),
            records: self.records,
        }
    }

    fn write_manifest(&self, follower: &[u8]) -> Result<()> {
        write_atomic(&self.dir.join(MANIFEST), &encode_checked(&self.manifest(follower))?)
    }

    fn bin(&self, bucket: u32, generation: u32, key: &Key) -> usize {
        bin_of(&self.seed, bucket, generation, key, self.shape.pir.records())
    }

    /// A record of a bucket's file, as the running update has it.
    fn read_rec(&self, file: &File, bucket: u32, generation: u32, digest: bool, index: usize) -> Result<Vec<u8>> {
        if let Some(record) =
            self.pending.lock().as_ref().and_then(|p| p.records.get(&(bucket, generation, digest, index as u32)))
        {
            return Ok(record.clone());
        }
        let (params, base) = self.shape.database(digest);
        read_record(file, &params, base, index)
    }

    /// Writes a record: into the running update, or straight into the file outside one.
    fn write_rec(
        &self,
        file: &File,
        bucket: u32,
        generation: u32,
        digest: bool,
        index: usize,
        record: Vec<u8>,
    ) -> Result<()> {
        if let Some(pending) = self.pending.lock().as_mut() {
            pending.records.insert((bucket, generation, digest, index as u32), record);
            return Ok(());
        }
        let (params, base) = self.shape.database(digest);
        write_record(file, &params, base, index, &record)
    }

    /// Bin `index` of a bucket, decoded into its entries.
    fn read_bin(&self, file: &File, bucket: u32, generation: u32, index: usize) -> Result<Vec<Entry>> {
        Ok(decode_bin(&self.read_rec(file, bucket, generation, false, index)?)?)
    }

    /// Writes bin `index` of a bucket and its hash into its digest record.
    fn write_bin(&self, b: &mut Bucket, file: &File, bucket: u32, index: usize, entries: &[Entry]) -> Result<()> {
        let record = bin_record(&self.shape.pir, entries)?;
        let (r, slot) = (index / DIGEST_ARITY, index % DIGEST_ARITY);
        let mut digests = self.read_rec(file, bucket, b.generation, true, r)?;
        digests[slot * 32..(slot + 1) * 32].copy_from_slice(&bin_hash(&record));
        b.digests[r] = digest_hash(&digests);
        self.write_rec(file, bucket, b.generation, false, index, record)?;
        self.write_rec(file, bucket, b.generation, true, r, digests)
    }

    /// A bucket file no longer used: deleted once the running update commits (now outside one).
    fn retire_file(&self, path: PathBuf) {
        if let Some(pending) = self.pending.lock().as_mut() {
            pending.retired.push(path);
            return;
        }
        let _ = std::fs::remove_file(path);
    }

    /// The value under `key`.
    pub fn get(&self, key: &Key) -> Result<Option<Vec<u8>>> {
        let bucket_no = bucket_of(key, self.shape.buckets);
        let b = self.buckets[bucket_no as usize].read();
        let bin = self.read_bin(&b.open()?, bucket_no, b.generation, self.bin(bucket_no, b.generation, key))?;
        Ok(bin.into_iter().chain(b.stash.iter().cloned()).find(|(k, _)| k == key).map(|(_, v)| v))
    }

    /// Sets (or with `None` removes) `key`'s value.
    pub fn upsert(&self, key: Key, value: Option<Vec<u8>>) -> Result<UpdateReport> {
        let bucket_no = bucket_of(&key, self.shape.buckets);
        let params = self.shape.pir;
        let mut b = self.buckets[bucket_no as usize].write();
        let index = self.bin(bucket_no, b.generation, &key);
        let file = b.open()?;
        let mut bin = self.read_bin(&file, bucket_no, b.generation, index)?;
        let in_bin = bin.len();
        bin.retain(|(k, _)| *k != key);
        let in_stash = b.stash.len();
        b.stash.retain(|(k, _)| *k != key);
        let existed = bin.len() < in_bin || b.stash.len() < in_stash;
        let Some(value) = value else {
            if bin.len() < in_bin {
                self.write_bin(&mut b, &file, bucket_no, index, &bin)?;
            }
            if existed {
                b.entries -= 1;
            }
            b.reroot(bucket_no, self.stash_bytes)?;
            return Ok(UpdateReport::default());
        };
        if !existed {
            b.entries += 1;
        }
        let mut candidate = bin.clone();
        candidate.push((key, value.clone()));
        candidate.sort();
        if encode_bin(&candidate, params.record_bytes()).is_some() {
            self.write_bin(&mut b, &file, bucket_no, index, &candidate)?;
            b.reroot(bucket_no, self.stash_bytes)?;
            return Ok(UpdateReport::default());
        }
        if bin.len() < in_bin {
            self.write_bin(&mut b, &file, bucket_no, index, &bin)?;
        }
        if b.stash_used() + entry_bytes(value.len()) <= self.stash_bytes {
            b.stash.push((key, value));
            b.stash.sort();
            b.reroot(bucket_no, self.stash_bytes)?;
            return Ok(UpdateReport::default());
        }
        // the bin and the stash are full: lay the bucket out again under a new generation
        let mut entries = Vec::with_capacity(b.entries);
        for i in 0..params.records() {
            entries.extend(self.read_bin(&file, bucket_no, b.generation, i)?);
        }
        drop(file);
        entries.extend(b.stash.iter().cloned());
        entries.push((key, value));
        let spec = self.spec();
        for generation in b.generation + 1..=b.generation + RELAYOUT_TRIES {
            if let Some(fresh) = layout(&spec, &self.dir, bucket_no, generation, entries.clone(), b.block)? {
                let old = std::mem::replace(&mut *b, fresh);
                self.retire_file(old.path);
                return Ok(UpdateReport { relaid: true, needs_larger: false });
            }
        }
        b.entries -= 1;
        b.reroot(bucket_no, self.stash_bytes)?;
        Ok(UpdateReport { relaid: false, needs_larger: true })
    }

    /// Applies a block's changes (`apply`) while no answer runs, commits them to disk with
    /// `follower` (where the table's follower is, kept in its manifest), then signs the table's
    /// root at its block (`sign`) and keeps it for the answers that follow.
    pub fn update(
        &self,
        apply: impl FnOnce(&Table) -> Result<UpdateReport>,
        sign: impl FnOnce(&TableRoot) -> Result<Signed>,
        follower: &[u8],
    ) -> Result<UpdateReport> {
        let _consistent = self.consistency.write();
        *self.pending.lock() = Some(Pending::default());
        let report = apply(self);
        // whatever went in is in: committed, and the root says so either way
        let committed = self.commit(follower, None);
        // only now: until the bucket files have the writes, reads see them here
        *self.pending.lock() = None;
        if let Err(e) = committed {
            self.broken.store(true, Ordering::Relaxed);
            return Err(e);
        }
        let signed = sign(&self.root_body())?;
        *self.root.write() = Some(signed);
        report
    }

    /// Writes the running update's journal, then finishes it (`crash` stops part way, for
    /// tests). The update's writes stay readable from memory meanwhile.
    fn commit(&self, follower: &[u8], crash: Option<Crash>) -> Result<()> {
        let generations: Vec<u32> = self.buckets.iter().map(|b| b.read().generation).collect();
        let (writes, retired) = {
            let pending = self.pending.lock();
            let Some(pending) = pending.as_ref() else { return Err(Error::Internal("no update to commit")) };
            // writes to buckets since laid out anew went into files that are going
            let writes = pending
                .records
                .iter()
                .filter(|((bucket, generation, _, _), _)| generations[*bucket as usize] == *generation)
                .map(|(&(bucket, generation, digest, index), record)| RecordWrite {
                    bucket,
                    generation,
                    digest,
                    index,
                    record: record.clone(),
                })
                .collect();
            let retired = pending.retired.iter().filter_map(|p| p.file_name()?.to_str().map(str::to_owned)).collect();
            (writes, retired)
        };
        let journal = Journal { writes, manifest: encode_checked(&self.manifest(follower))?, retired };
        let bytes = encode_checked(&journal)?;
        if crash == Some(Crash::BeforeJournal) {
            // as if the process died while writing it
            std::fs::write(self.dir.join(JOURNAL).with_extension("tmp"), &bytes[..bytes.len() / 2]).map_err(io)?;
            return Ok(());
        }
        write_atomic(&self.dir.join(JOURNAL), &bytes)?;
        if crash == Some(Crash::AfterJournal) {
            return Ok(());
        }
        finish_journal(&self.dir, &journal)
    }

    /// Whether the table's root is signed.
    pub fn is_sealed(&self) -> bool {
        self.root.read().is_some()
    }

    /// Signs the table's root as it is (a table just opened).
    pub fn seal(&self, sign: impl FnOnce(&TableRoot) -> Result<Signed>) -> Result<()> {
        let _consistent = self.consistency.write();
        *self.root.write() = Some(sign(&self.root_body())?);
        Ok(())
    }

    /// The table's root as it is.
    pub fn root_body(&self) -> TableRoot {
        let roots: Vec<[u8; 32]> = self.buckets.iter().map(|b| b.read().root).collect();
        let (block_number, block_hash) = self.block();
        TableRoot {
            chain_id: self.chain_id,
            table: self.kind,
            epoch: self.epoch,
            block_number,
            block_hash,
            buckets: self.shape.buckets,
            root: merkle_root(&roots),
        }
    }

    /// Marks every bucket as at `block` (after a batch of updates for it).
    pub fn set_block(&self, block: (u64, [u8; 32])) {
        for b in &self.buckets {
            b.write().block = block;
        }
    }

    /// The block the table is at.
    pub fn block(&self) -> (u64, [u8; 32]) {
        self.buckets[0].read().block
    }

    /// Answers `query` against bucket `bucket` of generation `generation`, reading the bucket a
    /// column at a time.
    pub fn answer(&self, bucket: u32, generation: u32, query: &Query, digest_query: &Query) -> Result<Answer> {
        let _consistent = self.consistency.read();
        let root = self.root.read().clone().ok_or(Error::NotReady)?;
        let b = self.buckets.get(bucket as usize).ok_or(Error::BadRequest("no such bucket"))?.read();
        if b.generation != generation {
            return Err(Error::EpochGone);
        }
        let file = &b.open()?;
        let response = answer_database(file, &self.shape.pir, 0, query)?;
        let digest_response = answer_database(file, &self.shape.digest(), self.shape.main_values(), digest_query)?;
        let stash = stash_record(&b.stash, self.stash_bytes)?;
        let roots: Vec<[u8; 32]> = self
            .buckets
            .iter()
            .enumerate()
            .map(|(i, other)| if i == bucket as usize { b.root } else { other.read().root })
            .collect();
        let proof = AnswerProof {
            digest_response,
            digest_hashes: b.digests.clone(),
            bucket_path: merkle_path(&roots, bucket as usize),
            root,
        };
        Ok(Answer {
            block_number: b.block.0,
            block_hash: b.block.1,
            epoch: self.epoch,
            generation,
            response,
            stash,
            proof,
        })
    }

    /// The bucket's generation.
    pub fn generation(&self, bucket: u32) -> Option<u32> {
        self.buckets.get(bucket as usize).map(|b| b.read().generation)
    }
}

/// Where a test stops a commit, as if the process died there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    /// Part way through writing the journal.
    BeforeJournal,
    /// After the journal, before the bucket files.
    AfterJournal,
}

/// Answers `query` against the database at value offset `base` of a bucket's file, reading it a
/// column at a time: a reader thread fetches the next column while this one is summed.
fn answer_database(file: &File, params: &Params, base: usize, query: &Query) -> Result<Vec<u8>> {
    let params = *params;
    let mut answerer = Answerer::new(&params, query)?;
    let column = params.rows() * N;
    std::thread::scope(|scope| -> Result<()> {
        let (full_tx, full_rx) = std::sync::mpsc::sync_channel::<Result<Vec<u64>>>(1);
        let (empty_tx, empty_rx) = std::sync::mpsc::channel::<Vec<u64>>();
        for _ in 0..2 {
            let _ = empty_tx.send(vec![0u64; column]);
        }
        scope.spawn(move || {
            for col in 0..params.cols() {
                let Ok(mut buf) = empty_rx.recv() else { return };
                let read = read_values(file, base + col * column, &mut buf).map(|()| buf);
                let failed = read.is_err();
                if full_tx.send(read).is_err() || failed {
                    return;
                }
            }
        });
        for _ in 0..params.cols() {
            let buf = full_rx.recv().map_err(|_| Error::Internal("the bucket's reader stopped"))??;
            answerer.column(&buf)?;
            let _ = empty_tx.send(buf);
        }
        Ok(())
    })?;
    Ok(answerer.finish()?.to_bytes())
}

/// How a builder lays its table out.
#[derive(Clone, Copy, Debug)]
pub struct LayoutSpec {
    pub epoch: u64,
    pub max_bins_log2: u32,
    /// Room beyond the entries, as a multiple of them.
    pub growth: usize,
    pub stash_bytes: usize,
    /// The block the table is at once laid out.
    pub block: (u64, [u8; 32]),
}

/// A layout in progress: its shape, and the groups laid out so far.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LayoutState {
    epoch: u64,
    buckets: u32,
    pir: Vec<u8>,
    stash_bytes: u32,
    seed: [u8; 32],
    block: (u64, [u8; 32]),
    groups: u32,
    per_group: u32,
    /// The spill has been split into group files.
    partitioned: bool,
    next_group: u32,
    /// The buckets of the groups laid out so far.
    laid: Vec<BucketState>,
}

/// A build's checkpoint.
#[derive(Serialize, Deserialize)]
struct BuildState {
    kind: TableKind,
    chain_id: u64,
    /// The spill's bytes as of the checkpoint (whatever follows was pushed after it).
    spill_len: u64,
    bytes: u64,
    count: u64,
    layout: Option<LayoutState>,
    /// The table's directory name, once laid out.
    done: Option<String>,
    /// The caller's own progress, saved with each checkpoint.
    extra: Vec<u8>,
}

/// A build where an earlier run left it ([`TableBuilder::resume`]).
pub enum Resumed {
    /// Still taking entries.
    Adding(TableBuilder),
    /// Every entry in; laying the table out ([`TableBuilder::finish`]).
    Laying(TableBuilder),
    /// Laid out: the table.
    Laid(Table),
}

/// Builds a table from entries in any order without holding them in memory: they are spilled to
/// a file, partitioned into groups of buckets, and each group laid out on its own. The build lives
/// in its own directory, saved at [checkpoints](Self::checkpoint) and between groups, so a build
/// stopped (or killed) part way [resumes](Self::resume) from there.
pub struct TableBuilder {
    /// The build's directory: its state, spill and group files.
    dir: PathBuf,
    /// Where the table's directory goes.
    out: PathBuf,
    kind: TableKind,
    chain_id: u64,
    spill: BufWriter<File>,
    spill_len: u64,
    bytes: usize,
    count: usize,
    layout: Option<LayoutState>,
}

impl std::fmt::Debug for TableBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TableBuilder").field("kind", &self.kind).field("count", &self.count).finish_non_exhaustive()
    }
}

fn write_entry(w: &mut impl Write, key: &Key, value: &[u8]) -> Result<()> {
    w.write_all(key).map_err(io)?;
    w.write_all(&(value.len() as u16).to_le_bytes()).map_err(io)?;
    w.write_all(value).map_err(io)
}

fn read_entry(r: &mut impl Read) -> Result<Option<Entry>> {
    let mut key = [0u8; 32];
    match r.read_exact(&mut key) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(io(e)),
    }
    let mut len = [0u8; 2];
    r.read_exact(&mut len).map_err(io)?;
    let mut value = vec![0u8; usize::from(u16::from_le_bytes(len))];
    r.read_exact(&mut value).map_err(io)?;
    Ok(Some((key, value)))
}

impl TableBuilder {
    /// A new build in `dir` (emptied) of a table whose directory goes under `out`.
    pub fn create(dir: &Path, out: &Path, kind: TableKind, chain_id: u64) -> Result<Self> {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).map_err(io)?;
        std::fs::create_dir_all(out).map_err(io)?;
        let spill = BufWriter::new(File::create(dir.join(SPILL)).map_err(io)?);
        Ok(Self {
            dir: dir.to_owned(),
            out: out.to_owned(),
            kind,
            chain_id,
            spill,
            spill_len: 0,
            bytes: 0,
            count: 0,
            layout: None,
        })
    }

    /// The build in `dir` as of its last checkpoint, with the caller's progress saved with it;
    /// `None` if there's none.
    pub fn resume(dir: &Path, out: &Path) -> Result<Option<(Resumed, Vec<u8>)>> {
        let bytes = match std::fs::read(dir.join(BUILD_STATE)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let state: BuildState = decode_checked(&bytes, "a build's state")?;
        if let Some(name) = &state.done {
            let (table, _) = Table::open(&out.join(name))?;
            return Ok(Some((Resumed::Laid(table), state.extra)));
        }
        let file = OpenOptions::new().append(true).open(dir.join(SPILL)).map_err(io)?;
        // entries pushed after the checkpoint are pushed again
        file.set_len(state.spill_len).map_err(io)?;
        let builder = Self {
            dir: dir.to_owned(),
            out: out.to_owned(),
            kind: state.kind,
            chain_id: state.chain_id,
            spill: BufWriter::new(file),
            spill_len: state.spill_len,
            bytes: state.bytes as usize,
            count: state.count as usize,
            layout: state.layout,
        };
        let stage = if builder.layout.is_some() { Resumed::Laying(builder) } else { Resumed::Adding(builder) };
        Ok(Some((stage, state.extra)))
    }

    /// Whether `dir` holds a build to resume.
    pub fn exists(dir: &Path) -> bool {
        dir.join(BUILD_STATE).exists()
    }

    /// Drops the build in `dir`.
    pub fn discard(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Adds an entry (keys must be unique).
    pub fn push(&mut self, key: Key, value: &[u8]) -> Result<()> {
        if value.len() > usize::from(u16::MAX) {
            return Err(Error::Internal("an entry over 64 KiB"));
        }
        write_entry(&mut self.spill, &key, value)?;
        self.spill_len += (32 + 2 + value.len()) as u64;
        self.bytes += entry_bytes(value.len());
        self.count += 1;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Saves the build as it is, with `extra` (the caller's progress, given back on resuming).
    pub fn checkpoint(&mut self, extra: &[u8]) -> Result<()> {
        self.spill.flush().map_err(io)?;
        self.spill.get_ref().sync_data().map_err(io)?;
        self.save(None, extra)
    }

    fn save(&self, done: Option<String>, extra: &[u8]) -> Result<()> {
        let state = BuildState {
            kind: self.kind,
            chain_id: self.chain_id,
            spill_len: self.spill_len,
            bytes: self.bytes as u64,
            count: self.count as u64,
            layout: self.layout.clone(),
            done,
            extra: extra.to_vec(),
        };
        write_atomic(&self.dir.join(BUILD_STATE), &encode_checked(&state)?)
    }

    /// Lays the table out, growing its shape until every bucket holds its entries; `None` if
    /// `stop` said to stop first (the build resumes from where it got). A layout resumed keeps the
    /// epoch and block it began with. The table's directory is `<out>/<kind>-<epoch>`; the build
    /// stays (its state pointing at the table) until [discarded](Self::discard).
    pub fn finish(mut self, spec: &LayoutSpec, extra: &[u8], stop: &dyn Fn() -> bool) -> Result<Option<Table>> {
        if self.layout.is_none() {
            self.spill.flush().map_err(io)?;
            self.spill.get_ref().sync_data().map_err(io)?;
            let shape = Shape::for_bytes(self.bytes, spec.max_bins_log2, spec.growth)?;
            self.layout = Some(self.plan(spec.epoch, shape, spec.stash_bytes, spec.block));
            self.save(None, extra)?;
        }
        loop {
            match self.lay_out(extra, stop) {
                Err(Error::Full) => {
                    let l = self.layout.take().expect("planned");
                    let _ = std::fs::remove_dir_all(self.table_dir(l.epoch));
                    let shape = Shape::from_header(l.buckets, &l.pir)?.larger(spec.max_bins_log2)?;
                    self.layout = Some(self.plan(l.epoch, shape, l.stash_bytes as usize, l.block));
                    self.save(None, extra)?;
                }
                other => return other,
            }
        }
    }

    fn plan(&self, epoch: u64, shape: Shape, stash_bytes: usize, block: (u64, [u8; 32])) -> LayoutState {
        let buckets = shape.buckets();
        let groups = self.bytes.div_ceil(GROUP_BYTES).clamp(1, MAX_GROUPS.min(buckets));
        LayoutState {
            epoch,
            buckets: shape.buckets,
            pir: shape.pir.header().to_vec(),
            stash_bytes: stash_bytes as u32,
            seed: crate::keys::random(),
            block,
            groups: groups as u32,
            per_group: buckets.div_ceil(groups) as u32,
            partitioned: false,
            next_group: 0,
            laid: Vec::new(),
        }
    }

    fn table_dir(&self, epoch: u64) -> PathBuf {
        self.out.join(format!("{}-{epoch}", self.kind.as_str()))
    }

    fn group_path(&self, group: usize) -> PathBuf {
        self.dir.join(format!("group-{group}.spill"))
    }

    fn lay_out(&mut self, extra: &[u8], stop: &dyn Fn() -> bool) -> Result<Option<Table>> {
        let l = self.layout.clone().expect("planned");
        let shape = Shape::from_header(l.buckets, &l.pir)?;
        let spec = TableSpec {
            kind: self.kind,
            chain_id: self.chain_id,
            epoch: l.epoch,
            shape,
            stash_bytes: l.stash_bytes as usize,
            seed: l.seed,
            records: self.kind.records(),
        };
        let dir = self.table_dir(l.epoch);
        let (groups, per_group, buckets) = (l.groups as usize, l.per_group as usize, shape.buckets());
        if !l.partitioned {
            // partition the spill into groups of buckets
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(io)?;
            let mut writers = Vec::with_capacity(groups);
            for g in 0..groups {
                writers.push(BufWriter::new(File::create(self.group_path(g)).map_err(io)?));
            }
            let spill = File::open(self.dir.join(SPILL)).map_err(io)?;
            let mut reader = BufReader::new(spill).take(self.spill_len);
            while let Some((key, value)) = read_entry(&mut reader)? {
                let bucket = bucket_of(&key, shape.buckets) as usize;
                write_entry(&mut writers[bucket / per_group], &key, &value)?;
            }
            for w in writers {
                w.into_inner().map_err(|e| io(e.into_error()))?.sync_data().map_err(io)?;
            }
            self.layout.as_mut().expect("planned").partitioned = true;
            self.save(None, extra)?;
        }
        // lay each group's buckets out
        for g in l.next_group as usize..groups {
            if stop() {
                return Ok(None);
            }
            let mut per_bucket: Vec<Vec<Entry>> = vec![Vec::new(); per_group];
            let mut reader = BufReader::new(File::open(self.group_path(g)).map_err(io)?);
            while let Some((key, value)) = read_entry(&mut reader)? {
                per_bucket[bucket_of(&key, shape.buckets) as usize - g * per_group].push((key, value));
            }
            let mut laid = Vec::with_capacity(per_group);
            for (i, entries) in per_bucket.into_iter().enumerate() {
                let bucket = (g * per_group + i) as u32;
                if bucket as usize >= buckets {
                    break;
                }
                let mut bucket_laid = None;
                for generation in 0..RELAYOUT_TRIES {
                    if let Some(b) = layout(&spec, &dir, bucket, generation, entries.clone(), l.block)? {
                        bucket_laid = Some(b);
                        break;
                    }
                }
                laid.push(bucket_laid.ok_or(Error::Full)?.state());
            }
            let state = self.layout.as_mut().expect("planned");
            state.laid.extend(laid);
            state.next_group = g as u32 + 1;
            self.save(None, extra)?;
            let _ = std::fs::remove_file(self.group_path(g));
        }
        let l = self.layout.clone().expect("planned");
        let table = Table::from_states(&spec, &dir, l.laid, l.block)?;
        table.write_manifest(&[])?;
        let name = dir.file_name().and_then(|n| n.to_str()).ok_or(Error::Internal("a table directory's name"))?;
        self.save(Some(name.to_owned()), extra)?;
        let _ = std::fs::remove_file(self.dir.join(SPILL));
        Ok(Some(table))
    }
}

#[cfg(test)]
mod tests {
    use megarpc_private_proto::pir::{Response, SecretKey};
    use megarpc_private_proto::signed::{Context, Signer, Verifier};
    use megarpc_private_proto::tables::{decode_bin, find, keccak};
    use megarpc_private_proto::verify::{IntegrityError, verify_answer};
    use rand::SeedableRng;

    use super::*;

    fn signer() -> Signer {
        Signer::from_seed(&[3; 32])
    }

    fn verifier() -> Verifier {
        Verifier::new(&signer().verifying_key()).unwrap()
    }

    fn sign(root: &TableRoot) -> Result<Signed> {
        Ok(signer().sign(Context::TableRoot, root)?)
    }

    /// Signs the table's root as it is.
    fn seal(table: &Table) {
        table.update(|_| Ok(UpdateReport::default()), sign, b"").unwrap();
    }

    /// A lookup's answer and the two records the client decodes from it.
    fn query(table: &Table, key: &Key, rng: &mut rand::rngs::StdRng) -> (Answer, Vec<u8>, Vec<u8>) {
        let params = table.params();
        let at = params.locate(key).unwrap();
        let sk = SecretKey::generate(rng);
        let main = Query::new(&params.pir_params().unwrap(), &sk, at.bin, rng).unwrap();
        let digest = Query::new(&params.digest_params().unwrap(), &sk, at.bin / DIGEST_ARITY, rng).unwrap();
        let answer = table.answer(at.bucket, at.generation, &main, &digest).unwrap();
        let bin = Response::from_bytes(&answer.response).unwrap().decode(&sk);
        let digest_record = Response::from_bytes(&answer.proof.digest_response).unwrap().decode(&sk);
        (answer, bin, digest_record)
    }

    fn entries(n: u32, size: usize) -> Vec<Entry> {
        (0..n).map(|i| (keccak(&i.to_be_bytes()), vec![(i % 251) as u8; size])).collect()
    }

    fn spec(max_bins_log2: u32, stash_bytes: usize) -> LayoutSpec {
        LayoutSpec { epoch: 1, max_bins_log2, growth: 1, stash_bytes, block: (5, [5; 32]) }
    }

    fn build(dir: &Path, all: &[Entry], max_bins_log2: u32, kind: TableKind) -> Table {
        let work = dir.join("build");
        let mut b = TableBuilder::create(&work, dir, kind, 1).unwrap();
        for (k, v) in all {
            b.push(*k, v).unwrap();
        }
        let table = b.finish(&spec(max_bins_log2, 4096), b"", &|| false).unwrap().unwrap();
        TableBuilder::discard(&work);
        seal(&table);
        table
    }

    /// A private lookup of `key`, checked against the signed root.
    fn lookup(table: &Table, key: &Key, rng: &mut rand::rngs::StdRng) -> Option<Vec<u8>> {
        let (answer, bin, digest_record) = query(table, key, rng);
        let params = table.params();
        let root =
            verify_answer(&params, &verifier(), params.locate(key).unwrap(), &answer, &bin, &digest_record).unwrap();
        assert_eq!(root.block_number, answer.block_number);
        let bin = decode_bin(&bin).unwrap();
        let stash = decode_bin(&answer.stash).unwrap();
        find(key, &bin, &stash).map(<[u8]>::to_vec)
    }

    #[test]
    fn shapes_follow_the_budget() {
        // a few records: one small bucket
        let s = Shape::for_bytes(500, 13, 4).unwrap();
        assert_eq!((s.buckets, s.pir.nu1 + s.pir.nu2), (1, MIN_BINS_LOG2));
        // more than a bucket's budget: as many buckets as needed, each at the budget
        let s = Shape::for_bytes(300 << 20, 13, 1).unwrap();
        assert_eq!(s.pir.nu1 + s.pir.nu2, 13);
        // 300 MiB at half of 3,070 bytes a bin: 204,933 bins, 26 buckets of 8,192 (not 32)
        assert_eq!(s.buckets, 26);
        assert_eq!((s.pir.nu1, s.pir.nu2), (7, 6));
        // the bins, and 128 digest records (86 used) after them
        assert_eq!(s.bucket_bytes(), (8192 + 128) * 2048 * 8);
        let larger = s.larger(13).unwrap();
        assert_eq!(larger.buckets, 33);
        let small = Shape::for_bytes(500, 13, 1).unwrap();
        assert_eq!(small.larger(13).unwrap().pir.records(), small.pir.records() * 2);
    }

    #[test]
    fn every_entry_is_found_and_updates_land() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let all = entries(600, 40);
        let table = build(dir.path(), &all, 4, TableKind::Accounts);
        assert!(table.shape().buckets > 1, "spread over buckets");
        assert_eq!(table.len(), 600);
        for (key, value) in all.iter().step_by(37) {
            assert_eq!(lookup(&table, key, &mut rng).as_ref(), Some(value));
            assert_eq!(table.get(key).unwrap().as_ref(), Some(value));
        }
        assert_eq!(lookup(&table, &keccak(b"absent"), &mut rng), None);
        // change, add and remove, as one block's update
        let (k0, _) = all[0];
        let fresh = keccak(b"fresh");
        let (k1, _) = all[1];
        table
            .update(
                |t| {
                    t.upsert(k0, Some(b"changed".to_vec()))?;
                    t.upsert(fresh, Some(b"new".to_vec()))?;
                    t.upsert(k1, None)?;
                    t.set_block((6, [6; 32]));
                    Ok(UpdateReport::default())
                },
                sign,
                b"",
            )
            .unwrap();
        assert_eq!(lookup(&table, &k0, &mut rng), Some(b"changed".to_vec()));
        assert_eq!(lookup(&table, &fresh, &mut rng), Some(b"new".to_vec()));
        assert_eq!(lookup(&table, &k1, &mut rng), None);
        assert_eq!(table.get(&fresh).unwrap(), Some(b"new".to_vec()));
        assert_eq!(table.len(), 600);
        assert_eq!(table.block().0, 6);
        // one table directory, nothing else left
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        // its files stay when it's dropped (it's opened again), and go once it's retired
        let path = table.dir().to_owned();
        drop(table);
        assert!(path.join(MANIFEST).exists());
        let (table, _) = Table::open(&path).unwrap();
        table.retire();
        drop(table);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_table_opens_again_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(4);
        let all = entries(400, 60);
        let table = build(dir.path(), &all, 4, TableKind::Holdings);
        let (k0, k1, fresh) = (all[0].0, all[1].0, keccak(b"fresh"));
        // updates, one of them laying a bucket out again
        table
            .update(
                |t| {
                    t.upsert(k0, Some(b"changed".to_vec()))?;
                    t.upsert(k1, None)?;
                    t.upsert(fresh, Some(vec![7; 2000]))?;
                    t.set_block((6, [6; 32]));
                    Ok(UpdateReport::default())
                },
                sign,
                b"follower at 6",
            )
            .unwrap();
        // big values until a bucket is laid out again
        let mut kept = Vec::new();
        for i in 0..400u32 {
            let key = keccak(&(1_000 + i).to_le_bytes());
            let report = table.update(|t| t.upsert(key, Some(vec![1; 1000])), sign, b"follower at 7").unwrap();
            if !report.needs_larger {
                kept.push(key);
            }
            if report.relaid {
                break;
            }
        }
        assert!(table.params().generations.iter().any(|&g| g > 0), "a bucket was laid out again");
        let (params, root, len) = (table.params(), table.root_body(), table.len());
        let path = table.dir().to_owned();
        drop(table);

        let (table, follower) = Table::open(&path).unwrap();
        assert_eq!(follower, b"follower at 7");
        assert_eq!(table.params(), params, "the same layout: epoch, seed and generations");
        assert_eq!(table.root_body(), root, "the same contents");
        assert_eq!(table.len(), len);
        seal(&table);
        assert_eq!(lookup(&table, &k0, &mut rng), Some(b"changed".to_vec()));
        assert_eq!(lookup(&table, &k1, &mut rng), None);
        assert_eq!(lookup(&table, &fresh, &mut rng), Some(vec![7; 2000]));
        for key in &kept {
            assert_eq!(lookup(&table, key, &mut rng), Some(vec![1; 1000]));
        }
        // only the buckets' current files are left
        let files = std::fs::read_dir(&path).unwrap().count();
        assert_eq!(files, table.shape().buckets() + 1, "buckets and the manifest");
    }

    #[test]
    fn a_table_laid_out_before_its_records_were_recorded_opens_as_layout_1() {
        let dir = tempfile::tempdir().unwrap();
        let table = build(dir.path(), &entries(50, 60), 4, TableKind::Holdings);
        assert_eq!(
            (table.records, table.params().records),
            (TableKind::Holdings.records(), TableKind::Holdings.records())
        );
        let (path, root) = (table.dir().to_owned(), table.root_body());
        drop(table);
        write_manifest_as_before(&path).unwrap();

        let (table, _) = Table::open(&path).unwrap();
        assert_eq!((table.records, table.params().records), (1, 1));
        assert_eq!(table.root_body(), root, "the same contents");
    }

    #[test]
    fn an_interrupted_update_is_finished_or_never_happened() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let all = entries(300, 40);
        let (k0, fresh) = (all[0].0, keccak(b"fresh"));

        // the journal was written: opening finishes the update
        let table = build(&dir.path().join("a"), &all, 4, TableKind::Accounts);
        {
            let _c = table.consistency.write();
            *table.pending.lock() = Some(Pending::default());
            table.upsert(k0, Some(b"changed".to_vec())).unwrap();
            table.upsert(fresh, Some(b"new".to_vec())).unwrap();
            table.set_block((6, [6; 32]));
            table.commit(b"after", Some(Crash::AfterJournal)).unwrap();
        }
        let path = table.dir().to_owned();
        drop(table);
        let (table, follower) = Table::open(&path).unwrap();
        assert_eq!(follower, b"after");
        assert_eq!(table.block().0, 6);
        seal(&table);
        assert_eq!(lookup(&table, &k0, &mut rng), Some(b"changed".to_vec()));
        assert_eq!(lookup(&table, &fresh, &mut rng), Some(b"new".to_vec()));
        assert!(!path.join(JOURNAL).exists());

        // the journal wasn't finished, and a bucket was laid out anew: none of it happened
        let table = build(&dir.path().join("b"), &[], 4, TableKind::Holdings);
        assert_eq!(table.shape().pir.records(), 16);
        let before = table.root_body();
        {
            let _c = table.consistency.write();
            *table.pending.lock() = Some(Pending::default());
            let mut relaid = false;
            for i in 0..60u32 {
                if table.upsert(keccak(&i.to_le_bytes()), Some(vec![1; 1000])).unwrap().relaid {
                    relaid = true;
                    break;
                }
            }
            assert!(relaid, "a bucket laid out again");
            table.commit(b"never", Some(Crash::BeforeJournal)).unwrap();
        }
        let path = table.dir().to_owned();
        drop(table);
        let (table, follower) = Table::open(&path).unwrap();
        assert_eq!(follower, b"", "the follower is where it was");
        assert_eq!(table.root_body(), before);
        assert_eq!(table.params().generations, vec![0]);
        assert_eq!(table.len(), 0);
        let mut files: Vec<String> =
            std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        files.sort();
        assert_eq!(files, vec!["bucket-0-0.pir".to_owned(), MANIFEST.to_owned()], "leftovers removed");
    }

    #[test]
    fn a_build_resumes_from_its_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("build");
        let all = entries(500, 50);
        let mut b = TableBuilder::create(&work, dir.path(), TableKind::Accounts, 1).unwrap();
        for (k, v) in &all[..200] {
            b.push(*k, v).unwrap();
        }
        b.checkpoint(b"200 in").unwrap();
        // pushed after the checkpoint, then the process dies
        for (k, v) in &all[200..260] {
            b.push(*k, v).unwrap();
        }
        drop(b);

        let Some((Resumed::Adding(mut b), extra)) = TableBuilder::resume(&work, dir.path()).unwrap() else {
            panic!("a build taking entries");
        };
        assert_eq!((extra.as_slice(), b.len()), (&b"200 in"[..], 200));
        for (k, v) in &all[200..] {
            b.push(*k, v).unwrap();
        }
        // stopped before laying anything out
        assert!(b.finish(&spec(4, 4096), b"laying", &|| true).unwrap().is_none());

        let Some((Resumed::Laying(b), extra)) = TableBuilder::resume(&work, dir.path()).unwrap() else {
            panic!("a build laying out");
        };
        assert_eq!(extra, b"laying");
        let table = b.finish(&spec(4, 4096), b"laid", &|| false).unwrap().unwrap();
        assert_eq!(table.len(), 500, "every entry once");
        for (k, v) in &all {
            assert_eq!(table.get(k).unwrap().as_ref(), Some(v));
        }
        let (epoch, root) = (table.epoch, table.root_body());
        drop(table);

        // laid out, not yet taken up: the same table
        let Some((Resumed::Laid(table), extra)) = TableBuilder::resume(&work, dir.path()).unwrap() else {
            panic!("a laid-out build");
        };
        assert_eq!((extra.as_slice(), table.epoch, table.root_body()), (&b"laid"[..], epoch, root));
        TableBuilder::discard(&work);
        assert!(!TableBuilder::exists(&work));
    }

    #[test]
    fn overflow_goes_to_the_stash_then_relays_the_bucket() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(2);
        // one bucket of 16 bins of 3 KiB; fill well past what bins alone hold evenly
        let table = build(dir.path(), &[], 4, TableKind::Holdings);
        assert_eq!(table.shape().pir.records(), 16);
        let mut relaid = false;
        let mut needs_larger = false;
        let mut inserted = Vec::new();
        for i in 0..400u32 {
            let key = keccak(&i.to_le_bytes());
            let report = table.update(|t| t.upsert(key, Some(vec![1; 100])), sign, b"").unwrap();
            relaid |= report.relaid;
            if report.needs_larger {
                needs_larger = true;
                break;
            }
            inserted.push(key);
        }
        assert!(relaid, "a full bin and stash lay the bucket out again");
        assert!(needs_larger, "16 bins can't hold 40 KiB: the table needs a larger shape");
        assert_eq!(table.len(), inserted.len());
        let params = table.params();
        assert!(params.generations[0] > 0);
        // whatever was accepted is still found
        for key in inserted.iter().step_by(13) {
            assert_eq!(lookup(&table, key, &mut rng), Some(vec![1; 100]));
        }
        // a query made for the old generation is refused
        let sk = SecretKey::generate(&mut rng);
        let main = Query::new(&params.pir_params().unwrap(), &sk, 0, &mut rng).unwrap();
        let digest = Query::new(&params.digest_params().unwrap(), &sk, 0, &mut rng).unwrap();
        assert!(matches!(table.answer(0, 0, &main, &digest), Err(Error::EpochGone)));
    }

    #[test]
    fn a_changed_answer_fails_its_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let all = entries(300, 40);
        let table = build(dir.path(), &all, 4, TableKind::Accounts);
        let key = all[7].0;
        let params = table.params();
        let at = params.locate(&key).unwrap();
        let (answer, bin, digest) = query(&table, &key, &mut rng);
        let check =
            |answer: &Answer, bin: &[u8], digest: &[u8]| verify_answer(&params, &verifier(), at, answer, bin, digest);
        assert!(check(&answer, &bin, &digest).is_ok());
        // a bin with one byte changed
        let mut forged = bin.clone();
        forged[40] ^= 1;
        assert_eq!(check(&answer, &forged, &digest), Err(IntegrityError::Bin));
        // a digest record changed to match it
        let mut forged_digest = digest.clone();
        let slot = at.bin % DIGEST_ARITY;
        forged_digest[slot * 32..(slot + 1) * 32].copy_from_slice(&bin_hash(&forged));
        assert_eq!(check(&answer, &forged, &forged_digest), Err(IntegrityError::Digest));
        // a stash with an entry slipped in
        let mut stash = answer.clone();
        stash.stash = stash_record(&[(key, b"forged".to_vec())], 4096).unwrap();
        assert_eq!(check(&stash, &bin, &digest), Err(IntegrityError::Bucket));
        // another block's number on the same answer
        let mut moved = answer.clone();
        moved.block_number += 1;
        assert_eq!(check(&moved, &bin, &digest), Err(IntegrityError::WrongRoot));
        // a root signed by someone else
        let mut foreign = answer.clone();
        foreign.proof.root = Signer::from_seed(&[9; 32]).sign(Context::TableRoot, &table.root_body()).unwrap();
        assert!(matches!(check(&foreign, &bin, &digest), Err(IntegrityError::Signature(_))));
    }

    #[test]
    fn a_builder_grows_the_shape_until_buckets_hold() {
        let dir = tempfile::tempdir().unwrap();
        // no stash (just its count) and no room to grow: some bin overflows at first and the builder tries
        // larger shapes
        let all = entries(2_000, 100);
        let work = dir.path().join("build");
        let mut b = TableBuilder::create(&work, dir.path(), TableKind::Accounts, 1).unwrap();
        for (k, v) in &all {
            b.push(*k, v).unwrap();
        }
        let table = b.finish(&spec(6, 2), b"", &|| false).unwrap().unwrap();
        assert_eq!(table.len(), 2_000);
        for (k, v) in all.iter().step_by(101) {
            assert_eq!(table.get(k).unwrap().as_ref(), Some(v));
        }
    }
}
