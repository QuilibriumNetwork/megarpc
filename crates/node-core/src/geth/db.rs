//! A Pebble database read as an LSM: its live tables (from `CURRENT`'s manifest) and its live
//! write-ahead logs (those from the manifest's log number on, not yet flushed), merged so each
//! user key yields its newest entry, deletions and range deletions applied.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::path::{Path, PathBuf};

use eyre::{WrapErr, bail};

use super::log::{batch, live_files, records_of};
use super::sst::{KIND_SET, KIND_SET_WITH_DELETE, Table, internal_cmp, split_internal};

const KIND_DELETE: u8 = 0;
const KIND_SINGLE_DELETE: u8 = 7;
const KIND_RANGE_DELETE: u8 = 15;

/// A range deletion: user keys in `start..end` with entries older than `seq` are gone.
#[derive(Debug, Clone)]
struct RangeDelete {
    start: Vec<u8>,
    end: Vec<u8>,
    seq: u64,
}

/// A live table and the user keys it spans (from the manifest).
struct LiveTable {
    table: Table,
    smallest: Vec<u8>,
    largest: Vec<u8>,
}

pub struct SnapshotDb {
    tables: Vec<LiveTable>,
    /// The unflushed writes, as internal keys in order.
    memtable: Vec<(Vec<u8>, Vec<u8>)>,
    range_deletes: Vec<RangeDelete>,
}

impl std::fmt::Debug for SnapshotDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotDb")
            .field("tables", &self.tables.len())
            .field("memtable", &self.memtable.len())
            .finish()
    }
}

fn internal_key(user: &[u8], seq: u64, kind: u8) -> Vec<u8> {
    let mut key = user.to_vec();
    key.extend_from_slice(&((seq << 8) | u64::from(kind)).to_le_bytes());
    key
}

fn trailer_seq(key: &[u8]) -> u64 {
    u64::from_le_bytes(key[key.len() - 8..].try_into().expect("eight bytes")) >> 8
}

/// Raises the open-file limit: the merge holds every table open.
fn raise_file_limit() {
    // SAFETY: getrlimit/setrlimit only read and write the struct passed.
    #[allow(unsafe_code)]
    unsafe {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max.min(1 << 16);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

impl SnapshotDb {
    /// Opens the database in `dir` (Nitro's `l2chaindata`). `keep` picks the write-ahead log's
    /// keys worth holding in memory (the log can be large).
    pub fn open(dir: &Path, keep: impl Fn(&[u8]) -> bool) -> eyre::Result<Self> {
        raise_file_limit();
        let current = std::fs::read_to_string(dir.join("CURRENT")).wrap_err("reading CURRENT")?;
        let manifest =
            std::fs::read(dir.join(current.trim())).wrap_err_with(|| format!("reading {}", current.trim()))?;
        let (files, log_number) = live_files(&manifest)?;
        let mut tables = Vec::with_capacity(files.len());
        let mut range_deletes = Vec::new();
        let user = |key: &[u8]| split_internal(key).map_or(key.to_vec(), |(u, _)| u.to_vec());
        for (number, file) in &files {
            let path = dir.join(format!("{number:06}.sst"));
            let table = Table::open(&path).wrap_err_with(|| format!("opening {}", path.display()))?;
            for (start, end, seq) in table.range_deletes()? {
                range_deletes.push(RangeDelete { start, end, seq });
            }
            tables.push(LiveTable { table, smallest: user(&file.smallest), largest: user(&file.largest) });
        }
        // The logs not yet flushed: numbered from the manifest's log number on.
        let log_number = log_number.unwrap_or(0);
        let mut logs: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let number = name.strip_suffix(".log")?.parse::<u64>().ok()?;
                (number >= log_number).then(|| (number, e.path()))
            })
            .collect();
        logs.sort();
        let mut memtable = Vec::new();
        for (number, path) in logs {
            let data = std::fs::read(&path)?;
            let number = u32::try_from(number).ok();
            for record in records_of(&data, number) {
                let (seq, ops) = batch(&record)?;
                for (i, (kind, key, value)) in ops.into_iter().enumerate() {
                    let seq = seq + i as u64;
                    if kind == KIND_RANGE_DELETE {
                        range_deletes.push(RangeDelete { start: key, end: value, seq });
                    } else if keep(&key) {
                        memtable.push((internal_key(&key, seq, kind), value));
                    }
                }
            }
        }
        memtable.sort_by(|a, b| internal_cmp(&a.0, &b.0));
        Ok(Self { tables, memtable, range_deletes })
    }

    pub fn table_count(&self) -> usize {
        self.tables.len()
    }

    /// The live entries with user keys in `start..end`, in order, each its newest value.
    pub fn range<'d>(&'d self, start: &[u8], end: &[u8]) -> eyre::Result<Merged<'d>> {
        let target = internal_key(start, u64::MAX >> 8, 0xff);
        let mut heap = BinaryHeap::new();
        let mut sources: Vec<Source<'d>> = Vec::new();
        // Only the tables spanning some of the range.
        for live in self.tables.iter().filter(|t| t.largest.as_slice() >= start && t.smallest.as_slice() < end) {
            let mut source = Source::table(&live.table, &target)?;
            if let Some(head) = source.next_entry()? {
                heap.push(Head { key: head.0, value: head.1, source: sources.len() });
            }
            sources.push(source);
        }
        let first = self.memtable.partition_point(|(k, _)| internal_cmp(k, &target).is_lt());
        let mut memtable = Source::Memory { entries: &self.memtable, next: first };
        if let Some(head) = memtable.next_entry()? {
            heap.push(Head { key: head.0, value: head.1, source: sources.len() });
        }
        sources.push(memtable);
        let deletes = self
            .range_deletes
            .iter()
            .filter(|d| d.start.as_slice() < end && d.end.as_slice() > start)
            .cloned()
            .collect();
        Ok(Merged { sources, heap, end: end.to_vec(), last_user: None, deletes })
    }

    /// `key`'s live value, if it has one.
    pub fn get(&self, key: &[u8]) -> eyre::Result<Option<Vec<u8>>> {
        let mut end = key.to_vec();
        end.push(0);
        Ok(self.range(key, &end)?.next_live()?.map(|(_, value)| value))
    }
}

/// A range deletion as a table holds it: start, end (exclusive) and sequence number.
pub type RangeDeletion = (Vec<u8>, Vec<u8>, u64);

/// An entry from a source: its internal key and value.
type Entry<'d> = (Vec<u8>, std::borrow::Cow<'d, [u8]>);

impl Table {
    /// The table's range deletions (its `rocksdb.range_del` block): start, end, sequence.
    pub fn range_deletes(&self) -> eyre::Result<Vec<RangeDeletion>> {
        let Some(handle) = self.meta_block(b"rocksdb.range_del")?.or(self.meta_block(b"rocksdb.range_del2")?) else {
            return Ok(Vec::new());
        };
        let block = self.block(handle)?;
        let mut out = Vec::new();
        let mut entries = block.entries();
        while let Some((key, value)) = entries.next_entry()? {
            out.push((
                split_internal(&key).map_or(key.clone(), |(u, _)| u.to_vec()),
                value.to_vec(),
                trailer_seq(&key),
            ));
        }
        Ok(out)
    }
}

/// An entry at the front of a source.
struct Head<'d> {
    key: Vec<u8>,
    value: std::borrow::Cow<'d, [u8]>,
    source: usize,
}

impl PartialEq for Head<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.source == other.source
    }
}

impl Eq for Head<'_> {}

impl PartialOrd for Head<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Head<'_> {
    /// Reversed: the heap's top is the smallest internal key.
    fn cmp(&self, other: &Self) -> Ordering {
        internal_cmp(&other.key, &self.key).then(other.source.cmp(&self.source))
    }
}

enum Source<'d> {
    Table { table: &'d Table, next_block: usize, block: Vec<(Vec<u8>, Vec<u8>)>, entry: usize, target: Vec<u8> },
    Memory { entries: &'d [(Vec<u8>, Vec<u8>)], next: usize },
}

impl<'d> Source<'d> {
    fn table(table: &'d Table, target: &[u8]) -> eyre::Result<Self> {
        let first = table.index_partition_point(target);
        Ok(Self::Table { table, next_block: first, block: Vec::new(), entry: 0, target: target.to_vec() })
    }

    fn next_entry(&mut self) -> eyre::Result<Option<Entry<'d>>> {
        match self {
            Self::Memory { entries, next } => {
                let entry = entries.get(*next).map(|(k, v)| (k.clone(), std::borrow::Cow::Borrowed(v.as_slice())));
                *next += 1;
                Ok(entry)
            }
            Self::Table { table, next_block, block, entry, target } => loop {
                while *entry < block.len() {
                    let (key, value) = std::mem::take(&mut block[*entry]);
                    *entry += 1;
                    if internal_cmp(&key, target).is_lt() {
                        continue;
                    }
                    return Ok(Some((key, std::borrow::Cow::Owned(value))));
                }
                let Some(handle) = table.block_handle(*next_block) else { return Ok(None) };
                *next_block += 1;
                let decoded = table.block(handle)?;
                block.clear();
                let mut entries = decoded.entries();
                while let Some((key, value)) = entries.next_entry()? {
                    block.push((key, value.to_vec()));
                }
                *entry = 0;
            },
        }
    }
}

/// Every source's entries merged: each user key once, its newest entry, unless deleted.
pub struct Merged<'d> {
    sources: Vec<Source<'d>>,
    heap: BinaryHeap<Head<'d>>,
    end: Vec<u8>,
    last_user: Option<Vec<u8>>,
    deletes: Vec<RangeDelete>,
}

impl Merged<'_> {
    pub fn next_live(&mut self) -> eyre::Result<Option<(Vec<u8>, Vec<u8>)>> {
        while let Some(head) = self.heap.pop() {
            let Some((user, kind)) = split_internal(&head.key) else { bail!("an internal key without a trailer") };
            if user >= self.end.as_slice() {
                // This source is past the range (its later entries are too) and is dropped; the
                // others may still have entries within it.
                continue;
            }
            if let Some(next) = self.sources[head.source].next_entry()? {
                self.heap.push(Head { key: next.0, value: next.1, source: head.source });
            }
            if self.last_user.as_deref() == Some(user) {
                continue;
            }
            self.last_user = Some(user.to_vec());
            let seq = trailer_seq(&head.key);
            if self.deletes.iter().any(|d| d.start.as_slice() <= user && user < d.end.as_slice() && d.seq > seq) {
                continue;
            }
            match kind {
                KIND_SET | KIND_SET_WITH_DELETE => return Ok(Some((user.to_vec(), head.value.into_owned()))),
                KIND_DELETE | KIND_SINGLE_DELETE => continue,
                other => bail!("an entry of kind {other} in the merge"),
            }
        }
        Ok(None)
    }
}

/// Synthetic Pebble files for tests (a write-ahead log of write batches and a manifest), used by
/// this crate's and its dependents' tests.
#[doc(hidden)]
pub mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn string(s: &[u8], out: &mut Vec<u8>) {
        varint(s.len() as u64, out);
        out.extend_from_slice(s);
    }

    /// One log record per payload, whole (LevelDB's framing; checksums aren't read).
    pub fn log(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for record in records {
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&(record.len() as u16).to_le_bytes());
            out.push(1);
            out.extend_from_slice(record);
        }
        out
    }

    /// A write batch: (kind, key, value) from `seq`.
    pub fn write_batch(seq: u64, ops: &[(u8, &[u8], &[u8])]) -> Vec<u8> {
        let mut out = seq.to_le_bytes().to_vec();
        out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
        for (kind, key, value) in ops {
            out.push(*kind);
            string(key, &mut out);
            if *kind != KIND_DELETE && *kind != KIND_SINGLE_DELETE {
                string(value, &mut out);
            }
        }
        out
    }

    /// A manifest naming `files` (number, level, smallest, largest) and log `log_number`.
    pub fn manifest(files: &[(u64, u64, Vec<u8>, Vec<u8>)], log_number: u64) -> Vec<u8> {
        let mut edit = Vec::new();
        varint(1, &mut edit);
        string(b"leveldb.BytewiseComparator", &mut edit);
        varint(2, &mut edit);
        varint(log_number, &mut edit);
        for (number, level, smallest, largest) in files {
            varint(103, &mut edit);
            varint(*level, &mut edit);
            varint(*number, &mut edit);
            varint(1, &mut edit);
            string(smallest, &mut edit);
            string(largest, &mut edit);
            varint(0, &mut edit);
            varint(0, &mut edit);
            varint(1, &mut edit);
        }
        log(&[edit])
    }

    #[test]
    fn the_log_merges_newest_first_with_deletions() {
        let dir = std::env::temp_dir().join(format!("arb-snapshot-db-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("CURRENT"), "MANIFEST-000002\n").unwrap();
        std::fs::write(dir.join("MANIFEST-000002"), manifest(&[], 5)).unwrap();
        // An obsolete log (below the manifest's log number) is ignored.
        std::fs::write(dir.join("000004.log"), log(&[write_batch(1, &[(KIND_SET, b"a1", b"stale")])])).unwrap();
        let wal = log(&[
            write_batch(10, &[(KIND_SET, b"a1", b"one"), (KIND_SET, b"a2", b"two"), (KIND_SET, b"a3", b"three")]),
            write_batch(20, &[(KIND_SET, b"a2", b"two again"), (KIND_DELETE, b"a3", b"")]),
            write_batch(30, &[(KIND_SET, b"a4", b"four"), (KIND_SET, b"a5", b"five"), (KIND_SET, b"b1", b"out")]),
            write_batch(40, &[(KIND_RANGE_DELETE, b"a5", b"a6")]),
        ]);
        std::fs::write(dir.join("000005.log"), wal).unwrap();
        let db = SnapshotDb::open(&dir, |_| true).unwrap();
        let mut merged = db.range(b"a", b"b").unwrap();
        let mut got = Vec::new();
        while let Some((k, v)) = merged.next_live().unwrap() {
            got.push((String::from_utf8(k).unwrap(), String::from_utf8(v).unwrap()));
        }
        assert_eq!(got, [("a1".into(), "one".into()), ("a2".into(), "two again".into()), ("a4".into(), "four".into())]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod real_tables {
    use std::collections::BTreeSet;

    use super::tests::{log, manifest, write_batch};
    use super::*;

    /// Two of the snapshot's tables (`ARB_SNAPSHOT_SAMPLES` holds 006731.sst and 007003.sst)
    /// merged with a log that overwrites one key and deletes another.
    #[test]
    #[ignore = "needs sample tables from Arbitrum's snapshot"]
    fn real_tables_merge_with_a_log() {
        let samples = std::path::PathBuf::from(std::env::var("ARB_SNAPSHOT_SAMPLES").unwrap());
        let dir = std::env::temp_dir().join(format!("arb-snapshot-real-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut keys = BTreeSet::new();
        let mut files = Vec::new();
        for number in [6731u64, 7003] {
            let name = format!("{number:06}.sst");
            let _ = std::fs::remove_file(dir.join(&name));
            std::os::unix::fs::symlink(samples.join(&name), dir.join(&name)).unwrap();
            let table = Table::open(&dir.join(&name)).unwrap();
            let (mut smallest, mut largest) = (None, Vec::new());
            for h in table.blocks().collect::<Vec<_>>() {
                let block = table.block(h).unwrap();
                let mut entries = block.entries();
                while let Some((key, _)) = entries.next_entry().unwrap() {
                    keys.insert(split_internal(&key).unwrap().0.to_vec());
                    smallest.get_or_insert_with(|| key.clone());
                    largest = key;
                }
            }
            files.push((number, 6, smallest.unwrap(), largest));
        }
        let mut iter = keys.iter();
        let (first, second) = (iter.next().unwrap().clone(), iter.next().unwrap().clone());
        std::fs::write(dir.join("CURRENT"), "MANIFEST-000009\n").unwrap();
        std::fs::write(dir.join("MANIFEST-000009"), manifest(&files, 9000)).unwrap();
        let ops: [(u8, &[u8], &[u8]); 2] = [(KIND_SET, &first, b"overwritten"), (KIND_DELETE, &second, b"")];
        std::fs::write(dir.join("009000.log"), log(&[write_batch(u64::MAX >> 9, &ops)])).unwrap();
        let db = SnapshotDb::open(&dir, |_| true).unwrap();
        let mut merged = db.range(b"o", b"p").unwrap();
        let (mut count, mut last): (usize, Option<Vec<u8>>) = (0, None);
        while let Some((key, value)) = merged.next_live().unwrap() {
            assert!(last.as_ref().is_none_or(|l| *l < key), "keys in order, once each");
            if key == first {
                assert_eq!(value, b"overwritten");
            }
            assert_ne!(key, second);
            last = Some(key);
            count += 1;
        }
        assert_eq!(count, keys.len() - 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
