//! Reading sstables as Pebble writes them at `format_major_version` 1: RocksDB's block-based
//! table format (version 2) — a 53-byte footer naming the metaindex and index blocks, blocks of
//! prefix-compressed entries with a restart array, each block followed by its compression type
//! and checksum, and a one- or two-level index. Keys are internal keys: the user key, then a
//! trailer (sequence number << 8 | kind).

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use eyre::{WrapErr, bail, eyre};

const MAGIC: u64 = 0x88e2_41b7_85f4_cff7;
const FOOTER: usize = 53;
const TRAILER: usize = 5;

/// An internal key's kinds that hold a value.
pub const KIND_SET: u8 = 1;
pub const KIND_SET_WITH_DELETE: u8 = 18;

/// Where a block is in its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    pub offset: u64,
    pub size: u64,
}

pub(crate) fn varint(data: &[u8], pos: &mut usize) -> eyre::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*pos).ok_or_else(|| eyre!("a varint runs off its block"))?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("a varint is too long")
}

fn handle(data: &[u8], pos: &mut usize) -> eyre::Result<Handle> {
    Ok(Handle { offset: varint(data, pos)?, size: varint(data, pos)? })
}

/// A block's entries: (key, value) with keys restored from their shared prefixes.
pub struct Block {
    data: Vec<u8>,
    restarts: usize,
    count: usize,
}

impl Block {
    fn new(data: Vec<u8>) -> eyre::Result<Self> {
        if data.len() < 4 {
            bail!("a block too short for its restart count");
        }
        let count = u32::from_le_bytes(data[data.len() - 4..].try_into().expect("four bytes")) as usize;
        let restarts = data.len().checked_sub(4 + 4 * count).ok_or_else(|| eyre!("a block's restarts run off it"))?;
        Ok(Self { data, restarts, count })
    }

    fn restart(&self, i: usize) -> usize {
        let at = self.restarts + 4 * i;
        u32::from_le_bytes(self.data[at..at + 4].try_into().expect("four bytes")) as usize
    }

    /// The entries from restart point `from`, in order.
    pub fn entries_from(&self, from: usize) -> Entries<'_> {
        let pos = if from < self.count { self.restart(from) } else { self.restarts };
        Entries { block: self, pos, key: Vec::new() }
    }

    pub fn entries(&self) -> Entries<'_> {
        self.entries_from(0)
    }

    /// The last restart point whose key is below `target`: where a search for it starts.
    pub fn restart_before(&self, target: &[u8], cmp: fn(&[u8], &[u8]) -> std::cmp::Ordering) -> eyre::Result<usize> {
        let (mut lo, mut hi) = (0, self.count);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            match self.entries_from(mid).next_entry()? {
                Some((key, _)) if cmp(&key, target).is_lt() => lo = mid,
                _ => hi = mid,
            }
        }
        Ok(lo)
    }
}

pub struct Entries<'b> {
    block: &'b Block,
    pos: usize,
    key: Vec<u8>,
}

impl<'b> Entries<'b> {
    pub fn next_entry(&mut self) -> eyre::Result<Option<(Vec<u8>, &'b [u8])>> {
        let data = &self.block.data;
        if self.pos >= self.block.restarts {
            return Ok(None);
        }
        let shared = varint(data, &mut self.pos)? as usize;
        let unshared = varint(data, &mut self.pos)? as usize;
        let value_len = varint(data, &mut self.pos)? as usize;
        let key_end = self.pos + unshared;
        let value_end = key_end + value_len;
        if shared > self.key.len() || value_end > self.block.restarts {
            bail!("a block entry runs off its block");
        }
        self.key.truncate(shared);
        self.key.extend_from_slice(&data[self.pos..key_end]);
        let value = &data[key_end..value_end];
        self.pos = value_end;
        Ok(Some((self.key.clone(), value)))
    }
}

/// Orders internal keys: user keys bytewise, then newer (higher trailer) first.
pub fn internal_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let split = |k: &[u8]| -> (usize, u64) {
        if k.len() < 8 {
            return (k.len(), 0);
        }
        let n = k.len() - 8;
        (n, u64::from_le_bytes(k[n..].try_into().expect("eight bytes")))
    };
    let ((an, at), (bn, bt)) = (split(a), split(b));
    a[..an].cmp(&b[..bn]).then(bt.cmp(&at))
}

/// An internal key's user key and kind.
pub fn split_internal(key: &[u8]) -> Option<(&[u8], u8)> {
    let n = key.len().checked_sub(8)?;
    Some((&key[..n], key[n]))
}

/// An sstable: its index loaded, its data blocks read when asked for.
pub struct Table {
    file: File,
    metaindex: Handle,
    /// The index's entries: each data block's separator key (not below its last key) and handle.
    index: Vec<(Vec<u8>, Handle)>,
}

impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Table").field("blocks", &self.index.len()).finish_non_exhaustive()
    }
}

impl Table {
    pub fn open(path: &Path) -> eyre::Result<Self> {
        let file = File::open(path).wrap_err_with(|| format!("opening {}", path.display()))?;
        let len = file.metadata()?.len();
        if len < FOOTER as u64 {
            bail!("{} is too short for an sstable", path.display());
        }
        let mut footer = [0u8; FOOTER];
        file.read_exact_at(&mut footer, len - FOOTER as u64)?;
        let magic = u64::from_le_bytes(footer[FOOTER - 8..].try_into().expect("eight bytes"));
        if magic != MAGIC {
            bail!("{} isn't a block-based sstable (magic {magic:#x})", path.display());
        }
        let version = u32::from_le_bytes(footer[FOOTER - 12..FOOTER - 8].try_into().expect("four bytes"));
        if version > 2 {
            bail!("{} has table format version {version}", path.display());
        }
        // A checksum-type byte, then the metaindex and index handles.
        let mut pos = 1;
        let metaindex = handle(&footer, &mut pos)?;
        let index_handle = handle(&footer, &mut pos)?;
        let mut table = Self { file, metaindex, index: Vec::new() };
        let two_level = table.index_type()? == Some(2);
        let top = table.block(index_handle)?;
        let mut top_entries = Vec::new();
        let mut entries = top.entries();
        while let Some((key, value)) = entries.next_entry()? {
            let mut p = 0;
            top_entries.push((key, handle(value, &mut p)?));
        }
        // A two-level index's entries name index partitions; a one-level index's, data blocks.
        if two_level {
            for (_, partition) in top_entries {
                let block = table.block(partition)?;
                let mut entries = block.entries();
                while let Some((key, value)) = entries.next_entry()? {
                    let mut p = 0;
                    table.index.push((key, handle(value, &mut p)?));
                }
            }
        } else {
            table.index = top_entries;
        }
        Ok(table)
    }

    /// The metaindex's handle for block `name`.
    pub fn meta_block(&self, name: &[u8]) -> eyre::Result<Option<Handle>> {
        let meta = self.block(self.metaindex)?;
        let mut entries = meta.entries();
        while let Some((key, value)) = entries.next_entry()? {
            if key == name {
                let mut p = 0;
                return Ok(Some(handle(value, &mut p)?));
            }
        }
        Ok(None)
    }

    /// The index type the table's properties name (`rocksdb.block.based.table.index.type`:
    /// 0 a binary-search index, 2 a two-level one).
    fn index_type(&self) -> eyre::Result<Option<u32>> {
        let Some(properties) = self.meta_block(b"rocksdb.properties")? else { return Ok(None) };
        let block = self.block(properties)?;
        let mut entries = block.entries();
        while let Some((key, value)) = entries.next_entry()? {
            if key == b"rocksdb.block.based.table.index.type" && value.len() >= 4 {
                return Ok(Some(u32::from_le_bytes(value[..4].try_into().expect("four bytes"))));
            }
        }
        Ok(None)
    }

    /// The first data block whose separator isn't below `target` (an internal key).
    pub fn index_partition_point(&self, target: &[u8]) -> usize {
        self.index.partition_point(|(sep, _)| internal_cmp(sep, target).is_lt())
    }

    /// A block's contents, decompressed.
    pub fn block(&self, h: Handle) -> eyre::Result<Block> {
        let mut raw = vec![0u8; h.size as usize + TRAILER];
        self.file.read_exact_at(&mut raw, h.offset)?;
        let compression = raw[h.size as usize];
        raw.truncate(h.size as usize);
        let data = match compression {
            0 => raw,
            1 => snap::raw::Decoder::new().decompress_vec(&raw).wrap_err("decompressing a snappy block")?,
            other => bail!("block compression {other} isn't supported"),
        };
        Block::new(data)
    }

    /// The `i`th data block's handle.
    pub fn block_handle(&self, i: usize) -> Option<Handle> {
        self.index.get(i).map(|(_, h)| *h)
    }

    pub fn blocks(&self) -> impl Iterator<Item = Handle> + '_ {
        self.index.iter().map(|(_, h)| *h)
    }

    /// The table's first and last user keys (its last block's separator bounds it).
    pub fn first_key(&self) -> eyre::Result<Option<Vec<u8>>> {
        let Some((_, first)) = self.index.first() else { return Ok(None) };
        let block = self.block(*first)?;
        let mut entries = block.entries();
        Ok(entries.next_entry()?.and_then(|(k, _)| split_internal(&k).map(|(u, _)| u.to_vec())))
    }

    pub fn last_separator(&self) -> Option<Vec<u8>> {
        self.index.last().and_then(|(k, _)| split_internal(k).map(|(u, _)| u.to_vec()))
    }

    /// The values the table holds for `user_key`, newest first (sets only).
    pub fn get(&self, user_key: &[u8]) -> eyre::Result<Vec<Vec<u8>>> {
        let mut target = user_key.to_vec();
        target.extend_from_slice(&u64::MAX.to_le_bytes());
        let first = self.index.partition_point(|(sep, _)| internal_cmp(sep, &target).is_lt());
        let mut found = Vec::new();
        for (_, h) in self.index.iter().skip(first) {
            let block = self.block(*h)?;
            let mut entries = block.entries_from(block.restart_before(&target, internal_cmp)?);
            while let Some((key, value)) = entries.next_entry()? {
                if internal_cmp(&key, &target).is_lt() {
                    continue;
                }
                match split_internal(&key) {
                    Some((user, kind)) if user == user_key => {
                        if kind == KIND_SET || kind == KIND_SET_WITH_DELETE {
                            found.push(value.to_vec());
                        }
                    }
                    // Past the key: done.
                    _ => return Ok(found),
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_and_internal_order() {
        let mut pos = 0;
        assert_eq!(varint(&[0xac, 0x02], &mut pos).unwrap(), 300);
        let key = |user: &[u8], seq: u64, kind: u8| {
            let mut k = user.to_vec();
            k.extend_from_slice(&((seq << 8) | u64::from(kind)).to_le_bytes());
            k
        };
        assert!(internal_cmp(&key(b"a", 5, 1), &key(b"b", 9, 1)).is_lt());
        assert!(internal_cmp(&key(b"a", 9, 1), &key(b"a", 5, 1)).is_lt());
        assert_eq!(split_internal(&key(b"abc", 3, KIND_SET)), Some((&b"abc"[..], KIND_SET)));
    }
}
