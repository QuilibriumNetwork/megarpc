//! Reading geth's freezer (the "ancient" store): the append-only tables in which geth and its
//! forks (Nitro's, op-geth) keep old blocks, such as Arbitrum One's Classic history in the Nitro
//! genesis database Arbitrum publishes.
//!
//! A table `<name>` is an index file (`<name>.cidx` when its items are snappy-compressed,
//! `<name>.ridx` when raw) and data files (`<name>.<NNNN>.cdat` or `.rdat`). The index is a list of
//! 6-byte entries, a 2-byte file number and a 4-byte offset, both big-endian: the first entry
//! names the first data file still kept and, as its offset, how many items were deleted before it
//! (the tail); each later entry is where an item ends. Item `i` lies between entries `i - tail` and
//! `i - tail + 1`, in the later entry's file, from the earlier entry's offset (or from the file's
//! start, when the earlier entry is in an earlier file). A compressed item is one snappy block.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use eyre::{Result, WrapErr, bail, ensure, eyre};
use parking_lot::Mutex;

const ENTRY: u64 = 6;

/// One freezer table, read concurrently.
pub struct FreezerTable {
    dir: PathBuf,
    name: String,
    compressed: bool,
    index: File,
    entries: u64,
    /// Items deleted before the first one kept.
    tail: u64,
    files: Mutex<HashMap<u32, std::sync::Arc<File>>>,
}

impl std::fmt::Debug for FreezerTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreezerTable").field("name", &self.name).field("items", &self.items()).finish()
    }
}

impl FreezerTable {
    /// Opens table `name` in `dir`, compressed or raw as its index file says.
    pub fn open(dir: &Path, name: &str) -> Result<Self> {
        let (index_path, compressed) = match (dir.join(format!("{name}.cidx")), dir.join(format!("{name}.ridx"))) {
            (c, _) if c.exists() => (c, true),
            (_, r) if r.exists() => (r, false),
            _ => bail!("{} has no freezer table {name}", dir.display()),
        };
        let index = File::open(&index_path).wrap_err_with(|| format!("opening {}", index_path.display()))?;
        let len = index.metadata()?.len();
        ensure!(len >= ENTRY && len % ENTRY == 0, "{} is {len} bytes, not whole entries", index_path.display());
        let mut first = [0u8; 6];
        index.read_exact_at(&mut first, 0)?;
        let tail = u64::from(u32::from_be_bytes(first[2..6].try_into().expect("4 bytes")));
        Ok(Self {
            dir: dir.to_owned(),
            name: name.to_owned(),
            compressed,
            index,
            entries: len / ENTRY,
            tail,
            files: Mutex::new(HashMap::new()),
        })
    }

    /// How many items the table has had: the next item's number.
    pub fn items(&self) -> u64 {
        self.tail + self.entries - 1
    }

    /// The first item still kept.
    pub fn first(&self) -> u64 {
        self.tail
    }

    fn entry(&self, at: u64) -> Result<(u32, u32)> {
        let mut entry = [0u8; 6];
        self.index.read_exact_at(&mut entry, at * ENTRY)?;
        Ok((
            u32::from(u16::from_be_bytes([entry[0], entry[1]])),
            u32::from_be_bytes(entry[2..6].try_into().expect("4 bytes")),
        ))
    }

    fn file(&self, number: u32) -> Result<std::sync::Arc<File>> {
        let mut files = self.files.lock();
        if let Some(file) = files.get(&number) {
            return Ok(file.clone());
        }
        let path =
            self.dir.join(format!("{}.{number:04}.{}", self.name, if self.compressed { "cdat" } else { "rdat" }));
        let file = std::sync::Arc::new(File::open(&path).wrap_err_with(|| format!("opening {}", path.display()))?);
        files.insert(number, file.clone());
        Ok(file)
    }

    /// Item `item`, decompressed.
    pub fn get(&self, item: u64) -> Result<Vec<u8>> {
        ensure!(
            item >= self.tail && item < self.items(),
            "{} has items {}..{}, not {item}",
            self.name,
            self.tail,
            self.items()
        );
        let at = item - self.tail;
        let (start_file, start) = self.entry(at)?;
        let (file, end) = self.entry(at + 1)?;
        // The first entry's offset counts deleted items, and the first item kept starts its
        // file; an item never spans files (one that didn't fit went whole into the next).
        let start = if at > 0 && start_file == file { start } else { 0 };
        ensure!(end >= start, "{} item {item}: its entries run backwards", self.name);
        let mut data = vec![0u8; (end - start) as usize];
        self.file(file)?
            .read_exact_at(&mut data, u64::from(start))
            .wrap_err_with(|| format!("reading {} item {item}", self.name))?;
        if self.compressed {
            data = snap::raw::Decoder::new()
                .decompress_vec(&data)
                .map_err(|e| eyre!("{} item {item} doesn't decompress: {e}", self.name))?;
        }
        Ok(data)
    }
}

/// A chain freezer's block tables.
#[derive(Debug)]
pub struct ChainFreezer {
    pub headers: FreezerTable,
    pub hashes: FreezerTable,
    pub bodies: FreezerTable,
    pub receipts: FreezerTable,
}

impl ChainFreezer {
    /// Opens the freezer in `dir`: an `ancient` directory holding the tables, or one whose `chain`
    /// subdirectory does (newer geth's layout).
    pub fn open(dir: &Path) -> Result<Self> {
        let dir = if dir.join("chain").is_dir() { dir.join("chain") } else { dir.to_owned() };
        Ok(Self {
            headers: FreezerTable::open(&dir, "headers")?,
            hashes: FreezerTable::open(&dir, "hashes")?,
            bodies: FreezerTable::open(&dir, "bodies")?,
            receipts: FreezerTable::open(&dir, "receipts")?,
        })
    }

    /// The blocks every table holds: from the latest first item to the earliest end.
    pub fn blocks(&self) -> std::ops::Range<u64> {
        let tables = [&self.headers, &self.hashes, &self.bodies, &self.receipts];
        let first = tables.iter().map(|t| t.first()).max().unwrap_or(0);
        let end = tables.iter().map(|t| t.items()).min().unwrap_or(0);
        first..end.max(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes a table as geth does: items appended to data files of at most `max` bytes.
    fn write_table(dir: &Path, name: &str, items: &[&[u8]], compressed: bool, max: u32, tail: u32) {
        let ext = if compressed { "cdat" } else { "rdat" };
        let mut index = vec![0, 0];
        index.extend_from_slice(&tail.to_be_bytes());
        let (mut file, mut offset) = (0u16, 0u32);
        let mut data: Vec<u8> = Vec::new();
        for item in items {
            let bytes = if compressed { snap::raw::Encoder::new().compress_vec(item).unwrap() } else { item.to_vec() };
            if offset + bytes.len() as u32 > max {
                std::fs::write(dir.join(format!("{name}.{file:04}.{ext}")), &data).unwrap();
                data.clear();
                file += 1;
                offset = 0;
            }
            data.extend_from_slice(&bytes);
            offset += bytes.len() as u32;
            index.extend_from_slice(&file.to_be_bytes());
            index.extend_from_slice(&offset.to_be_bytes());
        }
        std::fs::write(dir.join(format!("{name}.{file:04}.{ext}")), &data).unwrap();
        std::fs::write(dir.join(format!("{name}.{}idx", if compressed { "c" } else { "r" })), index).unwrap();
    }

    #[test]
    fn items_are_read_across_files_and_after_a_tail() {
        let dir = tempfile::tempdir().unwrap();
        let items: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 3 + i as usize]).collect();
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        write_table(dir.path(), "bodies", &refs, true, 40, 0);
        write_table(dir.path(), "hashes", &refs, false, 64, 5);
        let bodies = FreezerTable::open(dir.path(), "bodies").unwrap();
        assert_eq!(bodies.items(), 20);
        for (i, item) in items.iter().enumerate() {
            assert_eq!(&bodies.get(i as u64).unwrap(), item, "item {i}");
        }
        // A table whose first five items were deleted numbers its items from 5.
        let hashes = FreezerTable::open(dir.path(), "hashes").unwrap();
        assert_eq!((hashes.first(), hashes.items()), (5, 25));
        assert_eq!(hashes.get(5).unwrap(), items[0]);
        assert!(hashes.get(4).is_err() && hashes.get(25).is_err());
    }
}
