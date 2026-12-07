//! LevelDB's log format, which Pebble's write-ahead logs and manifests use: 32 KiB blocks of
//! records, each a checksum, a length and a type (whole, first, middle or last fragment; the
//! "recyclable" types 5–8 add the log's number), records cut across blocks as fragments.
//! Write-ahead log records are write batches; manifest records are version edits.

use eyre::{bail, eyre};

use super::sst::varint;

const BLOCK: usize = 32 * 1024;

/// The records in a log's bytes. A torn tail (a record cut by a crash) ends the log; fragments
/// before the first record's start (when `data` begins mid-log) are skipped.
pub fn records(data: &[u8]) -> Vec<Vec<u8>> {
    records_of(data, None)
}

/// The records in log `number`'s bytes: a recycled log file still holds its old log's records
/// past the new one's end, and the first recyclable record of another log ends this one.
pub fn records_of(data: &[u8], number: Option<u32>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut in_record = false;
    let mut block_start = 0;
    while block_start < data.len() {
        let block = &data[block_start..data.len().min(block_start + BLOCK)];
        let mut pos = 0;
        while pos + 7 <= block.len() {
            let length = u16::from_le_bytes([block[pos + 4], block[pos + 5]]) as usize;
            let kind = block[pos + 6];
            let recyclable = (5..=8).contains(&kind);
            let header = if recyclable { 11 } else { 7 };
            if recyclable
                && let Some(number) = number
                && block
                    .get(pos + 7..pos + 11)
                    .is_none_or(|n| u32::from_le_bytes(n.try_into().expect("four bytes")) != number)
            {
                return out;
            }
            if kind == 0 && length == 0 {
                // Zeroed trailer: the rest of the block is padding.
                break;
            }
            let start = pos + header;
            let end = start + length;
            if end > block.len() {
                return out;
            }
            let fragment = &block[start..end];
            match kind {
                1 | 5 => {
                    pending.clear();
                    in_record = false;
                    out.push(fragment.to_vec());
                }
                2 | 6 => {
                    pending.clear();
                    pending.extend_from_slice(fragment);
                    in_record = true;
                }
                3 | 7 if in_record => pending.extend_from_slice(fragment),
                4 | 8 if in_record => {
                    pending.extend_from_slice(fragment);
                    in_record = false;
                    out.push(std::mem::take(&mut pending));
                }
                3 | 4 | 7 | 8 => {}
                _ => return out,
            }
            pos = end;
        }
        block_start += BLOCK;
    }
    out
}

/// A write batch's operation: its kind, key and value (a range's end, for range kinds).
pub type BatchOp = (u8, Vec<u8>, Vec<u8>);

/// A write batch's operations, with its starting sequence number.
pub fn batch(record: &[u8]) -> eyre::Result<(u64, Vec<BatchOp>)> {
    if record.len() < 12 {
        bail!("a write batch shorter than its header");
    }
    let seq = u64::from_le_bytes(record[..8].try_into().expect("eight bytes"));
    let count = u32::from_le_bytes(record[8..12].try_into().expect("four bytes")) as usize;
    let mut pos = 12;
    let mut ops = Vec::with_capacity(count);
    let string = |pos: &mut usize| -> eyre::Result<Vec<u8>> {
        let len = varint(record, pos)? as usize;
        let s = record.get(*pos..*pos + len).ok_or_else(|| eyre!("a batch string runs off its record"))?;
        *pos += len;
        Ok(s.to_vec())
    };
    while pos < record.len() {
        let kind = record[pos];
        pos += 1;
        match kind {
            // Deletions: a key alone.
            0 | 7 => ops.push((kind, string(&mut pos)?, Vec::new())),
            // Sets, merges, set-with-deletes: a key and a value.
            1 | 2 | 18 => {
                let key = string(&mut pos)?;
                let value = string(&mut pos)?;
                ops.push((kind, key, value));
            }
            // Range deletions and range keys: a start and an end.
            15 | 19..=21 => {
                let start = string(&mut pos)?;
                let end = string(&mut pos)?;
                ops.push((kind, start, end));
            }
            // A log data entry: payload only.
            3 => {
                string(&mut pos)?;
            }
            other => bail!("write batch op kind {other}"),
        }
    }
    Ok((seq, ops))
}

/// A table a manifest adds: its level, number, size and key range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFile {
    pub level: u64,
    pub number: u64,
    pub size: u64,
    pub smallest: Vec<u8>,
    pub largest: Vec<u8>,
}

/// What a version edit says.
#[derive(Debug, Clone, Default)]
pub struct VersionEdit {
    pub log_number: Option<u64>,
    pub new_files: Vec<NewFile>,
    pub deleted_files: Vec<(u64, u64)>,
}

/// A manifest record's version edit (RocksDB's tags, as Pebble writes them).
pub fn version_edit(record: &[u8]) -> eyre::Result<VersionEdit> {
    let mut edit = VersionEdit::default();
    let mut pos = 0;
    let bytes = |pos: &mut usize| -> eyre::Result<Vec<u8>> {
        let len = varint(record, pos)? as usize;
        let s = record.get(*pos..*pos + len).ok_or_else(|| eyre!("a version edit string runs off its record"))?;
        *pos += len;
        Ok(s.to_vec())
    };
    while pos < record.len() {
        match varint(record, &mut pos)? {
            1 => {
                bytes(&mut pos)?;
            }
            2 => edit.log_number = Some(varint(record, &mut pos)?),
            3 | 4 | 9 => {
                varint(record, &mut pos)?;
            }
            5 => {
                varint(record, &mut pos)?;
                bytes(&mut pos)?;
            }
            6 => {
                let level = varint(record, &mut pos)?;
                edit.deleted_files.push((level, varint(record, &mut pos)?));
            }
            tag @ (7 | 100 | 102 | 103) => {
                let level = varint(record, &mut pos)?;
                let number = varint(record, &mut pos)?;
                if tag == 102 {
                    varint(record, &mut pos)?; // path id
                }
                let size = varint(record, &mut pos)?;
                let smallest = bytes(&mut pos)?;
                let largest = bytes(&mut pos)?;
                if tag != 7 {
                    varint(record, &mut pos)?; // smallest sequence number
                    varint(record, &mut pos)?; // largest sequence number
                }
                if tag == 103 {
                    // Custom fields until the terminating tag 1.
                    loop {
                        let custom = varint(record, &mut pos)?;
                        if custom == 1 {
                            break;
                        }
                        bytes(&mut pos)?;
                    }
                }
                edit.new_files.push(NewFile { level, number, size, smallest, largest });
            }
            other => bail!("version edit tag {other}"),
        }
    }
    Ok(edit)
}

/// The live tables after a manifest's edits, by number.
pub fn live_files(manifest: &[u8]) -> eyre::Result<(std::collections::BTreeMap<u64, NewFile>, Option<u64>)> {
    let mut files = std::collections::BTreeMap::new();
    let mut log_number = None;
    for record in records(manifest) {
        let edit = version_edit(&record)?;
        for (_, number) in edit.deleted_files {
            files.remove(&number);
        }
        for file in edit.new_files {
            files.insert(file.number, file);
        }
        if edit.log_number.is_some() {
            log_number = edit.log_number;
        }
    }
    Ok((files, log_number))
}
