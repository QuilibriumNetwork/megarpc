//! Reading block records from an hl-node's local files: `<root>/hourly/<YYYYMMDD>/<H>`, one JSON
//! line per block, appended while the node runs. Hours without blocks have no file, and a line
//! without its newline is a block still being written.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::record::{BlockRecord, decode_hourly_line};

/// What reading block `n` from the local files gave.
#[derive(Debug)]
pub enum Local {
    Record(Box<BlockRecord>),
    /// Not written yet (or before the files' first block).
    NotYet,
    /// Its line doesn't parse: take the block from elsewhere.
    Unreadable(String),
}

/// Where the next block's line starts.
#[derive(Clone, Debug)]
struct Cursor {
    file: PathBuf,
    offset: u64,
    next: u64,
}

/// An hl-node's `evm_block_and_receipts` directory.
#[derive(Debug)]
pub struct LocalFiles {
    root: PathBuf,
    cursor: Option<Cursor>,
}

/// The block number a line holds: its header's, which comes first in hl-node's compact JSON (read
/// without decoding the rest), or else from the decoded record.
fn line_number(line: &str) -> Option<u64> {
    let quick = || {
        let at = line.find("\"number\":\"0x")? + "\"number\":\"0x".len();
        let end = line[at..].find('"')? + at;
        u64::from_str_radix(&line[at..end], 16).ok()
    };
    quick().or_else(|| decode_hourly_line(line.trim_end()).ok().map(|r| r.header.number))
}

/// The next complete line of `file` from `offset`, and the offset after it.
fn read_line(file: &Path, offset: u64) -> std::io::Result<Option<(String, u64)>> {
    let mut f = File::open(file)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new(f);
    let mut line = String::new();
    let read = reader.read_line(&mut line)?;
    if read == 0 || !line.ends_with('\n') {
        return Ok(None);
    }
    Ok(Some((line, offset + read as u64)))
}

impl LocalFiles {
    pub fn new(root: PathBuf) -> Self {
        Self { root, cursor: None }
    }

    /// Every hour file, in time order.
    fn hour_files(&self) -> std::io::Result<Vec<PathBuf>> {
        let hourly = self.root.join("hourly");
        let mut days: Vec<(String, PathBuf)> = match std::fs::read_dir(&hourly) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .filter(|e| e.path().is_dir())
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .filter(|(name, _)| name.len() == 8 && name.bytes().all(|b| b.is_ascii_digit()))
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        days.sort();
        let mut files = Vec::new();
        for (_, day) in days {
            let mut hours: Vec<(u32, PathBuf)> = std::fs::read_dir(&day)?
                .filter_map(Result::ok)
                .filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path())))
                .filter(|(h, _)| *h < 24)
                .collect();
            hours.sort();
            files.extend(hours.into_iter().map(|(_, path)| path));
        }
        Ok(files)
    }

    /// The first block of a file, if it has a complete line.
    fn first_block(file: &Path) -> std::io::Result<Option<u64>> {
        Ok(read_line(file, 0)?.and_then(|(line, _)| line_number(&line)))
    }

    /// Places the cursor at block `n`'s line, if a file has it.
    fn seek(&mut self, n: u64) -> std::io::Result<bool> {
        let files = self.hour_files()?;
        // the last file whose first block is at most n
        let (mut lo, mut hi) = (0usize, files.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            match Self::first_block(&files[mid])? {
                Some(first) if first <= n => lo = mid + 1,
                Some(_) => hi = mid,
                // a file with no complete line yet is the newest: nothing past it
                None => hi = mid,
            }
        }
        let Some(file) = lo.checked_sub(1).map(|i| files[i].clone()) else { return Ok(false) };
        let mut offset = 0;
        while let Some((line, after)) = read_line(&file, offset)? {
            match line_number(&line) {
                Some(number) if number == n => {
                    self.cursor = Some(Cursor { file, offset, next: n });
                    return Ok(true);
                }
                Some(number) if number > n => return Ok(false),
                _ => offset = after,
            }
        }
        // n is past this file's end: the next file starts with it, or it isn't written yet
        self.cursor = Some(Cursor { file, offset, next: n });
        Ok(true)
    }

    /// The file after `file`, if one exists.
    fn next_file(&self, file: &Path) -> std::io::Result<Option<PathBuf>> {
        let files = self.hour_files()?;
        Ok(files.iter().position(|f| f == file).and_then(|i| files.get(i + 1).cloned()))
    }

    /// Block `n`'s record.
    pub fn read(&mut self, n: u64) -> std::io::Result<Local> {
        if self.cursor.as_ref().is_none_or(|c| c.next != n) && !self.seek(n)? {
            self.cursor = None;
            return Ok(Local::NotYet);
        }
        loop {
            let cursor = self.cursor.clone().expect("placed");
            match read_line(&cursor.file, cursor.offset)? {
                Some((line, after)) => {
                    if line_number(&line).is_some_and(|number| number != n) {
                        // the files skip or repeat a block: look it up again
                        self.cursor = None;
                        return Ok(Local::Unreadable(format!("{} has block {:?} where {n} was due", cursor.file.display(), line_number(&line))));
                    }
                    self.cursor = Some(Cursor { file: cursor.file, offset: after, next: n + 1 });
                    return Ok(match decode_hourly_line(line.trim_end()) {
                        Ok(record) => Local::Record(Box::new(record)),
                        Err(e) => Local::Unreadable(e.to_string()),
                    });
                }
                None => match self.next_file(&cursor.file)? {
                    // a newer file exists: this one is complete
                    Some(next) => self.cursor = Some(Cursor { file: next, offset: 0, next: n }),
                    None => return Ok(Local::NotYet),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const LINE: &str = include_str!("../testdata/52691456.jsonl");

    /// Block 52,691,456's line with its number replaced (only the number is read before decoding).
    fn line(n: u64) -> String {
        LINE.trim_end().replace("\"number\":\"0x3240200\"", &format!("\"number\":\"{n:#x}\""))
    }

    fn write(root: &Path, day: &str, hour: u32, blocks: &[u64], partial: bool) {
        let dir = root.join("hourly").join(day);
        std::fs::create_dir_all(&dir).unwrap();
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(hour.to_string())).unwrap();
        for b in blocks {
            writeln!(f, "{}", line(*b)).unwrap();
        }
        if partial {
            write!(f, "[\"block\",{{\"block\"").unwrap();
        }
    }

    #[test]
    fn blocks_are_found_and_followed_across_hours() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "20251130", 9, &[100, 101, 102], false);
        // hour 10 has no blocks; 11 holds the next, and a block being written
        write(root, "20251130", 11, &[103, 104], true);
        let mut files = LocalFiles::new(root.to_path_buf());
        assert!(matches!(files.read(99).unwrap(), Local::NotYet), "before the first file");
        for n in [101, 102, 103, 104] {
            match files.read(n).unwrap() {
                Local::Record(r) => assert_eq!(r.header.number, n),
                other => panic!("block {n}: {other:?}"),
            }
        }
        assert!(matches!(files.read(105).unwrap(), Local::NotYet), "a partial line isn't a block yet");
        // the line completes, and the next day begins
        write(root, "20251130", 11, &[], false);
        std::fs::OpenOptions::new()
            .append(true)
            .open(root.join("hourly/20251130/11"))
            .unwrap()
            .write_all(format!("{}\n", &line(105)[r#"["block",{"block""#.len()..]).as_bytes())
            .unwrap();
        write(root, "20251201", 0, &[106], false);
        for n in [105, 106] {
            match files.read(n).unwrap() {
                Local::Record(r) => assert_eq!(r.header.number, n),
                other => panic!("block {n}: {other:?}"),
            }
        }
        // a fresh reader seeks straight to a block in the middle
        let mut fresh = LocalFiles::new(root.to_path_buf());
        assert!(matches!(fresh.read(104).unwrap(), Local::Record(r) if r.header.number == 104));
        assert!(matches!(fresh.read(102).unwrap(), Local::Record(r) if r.header.number == 102));
    }
}
