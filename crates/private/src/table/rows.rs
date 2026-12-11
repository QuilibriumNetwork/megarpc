//! Tables laid out in rows ([`Placement::Rows`]): each owner's records in one row of its bucket,
//! so a lookup reads the row whole and megarpc learns the bucket, never how many records the
//! owner has.
//!
//! - **Owners' buckets** (the first [`RowState::owner_buckets`]): owners in key order, packed
//!   into rows to [`ROW_FILL`] of a row's bytes when laid out, so they can grow in place. A
//!   bucket's row index says where each row starts. What no longer fits its row goes to the
//!   bucket's stash; once that's full, the bucket is laid out again (a new generation).
//! - **Tails**: an owner whose records don't fit a row alone keeps its first page and a
//!   [`TailPointer`] in its row, and the rest in a slot of a tail tier: a group of as many buckets
//!   as the tier has rows, the slot being the owner's row in each. Every owner of a group reads
//!   the same buckets, so a tail's lookups say only which group. An owner past the largest tier
//!   keeps its first page alone, its pointer saying the rest is read in the clear.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

use megarpc_private_proto::tables::{
    Entry, OWNER_BYTES, Placement, TailPointer, bucket_of, decode_bin, entry_bytes, owner_of, row_of, row_position,
    tail_key,
};
use megarpc_private_proto::wire::TailTier;
use serde::{Deserialize, Serialize};

use super::{
    Bucket, Laid, MIN_BINS_LOG2, Shape, Table, TableSpec, UpdateReport, io, params_for, read_entry, write_bucket,
    write_entry,
};
use crate::{Error, Result};

/// How full a fresh layout packs a row (of its bins' bytes), so owners grow in place.
pub const ROW_FILL: f64 = 0.75;
/// The tail tiers' row counts: an owner's tail takes the first that holds it.
pub const TAIL_TIERS: [u8; 7] = [1, 2, 4, 8, 16, 32, 64];
/// Slots a fresh layout gives each tier, as a multiple of the owners in it then.
const TAIL_SLACK: usize = 2;
/// The file a build sets tails aside in.
const TAIL_SPILL: &str = "tails.spill";

/// An owner: the start its keys share.
pub(super) type Owner = [u8; OWNER_BYTES];

/// What a table laid out in rows keeps besides its buckets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RowState {
    /// The buckets owners' rows are in (the first ones).
    pub(super) owner_buckets: u32,
    /// The tail tiers, in [`TAIL_TIERS`] order (a tier no owner needed when laid out has no
    /// groups).
    pub(super) tail: Vec<TailTier>,
    /// Each tier's slots in use, group after group.
    pub(super) used: Vec<Vec<bool>>,
}

impl RowState {
    /// A slot for a tail of `needed` rows: `keep` if it's in the smallest tier with room that
    /// holds them, else a free slot there (or in a larger tier); `None` if every tier that holds
    /// them is full.
    fn allocate(&mut self, needed: usize, slots: usize, keep: Option<TailPointer>) -> Option<TailPointer> {
        for t in 0..self.tail.len() {
            let rows = self.tail[t].rows;
            if usize::from(rows) < needed {
                continue;
            }
            if let Some(keep) = keep.filter(|k| k.rows == rows) {
                return Some(keep);
            }
            if let Some(free) = self.used[t].iter().position(|u| !u) {
                self.used[t][free] = true;
                if let Some(old) = keep {
                    self.free(&old, slots);
                }
                return Some(TailPointer {
                    rows,
                    group: (free / slots) as u32,
                    slot: (free % slots) as u16,
                    truncated: false,
                });
            }
        }
        None
    }

    fn free(&mut self, p: &TailPointer, slots: usize) {
        if let Some(t) = self.tail.iter().position(|t| t.rows == p.rows)
            && let Some(u) = self.used[t].get_mut(p.group as usize * slots + usize::from(p.slot))
        {
            *u = false;
        }
    }

    /// The buckets of the tail `p` points at, in order.
    fn tail_buckets(&self, p: &TailPointer) -> Result<Vec<u32>> {
        let tier = self
            .tail
            .iter()
            .find(|t| t.rows == p.rows && p.group < t.groups)
            .ok_or(Error::Storage("a tail pointer to no tier".to_owned()))?;
        let first = tier.first_bucket + p.group * u32::from(tier.rows);
        Ok((first..first + u32::from(tier.rows)).collect())
    }
}

/// The shape for `bytes` of owners' records laid out in rows: buckets of at most
/// 2^max_bins_log2 bins, rows packed to [`ROW_FILL`], and an owners' bucket count nested with
/// `nest_with` buckets ([`nested`]). The tails' buckets come after, once laid out.
pub(super) fn shape_for(bytes: usize, max_bins_log2: u32, nest_with: u32) -> Result<Shape> {
    let shape = Shape::fill(bytes, max_bins_log2, ROW_FILL, Placement::Rows)?;
    Ok(Shape { buckets: nested(shape.buckets, nest_with), ..shape })
}

/// A larger shape laid out in rows: twice the bins per bucket below the budget, about a quarter
/// more buckets at it (nested as before).
pub(super) fn larger(shape: &Shape, max_bins_log2: u32, nest_with: u32) -> Result<Shape> {
    let log2 = shape.pir.nu1 + shape.pir.nu2;
    if log2 < max_bins_log2.max(MIN_BINS_LOG2) {
        return Ok(Shape { pir: params_for(log2 + 1)?, ..*shape });
    }
    let more = (shape.buckets + shape.buckets.div_ceil(4)).max(shape.buckets + 1);
    Ok(Shape { buckets: nested(more, nest_with), ..*shape })
}

/// The fewest buckets, at least `needed`, that `with` divides or that divide `with`: each
/// bucket of one table then lies inside one of the other's (both take a key's top bits).
pub(super) fn nested(needed: u32, with: u32) -> u32 {
    let needed = needed.max(1);
    if with <= 1 {
        needed
    } else if needed >= with {
        needed.div_ceil(with) * with
    } else {
        (needed..=with).find(|d| with.is_multiple_of(*d)).unwrap_or(with)
    }
}

/// The bins first-fit puts entries of `sizes` in, in order, given what each bin holds (`used`
/// bytes of `capacity`); `None` if one doesn't fit.
fn first_fit(used: &[usize], capacity: usize, sizes: &[usize]) -> Option<Vec<usize>> {
    let mut used = used.to_vec();
    let mut out = Vec::with_capacity(sizes.len());
    for &size in sizes {
        let bin = used.iter().position(|&u| u + size <= capacity)?;
        used[bin] += size;
        out.push(bin);
    }
    Some(out)
}

fn sizes(entries: &[Entry]) -> Vec<usize> {
    entries.iter().map(|(_, v)| entry_bytes(v.len())).collect()
}

/// Bytes a bin holds: its count, then its entries.
fn bin_used(bin: &[Entry]) -> usize {
    2 + bin.iter().map(|(_, v)| entry_bytes(v.len())).sum::<usize>()
}

/// Entries split over rows of `cols` bins, each row filled first-fit until the next entry doesn't
/// fit, in order: a tail's rows.
fn chunk_rows(cols: usize, capacity: usize, entries: Vec<Entry>) -> Result<Vec<Vec<Vec<Entry>>>> {
    let mut rows: Vec<Vec<Vec<Entry>>> = Vec::new();
    let mut used = vec![2usize; cols];
    for entry in entries {
        let size = entry_bytes(entry.1.len());
        let fits = used.iter().position(|&u| u + size <= capacity);
        let col = match (fits, rows.is_empty()) {
            (Some(col), false) => col,
            _ => {
                rows.push(vec![Vec::new(); cols]);
                used = vec![2usize; cols];
                if 2 + size > capacity {
                    return Err(Error::Internal("an entry larger than a bin"));
                }
                0
            }
        };
        used[col] += size;
        rows.last_mut().expect("a row")[col].push(entry);
    }
    Ok(rows)
}

/// What an owner keeps in its row: every record if they fit a row alone, else its first one (its
/// first page) and the rest for a tail.
fn split_owner(cols: usize, capacity: usize, mut entries: Vec<Entry>) -> (Vec<Entry>, Option<Vec<Entry>>) {
    if entries.len() <= 1 || first_fit(&vec![2; cols], capacity, &sizes(&entries)).is_some() {
        return (entries, None);
    }
    let rest = entries.split_off(1);
    (entries, Some(rest))
}

/// Groups entries sorted by key into their owners'.
fn by_owner(entries: Vec<Entry>) -> Vec<(Owner, Vec<Entry>)> {
    let mut out: Vec<(Owner, Vec<Entry>)> = Vec::new();
    for entry in entries {
        let owner = owner_of(&entry.0);
        match out.last_mut() {
            Some((o, list)) if *o == owner => list.push(entry),
            _ => out.push((owner, vec![entry])),
        }
    }
    out
}

/// Packs owners (in key order, each with what it keeps in its row) into rows of a bucket of
/// `shape`, filling a row to `fill` of its bins' bytes before the next is begun (an owner alone
/// may fill one more): the bins and the row index, or `None` if the rows run out.
fn pack(shape: &Shape, fill: f64, owners: &[(Owner, Vec<Entry>)]) -> Option<(Vec<Vec<Entry>>, Vec<u64>)> {
    let (rows, cols, capacity) = (shape.pir.rows(), shape.pir.cols(), shape.pir.record_bytes());
    let budget = ((capacity - 2) * cols) as f64 * fill;
    let mut bins: Vec<Vec<Entry>> = vec![Vec::new(); rows * cols];
    let mut index = vec![u64::MAX; rows];
    index[0] = 0;
    let (mut row, mut used, mut row_bytes) = (0, vec![2usize; cols], 0usize);
    let mut last = None;
    for (_, entries) in owners {
        let sizes = sizes(entries);
        let total: usize = sizes.iter().sum();
        let position = row_position(&entries[0].0);
        // owners whose keys start alike share a row: the index tells rows apart by that start
        let same = last == Some(position);
        let room = row_bytes == 0 || (row_bytes + total) as f64 <= budget;
        let placed = match (room || same).then(|| first_fit(&used, capacity, &sizes)).flatten() {
            Some(placed) => placed,
            None if same => return None,
            None => {
                row += 1;
                if row == rows {
                    return None;
                }
                index[row] = position;
                used = vec![2usize; cols];
                row_bytes = 0;
                first_fit(&used, capacity, &sizes)?
            }
        };
        for ((entry, size), col) in entries.iter().zip(&sizes).zip(placed) {
            used[col] += size;
            bins[row + col * rows].push(entry.clone());
        }
        row_bytes += total;
        last = Some(position);
    }
    Some((bins, index))
}

/// [`pack`] at [`ROW_FILL`], else as full as rows go.
fn pack_any(shape: &Shape, owners: &[(Owner, Vec<Entry>)]) -> Option<(Vec<Vec<Entry>>, Vec<u64>)> {
    pack(shape, ROW_FILL, owners).or_else(|| pack(shape, 1.0, owners))
}

/// How many tails a build has set aside, per tier, and the bytes of its tail spill.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TailCount {
    counts: Vec<u32>,
    spill_len: u64,
}

/// Where a build sets tails aside: each gets the next slot of its tier, and its records go to the
/// tail spill until the tails are laid out ([`lay_tails`]).
pub(super) struct TailSink {
    spill: BufWriter<File>,
    count: TailCount,
    slots: usize,
    cols: usize,
    capacity: usize,
}

impl TailSink {
    /// The build in `build_dir`'s tail spill, as of `count` (what was set aside after it is set
    /// aside again).
    pub(super) fn open(build_dir: &Path, shape: &Shape, count: &TailCount) -> Result<Self> {
        let file =
            OpenOptions::new().create(true).append(true).read(true).open(build_dir.join(TAIL_SPILL)).map_err(io)?;
        file.set_len(count.spill_len).map_err(io)?;
        let mut count = count.clone();
        count.counts.resize(TAIL_TIERS.len(), 0);
        Ok(Self {
            spill: BufWriter::new(file),
            count,
            slots: shape.pir.rows(),
            cols: shape.pir.cols(),
            capacity: shape.pir.record_bytes(),
        })
    }

    pub(super) fn discard(build_dir: &Path) {
        let _ = std::fs::remove_file(build_dir.join(TAIL_SPILL));
    }

    /// Where the sink is, its spill synced: saved with the build's state.
    pub(super) fn checkpoint(&mut self) -> Result<TailCount> {
        self.spill.flush().map_err(io)?;
        self.spill.get_ref().sync_data().map_err(io)?;
        Ok(self.count.clone())
    }

    /// Sets `rest` aside in the next slot of the smallest tier holding it: the pointer to it (one
    /// saying it isn't kept if no tier holds it).
    fn assign(&mut self, rest: Vec<Entry>) -> Result<TailPointer> {
        let rows = chunk_rows(self.cols, self.capacity, rest.clone())?.len();
        let Some(t) = TAIL_TIERS.iter().position(|&r| usize::from(r) >= rows) else {
            return Ok(TailPointer { rows: 0, group: 0, slot: 0, truncated: true });
        };
        let n = self.count.counts[t] as usize;
        self.count.counts[t] += 1;
        let pointer = TailPointer {
            rows: TAIL_TIERS[t],
            group: (n / self.slots) as u32,
            slot: (n % self.slots) as u16,
            truncated: false,
        };
        let mut head = vec![t as u8];
        head.extend_from_slice(&(n as u32).to_le_bytes());
        head.extend_from_slice(&(rest.len() as u32).to_le_bytes());
        self.spill.write_all(&head).map_err(io)?;
        self.count.spill_len += head.len() as u64;
        for (key, value) in &rest {
            write_entry(&mut self.spill, key, value)?;
            self.count.spill_len += (32 + 2 + value.len()) as u64;
        }
        Ok(pointer)
    }
}

/// Lays an owners' bucket out at a build (generation 0), setting aside the tails of owners too
/// large for a row; `None` if its owners don't fit its rows.
pub(super) fn lay_owners(
    spec: &TableSpec,
    dir: &Path,
    bucket: u32,
    mut entries: Vec<Entry>,
    block: (u64, [u8; 32]),
    tails: &mut TailSink,
) -> Result<Option<Bucket>> {
    let (cols, capacity) = (spec.shape.pir.cols(), spec.shape.pir.record_bytes());
    entries.sort();
    let mut owners = Vec::new();
    for (owner, owned) in by_owner(entries) {
        let (mut kept, rest) = split_owner(cols, capacity, owned);
        if let Some(rest) = rest {
            kept.push((tail_key(&owner), tails.assign(rest)?.encode()));
        }
        owners.push((owner, kept));
    }
    let Some((bins, rows)) = pack_any(&spec.shape, &owners) else { return Ok(None) };
    let count = owners.iter().map(|(_, e)| e.len()).sum();
    write_bucket(spec, dir, bucket, 0, Laid { bins, stash: Vec::new(), rows, count }, block).map(Some)
}

/// Lays the tails a build set aside out, in buckets after the owners': each tier gets
/// [`TAIL_SLACK`] times the slots its owners took (none if none did). The tails' buckets, and the
/// table's row state.
pub(super) fn lay_tails(
    spec: &TableSpec,
    build_dir: &Path,
    dir: &Path,
    count: &TailCount,
    block: (u64, [u8; 32]),
) -> Result<(Vec<super::BucketState>, RowState)> {
    let shape = &spec.shape;
    let (slots, cols, capacity) = (shape.pir.rows(), shape.pir.cols(), shape.pir.record_bytes());
    let mut state = RowState { owner_buckets: shape.buckets, tail: Vec::new(), used: Vec::new() };
    let mut next = shape.buckets;
    for (t, &rows) in TAIL_TIERS.iter().enumerate() {
        let taken = count.counts.get(t).copied().unwrap_or(0) as usize;
        let groups = if taken == 0 { 0 } else { (taken * TAIL_SLACK).div_ceil(slots) };
        state.tail.push(TailTier { rows, first_bucket: next, groups: groups as u32 });
        let mut used = vec![false; groups * slots];
        used[..taken].fill(true);
        state.used.push(used);
        next += groups as u32 * u32::from(rows);
    }
    let mut laid = Vec::new();
    for (t, tier) in state.tail.clone().iter().enumerate() {
        if tier.groups == 0 {
            continue;
        }
        // this tier's tails, by slot number (group * slots + slot), each split into its rows
        let mut tails: Vec<Option<Vec<Vec<Vec<Entry>>>>> = vec![None; tier.groups as usize * slots];
        let file = File::open(build_dir.join(TAIL_SPILL)).map_err(io)?;
        let mut reader = BufReader::new(file).take(count.spill_len);
        loop {
            let mut head = [0u8; 9];
            match reader.read_exact(&mut head) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(io(e)),
            }
            let n = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
            let len = u32::from_le_bytes([head[5], head[6], head[7], head[8]]) as usize;
            let mut rest = Vec::with_capacity(len);
            for _ in 0..len {
                rest.push(read_entry(&mut reader)?.ok_or(Error::Storage("a truncated tail spill".to_owned()))?);
            }
            if usize::from(head[0]) == t {
                tails[n] = Some(chunk_rows(cols, capacity, rest)?);
            }
        }
        for group in 0..tier.groups as usize {
            for r in 0..usize::from(tier.rows) {
                let mut bins: Vec<Vec<Entry>> = vec![Vec::new(); shape.pir.records()];
                let mut count = 0;
                for slot in 0..slots {
                    let Some(Some(chunks)) = tails.get(group * slots + slot) else { continue };
                    for (col, bin) in chunks.get(r).into_iter().flatten().enumerate() {
                        count += bin.len();
                        bins[slot + col * slots] = bin.clone();
                    }
                }
                let bucket = tier.first_bucket + (group * usize::from(tier.rows) + r) as u32;
                let laid_out = Laid { bins, stash: Vec::new(), rows: Vec::new(), count };
                laid.push(write_bucket(spec, dir, bucket, 0, laid_out, block)?.state());
            }
        }
    }
    Ok((laid, state))
}

impl Table {
    fn row_state(&self) -> Result<&parking_lot::Mutex<RowState>> {
        self.row_state.as_ref().ok_or(Error::Internal("a table laid out in bins has no owners' rows"))
    }

    /// Row `row` of a bucket's file, a bin per column (as the running update has them): one read
    /// of the row's plain bytes.
    fn read_row(&self, file: &File, bucket: u32, generation: u32, row: usize) -> Result<Vec<Vec<Entry>>> {
        let (rows, cols, size) = (self.shape.pir.rows(), self.shape.pir.cols(), self.shape.pir.record_bytes());
        let mut plain = vec![0u8; cols * size];
        file.read_exact_at(&mut plain, self.shape.plain_at(row)).map_err(io)?;
        let pending = self.pending.lock();
        (0..cols)
            .map(|col| {
                let pend = pending
                    .as_ref()
                    .and_then(|p| p.records.get(&(bucket, generation, false, (row + col * rows) as u32)));
                Ok(decode_bin(pend.map_or(&plain[col * size..(col + 1) * size], Vec::as_slice))?)
            })
            .collect()
    }

    /// Writes the bins of row `row` that differ from `before`.
    fn write_row(
        &self,
        b: &mut Bucket,
        file: &File,
        bucket: u32,
        row: usize,
        before: &[Vec<Entry>],
        after: &[Vec<Entry>],
    ) -> Result<()> {
        let rows = self.shape.pir.rows();
        for (col, (old, new)) in before.iter().zip(after).enumerate() {
            if old != new {
                self.write_bin(b, file, bucket, row + col * rows, new)?;
            }
        }
        Ok(())
    }

    /// Every record of the owner whose keys start `owner`: in its row, its bucket's stash and its
    /// tail, in key order.
    pub fn owner_entries(&self, owner: &Owner) -> Result<Vec<Entry>> {
        let owner_buckets = self.row_state()?.lock().owner_buckets;
        let key = tail_key(owner);
        let bucket = bucket_of(&key, owner_buckets);
        let mut out = Vec::new();
        {
            let b = self.buckets[bucket as usize].read();
            let row = self.read_row(&b.open()?, bucket, b.generation, row_of(&b.rows, &key))?;
            let mine = |e: &&Entry| owner_of(&e.0) == *owner;
            out.extend(row.iter().flatten().filter(mine).cloned());
            out.extend(b.stash.iter().filter(mine).cloned());
        }
        let pointer = out.iter().find(|(k, _)| *k == key).map(|(_, v)| TailPointer::decode(v)).transpose()?;
        if let Some(p) = pointer.filter(|p| !p.truncated) {
            let buckets = self.row_state()?.lock().tail_buckets(&p)?;
            for bucket in buckets {
                let b = self.buckets[bucket as usize].read();
                let row = self.read_row(&b.open()?, bucket, b.generation, p.slot.into())?;
                out.extend(row.into_iter().flatten());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Sets every record of the owner whose keys start `owner` (none: it has none): what fits
    /// goes in its row (else its bucket's stash, else the bucket is laid out again), and an owner
    /// too large for a row keeps its first record there with a pointer to a tail. A tail tier
    /// with no slot left (or a bucket whose owners no longer fit its rows) needs a larger table.
    pub fn set_owner(&self, owner: &Owner, mut entries: Vec<Entry>) -> Result<UpdateReport> {
        let state_lock = self.row_state()?;
        entries.sort();
        let key = tail_key(owner);
        if entries.iter().any(|(k, _)| owner_of(k) != *owner || *k == key) {
            return Err(Error::Internal("an owner's records are keyed by it, and none by its tail pointer"));
        }
        let (rows, cols, capacity) = (self.shape.pir.rows(), self.shape.pir.cols(), self.shape.pir.record_bytes());
        let bucket = bucket_of(&key, state_lock.lock().owner_buckets);
        let mut b = self.buckets[bucket as usize].write();
        let file = b.open()?;
        let row = row_of(&b.rows, &key);
        let before = self.read_row(&file, bucket, b.generation, row)?;
        let mut bins = before.clone();
        let mut stash = b.stash.clone();
        let mut old = Vec::new();
        for list in bins.iter_mut().chain(std::iter::once(&mut stash)) {
            list.retain(|e| {
                let mine = owner_of(&e.0) == *owner;
                if mine {
                    old.push(e.clone());
                }
                !mine
            });
        }
        let old_pointer = old.iter().find(|(k, _)| *k == key).map(|(_, v)| TailPointer::decode(v)).transpose()?;
        let old_tail = old_pointer.filter(|p| !p.truncated);

        // what the owner keeps in its row, and its tail's rows and slot
        let (mut kept, rest) = split_owner(cols, capacity, entries);
        let (tail, pointer) = match rest {
            None => (None, None),
            Some(rest) => {
                let chunks = chunk_rows(cols, capacity, rest)?;
                if chunks.len() > usize::from(*TAIL_TIERS.last().expect("tiers")) {
                    (None, Some(TailPointer { rows: 0, group: 0, slot: 0, truncated: true }))
                } else {
                    match state_lock.lock().allocate(chunks.len(), rows, old_tail) {
                        Some(p) => (Some(chunks), Some(p)),
                        None => return Ok(UpdateReport { relaid: false, needs_larger: true }),
                    }
                }
            }
        };
        if let Some(p) = pointer {
            kept.push((key, p.encode()));
        }
        // a tail the owner left (or moved from) is cleared
        if let Some(old) = old_tail
            && pointer.is_none_or(|p| p.truncated || p.rows != old.rows || p.group != old.group || p.slot != old.slot)
        {
            if pointer.is_none_or(|p| p.truncated) {
                state_lock.lock().free(&old, rows);
            }
            let buckets = state_lock.lock().tail_buckets(&old)?;
            self.write_tail(&buckets, old.slot.into(), &[])?;
        }
        if let (Some(chunks), Some(p)) = (&tail, pointer) {
            let buckets = state_lock.lock().tail_buckets(&p)?;
            self.write_tail(&buckets, p.slot.into(), chunks)?;
        }

        // the owner's row: first-fit into its bins, else the stash, else lay the bucket out again
        let mut used: Vec<usize> = bins.iter().map(|bin| bin_used(bin)).collect();
        let mut overflow = Vec::new();
        for entry in kept.iter().cloned() {
            let size = entry_bytes(entry.1.len());
            match used.iter().position(|&u| u + size <= capacity) {
                Some(col) => {
                    used[col] += size;
                    bins[col].push(entry);
                }
                None => overflow.push(entry),
            }
        }
        for bin in &mut bins {
            bin.sort();
        }
        stash.extend(overflow);
        stash.sort();
        let stash_used = 2 + stash.iter().map(|(_, v)| entry_bytes(v.len())).sum::<usize>();
        let counted = b.entries + kept.len() - old.len();
        if stash_used <= self.stash_bytes {
            self.write_row(&mut b, &file, bucket, row, &before, &bins)?;
            b.stash = stash;
            b.entries = counted;
            b.reroot(bucket, self.stash_bytes, self.shape.placement)?;
            return Ok(UpdateReport::default());
        }
        // the stash is full too: lay the bucket out again, every owner in place
        let mut all = Vec::with_capacity(counted);
        for r in 0..rows {
            let list = if r == row { bins.clone() } else { self.read_row(&file, bucket, b.generation, r)? };
            all.extend(list.into_iter().flatten());
        }
        drop(file);
        all.extend(stash);
        all.sort();
        let owners = by_owner(all);
        let Some((packed, index)) = pack_any(&self.shape, &owners) else {
            return Ok(UpdateReport { relaid: false, needs_larger: true });
        };
        let laid = Laid { bins: packed, stash: Vec::new(), rows: index, count: counted };
        let fresh = write_bucket(&self.spec(), &self.dir, bucket, b.generation + 1, laid, b.block)?;
        let old_bucket = std::mem::replace(&mut *b, fresh);
        self.retire_file(old_bucket.path);
        Ok(UpdateReport { relaid: true, needs_larger: false })
    }

    /// Writes a tail's rows: row `slot` of each of `buckets`, from `chunks` (a row each; rows past
    /// them empty).
    fn write_tail(&self, buckets: &[u32], slot: usize, chunks: &[Vec<Vec<Entry>>]) -> Result<()> {
        let cols = self.shape.pir.cols();
        for (r, &bucket) in buckets.iter().enumerate() {
            let mut b = self.buckets[bucket as usize].write();
            let file = b.open()?;
            let before = self.read_row(&file, bucket, b.generation, slot)?;
            let after = chunks.get(r).cloned().unwrap_or_else(|| vec![Vec::new(); cols]);
            if before == after {
                continue;
            }
            let count = |row: &[Vec<Entry>]| row.iter().map(Vec::len).sum::<usize>();
            b.entries = b.entries + count(&after) - count(&before);
            self.write_row(&mut b, &file, bucket, slot, &before, &after)?;
            b.reroot(bucket, self.stash_bytes, self.shape.placement)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_counts_nest_with_the_others() {
        assert_eq!(nested(3_500, 1_881), 3_762);
        assert_eq!(nested(4_000, 1_881), 5_643);
        assert_eq!(nested(3_762, 1_881), 3_762);
        assert_eq!(nested(1, 1_881), 1);
        // fewer than the other's: the smallest divisor of it that's enough
        assert_eq!(nested(10, 1_881), 11);
        assert_eq!(nested(700, 1_881), 1_881);
        assert_eq!(nested(5, 0), 5);
        assert_eq!(nested(0, 0), 1);
    }

    #[test]
    fn first_fit_and_rows_of_a_tail() {
        assert_eq!(first_fit(&[2, 2], 100, &[50, 50, 40]), Some(vec![0, 1, 0]));
        assert_eq!(first_fit(&[2, 2], 100, &[50, 50, 50]), None);
        let entries: Vec<Entry> = (0..5u8).map(|i| ([i; 32], vec![i; 46])).collect();
        // two bins of 161 bytes take an 80-byte entry each: two a row
        let rows = chunk_rows(2, 161, entries).unwrap();
        assert_eq!(rows.iter().map(|r| r.iter().map(Vec::len).sum::<usize>()).collect::<Vec<_>>(), vec![2, 2, 1]);
        assert_eq!(rows[2][0][0].0, [4; 32]);
    }
}
