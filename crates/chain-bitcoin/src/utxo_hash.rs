//! Core's hash of the UTXO set (`HASH_SERIALIZED`, `kernel/coinstats.cpp`), computed over the
//! holdings store's outputs: SHA-256d over every unspent output in outpoint order, each as
//! `TxOutSer` writes it (the outpoint, the height times two plus the coinbase flag, the value
//! and the script). Core's source commits to this hash at the heights of its assumeutxo
//! snapshots, so a store whose set hashes to it holds exactly Core's UTXO set there.
//!
//! The store keeps outputs by account, so they are sorted here: in memory, spilling sorted runs
//! to files beside the node's data and merging them when the set is large.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use alloy_primitives::hex;
use megarpc_store::{HoldingsStore, StoreError};
use megarpc_types::Utxo;
use sha2::{Digest, Sha256};

/// Bytes of records sorted in memory before a run is spilled.
const RUN_BYTES: usize = 512 << 20;

#[derive(Debug, thiserror::Error)]
pub enum HashError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("sorting the UTXO set: {0}")]
    Io(#[from] std::io::Error),
}

/// An output as a sortable record: its txid and big-endian index (outpoint order), then the
/// rest of what `TxOutSer` writes after the outpoint.
fn record(u: &Utxo) -> Vec<u8> {
    let script = u.account.as_bytes();
    let mut out = Vec::with_capacity(36 + 4 + 8 + 9 + script.len());
    out.extend_from_slice(u.outpoint.txid.as_slice());
    out.extend_from_slice(&u.outpoint.index.to_be_bytes());
    let code = ((u.height as u32) << 1) | u32::from(u.coinbase);
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&u.value.to_le_bytes());
    let mut len = Vec::new();
    bitcoin::consensus::Encodable::consensus_encode(&bitcoin::VarInt(script.len() as u64), &mut len)
        .expect("writing to a Vec");
    out.extend_from_slice(&len);
    out.extend_from_slice(script);
    out
}

/// Feeds a record to the hash as `TxOutSer` would have written it.
fn hash_record(h: &mut Sha256, r: &[u8]) {
    h.update(&r[..32]);
    let index = u32::from_be_bytes(r[32..36].try_into().expect("4 bytes"));
    h.update(index.to_le_bytes());
    h.update(&r[36..]);
}

fn spill(run: &mut Vec<Vec<u8>>, dir: &Path, runs: &mut Vec<PathBuf>) -> std::io::Result<()> {
    run.sort_unstable_by(|a, b| a[..36].cmp(&b[..36]));
    let path = dir.join(format!("run-{}", runs.len()));
    let mut w = BufWriter::with_capacity(1 << 20, File::create(&path)?);
    for r in run.drain(..) {
        w.write_all(&(r.len() as u32).to_le_bytes())?;
        w.write_all(&r)?;
    }
    w.flush()?;
    runs.push(path);
    Ok(())
}

fn next(r: &mut BufReader<File>) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut out = vec![0u8; u32::from_le_bytes(len) as usize];
    r.read_exact(&mut out)?;
    Ok(Some(out))
}

/// The UTXO set's hash as Core prints it (byte-reversed hex), and how many outputs it has.
/// `scratch` is a directory for sorted runs, removed afterwards.
pub fn hash_serialized(store: &HoldingsStore, scratch: &Path) -> Result<(String, u64), HashError> {
    let mut run: Vec<Vec<u8>> = Vec::new();
    let mut run_bytes = 0usize;
    let mut runs: Vec<PathBuf> = Vec::new();
    let mut count = 0u64;
    let mut io_error: Option<std::io::Error> = None;
    store.for_each_utxo(|u| {
        let r = record(&u);
        run_bytes += r.len() + 24;
        run.push(r);
        count += 1;
        if run_bytes >= RUN_BYTES {
            if runs.is_empty()
                && let Err(e) = std::fs::create_dir_all(scratch)
            {
                io_error.get_or_insert(e);
            }
            if let Err(e) = spill(&mut run, scratch, &mut runs) {
                io_error.get_or_insert(e);
            }
            run_bytes = 0;
        }
        Ok(())
    })?;
    if let Some(e) = io_error {
        let _ = std::fs::remove_dir_all(scratch);
        return Err(e.into());
    }
    let mut h = Sha256::new();
    if runs.is_empty() {
        run.sort_unstable_by(|a, b| a[..36].cmp(&b[..36]));
        for r in &run {
            hash_record(&mut h, r);
        }
    } else {
        let merged = (|| -> std::io::Result<()> {
            spill(&mut run, scratch, &mut runs)?;
            let mut readers: Vec<BufReader<File>> = runs
                .iter()
                .map(|p| File::open(p).map(|f| BufReader::with_capacity(1 << 20, f)))
                .collect::<std::io::Result<_>>()?;
            let mut heap = BinaryHeap::new();
            for (i, r) in readers.iter_mut().enumerate() {
                if let Some(rec) = next(r)? {
                    heap.push(Reverse((rec, i)));
                }
            }
            while let Some(Reverse((rec, i))) = heap.pop() {
                hash_record(&mut h, &rec);
                if let Some(rec) = next(&mut readers[i])? {
                    heap.push(Reverse((rec, i)));
                }
            }
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(scratch);
        merged?;
    }
    let mut digest: [u8; 32] = Sha256::digest(h.finalize()).into();
    digest.reverse();
    Ok((hex::encode(digest), count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use megarpc_types::{AccountId, OutPoint};

    fn utxo(txid: u8, index: u32, value: u64) -> Utxo {
        Utxo {
            outpoint: OutPoint { txid: B256::repeat_byte(txid), index },
            account: AccountId::new(vec![0x51]),
            value,
            height: 7,
            coinbase: index == 0,
            covenant: None,
        }
    }

    #[test]
    fn records_are_what_core_serializes() {
        let r = record(&utxo(0xab, 1, 5000));
        let mut h = Sha256::new();
        hash_record(&mut h, &r);
        // COutPoint (txid, index LE), (height << 1 | coinbase) LE, CTxOut (value LE, script).
        let mut expected = vec![0xab; 32];
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&14u32.to_le_bytes());
        expected.extend_from_slice(&5000u64.to_le_bytes());
        expected.extend_from_slice(&[1, 0x51]);
        assert_eq!(h.finalize(), Sha256::digest(&expected));
    }

    #[test]
    fn outpoint_order_puts_indexes_in_number_order() {
        // Big-endian index bytes sort as numbers do: 255 before 256.
        let a = record(&utxo(1, 255, 1));
        let b = record(&utxo(1, 256, 1));
        assert!(a[..36] < b[..36]);
    }
}
