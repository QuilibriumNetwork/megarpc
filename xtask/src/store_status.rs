//! `cargo xtask store-status --hot <dir> --cold <file> --chain <id>`: what
//! a stopped megarpc's stores for one chain hold: the indexed head, how
//! far internal transfers are traced, and the reconciliation mismatches.
//! It only reads.

use std::path::PathBuf;

use megarpc_store::{ColdStore, HotStore};
use megarpc_types::ChainId;

pub(crate) fn run(args: &[String]) -> Result<bool, String> {
    let (mut hot, mut cold, mut chain) = (None, None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--hot" => hot = Some(PathBuf::from(value)),
            "--cold" => cold = Some(PathBuf::from(value)),
            "--chain" => chain = Some(ChainId::evm(value.parse().map_err(|e| format!("--chain: {e}"))?)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let (Some(hot), Some(cold), Some(chain)) = (hot, cold, chain) else {
        return Err(
            "usage: cargo xtask store-status --hot <pebble data_dir>/<chain id> --cold <sqlite file> --chain <id>"
                .into(),
        );
    };
    // Opening would create an empty store at a wrong path.
    if !hot.join("CURRENT").is_file() {
        return Err(format!(
            "no RocksDB at {}; a chain's hot store is <storage.pebble.data_dir>/<chain id>",
            hot.display()
        ));
    }
    if !cold.is_file() {
        return Err(format!("no SQLite database at {}", cold.display()));
    }
    // The stores are opened separately, not as a ChainStore, whose open
    // repairs the cold store: on a large index that rewrites gigabytes, and
    // a status check must not change what it reports on.
    let hot = HotStore::open(hot, chain, 8).map_err(|e| e.to_string())?;
    let cold = ColdStore::open(cold, chain).map_err(|e| e.to_string())?;
    let head = hot.sync_state().map_err(|e| e.to_string())?;
    let cursor = cold.cursor().map_err(|e| e.to_string())?;
    let start = head.as_ref().map_or(0, |s| s.start_block);
    let traced = hot.trace_cursor().map_err(|e| e.to_string())?.unwrap_or(start).max(start);
    let mismatches = cold.mismatch_count().map_err(|e| e.to_string())?;
    match &head {
        Some(head) => println!("indexed head: block {} ({})", head.last_block, head.last_hash),
        None => println!("indexed head: none"),
    }
    match cursor {
        Some((number, hash)) => println!("cold store cursor: block {number} ({hash})"),
        None => println!("cold store cursor: none"),
    }
    if head.as_ref().map(|h| (h.last_block, h.last_hash)) != cursor {
        println!("the cold store differs from the hot store; megarpc repairs it on its next start");
    }
    println!("internal transfers traced to: block {traced}");
    println!("reconciliation mismatches: {mismatches}");
    Ok(mismatches == 0)
}
