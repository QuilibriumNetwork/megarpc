//! Classifies an sstable's entries from Nitro's snapshot: trie nodes (keyed by their hash), code
//! (`c ‖ hash`), preimages (`secure-key- ‖ hash`) and everything else, by key shape.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example snapshot_probe -- <file.sst>

use std::collections::BTreeMap;

use alloy_primitives::keccak256;
use eyre::{Result, eyre};
use megarpc_chain_arbitrum::snapshot::sst::{KIND_SET, Table, split_internal};

fn main() -> Result<()> {
    let path = std::env::args().nth(1).ok_or_else(|| eyre!("usage: snapshot_probe <file.sst | MANIFEST>"))?;
    if path.contains("MANIFEST") {
        return manifest(&path);
    }
    if path.ends_with(".log") {
        return wal(&path);
    }
    let table = Table::open(std::path::Path::new(&path))?;
    let mut kinds: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut sample = None;
    for h in table.blocks().collect::<Vec<_>>() {
        let block = table.block(h)?;
        let mut entries = block.entries();
        while let Some((key, value)) = entries.next_entry()? {
            let Some((user, kind)) = split_internal(&key) else { continue };
            let class = if user.len() == 32 && keccak256(value).as_slice() == user {
                sample.get_or_insert_with(|| user.to_vec());
                "trie node".to_string()
            } else if user.len() == 33 && user[0] == b'c' && keccak256(value).as_slice() == &user[1..] {
                "code".to_string()
            } else if user.starts_with(b"secure-key-") {
                "preimage".to_string()
            } else if user.len() == 33 && user[0] == b'a' {
                match megarpc_chain_arbitrum::snapshot::state::SlimAccount::decode(value) {
                    Ok(account) if account.encode() == value => {
                        if account.has_code() {
                            "account (contract)".to_string()
                        } else {
                            "account".to_string()
                        }
                    }
                    Ok(_) => "account (re-encodes differently)".to_string(),
                    Err(_) => "account (undecodable)".to_string(),
                }
            } else if user.len() == 65 && user[0] == b'o' {
                match megarpc_chain_arbitrum::snapshot::state::slot_value(value) {
                    Ok(v) if alloy_rlp::encode(v) == value && !v.is_zero() => "slot".to_string(),
                    Ok(v) if v.is_zero() => "slot (zero)".to_string(),
                    Ok(_) => "slot (re-encodes differently)".to_string(),
                    Err(_) => "slot (undecodable)".to_string(),
                }
            } else {
                let first = user.first().map_or('-', |b| if b.is_ascii_graphic() { *b as char } else { '.' });
                format!("other len {} prefix {first}", user.len())
            };
            let entry = kinds.entry(class).or_default();
            entry.0 += 1;
            if kind != KIND_SET {
                entry.1 += 1;
            }
        }
    }
    let mut others = 0;
    for (class, (n, not_set)) in &kinds {
        if class.starts_with("other") {
            others += n;
        }
        println!("{class}: {n} ({not_set} not sets)");
    }
    println!("other (all): {others}");
    if let Some(key) = sample {
        let values = table.get(&key)?;
        println!(
            "lookup {}: {} value(s), verified {}",
            alloy_primitives::hex::encode(&key),
            values.len(),
            values.iter().any(|v| keccak256(v).as_slice() == key)
        );
    }
    Ok(())
}

fn manifest(path: &str) -> Result<()> {
    use megarpc_chain_arbitrum::snapshot::log::live_files;
    let bytes = std::fs::read(path)?;
    let (files, log_number) = live_files(&bytes)?;
    let mut levels: BTreeMap<u64, (usize, u64)> = BTreeMap::new();
    for file in files.values() {
        let entry = levels.entry(file.level).or_default();
        entry.0 += 1;
        entry.1 += file.size;
    }
    println!("{} live files, log number {log_number:?}", files.len());
    for (level, (n, size)) in levels {
        println!("  L{level}: {n} files, {} MB", size / 1_000_000);
    }
    let user = |k: &[u8]| split_internal(k).map_or(k.to_vec(), |(u, _)| u.to_vec());
    for probe in [&b"secure-key-"[..], b"a", b"c", b"o", b"H", b"l"] {
        let covering: Vec<_> = files
            .values()
            .filter(|f| {
                user(&f.smallest).as_slice()
                    <= probe.iter().chain([0xffu8; 40].iter()).copied().collect::<Vec<_>>().as_slice()
                    && user(&f.largest).as_slice() >= probe
            })
            .collect();
        let starting: Vec<_> = files
            .values()
            .filter(|f| user(&f.smallest).starts_with(probe) || user(&f.largest).starts_with(probe))
            .collect();
        if probe == b"secure-key-" {
            for f in &covering {
                println!(
                    "  covering {:06}.sst L{} {} bytes {:?}..{:?}",
                    f.number,
                    f.level,
                    f.size,
                    String::from_utf8_lossy(&user(&f.smallest)[..user(&f.smallest).len().min(12)]),
                    String::from_utf8_lossy(&user(&f.largest)[..user(&f.largest).len().min(12)])
                );
            }
        }
        println!(
            "prefix {:?}: {} files cover it, {} start or end in it, e.g. {:?}",
            String::from_utf8_lossy(probe),
            covering.len(),
            starting.len(),
            starting.iter().take(3).map(|f| (f.number, f.level, f.size)).collect::<Vec<_>>()
        );
    }
    Ok(())
}

fn wal(path: &str) -> Result<()> {
    use megarpc_chain_arbitrum::snapshot::log::{batch, records_of};
    let bytes = std::fs::read(path)?;
    let mut classes: BTreeMap<String, usize> = BTreeMap::new();
    let (mut batches, mut ops, mut first_seq, mut last_seq) = (0, 0, None, 0);
    let mut generators: Vec<Vec<u8>> = Vec::new();
    for record in records_of(&bytes, Some(7019)) {
        let (seq, entries) = batch(&record)?;
        first_seq.get_or_insert(seq);
        last_seq = seq + entries.len() as u64;
        batches += 1;
        for (kind, key, value) in entries {
            ops += 1;
            if key == b"SnapshotGenerator" {
                generators.push(value.clone());
            }
            let class = if key.len() == 32
                && kind == 1
                && alloy_primitives::keccak256(&value).as_slice() == key.as_slice()
            {
                "trie node".to_string()
            } else if key.starts_with(b"secure-key-") {
                "preimage".to_string()
            } else {
                let printable: String =
                    key.iter().take_while(|b| b.is_ascii_alphabetic()).map(|b| *b as char).collect();
                format!(
                    "kind {kind} len {} prefix {}",
                    key.len(),
                    if printable.is_empty() { format!("{:02x}", key[0]) } else { printable.chars().take(12).collect() }
                )
            };
            *classes.entry(class).or_default() += 1;
        }
    }
    println!("{batches} batches, {ops} ops, seq {first_seq:?}..{last_seq}");
    for g in [generators.first(), generators.last()].into_iter().flatten() {
        println!("  generator: {}", alloy_primitives::hex::encode(g));
    }
    for (class, n) in classes {
        println!("  {class}: {n}");
    }
    Ok(())
}
