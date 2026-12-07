//! Repository tasks: `cargo xtask <task>`.
//!
//! - `check-single-sources`: every chain family is built against one pinned
//!   reth, and native libraries are linked exactly once. Two reth sources (or
//!   two versions of a crate that links a C library) in one binary would
//!   clash at link time or, worse, silently mix types.
//!
//!   Cargo already refuses two packages with the same `links` key, and
//!   crates that version their symbols (secp256k1-sys links
//!   `rustsecp256k1_v0_10_0` and `rustsecp256k1_v0_11`) can coexist. The
//!   danger is a native crate with no `links` key, like reth-mdbx-sys, so
//!   those must resolve to one copy.
//!
//!   libbitcoinkernel-sys builds Bitcoin Core's kernel with the libsecp256k1
//!   and LevelDB Core bundles. Its libsecp256k1's symbols are `secp256k1_*`,
//!   which no versioned secp256k1-sys copy uses, and nothing else links
//!   LevelDB, so they coexist; a second, unversioned libsecp256k1 would not.
//! - `verify`: checks a running megarpc's index of a chain against an
//!   archive RPC (see `verify.rs`).
//! - `store-status`: a stopped chain's indexed head, trace cursor and
//!   reconciliation mismatches (see `store_status.rs`).
//! - `gnosis-finality`: computes when Gnosis's pre-merge validator set
//!   changes took effect (see `gnosis_finality.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, ExitCode};

use serde::Deserialize;

mod gnosis_finality;
mod store_status;
mod verify;

/// Crates that link native code. Two copies of one without a `links` key
/// would put duplicate symbols in the binary.
const NATIVE: &[&str] = &[
    "blst",
    "c-kzg",
    "libbitcoinkernel-sys",
    "librocksdb-sys",
    "libsqlite3-sys",
    "reth-mdbx-sys",
    "secp256k1-sys",
    "tikv-jemalloc-sys",
];

/// The pinned reth repositories: reth itself, and reth-core, where reth's
/// published crates (reth-primitives-traits, reth-codecs, ...) live and
/// which reth's own workspace patches to a revision. Each must resolve to
/// one revision.
const RETH_GIT: &[&str] = &["https://github.com/paradigmxyz/reth", "https://github.com/paradigmxyz/reth-core"];

/// Crates whose types cross chain-family boundaries; one version only.
const SINGLE_VERSION: &[&str] = &["evm2", "evm2-inspectors", "alloy-primitives", "alloy-consensus"];

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
    links: Option<String>,
}

fn check_single_sources() -> Result<(), Vec<String>> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .map_err(|e| vec![format!("running cargo metadata: {e}")])?;
    if !out.status.success() {
        return Err(vec![String::from_utf8_lossy(&out.stderr).into_owned()]);
    }
    let meta: Metadata =
        serde_json::from_slice(&out.stdout).map_err(|e| vec![format!("parsing cargo metadata: {e}")])?;

    let mut copies: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut reth_git: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut foreign = BTreeSet::new();
    for p in &meta.packages {
        let source = p.source.as_deref().unwrap_or("path");
        let unlinked_native = NATIVE.contains(&p.name.as_str()) && p.links.is_none();
        if unlinked_native || SINGLE_VERSION.contains(&p.name.as_str()) || p.name.starts_with("reth-") {
            copies.entry(&p.name).or_default().insert(format!("{} ({source})", p.version));
        }
        if p.name.starts_with("reth-") {
            if let Some(git) = source.strip_prefix("git+") {
                // `https://github.com/paradigmxyz/reth?tag=v2.11.0#<commit>`
                let repo = git.split(['?', '#']).next().unwrap_or(git);
                let revision = git.rsplit_once('#').map_or(git, |(_, rev)| rev);
                match RETH_GIT.iter().find(|pin| **pin == repo) {
                    Some(pin) => {
                        reth_git.entry(pin).or_default().insert(revision);
                    }
                    None => {
                        foreign.insert(format!("{} from {source}", p.name));
                    }
                }
            } else if source != "path" && !source.starts_with("registry+") {
                foreign.insert(format!("{} from {source}", p.name));
            }
        }
    }

    let mut problems = Vec::new();
    for (name, versions) in &copies {
        if versions.len() > 1 {
            problems.push(format!("{name} resolves to {} copies: {versions:?}", versions.len()));
        }
    }
    // Vendored path crates, reth's crates.io releases and the pinned git
    // tag are allowed; any other git source means a fork slipped past the
    // [patch] tables.
    if !foreign.is_empty() {
        problems.push(format!("reth crates from sources other than the pin: {foreign:?}"));
    }
    for (repo, revisions) in &reth_git {
        if revisions.len() > 1 {
            problems.push(format!("reth crates from more than one revision of {repo}: {revisions:?}"));
        }
    }
    if problems.is_empty() { Ok(()) } else { Err(problems) }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("check-single-sources") => match check_single_sources() {
            Ok(()) => {
                println!("ok: one reth source, one copy of each native library");
                ExitCode::SUCCESS
            }
            Err(problems) => {
                for p in problems {
                    eprintln!("error: {p}");
                }
                ExitCode::FAILURE
            }
        },
        Some("verify") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match verify::run(&args) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("store-status") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match store_status::run(&args) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("gnosis-finality") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match gnosis_finality::run(&args) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!(
                "usage: cargo xtask <check-single-sources | verify ... | store-status ... | gnosis-finality ...>"
            );
            ExitCode::FAILURE
        }
    }
}
