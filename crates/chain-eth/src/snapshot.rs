//! Starting an Ethereum node from a reth snapshot (`execution.snapshot`) instead of executing every
//! block from genesis.
//!
//! On an empty datadir, reth's own download (`reth download`, run in process) fetches the
//! snapshot's parts from its manifest: everything for an archive node; for a pruned one its own
//! shape (the last 10,064 blocks' state history, and the transactions a full node keeps since the
//! merge or a minimal node keeps for those blocks) plus every receipt. The state is then checked
//! before the node first runs: its root is recomputed from the hashed state alone, without the
//! snapshot's trie, and compared with the snapshot block's header. The indexer then checks the
//! history against the chain and seeds balances from the receipts ([`megarpc_node_core::seed`]);
//! the node's pruning (`execution.mode`) drops the old receipts once it has.
//!
//! A marker in the datadir records the snapshot's block, so a restart resumes the seed. Until the
//! install is done, the snapshot's manifest is kept in the datadir too, so a restart finishes that
//! snapshot: an unfinished download is resumed (reth's download keeps the files already in place
//! that verify), and a finished one goes on to the state check.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;

use alloy_primitives::B256;
use clap::Parser;
use eyre::{bail, eyre};
use megarpc_config::{ExecutionConfig, ExecutionMode, SnapshotConfig};
use megarpc_node_core::seed::SeedPlan;
use reth_cli_commands::download::DownloadCommand;
use reth_ethereum::chainspec::{ChainSpec, EthChainSpec, EthereumHardfork, EthereumHardforks};
use reth_ethereum::cli::chainspec::EthereumChainSpecParser;
use reth_ethereum::node::EthereumNode;
use serde::{Deserialize, Serialize};

/// The marker's file name in the datadir.
pub const MARKER: &str = "megarpc-snapshot.json";

/// The manifest of the snapshot being installed, in the datadir until the install is done; the
/// marker joins it once the download is, and the state check is what remains. Left empty without
/// a marker, it stands for the configured snapshot, and the datadir's files that snapshot doesn't
/// list are removed before it is installed, so a datadir holding part of another install can be
/// finished.
pub const PENDING: &str = "megarpc-snapshot-pending.json";

/// Blocks of state history and transactions a pruned node keeps (reth's
/// `MINIMUM_UNWIND_SAFE_DISTANCE`).
const RECENT_BLOCKS: u64 = 10_064;

#[derive(Debug, Serialize, Deserialize)]
struct Marker {
    block: u64,
    apply: bool,
    state_verified: bool,
}

/// `reth download`'s arguments for a snapshot into `datadir` for `mode`.
pub fn download_args(
    datadir: &Path,
    mode: ExecutionMode,
    spec: &ChainSpec,
    snapshot: &SnapshotConfig,
) -> eyre::Result<Vec<String>> {
    use reth_ethereum::chainspec::{HOLESKY, HOODI, MAINNET, SEPOLIA};
    // a chain is reth's named one only with its genesis (a test chain may share its id)
    let named = [("mainnet", &*MAINNET), ("sepolia", &*SEPOLIA), ("holesky", &*HOLESKY), ("hoodi", &*HOODI)]
        .into_iter()
        .find(|(_, s)| s.genesis_hash() == spec.genesis_hash())
        .map(|(name, _)| name);
    let chain = match named {
        Some(name) => name,
        // a chain reth doesn't name needs its own manifest; the chain only shapes reth's config
        None if snapshot.manifest.is_some() => "dev",
        None => {
            bail!("chain {} has no snapshots on reth's service: set execution.snapshot.manifest", spec.chain().id())
        }
    };
    let mut args: Vec<String> =
        ["download", "--datadir", &datadir.to_string_lossy(), "--chain", chain, "--non-interactive"]
            .map(String::from)
            .to_vec();
    if let Some(manifest) = &snapshot.manifest {
        let flag = if manifest.starts_with("http://") || manifest.starts_with("https://") {
            "--manifest-url"
        } else {
            "--manifest-path"
        };
        args.extend([flag.to_owned(), manifest.clone()]);
    }
    let recent = RECENT_BLOCKS.to_string();
    match mode {
        ExecutionMode::Archive => args.push("--archive".to_owned()),
        ExecutionMode::Full => {
            let merge = spec
                .ethereum_fork_activation(EthereumHardfork::Paris)
                .block_number()
                .or_else(|| spec.paris_block_and_final_difficulty.map(|(block, _)| block))
                .unwrap_or_default();
            args.extend(
                ["--with-receipts", "--with-txs-since", &merge.to_string(), "--with-state-history-distance", &recent]
                    .map(String::from),
            );
        }
        ExecutionMode::Minimal => args.extend(
            ["--with-receipts", "--with-txs-distance", &recent, "--with-state-history-distance", &recent]
                .map(String::from),
        ),
    }
    Ok(args)
}

/// The seed a node started from a snapshot at `block` runs.
fn plan(spec: &ChainSpec, block: u64, apply: bool) -> SeedPlan {
    SeedPlan {
        block,
        genesis: spec.genesis_hash(),
        byzantium: spec.ethereum_fork_activation(EthereumHardfork::Byzantium).block_number().unwrap_or(0),
        apply,
    }
}

/// Recomputes the state root of the datadir's state from its hashed accounts and storage alone
/// (none of the stored trie) and checks it against block `block`'s header. Reads the database and
/// the headers' static files directly: a pruned snapshot has no RocksDB indices for a provider
/// factory to open.
pub fn verify_state_root(datadir: &Path, block: u64) -> eyre::Result<B256> {
    use reth_ethereum::EthPrimitives;
    use reth_ethereum::provider::HeaderProvider;
    use reth_ethereum::provider::db::mdbx::{DatabaseArguments, MaxReadTransactionDuration};
    use reth_ethereum::provider::db::{Database, open_db_read_only};
    use reth_ethereum::provider::providers::StaticFileProvider;
    use reth_ethereum::trie::trie_cursor::noop::NoopTrieCursorFactory;
    use reth_ethereum::trie::{DatabaseHashedCursorFactory, StateRoot};

    let headers = StaticFileProvider::<EthPrimitives>::read_only(datadir.join("static_files"))?;
    let header =
        headers.header_by_number(block)?.ok_or_else(|| eyre!("the snapshot has no header for its block {block}"))?;
    // the whole state is read in one transaction, for hours; mdbx otherwise ends it after five minutes
    let args =
        DatabaseArguments::default().with_max_read_transaction_duration(Some(MaxReadTransactionDuration::Unbounded));
    let db = open_db_read_only(datadir.join("db"), args)?;
    let tx = db.tx()?;
    let root = StateRoot::new(NoopTrieCursorFactory::default(), DatabaseHashedCursorFactory::new(&tx))
        .root()
        .map_err(|e| eyre!("computing the snapshot's state root: {e}"))?;
    if root != header.state_root {
        bail!("the snapshot's state has root {root}, not its block {block}'s state root {}", header.state_root);
    }
    Ok(root)
}

/// Slots since block `block`, by its timestamp: at least as many as the blocks the chain has made
/// since; [`u64::MAX`] if the node has no header for it.
pub fn slots_since(datadir: &Path, block: u64) -> eyre::Result<u64> {
    use reth_ethereum::EthPrimitives;
    use reth_ethereum::provider::HeaderProvider;
    use reth_ethereum::provider::providers::StaticFileProvider;

    const SLOT_SECONDS: u64 = 12;
    let headers = StaticFileProvider::<EthPrimitives>::read_only(datadir.join("static_files"))?;
    let Some(header) = headers.header_by_number(block)? else { return Ok(u64::MAX) };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    Ok(now.saturating_sub(header.timestamp) / SLOT_SECONDS)
}

/// What [`bootstrap`] does with a datadir that has no marker.
#[derive(Debug, PartialEq, Eq)]
enum Install {
    /// Nothing there yet: install the configured snapshot.
    Fresh,
    /// Finish installing the snapshot whose manifest is pending.
    Resume,
    /// Finish installing the configured snapshot over what is there (the pending file is empty).
    Adopt,
    /// A node of its own: leave it alone.
    NotOurs,
}

fn install_state(datadir: &Path) -> eyre::Result<Install> {
    let pending = datadir.join(PENDING);
    match std::fs::read(&pending) {
        Ok(raw) if raw.iter().all(u8::is_ascii_whitespace) => Ok(Install::Adopt),
        Ok(_) => Ok(Install::Resume),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            Ok(if datadir.join("db").exists() { Install::NotOurs } else { Install::Fresh })
        }
        Err(e) => bail!("{}: {e}", pending.display()),
    }
}

fn download_command(args: &[String]) -> eyre::Result<DownloadCommand<EthereumChainSpecParser>> {
    DownloadCommand::try_parse_from(args).map_err(|e| eyre!("reth download {}: {e}", args[1..].join(" ")))
}

fn check_chain(chain_id: u64, spec: &ChainSpec) -> eyre::Result<()> {
    if chain_id != spec.chain().id() {
        bail!("the snapshot is chain {chain_id}'s, not {}'s", spec.chain().id());
    }
    Ok(())
}

/// Writes `path` whole or not at all, so a crash never leaves half a file for the next start.
fn write_atomically(path: &Path, contents: &[u8]) -> eyre::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Prepares `exec.datadir` from the configured snapshot if it has no database yet, and returns
/// the seed the indexer runs (also after a restart, until the store is indexing; the seed itself
/// does nothing once it is). An install that stopped partway is finished, from the same snapshot,
/// on the next start. A datadir that already holds a node without a marker isn't touched.
pub async fn bootstrap(exec: &ExecutionConfig, spec: &Arc<ChainSpec>) -> eyre::Result<Option<SeedPlan>> {
    let Some(snapshot) = &exec.snapshot else { return Ok(None) };
    let datadir = &exec.datadir;
    let marker_path = datadir.join(MARKER);
    let pending = datadir.join(PENDING);
    if let Ok(raw) = std::fs::read(&marker_path) {
        let mut marker: Marker = serde_json::from_slice(&raw).map_err(|e| eyre!("{}: {e}", marker_path.display()))?;
        if pending.exists() {
            tracing::info!(datadir = %datadir.display(), block = marker.block,
                "finishing the snapshot install: its download is done");
            marker = finish(datadir, marker, snapshot.verify_state).await?;
        } else if !marker.state_verified && snapshot.verify_state {
            bail!(
                "{}: the snapshot's state wasn't verified when it was installed; remove the datadir to start again",
                marker_path.display()
            );
        }
        return Ok(Some(plan(spec, marker.block, marker.apply)));
    }
    let install = install_state(datadir)?;
    match install {
        Install::NotOurs if exec.mode.is_pruned() => {
            tracing::warn!(datadir = %datadir.display(),
                "the datadir already holds a pruned node: not starting it from a snapshot, so it can be indexed \
                 only from its earliest block. If it is a snapshot install that stopped partway, create an empty \
                 {PENDING} in it to finish the install");
            return Ok(None);
        }
        Install::NotOurs => {
            tracing::info!(datadir = %datadir.display(), "the datadir already holds a node: not starting it from a snapshot");
            return Ok(None);
        }
        Install::Resume => {
            tracing::info!(datadir = %datadir.display(), "finishing the snapshot install that stopped partway");
        }
        Install::Fresh | Install::Adopt => {
            // pinned, so a restart finishes this snapshot even once a newer one is listed
            let (_, prepared) = download_command(&download_args(datadir, exec.mode, spec, snapshot)?)?.plan().await?;
            check_chain(prepared.manifest.chain_id, spec)?;
            std::fs::create_dir_all(datadir)?;
            write_atomically(&pending, &serde_json::to_vec_pretty(&prepared.manifest)?)?;
            let block = prepared.manifest.block;
            if install == Install::Adopt {
                tracing::info!(datadir = %datadir.display(), block,
                    "finishing the datadir's install from the configured snapshot, removing files it doesn't list");
            } else {
                tracing::info!(datadir = %datadir.display(), mode = ?exec.mode, block, "starting the node from a snapshot");
            }
        }
    }

    let pinned = SnapshotConfig { manifest: Some(pending.to_string_lossy().into_owned()), ..snapshot.clone() };
    let mut args = download_args(datadir, exec.mode, spec, &pinned)?;
    if install == Install::Adopt {
        args.push("--prune-unlisted".to_owned());
    }
    let prepared = download_command(&args)?
        .execute::<EthereumNode>()
        .await?
        .ok_or_else(|| eyre!("the snapshot download installed nothing"))?;
    check_chain(prepared.manifest.chain_id, spec)?;
    let marker = Marker { block: prepared.manifest.block, apply: exec.mode.is_pruned(), state_verified: false };
    // beside the pending manifest, the marker says the download is done and the state check isn't
    write_atomically(&marker_path, &serde_json::to_vec_pretty(&marker)?)?;
    let marker = finish(datadir, marker, snapshot.verify_state).await?;
    Ok(Some(plan(spec, marker.block, marker.apply)))
}

/// Checks a downloaded snapshot's state if `verify_state`, then ends the install by removing the
/// pending manifest. The node hasn't run on the datadir yet, so its state is still the snapshot
/// block's.
async fn finish(datadir: &Path, mut marker: Marker, verify_state: bool) -> eyre::Result<Marker> {
    if verify_state && !marker.state_verified {
        let block = marker.block;
        tracing::info!(block, "recomputing the snapshot's state root (hours on mainnet)");
        let dir = datadir.to_path_buf();
        let root = tokio::task::spawn_blocking(move || verify_state_root(&dir, block)).await??;
        tracing::info!(block, %root, "the snapshot's state matches its block's state root");
        marker.state_verified = true;
        write_atomically(&datadir.join(MARKER), &serde_json::to_vec_pretty(&marker)?)?;
    }
    std::fs::remove_file(datadir.join(PENDING))?;
    Ok(marker)
}

#[cfg(test)]
mod tests {
    use reth_ethereum::chainspec::MAINNET;

    use super::*;

    #[test]
    fn the_download_takes_each_modes_shape() {
        let dir = Path::new("/data/eth");
        let snapshot = SnapshotConfig::default();
        let archive = download_args(dir, ExecutionMode::Archive, &MAINNET, &snapshot).unwrap();
        assert!(archive.contains(&"--archive".to_owned()) && archive.contains(&"mainnet".to_owned()));
        let full = download_args(dir, ExecutionMode::Full, &MAINNET, &snapshot).unwrap().join(" ");
        assert!(
            full.ends_with("--with-receipts --with-txs-since 15537394 --with-state-history-distance 10064"),
            "{full}"
        );
        let minimal = download_args(dir, ExecutionMode::Minimal, &MAINNET, &snapshot).unwrap().join(" ");
        assert!(minimal.ends_with("--with-receipts --with-txs-distance 10064 --with-state-history-distance 10064"));
        // each parses as reth's command
        for args in
            [archive, full.split(' ').map(String::from).collect(), minimal.split(' ').map(String::from).collect()]
        {
            DownloadCommand::<EthereumChainSpecParser>::try_parse_from(&args).unwrap();
        }
        // a manifest of one's own
        let local = SnapshotConfig { manifest: Some("/data/manifest.json".into()), verify_state: true };
        assert!(
            download_args(dir, ExecutionMode::Minimal, &MAINNET, &local)
                .unwrap()
                .join(" ")
                .contains("--manifest-path /data/manifest.json")
        );
        let remote = SnapshotConfig { manifest: Some("https://example.org/manifest.json".into()), verify_state: true };
        assert!(
            download_args(dir, ExecutionMode::Minimal, &MAINNET, &remote)
                .unwrap()
                .join(" ")
                .contains("--manifest-url https://")
        );
        // mainnet's seed checks receipts roots from Byzantium
        let p = plan(&MAINNET, 26_557_846, true);
        assert_eq!((p.byzantium, p.genesis), (4_370_000, MAINNET.genesis_hash()));
    }

    #[test]
    fn a_datadir_without_a_marker_is_installed_resumed_or_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().join("reth");
        // not created yet, or created and empty
        assert_eq!(install_state(&datadir).unwrap(), Install::Fresh);
        std::fs::create_dir_all(&datadir).unwrap();
        assert_eq!(install_state(&datadir).unwrap(), Install::Fresh);
        // a database without a pending manifest is a node of its own
        std::fs::create_dir(datadir.join("db")).unwrap();
        assert_eq!(install_state(&datadir).unwrap(), Install::NotOurs);
        // with one, an install that stopped partway
        std::fs::write(datadir.join(PENDING), br#"{"block":1}"#).unwrap();
        assert_eq!(install_state(&datadir).unwrap(), Install::Resume);
        // with an empty one, an install to finish from the configured snapshot
        std::fs::write(datadir.join(PENDING), b"\n").unwrap();
        assert_eq!(install_state(&datadir).unwrap(), Install::Adopt);
        std::fs::write(datadir.join(PENDING), b"").unwrap();
        assert_eq!(install_state(&datadir).unwrap(), Install::Adopt);
    }

    #[tokio::test]
    async fn finishing_a_downloaded_install_ends_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(PENDING), b"{}").unwrap();
        let marker = Marker { block: 7, apply: true, state_verified: false };
        // with the check off, nothing is read: the install just ends
        let marker = finish(dir.path(), marker, false).await.unwrap();
        assert!(!marker.state_verified && !dir.path().join(PENDING).exists());
        // with it on, a state that can't be checked keeps the install pending
        std::fs::write(dir.path().join(PENDING), b"{}").unwrap();
        assert!(finish(dir.path(), marker, true).await.is_err());
        assert!(dir.path().join(PENDING).exists());
    }

    #[test]
    fn a_pending_manifest_is_installed_from_its_path() {
        let dir = Path::new("/data/eth");
        let pending = dir.join(PENDING).to_string_lossy().into_owned();
        let pinned = SnapshotConfig { manifest: Some(pending.clone()), verify_state: true };
        let mut args = download_args(dir, ExecutionMode::Minimal, &MAINNET, &pinned).unwrap();
        assert!(args.join(" ").contains(&format!("--manifest-path {pending}")));
        args.push("--prune-unlisted".to_owned());
        DownloadCommand::<EthereumChainSpecParser>::try_parse_from(&args).unwrap();
    }
}
