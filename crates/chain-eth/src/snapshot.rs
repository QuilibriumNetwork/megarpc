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
//! A marker in the datadir records the snapshot's block, so a restart resumes the seed.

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
    use reth_ethereum::provider::db::mdbx::DatabaseArguments;
    use reth_ethereum::provider::db::{Database, open_db_read_only};
    use reth_ethereum::provider::providers::StaticFileProvider;
    use reth_ethereum::trie::trie_cursor::noop::NoopTrieCursorFactory;
    use reth_ethereum::trie::{DatabaseHashedCursorFactory, StateRoot};

    let headers = StaticFileProvider::<EthPrimitives>::read_only(datadir.join("static_files"))?;
    let header =
        headers.header_by_number(block)?.ok_or_else(|| eyre!("the snapshot has no header for its block {block}"))?;
    let db = open_db_read_only(datadir.join("db"), DatabaseArguments::default())?;
    let tx = db.tx()?;
    let root = StateRoot::new(NoopTrieCursorFactory::default(), DatabaseHashedCursorFactory::new(&tx))
        .root()
        .map_err(|e| eyre!("computing the snapshot's state root: {e}"))?;
    if root != header.state_root {
        bail!("the snapshot's state has root {root}, not its block {block}'s state root {}", header.state_root);
    }
    Ok(root)
}

/// Prepares `exec.datadir` from the configured snapshot if it has no database yet, and returns
/// the seed the indexer runs (also after a restart, until the store is indexing; the seed itself
/// does nothing once it is). A datadir that already holds a node without a marker isn't touched.
pub async fn bootstrap(exec: &ExecutionConfig, spec: &Arc<ChainSpec>) -> eyre::Result<Option<SeedPlan>> {
    let Some(snapshot) = &exec.snapshot else { return Ok(None) };
    let datadir = &exec.datadir;
    let marker_path = datadir.join(MARKER);
    if let Ok(raw) = std::fs::read(&marker_path) {
        let marker: Marker = serde_json::from_slice(&raw).map_err(|e| eyre!("{}: {e}", marker_path.display()))?;
        if !marker.state_verified && snapshot.verify_state {
            bail!(
                "{}: the snapshot's state wasn't verified when it was installed; remove the datadir to start again",
                marker_path.display()
            );
        }
        return Ok(Some(plan(spec, marker.block, marker.apply)));
    }
    if datadir.join("db").exists() {
        tracing::info!(datadir = %datadir.display(), "the datadir already holds a node: not starting it from a snapshot");
        return Ok(None);
    }

    let args = download_args(datadir, exec.mode, spec, snapshot)?;
    tracing::info!(datadir = %datadir.display(), mode = ?exec.mode, "starting the node from a snapshot");
    let command = DownloadCommand::<EthereumChainSpecParser>::try_parse_from(&args)
        .map_err(|e| eyre!("reth download {}: {e}", args[1..].join(" ")))?;
    let prepared =
        command.execute::<EthereumNode>().await?.ok_or_else(|| eyre!("the snapshot download installed nothing"))?;
    let block = prepared.manifest.block;
    if prepared.manifest.chain_id != spec.chain().id() {
        bail!("the snapshot is chain {}'s, not {}'s", prepared.manifest.chain_id, spec.chain().id());
    }

    if snapshot.verify_state {
        tracing::info!(block, "recomputing the snapshot's state root (hours on mainnet)");
        let dir = datadir.clone();
        let root = tokio::task::spawn_blocking(move || verify_state_root(&dir, block)).await??;
        tracing::info!(block, %root, "the snapshot's state matches its block's state root");
    }
    let marker = Marker { block, apply: exec.mode.is_pruned(), state_verified: snapshot.verify_state };
    std::fs::write(&marker_path, serde_json::to_vec_pretty(&marker)?)?;
    Ok(Some(plan(spec, block, marker.apply)))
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
}
