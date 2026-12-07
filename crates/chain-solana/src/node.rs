//! The node: Agave's validator in process, as agave-validator runs it (its own command-line
//! definition and defaults, then its run command, embedded: `vendor/agave/validator`'s
//! `start_embedded`), for a node that follows the cluster without voting or serving RPC:
//!
//! - it joins through the cluster's gossip entrypoints and starts from a snapshot its known
//!   validators serve (agave-validator's bootstrap), checked against the cluster's genesis hash;
//! - it keeps the least ledger Agave allows (`--limit-ledger-size`), and none of Agave's account
//!   indexes;
//! - its Geyser service is always on, for megarpc's plugin ([`crate::plugin`]), and so is a
//!   minimal RPC on 127.0.0.1, kept out of gossip (`--private-rpc`): Agave tells Geyser plugins
//!   which slots are rooted only through its RPC's bank tracker;
//! - it sends over plain UDP (`--no-xdp`): it never leads, and XDP needs capabilities.

use std::path::{Path, PathBuf};

use megarpc_types::ChainId;
use solana_core::validator::Validator;
use solana_keypair::Keypair;

/// Agave's RPC port.
pub const DEFAULT_RPC_PORT: u16 = 8899;

/// The fewest ledger shreds Agave keeps (its `--limit-ledger-size` floor).
pub const MIN_LEDGER_SHREDS: u64 = 50_000_000;

/// A cluster's public entrypoints, known validators and genesis (docs.anza.xyz's "Solana
/// Clusters").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cluster {
    pub entrypoints: Vec<String>,
    pub known_validators: Vec<String>,
    pub genesis_hash: String,
}

impl Cluster {
    pub fn of(chain: ChainId) -> Option<Self> {
        let (entrypoints, known_validators, genesis_hash): (&[&str], &[&str], &str) = match chain {
            ChainId::SOLANA => (
                &[
                    "entrypoint.mainnet-beta.solana.com:8001",
                    "entrypoint2.mainnet-beta.solana.com:8001",
                    "entrypoint3.mainnet-beta.solana.com:8001",
                    "entrypoint4.mainnet-beta.solana.com:8001",
                    "entrypoint5.mainnet-beta.solana.com:8001",
                ],
                &[
                    "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2",
                    "GdnSyH3YtwcxFvQrVVJMm1JhTS4QVX7MFsX56uJLUfiZ",
                    "DE1bawNcRJB9rVm3buyMVfr8mBEoyyu73NBovf2oXJsJ",
                    "CakcnaRDHka2gXyfbEd2d3xsvkJkqsLw2akB3zsN1D2S",
                ],
                "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
            ),
            ChainId::SOLANA_TESTNET => (
                &[
                    "entrypoint.testnet.solana.com:8001",
                    "entrypoint2.testnet.solana.com:8001",
                    "entrypoint3.testnet.solana.com:8001",
                ],
                &[
                    "5D1fNXzvv5NjV1ysLjirC4WY92RNsVH18vjmcszZd8on",
                    "dDzy5SR3AXdYWVqbDEkVFdvSPCtS9ihF5kJkHCtXoFs",
                    "Ft5fbkqNa76vnsjYNwjDZUXoTWpP7VYm3mtsaQckQADN",
                    "eoKpUABi59aT4rR9HGS3LcMecfut9x7zJyodWWP43YQ",
                    "9QxCLckBiJc783jnMvXZubK4wH86Eqqvashtrwvcsgkv",
                ],
                "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
            ),
            ChainId::SOLANA_DEVNET => (
                &[
                    "entrypoint.devnet.solana.com:8001",
                    "entrypoint2.devnet.solana.com:8001",
                    "entrypoint3.devnet.solana.com:8001",
                    "entrypoint4.devnet.solana.com:8001",
                    "entrypoint5.devnet.solana.com:8001",
                ],
                &[
                    "dv1ZAGvdsz5hHLwWXsVnM94hWf1pjbKVau1QVkaMJ92",
                    "dv2eQHeP4RFrJZ6UeiZWoc3XTtmtZCUKxxCApCDcRNV",
                    "dv4ACNkpYPcE3aKmYDqZm9G5EB3J4MRoeE7WNDRBVJB",
                    "dv3qDFk1DTF36Z62bNvrCXe9sKATA6xvVy6A798xxAS",
                ],
                "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
            ),
            _ => return None,
        };
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect();
        Some(Self {
            entrypoints: owned(entrypoints),
            known_validators: owned(known_validators),
            genesis_hash: genesis_hash.to_owned(),
        })
    }
}

/// How the node runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSettings {
    /// The node's directory: its ledger, accounts and snapshots, and its identity.
    pub datadir: PathBuf,
    pub entrypoints: Vec<String>,
    /// The validators whose snapshots it trusts, and whose RPC alone it downloads from.
    pub known_validators: Vec<String>,
    pub expected_genesis_hash: Option<String>,
    pub gossip_port: Option<u16>,
    /// The local RPC's port (on 127.0.0.1 only).
    pub rpc_port: u16,
    /// Ports for the node's other sockets, `<low>-<high>`.
    pub dynamic_port_range: Option<String>,
    pub limit_ledger_size: u64,
    /// More agave-validator arguments, as its command line takes them.
    pub extra_args: Vec<String>,
}

impl NodeSettings {
    pub fn ledger(&self) -> PathBuf {
        self.datadir.join("ledger")
    }

    fn identity_path(&self) -> PathBuf {
        self.datadir.join("identity.json")
    }

    /// The agave-validator command line for these settings.
    pub fn args(&self) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "agave-validator".into(),
            "--ledger".into(),
            self.ledger().display().to_string(),
            "--identity".into(),
            self.identity_path().display().to_string(),
            "--no-voting".into(),
            "--geyser-plugin-always-enabled".into(),
            "--limit-ledger-size".into(),
            self.limit_ledger_size.max(MIN_LEDGER_SHREDS).to_string(),
            "--wal-recovery-mode".into(),
            "skip_any_corrupted_record".into(),
            // XDP transmit needs capabilities the embedded node isn't given; a node that never
            // leads only retransmits and repairs, over UDP.
            "--no-xdp".into(),
        ];
        for e in &self.entrypoints {
            args.extend(["--entrypoint".into(), e.clone()]);
        }
        for k in &self.known_validators {
            args.extend(["--known-validator".into(), k.clone()]);
        }
        if !self.known_validators.is_empty() {
            args.push("--only-known-rpc".into());
        }
        if let Some(h) = &self.expected_genesis_hash {
            args.extend(["--expected-genesis-hash".into(), h.clone()]);
        }
        args.extend([
            "--rpc-port".into(),
            self.rpc_port.to_string(),
            "--rpc-bind-address".into(),
            "127.0.0.1".into(),
            "--private-rpc".into(),
        ]);
        if let Some(p) = self.gossip_port {
            args.extend(["--gossip-port".into(), p.to_string()]);
        }
        if let Some(r) = &self.dynamic_port_range {
            args.extend(["--dynamic-port-range".into(), r.clone()]);
        }
        args.extend(self.extra_args.iter().cloned());
        args
    }
}

/// The node's identity, made the first time (a validator needs one even when it doesn't vote).
fn identity(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let keypair = Keypair::new();
    let json = serde_json::to_string(&keypair.to_bytes().to_vec()).map_err(std::io::Error::other)?;
    std::fs::write(path, json)
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("the node's files: {0}")]
    Io(#[from] std::io::Error),
    #[error("agave-validator's arguments: {0}")]
    Args(String),
    #[error("the validator: {0}")]
    Validator(String),
}

/// Starts the validator (blocking until it is up: after its snapshot is downloaded and loaded,
/// which takes a while on mainnet).
pub fn start(settings: &NodeSettings) -> Result<Validator, NodeError> {
    identity(&settings.identity_path())?;
    std::fs::create_dir_all(settings.ledger())?;
    let version = solana_version::version!();
    let defaults = agave_validator::cli::DefaultArgs::new();
    let matches = agave_validator::cli::app(version, &defaults)
        .get_matches_from_safe(settings.args())
        .map_err(|e| NodeError::Args(e.to_string()))?;
    #[cfg(target_os = "linux")]
    let config = agave_validator::commands::run::Config { primordial_caps: caps::CapsHashSet::new() };
    #[cfg(not(target_os = "linux"))]
    let config = agave_validator::commands::run::Config {};
    agave_validator::commands::run::execute::start_embedded(&matches, version, config)
        .map_err(|e| NodeError::Validator(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clusters_and_their_command_lines() {
        let mainnet = Cluster::of(ChainId::SOLANA).unwrap();
        assert!(mainnet.genesis_hash.starts_with(&ChainId::SOLANA.reference()));
        assert!(
            Cluster::of(ChainId::SOLANA_TESTNET)
                .unwrap()
                .genesis_hash
                .starts_with(&ChainId::SOLANA_TESTNET.reference())
        );
        assert!(
            Cluster::of(ChainId::SOLANA_DEVNET).unwrap().genesis_hash.starts_with(&ChainId::SOLANA_DEVNET.reference())
        );
        let dir = tempfile::tempdir().unwrap();
        let settings = NodeSettings {
            datadir: dir.path().to_path_buf(),
            entrypoints: mainnet.entrypoints.clone(),
            known_validators: mainnet.known_validators.clone(),
            expected_genesis_hash: Some(mainnet.genesis_hash.clone()),
            gossip_port: Some(8001),
            rpc_port: DEFAULT_RPC_PORT,
            dynamic_port_range: Some("8002-8030".into()),
            limit_ledger_size: 0,
            extra_args: Vec::new(),
        };
        identity(&settings.identity_path()).unwrap();
        // Agave's own command line takes it (and checks the identity file).
        let version = solana_version::version!();
        let defaults = agave_validator::cli::DefaultArgs::new();
        let matches = agave_validator::cli::app(version, &defaults).get_matches_from_safe(settings.args()).unwrap();
        assert!(matches.is_present("no_voting"));
        assert!(matches.is_present("geyser_plugin_always_enabled"));
        assert_eq!(matches.value_of("limit_ledger_size"), Some("50000000"));
        assert_eq!(matches.values_of("entrypoint").unwrap().count(), 5);
        assert_eq!(matches.value_of("rpc_port"), Some("8899"));
        assert_eq!(matches.value_of("rpc_bind_address"), Some("127.0.0.1"));
        assert!(matches.is_present("private_rpc") && !matches.is_present("full_rpc_api"));
    }
}
