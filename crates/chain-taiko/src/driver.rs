//! Taiko's own driver, in process.
//!
//! Taiko's Rust client (taiko-client-rs, vendored in
//! `vendor/taiko-client-rs`) keeps the embedded node at the chain's tip the
//! way Taiko's own nodes are kept there:
//!
//! 1. Beacon sync: the node's forkchoice is pointed at the L2 block the
//!    Inbox on Ethereum records as proof-finalized, read at L1's finalized
//!    block; the node fetches that block and everything before it from Taiko
//!    peers and executes it all.
//! 2. Derivation: from there on, every proposal the Inbox emits is turned
//!    into blocks (blobs from the beacon API, checked against their versioned
//!    hashes; the manifest decoded and validated; the anchor transaction
//!    built) and the node builds them.
//! 3. Preconfirmations: blocks the whitelisted sequencers gossip before they
//!    propose them on L1 are checked against the sequencer schedule and
//!    imported. They can be reorged away when the L1 proposal says otherwise,
//!    as on every Taiko node.
//!
//! The driver talks to the node over in-process JSON-RPC: its engine API and
//! `taikoAuth_` methods, and its `eth_`/`taiko_` methods. Its L1 is the
//! co-deployed Ethereum node, likewise in process, or an L1 RPC.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, address};
use eyre::{WrapErr, eyre};
use megarpc_config::{ExecutionConfig, PreconfConfig};
use megarpc_node_core::{ChainStatus, InProcessRpc};
use taiko_driver::{Driver, DriverConfig};
use taiko_preconf::{NetworkConfig, RunnerConfig, WhitelistPreconfirmationDriverRunner};
use taiko_rpc::SubscriptionSource;
use taiko_rpc::client::ClientConfig;
use url::Url;

/// Upstream's retry cap (`--driver.retryInterval`).
const RETRY_INTERVAL: Duration = Duration::from_secs(12);

/// Taiko's PreconfWhitelist on L1: who may sequence (and so gossip) blocks.
pub fn preconf_whitelist(chain_id: u64) -> Option<Address> {
    match chain_id {
        167000 => Some(address!("0xFD019460881e6EeC632258222393d5821029b2ac")),
        167013 => Some(address!("0x8B969Fcf37122bC5eCB4E0e5Ad65CEEC3f1393ba")),
        _ => None,
    }
}

/// The preconfirmation network's bootnodes (from taikoxyz/simple-taiko-node,
/// MIT). They differ from the devp2p bootnodes.
pub fn preconf_bootnodes(chain_id: u64) -> &'static [&'static str] {
    match chain_id {
        167000 => &[
            "enode://c263741b17759f3850d24d67d6c3cbc307c73e17d80c6b12a63a4792a10529d1125d00ecf7ef4c9b0dc51d28b94dfc1b8798fb524f61a1f93946748649f73b23@34.142.239.251:4001?discport=30304",
            "enode://67c739e00a9b6476fce8f9d3cf0ae12589c325c51520da75c2dbfe5094d5c9ef72abf0e368316b10e8332b96e1886869164113a86b66f7f8b989ed0d8dee8895@34.126.181.0:4001?discport=30304",
            "enode://a31855cd5c4138327617bde2e87418774d03c40cd7217344e24f6d906a8ca72c777d65ed9bd38b20e03fa5f91302ae690b00963cd490011c549189ac24e0d1b9@34.21.195.34:4001?discport=30304",
        ],
        167013 => &[
            "enode://b2d094ade1ce68990878b197bf818bd41d5b32e4019d42dc63d91d7020f531532f063833e44e84f78792969f69fd5553370216703c40fcc0cb835f17177fbe07@34.63.52.157:4001?discport=30304",
            "enode://4f075635abd45a468e2fffeac97dad6e275d5728449054fbf265478b26db848092631c8e3cc287e5ab49cfa4e5ad4a53c2f0f4369d17c948fb0e08a6ceabc448@34.58.49.30:4001?discport=30304",
        ],
        _ => &[],
    }
}

/// Where the driver reads L1.
#[derive(Clone, Debug)]
pub enum L1Source {
    /// The co-deployed Ethereum node, in process; its `finalized` block is
    /// its light client's.
    Node(InProcessRpc),
    /// An L1 RPC (http(s) or ws(s)), trusted.
    Rpc(String),
}

/// What [`spawn`] runs the driver with.
pub struct DriverSetup {
    pub chain_id: u64,
    pub inbox: Address,
    /// The node's `eth_`/`net_`/`web3_` and `taiko_` methods.
    pub l2: InProcessRpc,
    /// The node's authenticated methods: engine API and `taikoAuth_`.
    pub l2_auth: InProcessRpc,
    pub l1: L1Source,
    pub beacon: Url,
    pub blob_server: Option<Url>,
    /// Preconfirmation gossip, when joined.
    pub preconf: Option<NetworkConfig>,
    pub status: Arc<ChainStatus>,
}

/// Starts the driver and restarts it (backing off) whenever it stops: the
/// in-process equivalent of a supervised driver container.
pub fn spawn(setup: DriverSetup) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut failures = 0u32;
        loop {
            let run = run(&setup);
            tokio::pin!(run);
            // A driver that has run for a while is healthy again.
            let healthy = tokio::time::sleep(Duration::from_secs(120));
            tokio::pin!(healthy);
            let result = loop {
                tokio::select! {
                    result = &mut run => break result,
                    () = &mut healthy, if failures > 0 => {
                        failures = 0;
                        setup.status.set_head_problem(None);
                    }
                }
            };
            let problem = match result {
                Ok(()) => "Taiko driver stopped".to_owned(),
                Err(e) => format!("Taiko driver: {e:#}"),
            };
            tracing::error!(chain = setup.chain_id, problem, "restarting the Taiko driver");
            setup.status.set_head_problem(Some(problem));
            failures = failures.saturating_add(1);
            tokio::time::sleep(Duration::from_secs(5 << failures.min(4))).await;
        }
    })
}

/// One run of the driver: beacon sync, then derivation (and preconfirmation
/// import, when joined) until it fails.
async fn run(setup: &DriverSetup) -> eyre::Result<()> {
    let l1_provider_source = match &setup.l1 {
        L1Source::Node(rpc) => SubscriptionSource::Provider(rpc.provider()),
        L1Source::Rpc(url) => SubscriptionSource::try_from(url.as_str()).map_err(|e| eyre!("execution.l1.rpc: {e}"))?,
    };
    let client = ClientConfig {
        l1_provider_source,
        l2_provider: setup.l2.provider(),
        l2_auth_provider: setup.l2_auth.provider(),
        inbox_address: setup.inbox,
    };
    let config = DriverConfig::new(
        client,
        RETRY_INTERVAL,
        setup.beacon.clone(),
        None,
        setup.blob_server.clone(),
        setup.preconf.is_some(),
    )
    .with_beacon_sync_from_peers();

    match &setup.preconf {
        Some(network) => {
            let whitelist_address = preconf_whitelist(setup.chain_id)
                .ok_or_else(|| eyre!("no PreconfWhitelist known for chain {}", setup.chain_id))?;
            let runner = WhitelistPreconfirmationDriverRunner::new(RunnerConfig {
                driver_config: config,
                p2p_config: network.clone(),
                whitelist_address,
                // A follower: it serves no preconfirmation API and signs nothing.
                rpc_listen_addr: None,
                rpc_jwt_secret: None,
                rpc_cors_origins: Vec::new(),
                p2p_signer_key: None,
            });
            runner.run().await.map_err(|e| eyre!(e))
        }
        None => {
            let driver = Driver::new(config).await.map_err(|e| eyre!(e))?;
            driver.run().await.map_err(|e| eyre!(e))
        }
    }
}

/// The URL settings a derivation needs: the beacon API (required) and a
/// blob server.
pub fn blob_sources(exec: &ExecutionConfig) -> eyre::Result<Option<(Url, Option<Url>)>> {
    let Some(l1) = &exec.l1 else { return Ok(None) };
    let Some(beacon) = &l1.beacon else { return Ok(None) };
    let beacon = beacon.parse().wrap_err("execution.l1.beacon")?;
    let blob_server = l1.blob_server.as_deref().map(str::parse).transpose().wrap_err("execution.l1.blob_server")?;
    Ok(Some((beacon, blob_server)))
}

/// The preconfirmation network's port when the `preconf` section names
/// none: two above the node's devp2p port (discv5 takes the one between),
/// so chains in one process don't collide; else 4001, Taiko's usual.
pub fn preconf_port(p2p_port: Option<u16>) -> u16 {
    p2p_port.map_or(4001, |port| port.saturating_add(2))
}

/// The preconfirmation network settings, from the chain's `preconf`
/// section and the network's defaults (libp2p on TCP `port`, discv5 on
/// UDP `port`). `None` when the section turns it off. The node key is
/// kept in `datadir` so the peer id survives restarts.
pub fn preconf_network(
    chain_id: u64,
    config: Option<&PreconfConfig>,
    port: u16,
    datadir: &Path,
) -> eyre::Result<Option<NetworkConfig>> {
    if config.is_some_and(|c| !c.enabled) {
        return Ok(None);
    }
    let addr = |field: &str, value: Option<&str>, default: &str| -> eyre::Result<SocketAddr> {
        value.unwrap_or(default).parse().wrap_err_with(|| format!("execution.preconf.{field}"))
    };
    let default = format!("0.0.0.0:{port}");
    let listen = addr("listen", config.and_then(|c| c.listen.as_deref()), &default)?;
    let discovery = addr("discovery", config.and_then(|c| c.discovery.as_deref()), &default)?;
    let advertise = config.and_then(|c| c.advertise.as_deref()).map(|a| addr("advertise", Some(a), "")).transpose()?;
    let bootnodes = match config.map(|c| &c.bootnodes) {
        Some(bootnodes) if !bootnodes.is_empty() => bootnodes.clone(),
        _ => preconf_bootnodes(chain_id).iter().map(|b| (*b).to_owned()).collect(),
    };
    let pre_dial_peers = config
        .map(|c| &c.static_peers[..])
        .unwrap_or_default()
        .iter()
        .map(|p| p.parse().wrap_err_with(|| format!("execution.preconf.static_peers: {p}")))
        .collect::<eyre::Result<_>>()?;
    let key = match config.and_then(|c| c.key.clone()) {
        Some(key) => key,
        None => node_key(datadir)?,
    };
    let defaults = NetworkConfig::default();
    let network = NetworkConfig {
        listen_addr: listen,
        advertise_addr: advertise,
        bootnodes,
        pre_dial_peers,
        preconfirmation_p2p_key: NetworkConfig::parse_preconfirmation_p2p_priv_raw(Some(&key))
            .map_err(|e| eyre!("execution.preconf.key: {e}"))?,
        discovery_listen: Some(discovery),
        peers_lo: config.and_then(|c| c.peers_lo).unwrap_or(defaults.peers_lo),
        peers_hi: config.and_then(|c| c.peers_hi).unwrap_or(defaults.peers_hi),
    };
    network.validate().map_err(|e| eyre!("execution.preconf: {e}"))?;
    Ok(Some(network))
}

/// The preconfirmation network key in `datadir`, created on first use.
fn node_key(datadir: &Path) -> eyre::Result<String> {
    let path = datadir.join("preconf-p2p.key");
    match std::fs::read_to_string(&path) {
        Ok(key) => return Ok(key.trim().to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).wrap_err_with(|| format!("reading {}", path.display())),
    }
    let key = loop {
        let key = alloy_primitives::hex::encode(rand::random::<[u8; 32]>());
        // A random 32 bytes is a valid secp256k1 key but for a 2^-128 chance.
        if NetworkConfig::parse_preconfirmation_p2p_priv_raw(Some(&key)).is_ok() {
            break key;
        }
    };
    std::fs::create_dir_all(datadir).wrap_err_with(|| format!("creating {}", datadir.display()))?;
    std::fs::write(&path, &key).wrap_err_with(|| format!("writing {}", path.display()))?;
    restrict(&path)?;
    Ok(key)
}

#[cfg(unix)]
fn restrict(path: &Path) -> eyre::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .wrap_err_with(|| format!("restricting {}", path.display()))
}

#[cfg(not(unix))]
fn restrict(_: &Path) -> eyre::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preconf_defaults_follow_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let network = preconf_network(167000, None, 4001, dir.path()).unwrap().expect("on by default");
        assert_eq!(network.listen_addr, "0.0.0.0:4001".parse().unwrap());
        assert_eq!(network.bootnodes.len(), 3);
        assert!(network.preconfirmation_p2p_key.is_some());
        assert_eq!(preconf_port(None), 4001);
        assert_eq!(preconf_port(Some(30323)), 30325, "beside the chain's devp2p and discv5 ports");
        // The key is kept: the peer id is the same after a restart.
        let again = preconf_network(167000, None, 4001, dir.path()).unwrap().unwrap();
        assert_eq!(network.preconfirmation_p2p_key.unwrap().public(), again.preconfirmation_p2p_key.unwrap().public());
    }

    #[test]
    fn preconf_can_be_turned_off_or_configured() {
        let dir = tempfile::tempdir().unwrap();
        let off: PreconfConfig = serde_yaml_ng::from_str("enabled: false").unwrap();
        assert!(preconf_network(167000, Some(&off), 4001, dir.path()).unwrap().is_none());

        let custom: PreconfConfig = serde_yaml_ng::from_str(
            "listen: 0.0.0.0:9000\nadvertise: 203.0.113.7:9000\nbootnodes: [\"/ip4/203.0.113.8/tcp/4001\"]\npeers_hi: 10\npeers_lo: 5",
        )
        .unwrap();
        let network = preconf_network(167013, Some(&custom), 4001, dir.path()).unwrap().unwrap();
        assert_eq!(network.advertise_addr, Some("203.0.113.7:9000".parse().unwrap()));
        assert_eq!(network.bootnodes, vec!["/ip4/203.0.113.8/tcp/4001".to_owned()]);
        assert_eq!((network.peers_lo, network.peers_hi), (5, 10));

        let bad: PreconfConfig = serde_yaml_ng::from_str("peers_lo: 9\npeers_hi: 3").unwrap();
        assert!(preconf_network(167000, Some(&bad), 4001, dir.path()).is_err());
    }

    #[test]
    fn known_networks_have_whitelists_and_bootnodes() {
        for chain in [167000, 167013] {
            assert!(preconf_whitelist(chain).is_some());
            assert!(!preconf_bootnodes(chain).is_empty());
        }
    }
}
