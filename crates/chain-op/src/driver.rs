//! kona, OP's consensus client, in process.
//!
//! kona (vendored in `vendor/optimism/kona`) keeps the embedded op-reth node at the chain's tip
//! the way OP's own nodes are kept there: it derives the chain's safe blocks from the batches the
//! batcher posts to L1 (calldata, and blobs from the L1 beacon API since Ecotone) and drives the
//! node's engine API with them, and it imports the unsafe blocks the sequencer gossips over the
//! OP Stack's libp2p network ahead of their batches.
//!
//! kona talks to the node over in-process JSON-RPC: its engine API and the `eth_` methods it reads,
//! through the L2 engine provider kona-node-service takes. Its L1 is the co-deployed Ethereum node,
//! likewise in process, or an L1 RPC. Each request on either carries kona's deadline
//! (`kona_sources::rpc::with_deadline`), as kona-node's own clients do.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_provider::RootProvider;
use alloy_rpc_client::RpcClient;
use eyre::{WrapErr, bail, eyre};
use kona_disc::LocalNode;
use kona_genesis::{L1ChainConfig, RollupConfig};
use kona_gossip::{GaterConfig, PeerAddr};
use kona_node_service::{EngineConfig, L1ConfigBuilder, NetworkConfig, NodeMode, RollupNodeBuilder};
use kona_peers::{BootNode, BootNodes, BootStoreFile, PeerScoreLevel};
use libp2p::identity::Keypair;
use megarpc_config::{ExecutionConfig, PreconfConfig};
use megarpc_node_core::{ChainStatus, InProcessRpc};
use op_alloy_network::Optimism;
use url::Url;

/// Where kona reads L1.
#[derive(Clone, Debug)]
pub enum L1Source {
    /// The co-deployed Ethereum node, in process (its standard methods and `debug_`, for
    /// `debug_getRawReceipts`).
    Node(InProcessRpc),
    /// An L1 RPC (http(s)), trusted.
    Rpc(Url),
}

/// What [`spawn`] runs kona with.
pub struct DriverSetup {
    pub rollup: RollupConfig,
    pub l1_chain: L1ChainConfig,
    pub l1: L1Source,
    /// The L1 beacon API, for blobs.
    pub beacon: Url,
    /// The node's methods kona calls: its engine API and its `eth_` methods.
    pub l2: InProcessRpc,
    pub network: NetworkSettings,
    pub status: Arc<ChainStatus>,
    /// The chain's alt-DA layer over its batcher data (Celo's EigenDA), if it has one.
    /// What the chain adds to derivation (Celo's EigenDA, Espresso and CGTv2).
    pub extensions: kona_derive::DeriveExtensions,
}

/// The OP Stack gossip network's settings, from the chain's `preconf` section (the section Taiko's
/// preconfirmation gossip uses, as both are an L2's libp2p block gossip).
#[derive(Clone, Debug)]
pub struct NetworkSettings {
    /// libp2p TCP listen address.
    pub listen: SocketAddr,
    /// discv5 UDP listen address.
    pub discovery: SocketAddr,
    /// Whether to run discovery: off, only the bootnodes' peers and static peers are dialed.
    pub discovery_enabled: bool,
    /// The address to advertise, if not the listen address.
    pub advertise: Option<SocketAddr>,
    pub bootnodes: Vec<BootNode>,
    pub static_peers: Vec<PeerAddr>,
    /// The node's secp256k1 key, kept in the datadir.
    pub key: [u8; 32],
}

/// The gossip network's ports when the `preconf` section names none: libp2p on TCP two above the
/// node's devp2p port and discv5 on UDP three above (devp2p's discv5 takes the one between), so
/// chains in one process don't collide; else kona's usual 9222 and 9223.
pub const fn gossip_ports(p2p_port: Option<u16>) -> (u16, u16) {
    match p2p_port {
        Some(port) => (port.saturating_add(2), port.saturating_add(3)),
        None => (9222, 9223),
    }
}

/// The gossip network settings, from the chain's `preconf` section and the network's defaults
/// (OP's bootnodes for the chain's L1). The node key is kept in `datadir` so the peer id survives
/// restarts. Gossip can't be turned off, as kona always runs its network, and its peer counts are
/// kona's: the section's `enabled: false`, `peers_lo` and `peers_hi` are errors.
pub fn network_settings(
    chain_id: u64,
    config: Option<&PreconfConfig>,
    exec: &ExecutionConfig,
    datadir: &Path,
) -> eyre::Result<NetworkSettings> {
    if config.is_some_and(|c| !c.enabled) {
        bail!("execution.preconf.enabled: kona always joins the OP Stack's gossip; use head source rpc_follow");
    }
    if config.is_some_and(|c| c.peers_lo.is_some() || c.peers_hi.is_some()) {
        bail!("execution.preconf.peers_lo and peers_hi are Taiko's; the OP Stack's mesh sizes are kona's");
    }
    let (tcp, udp) = gossip_ports(exec.p2p_port);
    let addr = |field: &str, value: Option<&str>, port: u16| -> eyre::Result<SocketAddr> {
        let default = format!("0.0.0.0:{port}");
        value.unwrap_or(&default).parse().wrap_err_with(|| format!("execution.preconf.{field}"))
    };
    let listen = addr("listen", config.and_then(|c| c.listen.as_deref()), tcp)?;
    let discovery = addr("discovery", config.and_then(|c| c.discovery.as_deref()), udp)?;
    let advertise = config
        .and_then(|c| c.advertise.as_deref())
        .map(|a| a.parse().wrap_err("execution.preconf.advertise"))
        .transpose()?;
    let bootnodes = match config.map(|c| &c.bootnodes) {
        Some(bootnodes) if !bootnodes.is_empty() => bootnodes
            .iter()
            .map(|b| BootNode::parse_bootnode(b).map_err(|e| eyre!("execution.preconf.bootnodes: {b}: {e}")))
            .collect::<eyre::Result<_>>()?,
        _ => BootNodes::from_chain_id(chain_id).0,
    };
    let static_peers = config
        .map(|c| &c.static_peers[..])
        .unwrap_or_default()
        .iter()
        .map(|p| p.parse().map_err(|e| eyre!("execution.preconf.static_peers: {p}: {e}")))
        .collect::<eyre::Result<_>>()?;
    let key = match config.and_then(|c| c.key.as_deref()) {
        Some(key) => parse_key(key).wrap_err("execution.preconf.key")?,
        None => node_key(datadir)?,
    };
    Ok(NetworkSettings {
        listen,
        discovery,
        discovery_enabled: exec.discovery,
        advertise,
        bootnodes,
        static_peers,
        key,
    })
}

fn parse_key(hex: &str) -> eyre::Result<[u8; 32]> {
    let bytes = alloy_primitives::hex::decode(hex.trim()).wrap_err("not hex")?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| eyre!("not 32 bytes"))?;
    enr::k256::ecdsa::SigningKey::from_bytes(&key.into()).map_err(|e| eyre!("not a secp256k1 key: {e}"))?;
    Ok(key)
}

/// The gossip network key in `datadir`, created on first use.
fn node_key(datadir: &Path) -> eyre::Result<[u8; 32]> {
    let path = datadir.join("op-p2p.key");
    match std::fs::read_to_string(&path) {
        Ok(key) => return parse_key(&key).wrap_err_with(|| format!("reading {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).wrap_err_with(|| format!("reading {}", path.display())),
    }
    let key = loop {
        let key = rand::random::<[u8; 32]>();
        // A random 32 bytes is a valid secp256k1 key but for a 2^-128 chance.
        if enr::k256::ecdsa::SigningKey::from_bytes(&key.into()).is_ok() {
            break key;
        }
    };
    std::fs::create_dir_all(datadir).wrap_err_with(|| format!("creating {}", datadir.display()))?;
    std::fs::write(&path, alloy_primitives::hex::encode(key))
        .wrap_err_with(|| format!("writing {}", path.display()))?;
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

/// kona's network config, with kona-node's defaults for everything the settings don't name. The
/// unsafe block signer is read from the chain's `SystemConfig` on L1, at its latest block, as
/// kona-node reads it; kona keeps it current from there.
pub async fn network_config(
    settings: &NetworkSettings,
    rollup: &RollupConfig,
    l1: &kona_providers_alloy::AlloyChainProvider,
) -> eyre::Result<NetworkConfig> {
    let secret =
        libp2p::identity::secp256k1::SecretKey::try_from_bytes(settings.key).map_err(|e| eyre!("gossip key: {e}"))?;
    let keypair = Keypair::from(libp2p::identity::secp256k1::Keypair::from(secret));
    let signing_key =
        enr::k256::ecdsa::SigningKey::from_bytes(&settings.key.into()).map_err(|e| eyre!("gossip key: {e}"))?;

    let advertise_ip: IpAddr = settings.advertise.map_or(settings.listen.ip(), |a| a.ip());
    // Gossip advertises the port it binds for 0, and discovery the port it listens on.
    let advertise_tcp = settings.advertise.map_or(0, |a| a.port());
    let discovery_address = LocalNode::new(signing_key, advertise_ip, advertise_tcp, 0);
    // An advertised IP stays fixed, so discovery doesn't update it from the peers' votes.
    let ip_votes = settings.advertise.is_none().then_some(kona_node_service::IpVotes::DEFAULT);
    let discovery_config = NetworkConfig::discv5_config(settings.discovery.into(), ip_votes);

    let mut gossip_address = libp2p::Multiaddr::from(settings.listen.ip());
    gossip_address.push(libp2p::multiaddr::Protocol::Tcp(settings.listen.port()));

    let latest = l1
        .block_info_by_label(kona_providers_alloy::BlockLabel::Latest)
        .await
        .wrap_err("reading L1's latest block")?;
    let unsafe_block_signer = l1
        .unsafe_block_signer(rollup.l1_system_config_address, latest.hash)
        .await
        .wrap_err("reading the unsafe block signer from SystemConfig")?;

    Ok(NetworkConfig {
        discovery_config,
        discovery_address,
        discovery_interval: Duration::from_secs(5),
        discovery_randomize: None,
        discovery_enabled: settings.discovery_enabled,
        gossip_address,
        unsafe_block_signer,
        keypair,
        gossip_config: kona_gossip::default_config_builder()
            .mesh_n(8)
            .mesh_n_low(6)
            .mesh_n_high(12)
            .gossip_lazy(6)
            .flood_publish(false)
            .build()
            .map_err(|e| eyre!("gossip config: {e}"))?,
        scoring: PeerScoreLevel::Light,
        topic_scoring: false,
        monitor_peers: None,
        bootstore: Some(BootStoreFile::Default { chain_id: rollup.l2_chain_id.id() }),
        gater_config: GaterConfig { peer_redialing: Some(500), dial_period: Duration::from_secs(60 * 60) },
        bootnodes: BootNodes(settings.bootnodes.clone()),
        static_peers: settings.static_peers.clone(),
        rollup_config: rollup.clone(),
        gossip_signer: None,
    })
}

/// Starts kona and restarts it when it stops, with a growing pause, reporting why as the chain's
/// head problem until kona has run for a while again (as a supervised kona-node container would
/// be). A follower: it sequences nothing and serves no rollup RPC.
pub fn spawn(setup: DriverSetup) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let chain = setup.rollup.l2_chain_id.id();
        let mut failures = 0u32;
        loop {
            let run = run(&setup);
            tokio::pin!(run);
            // kona that has run for a while is healthy again.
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
                Ok(()) => "kona stopped".to_owned(),
                Err(e) => format!("kona: {e:#}"),
            };
            tracing::error!(chain, problem, "restarting kona");
            setup.status.set_head_problem(Some(problem));
            failures = failures.saturating_add(1);
            tokio::time::sleep(Duration::from_secs(5 << failures.min(4))).await;
        }
    })
}

/// How many L1 headers, receipt sets and blocks kona's L1 client caches (kona-node's
/// `L1_PROVIDER_CACHE_SIZE`).
const L1_PROVIDER_CACHE_SIZE: std::num::NonZeroUsize = std::num::NonZeroUsize::new(1024).unwrap();
/// How often kona polls L1's finalized block: kona-node's default, one L1 epoch.
const L1_EPOCH_POLL_INTERVAL: Duration = Duration::from_secs(384);

/// An RPC client over an in-process transport whose every request carries kona's deadline.
fn in_process_client(transport: InProcessRpc) -> RpcClient {
    alloy_rpc_client::ClientBuilder::default()
        .layer(tower::util::MapFutureLayer::new(
            kona_sources::rpc::with_deadline
                as fn(alloy_transport::TransportFut<'static>) -> alloy_transport::TransportFut<'static>,
        ))
        .transport(transport, true)
}

async fn run(setup: &DriverSetup) -> eyre::Result<()> {
    let l1 = match &setup.l1 {
        L1Source::Node(rpc) => RootProvider::new(in_process_client(rpc.clone())),
        L1Source::Rpc(url) => kona_sources::rpc::l1(url.clone()),
    };
    // trusted: the co-deployed node, or an L1 RPC the operator chose
    let l1 = kona_providers_alloy::AlloyChainProvider::new(l1, L1_PROVIDER_CACHE_SIZE, true);
    let l2_engine = RootProvider::<Optimism>::new(in_process_client(setup.l2.clone()));
    let network = network_config(&setup.network, &setup.rollup, &l1).await?;

    let l1_config = L1ConfigBuilder {
        chain_config: setup.l1_chain.clone(),
        provider: l1,
        beacon: setup.beacon.clone(),
        slot_duration_override: None,
        epoch_poll_interval: L1_EPOCH_POLL_INTERVAL,
    };
    let engine =
        EngineConfig { config: Arc::new(setup.rollup.clone()), mode: NodeMode::Validator, provider: l2_engine };
    let dependency_set = kona_registry::DEPENDENCY_SETS.get(&setup.rollup.l2_chain_id.id()).cloned().map(Arc::new);
    let node = RollupNodeBuilder::new(
        format!("megarpc/{}", env!("CARGO_PKG_VERSION")),
        setup.rollup.clone(),
        l1_config,
        engine,
        network,
        None,
    )
    .with_dependency_set(dependency_set)
    .with_initial_reset()
    .with_extensions(setup.extensions.clone())
    .build();
    node.start().await.map_err(|e| eyre!(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(p2p_port: Option<u16>) -> ExecutionConfig {
        let mut exec: ExecutionConfig = serde_yaml_ng::from_str("datadir: /tmp/x").unwrap();
        exec.p2p_port = p2p_port;
        exec
    }

    #[test]
    fn gossip_defaults_follow_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let settings = network_settings(10, None, &exec(None), dir.path()).unwrap();
        assert_eq!(settings.listen, "0.0.0.0:9222".parse().unwrap());
        assert_eq!(settings.discovery, "0.0.0.0:9223".parse().unwrap());
        assert!(!settings.bootnodes.is_empty(), "OP's mainnet bootnodes");
        // The key is kept: the peer id is the same after a restart.
        let again = network_settings(10, None, &exec(None), dir.path()).unwrap();
        assert_eq!(settings.key, again.key);
        assert_eq!(gossip_ports(Some(30323)), (30325, 30326), "beside the chain's devp2p and discv5 ports");
    }

    #[test]
    fn gossip_can_be_configured() {
        let dir = tempfile::tempdir().unwrap();
        let custom: PreconfConfig = serde_yaml_ng::from_str(
            "listen: 0.0.0.0:9000\ndiscovery: 0.0.0.0:9001\nadvertise: 203.0.113.7:9000\nstatic_peers: [\"/ip4/203.0.113.8/tcp/9222/p2p/16Uiu2HAm2eXnC5Gwn9V1bSsGwqyKeYbiTdwAzp9GQ7sv7Le9ZYdp\"]\nkey: 4646464646464646464646464646464646464646464646464646464646464646",
        )
        .unwrap();
        let settings = network_settings(10, Some(&custom), &exec(None), dir.path()).unwrap();
        assert_eq!(settings.listen, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(settings.advertise, Some("203.0.113.7:9000".parse().unwrap()));
        assert_eq!(settings.static_peers.len(), 1);
        assert_eq!(settings.key, [0x46; 32]);

        for bad in ["key: 00", "enabled: false", "peers_hi: 10"] {
            let bad: PreconfConfig = serde_yaml_ng::from_str(bad).unwrap();
            assert!(network_settings(10, Some(&bad), &exec(None), dir.path()).is_err());
        }
    }
}
