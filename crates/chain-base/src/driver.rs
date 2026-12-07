//! base-consensus, Base's consensus client, in process.
//!
//! base/base v1.5.6's consensus node (vendored in `vendor/base/cl`, MIT: Base's kona, with Base's
//! derivation from Azul on) keeps the embedded node at Base's tip as a Base node is kept there: it
//! derives safe blocks from the batches on L1 (blobs from the L1 beacon API) and drives the node's
//! engine API with them, and it imports the unsafe blocks Base's sequencer gossips ahead of their
//! batches.
//!
//! It talks to the node over in-process JSON-RPC (megarpc's addition to base-consensus-node,
//! `InProcessProviders`), and reads L1 from the co-deployed Ethereum node, likewise in process, or
//! an L1 RPC. Its settings are a default `base-consensus`'s (`crates/consensus/cli`'s flag
//! defaults): a validator, light peer scoring, gossip mesh 8 (6–12, lazy 6), up to 30 peers.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, b256};
use alloy_provider::{Provider, RootProvider};
use alloy_rpc_client::RpcClient;
use base_common_genesis::RollupConfig;
use base_common_network::Base;
use base_consensus_disc::LocalNode;
use base_consensus_gossip::{
    ConnectionLimitsConfig, DEFAULT_MAX_IDENTIFY_PEERSTORE_PEERS, DEFAULT_MAX_PENDING_OUTGOING_CONNECTIONS,
    DEFAULT_PENDING_DIAL_TIMEOUT, GaterConfig,
};
use base_consensus_node::{
    EngineConfig, InProcessProviders, L1ConfigBuilder, NetworkConfig, NodeOperatingMode, RollupNodeBuilder,
};
use base_consensus_peers::{BootNode, BootNodes, BootStoreFile, PeerScoreLevel};
use eyre::{WrapErr, bail, eyre};
use libp2p::identity::Keypair;
use megarpc_config::{ExecutionConfig, PreconfConfig};
use megarpc_node_core::{ChainStatus, InProcessRpc};
use url::Url;

/// Where base-consensus reads L1.
#[derive(Clone, Debug)]
pub enum L1Source {
    /// The co-deployed Ethereum node, in process.
    Node(InProcessRpc),
    /// An L1 RPC (http(s)), trusted.
    Rpc(Url),
}

/// What base-consensus runs with.
pub struct DriverSetup {
    pub rollup: RollupConfig,
    pub l1_chain: alloy_genesis::ChainConfig,
    pub l1: L1Source,
    pub beacon: Url,
    /// The node's engine API with the `eth_` methods base-consensus reads.
    pub l2: InProcessRpc,
    pub network: NetworkSettings,
    /// Where base-consensus keeps its forkchoice checkpoint.
    pub checkpoint: PathBuf,
    pub status: Arc<ChainStatus>,
}

/// The gossip network's settings.
#[derive(Clone, Debug)]
pub struct NetworkSettings {
    pub listen: SocketAddr,
    pub discovery: SocketAddr,
    pub advertise: Option<SocketAddr>,
    /// Beyond Base's own consensus bootnodes, which discovery always adds.
    pub bootnodes: Vec<BootNode>,
    pub key: [u8; 32],
}

/// base-consensus's gossip TCP and discovery UDP ports: two past the node's p2p port (its discv5
/// takes the next), else a default base-consensus's (9222, 9223).
pub const fn gossip_ports(p2p_port: Option<u16>) -> (u16, u16) {
    match p2p_port {
        Some(port) => (port.saturating_add(2), port.saturating_add(3)),
        None => (9222, 9223),
    }
}

/// The gossip settings from the chain's `execution.preconf`, if any.
pub fn network_settings(config: Option<&PreconfConfig>, exec: &ExecutionConfig, datadir: &Path) -> eyre::Result<NetworkSettings> {
    if config.is_some_and(|c| !c.enabled) {
        bail!("execution.preconf.enabled: base-consensus always joins Base's gossip; use head source rpc_follow");
    }
    if config.is_some_and(|c| c.peers_lo.is_some() || c.peers_hi.is_some()) {
        bail!("execution.preconf.peers_lo and peers_hi are Taiko's; Base's mesh sizes are base-consensus's");
    }
    if !exec.discovery {
        // (base/base parses `--p2p.no-discovery` but never reads it)
        bail!("execution.discovery: base-consensus always runs discovery");
    }
    if config.is_some_and(|c| !c.static_peers.is_empty()) {
        bail!("execution.preconf.static_peers: base-consensus takes bootnodes, not static peers");
    }
    let (tcp, udp) = gossip_ports(exec.p2p_port);
    let addr = |field: &str, value: Option<&str>, port: u16| -> eyre::Result<SocketAddr> {
        let default = format!("0.0.0.0:{port}");
        value.unwrap_or(&default).parse().wrap_err_with(|| format!("execution.preconf.{field}"))
    };
    let listen = addr("listen", config.and_then(|c| c.listen.as_deref()), tcp)?;
    let discovery = addr("discovery", config.and_then(|c| c.discovery.as_deref()), udp)?;
    let advertise =
        config.and_then(|c| c.advertise.as_deref()).map(|a| a.parse().wrap_err("execution.preconf.advertise")).transpose()?;
    let bootnodes = config
        .map(|c| &c.bootnodes[..])
        .unwrap_or_default()
        .iter()
        .map(|b| BootNode::parse_bootnode(b).map_err(|e| eyre!("execution.preconf.bootnodes: {b}: {e}")))
        .collect::<eyre::Result<_>>()?;
    let key = match config.and_then(|c| c.key.as_deref()) {
        Some(key) => parse_key(key).wrap_err("execution.preconf.key")?,
        None => node_key(datadir)?,
    };
    Ok(NetworkSettings { listen, discovery, advertise, bootnodes, key })
}

fn parse_key(hex: &str) -> eyre::Result<[u8; 32]> {
    let bytes = alloy_primitives::hex::decode(hex.trim()).wrap_err("not hex")?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| eyre!("not 32 bytes"))?;
    enr::k256::ecdsa::SigningKey::from_bytes(&key.into()).map_err(|e| eyre!("not a secp256k1 key: {e}"))?;
    Ok(key)
}

/// The gossip key kept in the datadir, made on first use, so the peer id survives restarts.
fn node_key(datadir: &Path) -> eyre::Result<[u8; 32]> {
    let path = datadir.join("base-p2p.key");
    match std::fs::read_to_string(&path) {
        Ok(key) => return parse_key(&key).wrap_err_with(|| format!("reading {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).wrap_err_with(|| format!("reading {}", path.display())),
    }
    let key = loop {
        let key = rand::random::<[u8; 32]>();
        if enr::k256::ecdsa::SigningKey::from_bytes(&key.into()).is_ok() {
            break key;
        }
    };
    std::fs::create_dir_all(datadir).wrap_err_with(|| format!("creating {}", datadir.display()))?;
    std::fs::write(&path, alloy_primitives::hex::encode(key)).wrap_err_with(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .wrap_err_with(|| format!("restricting {}", path.display()))?;
    }
    Ok(key)
}

/// SystemConfig's slot for the unsafe block signer (base/base's `UNSAFE_BLOCK_SIGNER_ADDRESS_STORAGE_SLOT`).
const UNSAFE_BLOCK_SIGNER_SLOT: B256 = b256!("0x65a7ed542fb37fe237fdfbdd70b31598523fe5b32879e307bae27a0bd9581c08");

/// The sequencer's gossip signer, from SystemConfig on L1 at L1's latest block.
async fn unsafe_block_signer(l1: &RootProvider, rollup: &RollupConfig) -> eyre::Result<Address> {
    let latest = l1
        .get_block_by_number(alloy_eips::BlockNumberOrTag::Latest)
        .await
        .wrap_err("reading L1's latest block")?
        .ok_or_else(|| eyre!("L1 has no latest block"))?;
    let word = l1
        .get_storage_at(rollup.l1_system_config_address, UNSAFE_BLOCK_SIGNER_SLOT.into())
        .hash(latest.header.hash)
        .await
        .wrap_err("reading the unsafe block signer from SystemConfig")?;
    let signer = Address::from_slice(&word.to_be_bytes::<32>()[12..]);
    if signer.is_zero() {
        bail!("SystemConfig at {} has no unsafe block signer", rollup.l1_system_config_address);
    }
    Ok(signer)
}

/// base-consensus's network config: a default node's, with megarpc's addresses and key.
pub async fn network_config(settings: &NetworkSettings, rollup: &RollupConfig, l1: &RootProvider) -> eyre::Result<NetworkConfig> {
    let secret =
        libp2p::identity::secp256k1::SecretKey::try_from_bytes(settings.key).map_err(|e| eyre!("gossip key: {e}"))?;
    let keypair = Keypair::from(libp2p::identity::secp256k1::Keypair::from(secret));
    let signing_key =
        enr::k256::ecdsa::SigningKey::from_bytes(&settings.key.into()).map_err(|e| eyre!("gossip key: {e}"))?;

    let advertise_ip: IpAddr = settings.advertise.map_or(settings.listen.ip(), |a| a.ip());
    let advertise_tcp = settings.advertise.map_or(settings.listen.port(), |a| a.port());
    let advertise_udp = settings.advertise.map_or(settings.discovery.port(), |a| a.port());
    let static_ip = settings.advertise.is_some();
    let discovery_address = LocalNode::new(signing_key, advertise_ip, advertise_tcp, advertise_udp);
    let discovery_config = NetworkConfig::discv5_config(settings.discovery.into(), static_ip);

    let mut gossip_address = libp2p::Multiaddr::from(settings.listen.ip());
    gossip_address.push(libp2p::multiaddr::Protocol::Tcp(settings.listen.port()));

    Ok(NetworkConfig {
        discovery_config,
        discovery_interval: Duration::from_secs(5),
        discovery_address,
        discovery_randomize: None,
        enr_update: !static_ip,
        gossip_address,
        keypair,
        unsafe_block_signer: unsafe_block_signer(l1, rollup).await?,
        gossip_config: base_consensus_gossip::default_config_builder()
            .mesh_n(8)
            .mesh_n_low(6)
            .mesh_n_high(12)
            .gossip_lazy(6)
            .flood_publish(false)
            .build()
            .map_err(|e| eyre!("gossip config: {e}"))?,
        scoring: PeerScoreLevel::Light,
        monitor_peers: None,
        bootstore: Some(BootStoreFile::Default { chain_id: rollup.l2_chain_id.id() }),
        topic_scoring: false,
        gater_config: GaterConfig {
            peer_redialing: Some(500),
            dial_period: Duration::from_secs(60 * 60),
            pending_dial_timeout: DEFAULT_PENDING_DIAL_TIMEOUT,
        },
        connection_limits_config: ConnectionLimitsConfig {
            max_pending_outgoing: DEFAULT_MAX_PENDING_OUTGOING_CONNECTIONS,
            ..ConnectionLimitsConfig::new(30)
        },
        max_identify_peerstore_peers: DEFAULT_MAX_IDENTIFY_PEERSTORE_PEERS,
        bootnodes: BootNodes(settings.bootnodes.clone()),
        rollup_config: rollup.clone(),
        gossip_signer: None,
    })
}

/// Runs base-consensus, restarting it with a growing pause when it stops.
pub fn spawn(setup: DriverSetup) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let chain = setup.rollup.l2_chain_id.id();
        let mut failures = 0u32;
        loop {
            let run = run(&setup);
            tokio::pin!(run);
            // a base-consensus that has run for a while is healthy again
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
                Ok(()) => "base-consensus stopped".to_owned(),
                Err(e) => format!("base-consensus: {e:#}"),
            };
            tracing::error!(chain, problem, "restarting base-consensus");
            setup.status.set_head_problem(Some(problem));
            failures = failures.saturating_add(1);
            tokio::time::sleep(Duration::from_secs(5 << failures.min(4))).await;
        }
    })
}

async fn run(setup: &DriverSetup) -> eyre::Result<()> {
    let l1 = match &setup.l1 {
        L1Source::Node(rpc) => rpc.provider(),
        L1Source::Rpc(url) => RootProvider::new_http(url.clone()),
    };
    let l2_engine = RootProvider::<Base>::new(RpcClient::new(setup.l2.clone(), true));
    let network = network_config(&setup.network, &setup.rollup, &l1).await?;

    // The URLs are unused: the in-process providers replace them.
    let unused: Url = "http://127.0.0.1:0".parse().expect("a valid URL");
    let l1_config = L1ConfigBuilder {
        chain_config: setup.l1_chain.clone(),
        trust_rpc: true,
        beacon: setup.beacon.clone(),
        rpc_url: unused.clone(),
        rpc_timeout: base_consensus_providers::L1_RPC_TIMEOUT,
        slot_duration_override: None,
        verifier_l1_confs: 0,
        da_batcher_sender_override: None,
    };
    let rollup = Arc::new(setup.rollup.clone());
    let engine = EngineConfig {
        config: rollup.clone(),
        l2_url: unused.clone(),
        l2_jwt_secret: alloy_rpc_types_engine::JwtSecret::random(),
        l1_url: unused,
        l1_rpc_timeout: base_consensus_providers::L1_RPC_TIMEOUT,
        mode: NodeOperatingMode::Validator,
    };
    let node = RollupNodeBuilder::new(setup.rollup.clone(), l1_config, true, engine, network, None)
        .with_checkpoint_path(setup.checkpoint.clone())
        .with_in_process_providers(InProcessProviders { l1, l2_engine })
        .build()
        .await
        .map_err(|e| eyre!("building base-consensus: {e}"))?;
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
    fn defaults_are_a_default_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let settings = network_settings(None, &exec(None), dir.path()).unwrap();
        assert_eq!(settings.listen, "0.0.0.0:9222".parse().unwrap());
        assert_eq!(settings.discovery, "0.0.0.0:9223".parse().unwrap());
        // the key is kept: the peer id is the same after a restart
        let again = network_settings(None, &exec(None), dir.path()).unwrap();
        assert_eq!(settings.key, again.key);
        // Base's consensus bootnodes come from discovery itself
        assert!(!BootNodes::from_chain_id(8453).0.is_empty());
        assert_eq!(gossip_ports(Some(30303)), (30305, 30306));
    }

    /// The rollup and L1 configs base-consensus derives mainnet with.
    #[test]
    fn mainnet_configs() {
        let config = base_common_chains::ChainConfig::by_chain_id(8453).unwrap();
        let rollup = config.rollup_config();
        assert_eq!(rollup.l2_chain_id.id(), 8453);
        assert_eq!(rollup.l1_chain_id, 1);
        assert!(base_common_chains::L1_CONFIGS.get(&rollup.l1_chain_id).is_some());
    }
}
