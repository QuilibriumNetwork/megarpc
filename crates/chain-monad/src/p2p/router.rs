//! The follower's MonadBFT network: monad-bft's router (`MultiRouter` over RaptorCast, peer
//! discovery and authenticated UDP, vendored from v0.16.7), set up as monad-node's
//! `build_raptorcast_router` sets up a public full node: it finds the validators from the
//! bootstrap peers and joins secondary RaptorCast groups, whose validators then send it the
//! proposals. The node's settings are the mainnet full-node configuration Monad publishes
//! (`mainnet-full-node.toml`), with the follower's identity filled in.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use eyre::{WrapErr, eyre};
use monad_consensus_types::validator_data::ValidatorSetDataWithEpoch;
use monad_dataplane::{DataplaneBuilder, TcpSocketId, UdpSocketId};
use monad_executor_glue::{PeerEntry, PeerEntryAddress};
use monad_node_config::{MonadNodeConfig, NodeBootstrapPeerConfig};
use monad_peer_discovery::discovery::{PeerDiscovery, PeerDiscoveryBuilder};
use monad_peer_discovery::{MonadNameRecord, NameRecord};
use monad_peer_score::{StdClock, ema};
use monad_raptorcast::auth::WireAuthProtocol;
use monad_raptorcast::config::{RaptorCastConfig, RaptorCastConfigPrimary};
use monad_router_multi::MultiRouter;
use monad_secp::KeyPair;
use monad_types::{Epoch, NodeId, Round};
use monad_validator::proposer_schedule::{BoxedProposerSchedule, ElectedProposerSchedule};
use monad_validator::weighted_round_robin::WeightedRoundRobin;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;

use super::message::{Event, Inbound, Outbound, PubKey, Sct, St};

/// Monad's mainnet full-node configuration (`bucket.monadinfra.com/config/mainnet/latest`), with
/// `<NODE_NAME>`, `<IP>:<PORT>` and `<NAME_RECORD_SIG>` for the node to fill in.
pub const MAINNET_FULL_NODE: &str = include_str!("mainnet-full-node.toml");

pub type ScoreReader = ema::ScoreReader<NodeId<PubKey>, StdClock>;
pub type Router = MultiRouter<St, Inbound, Outbound, Event, PeerDiscovery<St>, WireAuthProtocol, ScoreReader>;

/// Where the follower is reachable: the public address in its name record, and the ports it
/// binds (UDP and TCP on `port`, authenticated UDP on `auth_port`).
#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    pub public_ip: Ipv4Addr,
    pub port: u16,
    pub auth_port: u16,
    /// The name record's sequence number: raised whenever the address changes.
    pub record_seq: u64,
}

/// The follower's node configuration: the mainnet template with its name, address and the
/// signature over its name record.
pub fn node_config(template: &str, key: &KeyPair, endpoint: Endpoint) -> eyre::Result<MonadNodeConfig> {
    let record = NameRecord::new_with_ports(
        endpoint.public_ip,
        endpoint.port,
        Some(endpoint.port),
        endpoint.auth_port,
        None,
        None,
        endpoint.record_seq,
    );
    let signed = MonadNameRecord::<St>::new(record, key);
    let signature = hex::encode(signed.signature.serialize());
    let text = template
        .replace("<NODE_NAME>", "megarpc")
        .replace("<IP>:<PORT>", &format!("{}:{}", endpoint.public_ip, endpoint.port))
        .replace("<NAME_RECORD_SIG>", &signature)
        .replace("self_record_seq_num = 0 ", &format!("self_record_seq_num = {} ", endpoint.record_seq))
        .replace("self_auth_port = 8001", &format!("self_auth_port = {}", endpoint.auth_port))
        .replace("bind_address_port = 8000", &format!("bind_address_port = {}", endpoint.port))
        .replace(
            "authenticated_bind_address_port = 8001",
            &format!("authenticated_bind_address_port = {}", endpoint.auth_port),
        );
    let config: MonadNodeConfig = toml::from_str(&text).wrap_err("the Monad full-node configuration")?;
    if config.peer_discovery.self_name_record_sig != signed.signature {
        return Err(eyre!("the configured name record signature isn't the follower's"));
    }
    Ok(config)
}

fn bootstrap_entry(peer: &NodeBootstrapPeerConfig<St>) -> Option<PeerEntry<St>> {
    let address = peer.ip()?;
    Some(PeerEntry {
        pubkey: peer.secp256k1_pubkey,
        address: PeerEntryAddress::new(address, peer.tcp_port(), peer.udp_port()),
        signature: peer.name_record_sig,
        record_seq_num: peer.record_seq_num,
        auth_port: peer.auth_port,
        direct_udp_port: peer.direct_udp_port,
        encrypted_tcp_port: peer.encrypted_tcp_port,
    })
}

/// The router, at `epoch` and `round`, knowing the validator sets of the locked epochs.
pub fn build(
    config: MonadNodeConfig,
    key: KeyPair,
    validators: &[ValidatorSetDataWithEpoch<Sct>],
    epoch: Epoch,
    round: Round,
    peers_path: PathBuf,
) -> eyre::Result<Router> {
    let network = config.network.clone();
    let discovery = config.peer_discovery.clone();
    let host = IpAddr::V4(network.bind_address_host);
    let port = network.bind_address_port.ok_or_else(|| eyre!("network.bind_address_port is unset"))?;
    // UDP and TCP share the RaptorCast port.
    let bind = SocketAddr::new(host, port);
    let authenticated = SocketAddr::new(host, network.authenticated_bind_address_port);
    let self_id = NodeId::new(key.pubkey());
    let ip = discovery.ip().ok_or_else(|| eyre!("the follower's address must be an IPv4 address"))?;
    let tcp_port = discovery.tcp_port();
    let record = NameRecord::new_with_ports(
        *SocketAddrV4::new(ip, tcp_port.get()).ip(),
        tcp_port.get(),
        discovery.udp_port().map(NonZeroU16::get),
        discovery.self_auth_port.get(),
        None,
        None,
        discovery.self_record_seq_num,
    );
    let self_record = MonadNameRecord::new(record, &key);

    let mut dataplane = DataplaneBuilder::new(network.max_mbps.into())
        .with_udp_peer_bandwidth_mbps(network.peer_max_mbps.into())
        .with_udp_multishot(network.enable_udp_multishot)
        .with_tcp_connections_limit(network.tcp_connections_limit, network.tcp_per_ip_connections_limit)
        .with_tcp_rps_burst(network.tcp_rate_limit_rps, network.tcp_rate_limit_burst);
    if let Some(size) = network.buffer_size {
        dataplane = dataplane.with_udp_buffer_size(size);
    }
    let dataplane = dataplane
        .with_udp_sockets([(UdpSocketId::AuthenticatedRaptorcast, authenticated), (UdpSocketId::Raptorcast, bind)])
        .with_tcp_sockets([(TcpSocketId::Raptorcast, bind)]);

    let bootstrap: BTreeMap<_, _> = config
        .bootstrap
        .peers
        .iter()
        .filter_map(|peer| {
            let node_id = NodeId::new(peer.secp256k1_pubkey);
            let entry = bootstrap_entry(peer)?;
            match MonadNameRecord::try_from(&entry) {
                Ok(record) => Some((node_id, record)),
                Err(_) => {
                    tracing::warn!(?node_id, "a bootstrap peer's name record signature is invalid");
                    None
                }
            }
        })
        .collect();
    let epoch_validators: BTreeMap<Epoch, BTreeSet<NodeId<PubKey>>> =
        validators.iter().map(|set| (set.epoch, set.validators.0.iter().map(|v| v.node_id).collect())).collect();
    let pinned: BTreeSet<_> = bootstrap.keys().copied().collect();
    let discovery_builder = PeerDiscoveryBuilder {
        self_id,
        self_record,
        current_round: round,
        current_epoch: epoch,
        epoch_validators: epoch_validators.clone(),
        pinned_full_nodes: pinned,
        prioritized_full_nodes: BTreeSet::new(),
        bootstrap_peers: bootstrap,
        refresh_period: Duration::from_secs(discovery.refresh_period),
        request_timeout: Duration::from_secs(discovery.request_timeout),
        unresponsive_prune_threshold: discovery.unresponsive_prune_threshold,
        last_participation_prune_threshold: discovery.last_participation_prune_threshold,
        min_num_peers: discovery.min_num_peers,
        max_num_peers: discovery.max_num_peers,
        max_group_size: config.fullnode_raptorcast.max_group_size,
        enable_publisher: false,
        enable_client: true,
        rng: ChaCha8Rng::from_entropy(),
        persisted_peers_path: peers_path,
        ping_rate_limit_per_second: discovery.ping_rate_limit_per_second,
    };

    let key = Arc::new(key);
    let auth = WireAuthProtocol::new(
        &monad_raptorcast::auth::metrics::UDP_METRICS,
        monad_wireauth::Config::default(),
        key.clone(),
    );
    let (_scores, score_reader) = ema::create::<NodeId<PubKey>, StdClock>(config.txpool_peer_score.clone(), StdClock);
    let proposers: BoxedProposerSchedule<PubKey> =
        Box::new(ElectedProposerSchedule::new(WeightedRoundRobin::default()));
    let mut secondary = config.fullnode_raptorcast.clone();
    // A follower only receives: it never publishes to full nodes of its own.
    secondary.enable_publisher = false;
    secondary.enable_client = true;
    Ok(MultiRouter::new(
        self_id,
        RaptorCastConfig {
            shared_key: key,
            mtu: network.mtu,
            udp_message_max_age_ms: network.udp_message_max_age_ms,
            sig_verification_rate_limit: network.signature_verifications_per_second,
            primary_instance: RaptorCastConfigPrimary { raptor10_redundancy: 2.5, fullnode_dedicated: Vec::new() },
            secondary_instance: secondary,
            deterministic_protocol_rollout: config.deterministic_raptorcast_rollout,
        },
        dataplane,
        discovery_builder,
        epoch,
        epoch_validators,
        auth,
        None,
        score_reader,
        proposers,
    ))
}
