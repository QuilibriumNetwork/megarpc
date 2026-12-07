//! The manager: one thread that keeps the connections, syncs headers and downloads the blocks
//! the best header chain needs, much as Core's net_processing does for a pruned, blocks-only
//! node:
//! - headers come from one peer at a time while the chain is far behind, then from every
//!   peer; a chain's headers are checked and held in memory until its work reaches the
//!   anti-DoS threshold, then handed to the kernel;
//! - blocks are requested within a window of 1,024 past the active tip, at most 16 at a time
//!   from a peer; a peer holding up the window's first block past the stall timeout (2 seconds,
//!   doubling while stalls continue) is dropped and the block asked of another;
//! - blocks go to the validator thread as they arrive (the kernel stores those that can't be
//!   connected yet and connects them when their parents come);
//! - an old block someone in the node needs again after the kernel pruned it (BRC2.0's Bitcoin
//!   lookups, [`crate::txindex`]) is fetched from a peer, one peer at a time, and handed back
//!   raw, unvalidated: [`BlockFetcher`]. The caller checks it against the header chain;
//! - peers that connect in are taken up to `max_inbound`, past which one is evicted as Core
//!   chooses ([`select_eviction`]), or the new one refused; what they ask for is answered by the
//!   [server](super::server), and new blocks are announced to every peer once the node is past
//!   its initial download. The node advertises the address its peers see it at, with the port it
//!   listens on, after each handshake and about daily after (Core's `GetLocalAddrForPeer`).
//!
//! Outbound peers must serve witnesses, and every block, or (once the node is past its initial
//! download) the recent ones (Core's `HasAllDesirableServiceFlags`); a pruned peer is asked only
//! for blocks within 288 of its tip, and old blocks only of peers that keep every block.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::{B256, U256};
use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::p2p::ServiceFlags;
use bitcoin::p2p::address::Address;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::p2p::message_blockdata::{GetHeadersMessage, Inventory};
use tokio::net::TcpStream;

use super::addrman::{self, AddrMan};
use super::headers::{self, HeaderChain};
use super::message::{self, Message};
use super::peer::{self, Command, Dial, PeerEvent, PeerId, PeerSettings};
use super::server::{self, Job, LIMITED_BLOCKS};
use crate::kernel::{Kernel, Processed};
use crate::network::Params;

/// Core's `BLOCK_DOWNLOAD_WINDOW`.
const WINDOW: u64 = 1024;
/// Blocks downloaded past the follower's next block at most. The kernel keeps every block
/// the follower hasn't read (megarpc's prune lock), so this bounds the disk a slow follower
/// costs: about two weeks of blocks.
const AHEAD_OF_FOLLOWER: u64 = 2016;
/// Core's `MAX_BLOCKS_IN_TRANSIT_PER_PEER`.
const PER_PEER: usize = 16;
/// Core's `BLOCK_STALLING_TIMEOUT_DEFAULT` and `_MAX`.
const STALL_MIN: Duration = Duration::from_secs(2);
const STALL_MAX: Duration = Duration::from_secs(64);
/// A request outstanding this long drops the peer, stalling or not.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
/// A headers request unanswered this long drops the peer.
const HEADERS_TIMEOUT: Duration = Duration::from_secs(120);
/// Headers held in memory before their chain is worth storing (mainnet's whole chain is under
/// a million).
const MAX_PRESYNC: usize = 4_000_000;
/// Connections being opened at once.
const MAX_CONNECTING: usize = 4;
/// Blocks queued for the validator.
const VALIDATOR_QUEUE: usize = 32;
/// An old block asked of a peer for this long is asked of another.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// An old block no peer sent in this long is no longer wanted.
const FETCH_GIVE_UP: Duration = Duration::from_secs(600);
/// Core's `MAX_INV_SZ` and `MAX_LOCATOR_SZ`: a peer asking for more is dropped.
const MAX_INV: usize = 50_000;
const MAX_LOCATOR: usize = 101;
/// Core's `AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL`.
const ADVERTISE_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How long one sample of the address book answers `getaddr` (Core caches its answer about a
/// day, so repeated asks can't map the book).
const ADDR_CACHE: Duration = Duration::from_secs(24 * 3600);

/// A request for an old block, answered with its raw bytes.
pub struct Fetch {
    pub hash: B256,
    pub reply: Sender<Vec<u8>>,
}

/// Fetches old blocks (ones the kernel has pruned) from peers.
#[derive(Clone)]
pub struct BlockFetcher {
    requests: Sender<Fetch>,
}

impl BlockFetcher {
    pub(crate) fn new(requests: Sender<Fetch>) -> Self {
        Self { requests }
    }

    /// The block's raw bytes, as a peer sent them (unchecked), or `None` after `timeout`.
    pub fn fetch(&self, hash: B256, timeout: Duration) -> Option<Vec<u8>> {
        let (reply, answer) = mpsc::channel();
        self.requests.send(Fetch { hash, reply }).ok()?;
        answer.recv_timeout(timeout).ok()
    }
}

/// An old block being fetched.
#[derive(Default)]
struct Fetching {
    replies: Vec<Sender<Vec<u8>>>,
    asked: Option<(PeerId, Instant)>,
    tried: HashSet<PeerId>,
    since: Option<Instant>,
}

/// The node's P2P settings.
#[derive(Clone, Debug)]
pub struct P2pSettings {
    /// Outbound connections kept.
    pub max_peers: usize,
    /// Where to listen for peers connecting in (`[::]` also takes IPv4); `None`, nowhere.
    pub listen: Option<SocketAddr>,
    /// Inbound connections taken at most.
    pub max_inbound: usize,
    /// Find peers through DNS seeds, Core's fixed seeds and gossip; off, only the bootnodes.
    pub discovery: bool,
    pub bootnodes: Vec<SocketAddr>,
    /// What the node calls itself in its version message.
    pub user_agent: String,
    /// Where the address book is kept between runs.
    pub datadir: Option<std::path::PathBuf>,
}

/// What the manager reports of itself.
#[derive(Clone, Debug, Default)]
pub struct P2pStatus {
    /// Connections past their handshake, either way.
    pub peers: usize,
    /// Of those, the ones peers opened.
    pub inbound: usize,
    pub best_header: u64,
    pub requested: usize,
    pub headers_synced: bool,
}

struct Presync {
    /// The chain's start: the height, hash and bits of the block the headers build on, and
    /// the work up to it.
    parent: (u64, B256, u32),
    parent_work: U256,
    headers: Vec<Header>,
    work: U256,
}

struct Peer {
    addr: SocketAddr,
    /// It connected to the node.
    inbound: bool,
    connected_at: Instant,
    commands: tokio::sync::mpsc::UnboundedSender<Command>,
    /// Bytes of blocks queued to send it, which the server holds back on.
    sending: Arc<AtomicUsize>,
    ready: bool,
    services: ServiceFlags,
    /// The best height it is known to have.
    height: u64,
    in_flight: HashSet<B256>,
    presync: Option<Presync>,
    /// When a headers request to it went unanswered since.
    headers_asked: Option<Instant>,
    /// It has had its first headers request (after the initial sync, every peer gets one).
    asked_once: bool,
    /// It asked for new blocks as headers (BIP-130's `sendheaders`).
    prefers_headers: bool,
    /// It chose the node as a high-bandwidth peer: new blocks as compact blocks (BIP-152's
    /// `sendcmpct` with announce set, version 2).
    compact_announce: bool,
    /// The highest block announced to it.
    announced: u64,
    /// It has had its one answer to `getaddr`.
    sent_addrs: bool,
    /// When it last sent a block the node asked for.
    last_block: Option<Instant>,
    /// The node's address as it sees it, with the port the node listens on.
    seen_as: Option<SocketAddr>,
    /// When that address was last advertised to it.
    advertised: Option<Instant>,
}

impl Peer {
    fn new(addr: SocketAddr, inbound: bool, commands: tokio::sync::mpsc::UnboundedSender<Command>) -> Self {
        Self {
            addr,
            inbound,
            connected_at: Instant::now(),
            commands,
            sending: Arc::new(AtomicUsize::new(0)),
            ready: false,
            services: ServiceFlags::NONE,
            height: 0,
            in_flight: HashSet::new(),
            presync: None,
            headers_asked: None,
            asked_once: false,
            prefers_headers: false,
            compact_announce: false,
            announced: 0,
            sent_addrs: false,
            last_block: None,
            seen_as: None,
            advertised: None,
        }
    }

    /// Whether it can send the block at `height`: it has witnesses, and every block, or the
    /// recent ones and this is one.
    fn has_block(&self, height: u64) -> bool {
        self.ready
            && self.height >= height
            && self.services.has(ServiceFlags::WITNESS)
            && (self.services.has(ServiceFlags::NETWORK)
                || (self.services.has(ServiceFlags::NETWORK_LIMITED) && self.height - height < LIMITED_BLOCKS))
    }

    /// Whether it keeps every block (with witnesses).
    fn archival(&self) -> bool {
        self.ready && self.services.has(ServiceFlags::NETWORK | ServiceFlags::WITNESS)
    }

    fn send(&self, m: NetworkMessage) {
        let _ = self.commands.send(Command::Send(m));
    }

    fn close(&self) {
        let _ = self.commands.send(Command::Close);
    }
}

pub struct Manager {
    kernel: Arc<Kernel>,
    params: &'static Params,
    settings: P2pSettings,
    runtime: tokio::runtime::Handle,
    peer_settings: Arc<PeerSettings>,
    addrman: AddrMan,
    peers: HashMap<PeerId, Peer>,
    next_id: PeerId,
    events: Receiver<(PeerId, PeerEvent)>,
    events_tx: Sender<(PeerId, PeerEvent)>,
    seeds: Receiver<Vec<SocketAddr>>,
    seeds_tx: Sender<Vec<SocketAddr>>,
    chain: HeaderChain,
    sync_peer: Option<PeerId>,
    headers_synced: bool,
    /// Blocks asked for: by whom and since when.
    requested: HashMap<B256, (PeerId, Instant)>,
    /// Blocks handed to the validator that the active chain hasn't reached, by height.
    received: HashMap<B256, u64>,
    to_validate: VecDeque<(PeerId, B256, Vec<u8>)>,
    validator: SyncSender<(PeerId, B256, Vec<u8>)>,
    validated: Receiver<(PeerId, B256, Result<Processed, String>)>,
    fetches: Receiver<Fetch>,
    fetching: HashMap<B256, Fetching>,
    /// Peers that connected in, from the listener.
    accepted: Receiver<(TcpStream, SocketAddr)>,
    /// Where the node listens, if it does.
    listening: Option<SocketAddr>,
    server: Sender<Job>,
    addr_cache: Option<(Instant, addrman::Sample)>,
    /// The node's own addresses, as peers see them: never connected out to.
    local: HashSet<SocketAddr>,
    /// Eviction's secret key for network groups.
    evict_key: RandomState,
    stall_timeout: Duration,
    tip: u64,
    started: Instant,
    seeded_fixed: bool,
    status: Arc<Mutex<P2pStatus>>,
    stop: Arc<AtomicBool>,
}

fn b256(h: impl Hash<Bytes = [u8; 32]>) -> B256 {
    B256::from(h.to_byte_array())
}

fn block_hash(h: B256) -> bitcoin::BlockHash {
    bitcoin::BlockHash::from_byte_array(h.0)
}

/// Validates blocks in the order they come, on its own thread.
fn validate(
    kernel: Arc<Kernel>,
    blocks: Receiver<(PeerId, B256, Vec<u8>)>,
    results: Sender<(PeerId, B256, Result<Processed, String>)>,
) {
    while let Ok((peer, hash, raw)) = blocks.recv() {
        let result = kernel.process_block(&raw).map_err(|e| e.to_string());
        if results.send((peer, hash, result)).is_err() {
            return;
        }
    }
}

/// Core's `HasAllDesirableServiceFlags`: witnesses, and every block, or the recent ones once the
/// node is past its initial download.
fn desirable(services: ServiceFlags, initial_download: bool) -> bool {
    services.has(ServiceFlags::WITNESS)
        && (services.has(ServiceFlags::NETWORK) || (!initial_download && services.has(ServiceFlags::NETWORK_LIMITED)))
}

fn unix_now() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as u32)
}

/// An inbound peer eviction may pick.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: PeerId,
    pub group: Vec<u8>,
    pub connected: Instant,
    pub last_block: Option<Instant>,
}

/// The inbound peer to evict for a new one, as Core's `SelectNodeToEvict` picks it from what this
/// node tracks (it relays no transactions and doesn't time pings): protected are the 4 in the
/// network groups that hash highest under `key` (a secret, so no one can choose a protected
/// group), the 4 that most recently sent a block, then the longest-connected half of the rest; of
/// what is left, the newest connection in the network group with the most connections (the
/// newest group on a tie). `None` when every candidate is protected.
pub fn select_eviction(mut c: Vec<Candidate>, key: &RandomState) -> Option<PeerId> {
    let keyed = |g: &[u8]| key.hash_one(g);
    c.sort_by_key(|x| std::cmp::Reverse(keyed(&x.group)));
    c.drain(..c.len().min(4));
    c.sort_by_key(|x| std::cmp::Reverse(x.last_block));
    c.drain(..c.len().min(4));
    c.sort_by_key(|x| x.connected);
    c.drain(..c.len() / 2);
    let mut groups: HashMap<&[u8], Vec<&Candidate>> = HashMap::new();
    for x in &c {
        groups.entry(&x.group).or_default().push(x);
    }
    let newest = |g: &Vec<&Candidate>| g.iter().map(|x| x.connected).max();
    let group = groups.values().max_by_key(|g| (g.len(), newest(g)))?;
    group.iter().max_by_key(|x| x.connected).map(|x| x.id)
}

/// The kernel's best header chain, read from the kernel.
pub fn header_chain(kernel: &Kernel) -> HeaderChain {
    let (height, _) = kernel.best_header();
    HeaderChain::from_blocks(kernel.best_chain_headers(0, height))
}

impl Manager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kernel: Arc<Kernel>,
        settings: P2pSettings,
        runtime: tokio::runtime::Handle,
        status: Arc<Mutex<P2pStatus>>,
        stop: Arc<AtomicBool>,
        fetches: Receiver<Fetch>,
        accepted: Receiver<(TcpStream, SocketAddr)>,
        listening: Option<SocketAddr>,
    ) -> Self {
        let params = kernel.network.params();
        let (events_tx, events) = mpsc::channel();
        let (seeds_tx, seeds) = mpsc::channel();
        let (validator, blocks) = mpsc::sync_channel(VALIDATOR_QUEUE);
        let (results, validated) = mpsc::channel();
        {
            let kernel = kernel.clone();
            std::thread::Builder::new()
                .name("bitcoin-validator".to_owned())
                .spawn(move || validate(kernel, blocks, results))
                .expect("starting the validator thread");
        }
        let (server, jobs) = mpsc::channel();
        {
            let kernel = kernel.clone();
            std::thread::Builder::new()
                .name("bitcoin-p2p-server".to_owned())
                .spawn(move || server::run(kernel, jobs))
                .expect("starting the P2P server thread");
        }
        let mut addrman = AddrMan::load(settings.datadir.as_deref());
        addrman.add(settings.bootnodes.iter().map(|a| (*a, ServiceFlags::NETWORK | ServiceFlags::WITNESS)), true);
        let chain = header_chain(&kernel);
        let tip = kernel.tip().0;
        // A pruned node's services, and BIP-324 for peers connecting in when it listens.
        let mut services = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
        if listening.is_some() {
            services |= ServiceFlags::P2P_V2;
        }
        let peer_settings = Arc::new(PeerSettings::new(params.magic, settings.user_agent.clone(), services, tip));
        tracing::info!(chain = %params.chain_id, best_header = chain.height(), tip, known_addresses = addrman.len(),
            listening = ?listening, "Bitcoin P2P starting");
        Self {
            kernel,
            params,
            settings,
            runtime,
            peer_settings,
            addrman,
            peers: HashMap::new(),
            next_id: 0,
            events,
            events_tx,
            seeds,
            seeds_tx,
            chain,
            sync_peer: None,
            headers_synced: false,
            requested: HashMap::new(),
            received: HashMap::new(),
            to_validate: VecDeque::new(),
            validator,
            validated,
            fetches,
            fetching: HashMap::new(),
            accepted,
            listening,
            server,
            addr_cache: None,
            local: HashSet::new(),
            evict_key: RandomState::new(),
            stall_timeout: STALL_MIN,
            tip,
            started: Instant::now(),
            seeded_fixed: false,
            status,
            stop,
        }
    }

    /// Runs until stopped.
    pub fn run(mut self) {
        if self.settings.discovery {
            self.resolve_seeds();
        }
        let mut last_tick = Instant::now() - Duration::from_secs(10);
        let mut last_save = Instant::now();
        while !self.stop.load(Ordering::Relaxed) {
            match self.events.recv_timeout(Duration::from_millis(50)) {
                Ok((id, event)) => self.on_event(id, event),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            while let Ok((id, event)) = self.events.try_recv() {
                self.on_event(id, event);
            }
            while let Ok((peer, hash, result)) = self.validated.try_recv() {
                self.on_validated(peer, hash, result);
            }
            while let Ok(addrs) = self.seeds.try_recv() {
                self.addrman.add(addrs.into_iter().map(|a| (a, ServiceFlags::NETWORK | ServiceFlags::WITNESS)), false);
            }
            while let Ok((stream, addr)) = self.accepted.try_recv() {
                self.on_inbound(stream, addr);
            }
            while let Ok(fetch) = self.fetches.try_recv() {
                let f = self.fetching.entry(fetch.hash).or_default();
                f.since.get_or_insert_with(Instant::now);
                f.replies.push(fetch.reply);
            }
            self.fetch_old();
            self.feed_validator();
            self.on_tip();
            if last_tick.elapsed() >= Duration::from_secs(1) {
                last_tick = Instant::now();
                self.connect();
                self.sync_headers();
                self.check_timeouts();
                self.check_chain();
                self.advertise();
            }
            self.schedule();
            self.report();
            if last_save.elapsed() >= Duration::from_secs(600) {
                last_save = Instant::now();
                self.addrman.save();
            }
        }
        for p in self.peers.values() {
            p.close();
        }
        self.addrman.save();
    }

    fn report(&self) {
        let mut s = self.status.lock().expect("status");
        s.peers = self.peers.values().filter(|p| p.ready).count();
        s.inbound = self.peers.values().filter(|p| p.ready && p.inbound).count();
        s.best_header = self.chain.height();
        s.requested = self.requested.len();
        s.headers_synced = self.headers_synced;
    }

    fn resolve_seeds(&self) {
        let port = self.params.port;
        for seed in self.params.dns_seeds {
            let tx = self.seeds_tx.clone();
            let seed = (*seed).to_owned();
            self.runtime.spawn(async move {
                match tokio::time::timeout(Duration::from_secs(30), tokio::net::lookup_host((seed.as_str(), port)))
                    .await
                {
                    Ok(Ok(addrs)) => {
                        let _ = tx.send(addrs.collect());
                    }
                    Ok(Err(e)) => tracing::debug!(%seed, error = %e, "DNS seed lookup failed"),
                    Err(_) => tracing::debug!(%seed, "DNS seed lookup timed out"),
                }
            });
        }
    }

    /// Opens connections up to the limit.
    fn connect(&mut self) {
        if self.settings.discovery
            && !self.seeded_fixed
            && self.started.elapsed() > Duration::from_secs(30)
            && self.peers.values().all(|p| !p.ready)
        {
            // Core falls back on its fixed seeds when the DNS seeds give it nothing to use.
            self.seeded_fixed = true;
            let fixed = self.params.fixed_seeds();
            tracing::info!(chain = %self.params.chain_id, count = fixed.len(), "trying Core's fixed seeds");
            self.addrman.add(fixed.into_iter().map(|a| (a, ServiceFlags::NETWORK | ServiceFlags::WITNESS)), false);
        }
        let outbound = self.peers.values().filter(|p| !p.inbound).count();
        let connecting = self.peers.values().filter(|p| !p.inbound && !p.ready).count();
        let mut room = self.settings.max_peers.saturating_sub(outbound).min(MAX_CONNECTING.saturating_sub(connecting));
        while room > 0 {
            let connected: Vec<SocketAddr> = self.peers.values().filter(|p| !p.inbound).map(|p| p.addr).collect();
            let Some((addr, services)) = self.addrman.pick(&connected) else { break };
            if !self.settings.discovery && !self.settings.bootnodes.contains(&addr) {
                continue;
            }
            if self.local.contains(&addr) {
                self.addrman.forget(&addr);
                continue;
            }
            room -= 1;
            let v2 = services.has(ServiceFlags::P2P_V2);
            let id = self.spawn(addr, Dial::Out { v2 });
            if let Some(p) = self.peers.get_mut(&id) {
                p.services = services;
            }
        }
    }

    /// Starts a connection's task, and keeps its peer.
    fn spawn(&mut self, addr: SocketAddr, dial: Dial) -> PeerId {
        let id = self.next_id;
        self.next_id += 1;
        let inbound = matches!(dial, Dial::In(_));
        let (commands, rx) = tokio::sync::mpsc::unbounded_channel();
        let peer = Peer::new(addr, inbound, commands);
        self.runtime.spawn(peer::run(
            id,
            addr,
            dial,
            self.peer_settings.clone(),
            peer.sending.clone(),
            self.events_tx.clone(),
            rx,
        ));
        self.peers.insert(id, peer);
        id
    }

    /// A peer that connected in: taken if there is room or an inbound peer to evict for it.
    fn on_inbound(&mut self, stream: TcpStream, addr: SocketAddr) {
        if self.addrman.banned_host(addr.ip()) {
            tracing::debug!(chain = %self.params.chain_id, peer = %addr, "refusing a banned peer");
            return;
        }
        let inbound = self.peers.values().filter(|p| p.inbound).count();
        if inbound >= self.settings.max_inbound {
            let candidates = self
                .peers
                .iter()
                .filter(|(_, p)| p.inbound && p.ready)
                .map(|(id, p)| Candidate {
                    id: *id,
                    group: addrman::group(&p.addr),
                    connected: p.connected_at,
                    last_block: p.last_block,
                })
                .collect();
            match select_eviction(candidates, &self.evict_key) {
                Some(id) => self.drop_peer(id, "evicted for a new inbound peer", false),
                None => {
                    tracing::debug!(chain = %self.params.chain_id, peer = %addr, "inbound connections are full");
                    return;
                }
            }
        }
        self.spawn(addr, Dial::In(stream));
    }

    /// Passes a request to the server, with the connection to answer on.
    fn serve(&self, id: PeerId, job: impl FnOnce(PeerId, &Peer) -> Job) {
        if let Some(p) = self.peers.get(&id)
            && p.ready
        {
            let _ = self.server.send(job(id, p));
        }
    }

    /// Answers `getaddr` from an inbound peer, once a connection, from a sample of the address
    /// book that is kept a day (Core answers outbound peers nothing).
    fn on_getaddr(&mut self, id: PeerId) {
        let Some(p) = self.peers.get_mut(&id) else { return };
        if !p.inbound || p.sent_addrs {
            return;
        }
        p.sent_addrs = true;
        if self.addr_cache.as_ref().is_none_or(|(t, _)| t.elapsed() >= ADDR_CACHE) {
            self.addr_cache = Some((Instant::now(), self.addrman.sample()));
        }
        let addrs: Vec<(u32, Address)> = self
            .addr_cache
            .as_ref()
            .map(|(_, a)| a.iter().map(|(addr, services, seen)| (*seen, Address::new(addr, *services))).collect())
            .unwrap_or_default();
        if !addrs.is_empty() {
            p.send(NetworkMessage::Addr(addrs));
        }
    }

    /// Advertises the node's address to each peer that sees it at a public one, after the
    /// handshake and about daily after, while the node listens and is past its initial download.
    fn advertise(&mut self) {
        if self.listening.is_none() || !self.kernel.events.synced() {
            return;
        }
        let services = self.peer_settings.services;
        for p in self.peers.values_mut() {
            let Some(ours) = p.seen_as else { continue };
            if p.ready && p.advertised.is_none_or(|t| t.elapsed() >= ADVERTISE_EVERY) {
                p.advertised = Some(Instant::now());
                p.send(NetworkMessage::Addr(vec![(unix_now(), Address::new(&ours, services))]));
            }
        }
    }

    fn drop_peer(&mut self, id: PeerId, why: &str, ban: bool) {
        if let Some(p) = self.peers.get(&id) {
            tracing::debug!(chain = %self.params.chain_id, peer = %p.addr, %why, "dropping a peer");
            if ban {
                self.addrman.ban(p.addr);
            }
            p.close();
        }
        self.forget(id);
    }

    fn forget(&mut self, id: PeerId) {
        for f in self.fetching.values_mut() {
            if f.asked.is_some_and(|(peer, _)| peer == id) {
                f.asked = None;
            }
        }
        let Some(p) = self.peers.remove(&id) else { return };
        for hash in p.in_flight {
            self.requested.remove(&hash);
        }
        if self.sync_peer == Some(id) {
            self.sync_peer = None;
        }
    }

    fn on_event(&mut self, id: PeerId, event: PeerEvent) {
        match event {
            PeerEvent::Ready { version, v2 } => {
                let initial_download = !self.kernel.events.synced();
                let Some(p) = self.peers.get_mut(&id) else { return };
                let services = version.services;
                if !p.inbound && !desirable(services, initial_download) {
                    let addr = p.addr;
                    self.drop_peer(id, "doesn't serve the blocks this node needs", false);
                    self.addrman.failed(addr);
                    return;
                }
                p.ready = true;
                p.services = services;
                p.height = u64::try_from(version.start_height).unwrap_or(0);
                if let Some(port) = self.listening.map(|l| l.port())
                    && let Ok(seen) = version.receiver.socket_addr()
                {
                    let ours = SocketAddr::new(seen.ip(), port);
                    if addrman::routable(&ours) {
                        p.seen_as = Some(ours);
                        self.local.insert(ours);
                        self.addrman.forget(&ours);
                    }
                }
                if !p.inbound {
                    self.addrman.succeeded(p.addr, services);
                }
                tracing::debug!(chain = %self.params.chain_id, peer = %p.addr, agent = %version.user_agent,
                    height = p.height, v2, inbound = p.inbound, "peer connected");
            }
            PeerEvent::Message(m) => self.on_message(id, m),
            PeerEvent::Closed { reason } => {
                if let Some(p) = self.peers.get(&id) {
                    tracing::debug!(chain = %self.params.chain_id, peer = %p.addr, %reason, "peer closed");
                    if !p.ready && !p.inbound {
                        self.addrman.failed(p.addr);
                    }
                }
                self.forget(id);
            }
        }
    }

    fn on_message(&mut self, id: PeerId, m: Message) {
        match m {
            Message::Block(raw) => self.on_block(id, raw),
            Message::Other(NetworkMessage::Headers(headers)) => self.on_headers(id, headers),
            // A compact block announces its header, as an `inv` would (the node has no mempool to
            // rebuild it from, so it asks for headers and then the block, as for any other).
            Message::Other(NetworkMessage::CmpctBlock(c)) => {
                if self.chain.find(b256(c.compact_block.header.block_hash())).is_none() {
                    self.ask_headers(id);
                }
            }
            Message::Other(NetworkMessage::Inv(inv)) => {
                let unknown = inv.iter().any(|i| match i {
                    Inventory::Block(h) | Inventory::WitnessBlock(h) => self.chain.find(b256(*h)).is_none(),
                    _ => false,
                });
                if unknown {
                    self.ask_headers(id);
                }
            }
            Message::Other(NetworkMessage::NotFound(inv)) => {
                let Some(p) = self.peers.get_mut(&id) else { return };
                for i in inv {
                    if let Inventory::Block(h) | Inventory::WitnessBlock(h) = i {
                        let hash = b256(h);
                        if let Some(f) = self.fetching.get_mut(&hash)
                            && f.asked.is_some_and(|(peer, _)| peer == id)
                        {
                            f.asked = None;
                            f.tried.insert(id);
                        }
                        if p.in_flight.remove(&hash) {
                            self.requested.remove(&hash);
                            // It doesn't have the block: don't ask it for anything that high.
                            if let Some(height) = self.chain.find(hash) {
                                p.height = p.height.min(height.saturating_sub(1));
                            }
                        }
                    }
                }
            }
            Message::Other(NetworkMessage::Addr(addrs)) => {
                let addrs = addrs.into_iter().filter_map(|(_, a)| a.socket_addr().ok().map(|s| (s, a.services)));
                if self.settings.discovery {
                    self.addrman.add(addrs.collect::<Vec<_>>(), false);
                }
            }
            Message::Other(NetworkMessage::AddrV2(addrs)) => {
                if self.settings.discovery {
                    let addrs: Vec<_> =
                        addrs.into_iter().filter_map(|a| a.socket_addr().ok().map(|s| (s, a.services))).collect();
                    self.addrman.add(addrs, false);
                }
            }
            Message::Other(NetworkMessage::GetHeaders(g)) => {
                if g.locator_hashes.len() > MAX_LOCATOR {
                    self.drop_peer(id, "sent an oversized locator", false);
                    return;
                }
                self.serve(id, |_, p| Job::Headers {
                    to: p.commands.clone(),
                    locator: g.locator_hashes,
                    stop: g.stop_hash,
                });
            }
            Message::Other(NetworkMessage::GetBlocks(g)) => {
                if g.locator_hashes.len() > MAX_LOCATOR {
                    self.drop_peer(id, "sent an oversized locator", false);
                    return;
                }
                self.serve(id, |_, p| Job::Blocks {
                    to: p.commands.clone(),
                    locator: g.locator_hashes,
                    stop: g.stop_hash,
                });
            }
            Message::Other(NetworkMessage::GetData(inv)) => {
                if inv.len() > MAX_INV {
                    self.drop_peer(id, "sent an oversized getdata", false);
                    return;
                }
                self.serve(id, |id, p| Job::Data { peer: id, to: p.commands.clone(), sending: p.sending.clone(), inv });
            }
            Message::Other(NetworkMessage::GetBlockTxn(g)) => {
                self.serve(id, |id, p| Job::BlockTxn {
                    peer: id,
                    to: p.commands.clone(),
                    sending: p.sending.clone(),
                    request: g.txs_request,
                });
            }
            // BIP-152: only version 2 (with witnesses) is served, as Core serves it.
            Message::Other(NetworkMessage::SendCmpct(s)) => {
                if s.version == super::server::CMPCTBLOCKS_VERSION
                    && let Some(p) = self.peers.get_mut(&id)
                {
                    p.compact_announce = s.send_compact;
                }
            }
            Message::Other(NetworkMessage::GetAddr) => self.on_getaddr(id),
            Message::Other(NetworkMessage::SendHeaders) => {
                if let Some(p) = self.peers.get_mut(&id) {
                    p.prefers_headers = true;
                }
            }
            // What a blocks-only node ignores: transactions, the transactions of compact blocks,
            // fee negotiation.
            Message::Other(_) => {}
        }
    }

    fn ask_headers(&mut self, id: PeerId) {
        let locator: Vec<bitcoin::BlockHash> = self.locator().into_iter().map(block_hash).collect();
        let Some(p) = self.peers.get_mut(&id) else { return };
        if p.headers_asked.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return;
        }
        p.headers_asked = Some(Instant::now());
        p.asked_once = true;
        p.send(NetworkMessage::GetHeaders(GetHeadersMessage::new(locator, bitcoin::BlockHash::all_zeros())));
    }

    /// A locator for the best header chain: the last ten blocks, then back in doubling steps.
    fn locator(&self) -> Vec<B256> {
        let mut out = Vec::new();
        let (mut height, mut step) = (self.chain.height() as i64, 1i64);
        while height > 0 {
            out.extend(self.chain.hash(height as u64));
            if out.len() >= 10 {
                step *= 2;
            }
            height -= step;
        }
        out.extend(self.chain.hash(0));
        out
    }

    /// Picks a headers sync peer while headers are behind, and asks each peer once after.
    fn sync_headers(&mut self) {
        if !self.headers_synced {
            if self.sync_peer.is_none() {
                // An outbound peer when there is one, as Core prefers.
                let best = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.ready)
                    .max_by_key(|(_, p)| (!p.inbound, p.height))
                    .map(|(id, _)| *id);
                if let Some(id) = best {
                    self.sync_peer = Some(id);
                    self.ask_headers(id);
                }
            }
            return;
        }
        let fresh: Vec<PeerId> =
            self.peers.iter().filter(|(_, p)| p.ready && !p.asked_once).map(|(id, _)| *id).collect();
        for id in fresh {
            self.ask_headers(id);
        }
    }

    fn on_headers(&mut self, id: PeerId, batch: Vec<Header>) {
        let full = batch.len() == 2000;
        let Some(p) = self.peers.get_mut(&id) else { return };
        p.headers_asked = None;
        let Some(first) = batch.first() else {
            // Nothing past our locator: headers are synced with this peer.
            p.presync = None;
            if self.sync_peer == Some(id) {
                self.headers_synced = true;
            }
            return;
        };
        let prev = b256(first.prev_blockhash);
        // Where the headers build on: a chain being presynced, or a block of the best chain.
        let continues =
            p.presync.as_ref().and_then(|ps| ps.headers.last()).is_some_and(|h| b256(h.block_hash()) == prev);
        if !continues {
            match self.chain.find(prev) {
                Some(height) => {
                    p.presync = Some(Presync {
                        parent: (height, prev, self.chain.bits(height).unwrap_or(0)),
                        parent_work: self.chain.work(height),
                        headers: Vec::new(),
                        work: U256::ZERO,
                    });
                }
                None => {
                    // Headers that don't connect: ask again from our best chain.
                    p.presync = None;
                    self.ask_headers(id);
                    return;
                }
            }
        }
        let ps = p.presync.as_mut().expect("set above");
        let parent = match ps.headers.last() {
            Some(last) => (ps.parent.0 + ps.headers.len() as u64, b256(last.block_hash()), last.bits.to_consensus()),
            None => ps.parent,
        };
        let work = match headers::check(&batch, parent, self.params) {
            Ok(w) => w,
            Err(e) => {
                self.drop_peer(id, &e.to_string(), true);
                return;
            }
        };
        ps.work += work;
        ps.headers.extend(batch);
        let height = ps.parent.0 + ps.headers.len() as u64;
        let total = ps.parent_work + ps.work;
        p.height = p.height.max(height);
        if total >= self.chain.anti_dos_threshold(self.tip, self.params) {
            let ps = p.presync.take().expect("set above");
            if let Err(e) = self.store_headers(ps) {
                self.drop_peer(id, &e, true);
                return;
            }
            if full {
                self.ask_headers_after(id);
            } else if self.sync_peer == Some(id) {
                self.headers_synced = self.recent_tip();
            }
        } else if full && ps.headers.len() < MAX_PRESYNC {
            let last = b256(ps.headers.last().expect("headers").block_hash());
            p.send(NetworkMessage::GetHeaders(GetHeadersMessage::new(
                vec![block_hash(last)],
                bitcoin::BlockHash::all_zeros(),
            )));
            p.headers_asked = Some(Instant::now());
        } else {
            // A chain that ends short of the threshold isn't worth storing.
            p.presync = None;
            if self.sync_peer == Some(id) {
                self.sync_peer = None;
            }
        }
    }

    /// Asks a peer for the headers after the best chain's tip.
    fn ask_headers_after(&mut self, id: PeerId) {
        if let Some(p) = self.peers.get_mut(&id) {
            p.headers_asked = None;
        }
        self.ask_headers(id);
    }

    fn recent_tip(&self) -> bool {
        // The best header's own timestamp isn't kept here; its height reaching what peers
        // report is the sign the chain is current.
        let best_peer = self.peers.values().filter(|p| p.ready && !p.inbound).map(|p| p.height).max().unwrap_or(0);
        self.chain.height() + 6 >= best_peer
    }

    /// Hands a header chain with enough work to the kernel, and makes it the best chain here.
    fn store_headers(&mut self, ps: Presync) -> Result<(), String> {
        let started = Instant::now();
        for h in &ps.headers {
            match self.kernel.process_header(h) {
                Ok(Ok(())) => {}
                Ok(Err(why)) => return Err(format!("header {}: {why}", h.block_hash())),
                Err(e) => return Err(format!("header {}: {e}", h.block_hash())),
            }
        }
        let (best, best_hash) = self.kernel.best_header();
        let last = ps.headers.last().map(|h| b256(h.block_hash()));
        if Some(best_hash) == last {
            self.chain.truncate(ps.parent.0);
            for h in &ps.headers {
                self.chain.push(b256(h.block_hash()), h.bits.to_consensus());
            }
        } else if best != self.chain.height() || Some(best_hash) != self.chain.hash(best) {
            self.chain = header_chain(&self.kernel);
        }
        if ps.headers.len() > 100 {
            tracing::info!(chain = %self.params.chain_id, headers = ps.headers.len(), best_header = self.chain.height(),
                secs = started.elapsed().as_secs(), "headers stored");
        }
        Ok(())
    }

    fn on_block(&mut self, id: PeerId, raw: Vec<u8>) {
        let Some(hash) = message::block_hash(&raw).map(B256::from) else { return };
        let solicited = self.requested.get(&hash).is_some_and(|(peer, _)| *peer == id);
        if let Some(f) = self.fetching.remove(&hash) {
            for reply in f.replies {
                let _ = reply.send(raw.clone());
            }
            if !solicited {
                return;
            }
        }
        if solicited {
            self.requested.remove(&hash);
            if let Some(p) = self.peers.get_mut(&id) {
                p.in_flight.remove(&hash);
                p.last_block = Some(Instant::now());
            }
        } else if self.received.contains_key(&hash) || self.chain.find(hash).is_none() {
            // Unasked for, and either had or not on the best header chain.
            return;
        }
        let height = self.chain.find(hash).unwrap_or(u64::MAX);
        self.received.insert(hash, height);
        self.to_validate.push_back((id, hash, raw));
    }

    /// Asks a peer for each old block wanted that no peer is asked for, another peer once one
    /// fails to send it in time.
    fn fetch_old(&mut self) {
        // Whoever wanted a block not found by now has given up (and asks again).
        self.fetching.retain(|_, f| f.since.is_none_or(|t| t.elapsed() < FETCH_GIVE_UP));
        for (hash, f) in &mut self.fetching {
            if let Some((peer, since)) = f.asked {
                if since.elapsed() < FETCH_TIMEOUT {
                    continue;
                }
                f.tried.insert(peer);
                f.asked = None;
            }
            let ready = || self.peers.iter().filter(|(_, p)| p.archival());
            if ready().all(|(id, _)| f.tried.contains(id)) {
                f.tried.clear();
            }
            let Some((id, p)) =
                ready().filter(|(id, _)| !f.tried.contains(id)).min_by_key(|(id, p)| (p.in_flight.len(), **id))
            else {
                continue;
            };
            p.send(NetworkMessage::GetData(vec![Inventory::WitnessBlock(block_hash(*hash))]));
            f.asked = Some((*id, Instant::now()));
        }
    }

    fn feed_validator(&mut self) {
        while let Some(job) = self.to_validate.pop_front() {
            match self.validator.try_send(job) {
                Ok(()) => {}
                Err(TrySendError::Full(job)) => {
                    self.to_validate.push_front(job);
                    return;
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
    }

    fn on_validated(&mut self, peer: PeerId, hash: B256, result: Result<Processed, String>) {
        match result {
            Ok(Processed::New | Processed::Duplicate) => {}
            Ok(Processed::Rejected) => {
                tracing::warn!(chain = %self.params.chain_id, block = %hash, "a peer's block failed validation");
                self.received.remove(&hash);
                self.drop_peer(peer, "sent an invalid block", true);
                self.chain = header_chain(&self.kernel);
            }
            Err(e) => {
                tracing::error!(chain = %self.params.chain_id, block = %hash, error = %e, "validating a block");
                self.received.remove(&hash);
            }
        }
    }

    /// Follows the active tip, as the kernel's notifications report it (asking the kernel would
    /// wait on its lock while it connects blocks or flushes): what it passed is no longer
    /// pending.
    fn on_tip(&mut self) {
        let Some(hash) = self.kernel.events.tip_hash() else { return };
        if self.chain.hash(self.tip) == Some(hash) {
            return;
        }
        let tip = match self.chain.find(hash) {
            Some(height) => height,
            // A tip off the header chain here (it moved some other way): ask the kernel.
            None => self.kernel.tip().0,
        };
        if tip == self.tip {
            return;
        }
        if tip > self.tip {
            // Progress: the stall timeout eases back, as Core's does.
            self.stall_timeout = self.stall_timeout.mul_f64(0.85).max(STALL_MIN);
        }
        self.tip = tip;
        self.peer_settings.height.store(tip, Ordering::Relaxed);
        self.received.retain(|_, h| *h > tip);
        tracing::trace!(chain = %self.params.chain_id, tip, synced = self.kernel.events.synced(), "the active tip moved");
        if self.kernel.events.synced() {
            self.announce(tip);
        }
    }

    /// Announces the active chain's new blocks to each peer not known to have them.
    fn announce(&mut self, tip: u64) {
        for p in self.peers.values_mut() {
            let known = p.height.max(p.announced);
            if !p.ready || known >= tip {
                continue;
            }
            p.announced = tip;
            tracing::trace!(chain = %self.params.chain_id, peer = %p.addr, known, tip, "announcing blocks");
            let _ = self.server.send(Job::Announce {
                to: p.commands.clone(),
                headers: p.prefers_headers,
                compact: p.compact_announce,
                known,
            });
        }
    }

    /// The last height to download now: the window past the active tip, within the best
    /// header chain and not too far past what the follower has read.
    fn window_end(&self) -> u64 {
        let ahead = self.kernel.held_from().map_or(u64::MAX, |h| h.saturating_add(AHEAD_OF_FOLLOWER));
        self.chain.height().min(self.tip + WINDOW).min(ahead)
    }

    /// Requests the window's missing blocks from peers with room.
    fn schedule(&mut self) {
        let best = self.chain.height();
        if best <= self.tip {
            return;
        }
        let end = self.window_end();
        let mut asks: HashMap<PeerId, Vec<Inventory>> = HashMap::new();
        for height in self.tip + 1..=end {
            let Some(hash) = self.chain.hash(height) else { break };
            if self.requested.contains_key(&hash) || self.received.contains_key(&hash) {
                continue;
            }
            let peer = self
                .peers
                .iter()
                .filter(|(_, p)| p.has_block(height) && p.in_flight.len() < PER_PEER)
                .min_by_key(|(id, p)| (p.in_flight.len(), **id))
                .map(|(id, _)| *id);
            let Some(id) = peer else { break };
            let p = self.peers.get_mut(&id).expect("the peer");
            p.in_flight.insert(hash);
            self.requested.insert(hash, (id, Instant::now()));
            asks.entry(id).or_default().push(Inventory::WitnessBlock(block_hash(hash)));
        }
        for (id, inv) in asks {
            if let Some(p) = self.peers.get(&id) {
                p.send(NetworkMessage::GetData(inv));
            }
        }
    }

    fn check_timeouts(&mut self) {
        let mut drop: Vec<(PeerId, &'static str)> = Vec::new();
        // The window's first block, held up by one peer while everything after it waits.
        if let Some(first) = self.chain.hash(self.tip + 1)
            && let Some((peer, since)) = self.requested.get(&first)
        {
            let window_full = (self.tip + 1..=self.window_end())
                .filter_map(|h| self.chain.hash(h))
                .all(|h| self.requested.contains_key(&h) || self.received.contains_key(&h));
            if window_full && since.elapsed() > self.stall_timeout && self.peers.len() > 1 {
                drop.push((*peer, "stalled the block download"));
                self.stall_timeout = (self.stall_timeout * 2).min(STALL_MAX);
            }
        }
        for (peer, since) in self.requested.values() {
            if since.elapsed() > REQUEST_TIMEOUT {
                drop.push((*peer, "didn't deliver a block"));
            }
        }
        for (id, p) in &self.peers {
            if p.headers_asked.is_some_and(|t| t.elapsed() > HEADERS_TIMEOUT) {
                drop.push((*id, "didn't answer a headers request"));
            }
        }
        drop.sort_unstable();
        drop.dedup_by_key(|(id, _)| *id);
        for (id, why) in drop {
            self.drop_peer(id, why, false);
        }
    }

    /// Rebuilds the header chain if the kernel's best header moved some other way (a block that
    /// failed validation takes its descendants out of the best chain), and asks for headers
    /// again if peers report a longer chain than ours.
    fn check_chain(&mut self) {
        // The kernel's notifications say where its best header is without waiting on its lock;
        // the chain is read again only when that differs.
        if self.kernel.events.header_height().is_some_and(|h| h != self.chain.height()) {
            let (best, hash) = self.kernel.best_header();
            if best != self.chain.height() || self.chain.hash(best) != Some(hash) {
                self.chain = header_chain(&self.kernel);
            }
        }
        if self.headers_synced
            && !self.recent_tip()
            && let Some(id) = self.sync_peer
        {
            self.ask_headers(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: PeerId, group: u8, age_secs: u64) -> Candidate {
        let connected = Instant::now().checked_sub(Duration::from_secs(age_secs)).unwrap();
        Candidate { id, group: vec![4, group, 0], connected, last_block: None }
    }

    #[test]
    fn eviction_spares_what_core_spares_and_takes_the_newest_of_the_biggest_group() {
        let key = RandomState::new();
        // Eight are all protected (four by group, four by blocks): none goes.
        assert_eq!(select_eviction((0..8).map(|i| candidate(i, i as u8, 100 + i)).collect(), &key), None);
        // Ten old peers from ten groups, and ten newer ones from one group: whichever groups the
        // key protects, the newest of the crowded group goes.
        let mut c: Vec<Candidate> = (0..10).map(|i| candidate(i, 1, 1000 - i * 10)).collect();
        c.extend((10..20).map(|i| candidate(i, i as u8, 5000 + i)));
        assert_eq!(select_eviction(c.clone(), &key), Some(9));
        assert_eq!(select_eviction(c, &RandomState::new()), Some(9));
        // A peer that just sent a block is kept over an equally new one that didn't.
        let mut c: Vec<Candidate> = (0..12).map(|i| candidate(i, 1, 100)).collect();
        for x in &mut c[..4] {
            x.group = vec![4, 200 + x.id as u8, 0];
        }
        c[11].last_block = Some(Instant::now());
        c[11].connected = Instant::now();
        assert_ne!(select_eviction(c, &key), Some(11));
    }
}
