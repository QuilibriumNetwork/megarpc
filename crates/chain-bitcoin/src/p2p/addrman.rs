//! The addresses megarpc's node can connect to: the chain's bootnodes, the network's DNS seeds
//! and Core's fixed seeds, and what peers gossip (`addr`, `addrv2`; IPv4 and IPv6 only, as the
//! node connects over plain TCP). Kept in the datadir between runs.
//!
//! Outbound connections go to at most one address per network group (an IPv4 /16, an IPv6 /32),
//! as Core's do, so no one operator's block of addresses fills every slot. A peer asking for
//! addresses (`getaddr`) gets a sample, as Core gives one: at most 23% of the book and 1,000
//! addresses, none that is failing or unheard of for a month.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::p2p::ServiceFlags;
use serde::{Deserialize, Serialize};

/// How many addresses are kept.
const MAX_KEPT: usize = 4096;
/// An address that keeps failing is dropped after this many tries in a row.
const MAX_FAILURES: u32 = 10;
const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);
const BAN: Duration = Duration::from_secs(24 * 3600);
/// Core's `MAX_ADDR_TO_SEND` and `MAX_PCT_ADDR_TO_SEND`.
const MAX_ADDR_TO_SEND: usize = 1000;
const MAX_PCT_ADDR_TO_SEND: usize = 23;
/// Core's `ADDRMAN_HORIZON`: an address unheard of this long isn't passed on.
const HORIZON: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Entry {
    services: u64,
    /// Unix seconds.
    last_seen: u64,
    last_try: u64,
    last_success: u64,
    failures: u32,
    banned_until: u64,
    /// A bootnode is never dropped.
    pinned: bool,
}

/// Addresses as a peer is given them: each with its services and when it was last heard of.
pub type Sample = Vec<(SocketAddr, ServiceFlags, u32)>;

pub struct AddrMan {
    entries: HashMap<SocketAddr, Entry>,
    /// Hosts banned, for connections they open (whose ports are their own choice).
    banned_hosts: HashMap<IpAddr, u64>,
    path: Option<PathBuf>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The network group an address belongs to.
pub fn group(addr: &SocketAddr) -> Vec<u8> {
    match addr.ip() {
        IpAddr::V4(ip) => [4, ip.octets()[0], ip.octets()[1]].to_vec(),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => [4, v4.octets()[0], v4.octets()[1]].to_vec(),
            None => [&[6u8][..], &ip.octets()[..4]].concat(),
        },
    }
}

/// Whether an address can be a peer on the public network.
pub fn routable(addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.octets()[0] == 0)
        }
        IpAddr::V6(ip) => !(ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xfe00) == 0xfc00),
    }
}

impl AddrMan {
    /// Loads what an earlier run kept in `dir`, if anything.
    pub fn load(dir: Option<&Path>) -> Self {
        let path = dir.map(|d| d.join("peers.json"));
        let entries: HashMap<SocketAddr, Entry> = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Vec<(SocketAddr, Entry)>>(&b).ok())
            .map(|v| v.into_iter().collect())
            .unwrap_or_default();
        Self { entries, banned_hosts: HashMap::new(), path }
    }

    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let kept: Vec<(&SocketAddr, &Entry)> = self.entries.iter().filter(|(_, e)| e.banned_until <= now()).collect();
        match serde_json::to_vec(&kept) {
            Ok(bytes) => {
                let tmp = path.with_extension("json.tmp");
                if std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path)).is_err() {
                    tracing::debug!(path = %path.display(), "couldn't save the peer addresses");
                }
            }
            Err(e) => tracing::debug!(error = %e, "encoding the peer addresses"),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds addresses a peer or a seed gave. Local addresses are ignored unless `local_ok`
    /// (bootnodes, which may be on the operator's own network).
    pub fn add(&mut self, addrs: impl IntoIterator<Item = (SocketAddr, ServiceFlags)>, local_ok: bool) {
        let t = now();
        for (addr, services) in addrs {
            if !local_ok && !routable(&addr) {
                continue;
            }
            if self.entries.len() >= MAX_KEPT && !self.entries.contains_key(&addr) {
                self.evict();
                if self.entries.len() >= MAX_KEPT {
                    return;
                }
            }
            let e = self.entries.entry(addr).or_default();
            e.services |= services.to_u64();
            e.last_seen = e.last_seen.max(t);
            e.pinned |= local_ok;
        }
    }

    /// Drops the address that has gone longest without a success.
    fn evict(&mut self) {
        if let Some(worst) = self
            .entries
            .iter()
            .filter(|(_, e)| !e.pinned)
            .min_by_key(|(_, e)| (e.last_success, e.last_seen))
            .map(|(a, _)| *a)
        {
            self.entries.remove(&worst);
        }
    }

    /// An address to try next: not connected, not in a group in use, not tried recently, the
    /// ones that worked before first.
    pub fn pick(&mut self, connected: &[SocketAddr]) -> Option<(SocketAddr, ServiceFlags)> {
        let t = now();
        let groups: Vec<Vec<u8>> = connected.iter().map(group).collect();
        let best = self
            .entries
            .iter()
            .filter(|(a, e)| {
                !connected.contains(a)
                    && e.banned_until <= t
                    && (e.pinned || !groups.contains(&group(a)))
                    && t.saturating_sub(e.last_try) >= RETRY_AFTER.as_secs().min(30 * u64::from(e.failures))
            })
            .max_by_key(|(a, e)| (e.pinned, e.last_success > 0, e.failures == 0, e.last_seen, a.port()))
            .map(|(a, e)| (*a, ServiceFlags::from(e.services)))?;
        if let Some(e) = self.entries.get_mut(&best.0) {
            e.last_try = t;
        }
        Some(best)
    }

    pub fn succeeded(&mut self, addr: SocketAddr, services: ServiceFlags) {
        let e = self.entries.entry(addr).or_default();
        e.failures = 0;
        e.last_success = now();
        e.last_seen = e.last_success;
        e.services = services.to_u64();
    }

    pub fn failed(&mut self, addr: SocketAddr) {
        if let Some(e) = self.entries.get_mut(&addr) {
            e.failures += 1;
            if e.failures >= MAX_FAILURES && !e.pinned && e.last_success == 0 {
                self.entries.remove(&addr);
            }
        }
    }

    /// Keeps a peer that misbehaved away for a day: its address, and its host's connections.
    pub fn ban(&mut self, addr: SocketAddr) {
        let until = now() + BAN.as_secs();
        self.entries.entry(addr).or_default().banned_until = until;
        self.banned_hosts.insert(addr.ip(), until);
    }

    /// Whether connections from `ip` are refused.
    pub fn banned_host(&mut self, ip: IpAddr) -> bool {
        let t = now();
        self.banned_hosts.retain(|_, until| *until > t);
        self.banned_hosts.contains_key(&ip)
    }

    /// Never connects out to `addr` (the node's own address, as peers see it).
    pub fn forget(&mut self, addr: &SocketAddr) {
        self.entries.remove(addr);
    }

    /// Addresses to give a peer that asks: a random sample of the routable ones that aren't
    /// failing or banned and were heard of within the month, each with its services and when
    /// it was last heard of.
    pub fn sample(&self) -> Sample {
        let t = now();
        let key = std::collections::hash_map::RandomState::new();
        let mut good: Vec<(u64, SocketAddr, &Entry)> = self
            .entries
            .iter()
            .filter(|(a, e)| {
                routable(a)
                    && e.banned_until <= t
                    && e.failures < 3
                    && t.saturating_sub(e.last_seen) < HORIZON.as_secs()
            })
            .map(|(a, e)| (key.hash_one(a), *a, e))
            .collect();
        good.sort_unstable_by_key(|(order, ..)| *order);
        let take = (self.entries.len() * MAX_PCT_ADDR_TO_SEND / 100).min(MAX_ADDR_TO_SEND);
        good.into_iter()
            .take(take)
            .map(|(_, a, e)| (a, ServiceFlags::from(e.services), u32::try_from(e.last_seen).unwrap_or(u32::MAX)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn one_peer_per_group() {
        let mut m = AddrMan::load(None);
        m.add([(a("1.2.3.4:8333"), ServiceFlags::NETWORK), (a("1.2.9.9:8333"), ServiceFlags::NETWORK)], false);
        m.add([(a("5.6.7.8:8333"), ServiceFlags::NETWORK)], false);
        let first = m.pick(&[]).unwrap().0;
        let second = m.pick(&[first]).unwrap().0;
        assert_ne!(group(&first), group(&second));
        assert!(m.pick(&[first, second]).is_none(), "both left are in groups in use");
    }

    #[test]
    fn local_addresses_only_from_the_operator() {
        let mut m = AddrMan::load(None);
        m.add([(a("192.168.1.2:8333"), ServiceFlags::NONE), (a("127.0.0.1:8333"), ServiceFlags::NONE)], false);
        assert!(m.is_empty());
        m.add([(a("127.0.0.1:18444"), ServiceFlags::NONE)], true);
        assert_eq!(m.pick(&[]).unwrap().0, a("127.0.0.1:18444"));
    }

    #[test]
    fn banned_and_failing_addresses_wait() {
        let mut m = AddrMan::load(None);
        m.add([(a("1.2.3.4:8333"), ServiceFlags::NETWORK)], false);
        m.ban(a("1.2.3.4:8333"));
        assert!(m.pick(&[]).is_none());
        m.add([(a("9.9.9.9:8333"), ServiceFlags::NETWORK)], false);
        assert_eq!(m.pick(&[]).unwrap().0, a("9.9.9.9:8333"));
        m.failed(a("9.9.9.9:8333"));
        assert!(m.pick(&[]).is_none(), "just tried");
    }

    #[test]
    fn a_banned_peers_host_is_refused() {
        let mut m = AddrMan::load(None);
        m.ban(a("1.2.3.4:8333"));
        assert!(m.banned_host("1.2.3.4".parse().unwrap()));
        assert!(!m.banned_host("1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn peers_asking_get_a_sample_of_good_addresses() {
        let mut m = AddrMan::load(None);
        let good: Vec<SocketAddr> = (0..100u8).map(|i| a(&format!("1.2.{i}.4:8333"))).collect();
        m.add(good.iter().map(|g| (*g, ServiceFlags::NETWORK)), false);
        m.add([(a("127.0.0.1:18444"), ServiceFlags::NETWORK)], true);
        for g in &good[..3] {
            m.failed(*g);
            m.failed(*g);
            m.failed(*g);
        }
        m.ban(good[3]);
        let sample = m.sample();
        // 23% of the 101 kept, none of them local, failing or banned.
        assert_eq!(sample.len(), 23);
        assert!(sample.iter().all(|(s, services, _)| good[4..].contains(s) && services.has(ServiceFlags::NETWORK)));
        assert_ne!(sample, AddrMan { entries: m.entries.clone(), banned_hosts: HashMap::new(), path: None }.sample());
    }

    #[test]
    fn addresses_persist() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = AddrMan::load(Some(dir.path()));
        m.add([(a("1.2.3.4:8333"), ServiceFlags::NETWORK | ServiceFlags::WITNESS)], false);
        m.save();
        let mut back = AddrMan::load(Some(dir.path()));
        assert_eq!(back.len(), 1);
        let (addr, services) = back.pick(&[]).unwrap();
        assert_eq!(addr, a("1.2.3.4:8333"));
        assert!(services.has(ServiceFlags::WITNESS));
    }
}
