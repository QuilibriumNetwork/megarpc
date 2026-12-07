//! Bitcoin Core itself syncing from megarpc's node: one `bitcoind` mines a regtest chain,
//! megarpc's node syncs it from that one, and a second `bitcoind`, connected to megarpc's node
//! alone, syncs the whole chain from it (headers, then every block, all within what a pruned
//! node serves) and takes a new block megarpc announces, once over BIP-324 and once over v1.
//! The second starts past its initial download (`-maxtipage`): during one, Core takes blocks
//! only from peers that keep every block, as it would never take them from a pruned node.
//!
//! It needs Core's binaries: `BITCOIND=<path to bitcoind v32.1> cargo test -p
//! megarpc-chain-bitcoin --test core -- --ignored` (`bitcoin-cli` beside it).

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use megarpc_chain_bitcoin::kernel::{Kernel, KernelSettings};
use megarpc_chain_bitcoin::{Network, P2p, P2pSettings};
use serde_json::Value;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A `bitcoind -regtest` of its own, stopped when dropped.
struct Core {
    child: Child,
    cli: PathBuf,
    datadir: PathBuf,
    rpc_port: u16,
    port: u16,
}

impl Core {
    fn start(bitcoind: &Path, datadir: PathBuf, extra: &[String]) -> Core {
        std::fs::create_dir_all(&datadir).unwrap();
        let (port, rpc_port) = (free_port(), free_port());
        let child = Command::new(bitcoind)
            .args([
                "-regtest".to_owned(),
                format!("-datadir={}", datadir.display()),
                format!("-port={port}"),
                format!("-rpcport={rpc_port}"),
                "-rpcuser=u".to_owned(),
                "-rpcpassword=p".to_owned(),
                "-dnsseed=0".to_owned(),
                "-fixedseeds=0".to_owned(),
                "-printtoconsole=0".to_owned(),
                "-listenonion=0".to_owned(),
            ])
            .args(extra)
            .spawn()
            .expect("starting bitcoind");
        let mut core = Core { child, cli: bitcoind.with_file_name("bitcoin-cli"), datadir, rpc_port, port };
        let started = Instant::now();
        while core.try_rpc(&["getblockcount"]).is_none() {
            if let Ok(Some(status)) = core.child.try_wait() {
                let log = std::fs::read_to_string(core.datadir.join("regtest/debug.log")).unwrap_or_default();
                panic!("bitcoind exited ({status}): {}", log.lines().rev().take(5).collect::<Vec<_>>().join("\n"));
            }
            assert!(started.elapsed() < Duration::from_secs(60), "bitcoind didn't start");
            std::thread::sleep(Duration::from_millis(200));
        }
        core
    }

    fn try_rpc(&self, args: &[&str]) -> Option<Value> {
        let out = Command::new(&self.cli)
            .args([
                "-regtest".to_owned(),
                format!("-datadir={}", self.datadir.display()),
                format!("-rpcport={}", self.rpc_port),
                "-rpcuser=u".to_owned(),
                "-rpcpassword=p".to_owned(),
            ])
            .args(args)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8(out.stdout).ok()?;
        Some(serde_json::from_str(text.trim()).unwrap_or_else(|_| Value::String(text.trim().to_owned())))
    }

    fn rpc(&self, args: &[&str]) -> Value {
        self.try_rpc(args).unwrap_or_else(|| panic!("bitcoin-cli {args:?} failed"))
    }

    fn height(&self) -> u64 {
        self.rpc(&["getblockcount"]).as_u64().unwrap()
    }

    fn wait_for(&self, height: u64, what: &str) {
        let started = Instant::now();
        while self.height() < height {
            if started.elapsed() > Duration::from_secs(90) {
                let log = std::fs::read_to_string(self.datadir.join("regtest/debug.log")).unwrap_or_default();
                let tail: Vec<&str> = log.lines().rev().take(40).collect();
                panic!(
                    "{what}: at {} of {height}\npeers: {}\n{}",
                    self.height(),
                    self.rpc(&["getpeerinfo"]),
                    tail.into_iter().rev().collect::<Vec<_>>().join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.try_rpc(&["stop"]);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(20) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
    }
}

#[test]
#[ignore = "needs Core's binaries: BITCOIND=<path to bitcoind v32.1>"]
fn bitcoin_core_syncs_from_megarpc() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "off".into()))
        .with_test_writer()
        .try_init();
    let bitcoind = PathBuf::from(std::env::var("BITCOIND").expect("BITCOIND: the path to bitcoind v32.1"));
    let dir = tempfile::tempdir().unwrap();

    // The miner: 200 blocks paying an anyone-can-spend output, all within the 288 a pruned
    // node serves.
    let miner =
        Core::start(&bitcoind, dir.path().join("miner"), &["-listen=1".to_owned(), "-bind=127.0.0.1".to_owned()]);
    miner.rpc(&["generatetodescriptor", "200", "raw(51)"]);
    let tip = miner.rpc(&["getbestblockhash"]);

    let kernel = Arc::new(
        Kernel::open(&KernelSettings {
            network: Network::Regtest,
            datadir: dir.path().join("megarpc"),
            prune_bytes: 550 << 20,
            dbcache_bytes: 16 << 20,
            worker_threads: 0,
        })
        .unwrap(),
    );
    let p2p = P2p::start(
        kernel.clone(),
        P2pSettings {
            max_peers: 1,
            listen: Some("127.0.0.1:0".parse().unwrap()),
            max_inbound: 8,
            discovery: false,
            bootnodes: vec![SocketAddr::from(([127, 0, 0, 1], miner.port))],
            user_agent: "/megarpc-test/".to_owned(),
            datadir: Some(dir.path().join("megarpc")),
        },
    )
    .unwrap();
    let ours = p2p.listening_on().unwrap();
    let started = Instant::now();
    while kernel.tip().0 < 200 || !kernel.events.synced() {
        assert!(started.elapsed() < Duration::from_secs(90), "megarpc at {:?}: {:?}", kernel.tip(), p2p.status());
        std::thread::sleep(Duration::from_millis(100));
    }

    let mut next = 200;
    for v2 in [true, false] {
        let name = if v2 { "follower-v2" } else { "follower-v1" };
        let follower = Core::start(
            &bitcoind,
            dir.path().join(name),
            &[
                format!("-connect={ours}"),
                "-listen=0".to_owned(),
                format!("-v2transport={}", u8::from(v2)),
                "-debug=net".to_owned(),
                // Out of its initial download from genesis on: during it, Core downloads blocks
                // only from peers that keep every block, never from a pruned one.
                "-maxtipage=4000000000".to_owned(),
            ],
        );
        follower.wait_for(next, name);
        assert_eq!(follower.rpc(&["getblockhash", &next.to_string()]), miner.rpc(&["getblockhash", &next.to_string()]));
        if next == 200 {
            assert_eq!(follower.rpc(&["getbestblockhash"]), tip);
        }
        let peers = follower.rpc(&["getpeerinfo"]);
        let peer = &peers.as_array().unwrap()[0];
        assert_eq!(peer["subver"], "/megarpc-test/");
        assert_eq!(peer["transport_protocol_type"], if v2 { "v2" } else { "v1" });
        let services: Vec<&str> =
            peer["servicesnames"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        assert!(services.contains(&"NETWORK_LIMITED") && services.contains(&"WITNESS"), "{services:?}");
        assert!(!services.contains(&"NETWORK"), "{services:?}");

        // A block the miner finds reaches the follower through megarpc's announcement, and the
        // follower, near its tip, fetches it as a compact block (BIP-152), which megarpc serves.
        miner.rpc(&["generatetodescriptor", "1", "raw(51)"]);
        next += 1;
        follower.wait_for(next, &format!("{name}, the announced block"));
        assert_eq!(follower.rpc(&["getbestblockhash"]), miner.rpc(&["getbestblockhash"]));
        let peers = follower.rpc(&["getpeerinfo"]);
        let received = &peers.as_array().unwrap()[0]["bytesrecv_per_msg"];
        assert!(received["cmpctblock"].as_u64().unwrap_or(0) > 0, "{name}: no compact block: {received}");
    }
    assert_eq!(kernel.tip().0, next);
    p2p.shutdown();
}
