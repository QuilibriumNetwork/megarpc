//! Bitcoin's peer-to-peer network, for a pruned, blocks-only node: it finds peers, syncs headers
//! and downloads blocks for the kernel to validate, and (listening) takes peers that connect in
//! and serves them what a pruned node serves ([`server`]). Core's kernel has no networking of its
//! own; this follows Core's net_processing where it matters (see [`sync`]).

pub mod addrman;
pub mod headers;
pub mod message;
pub mod peer;
pub mod server;
pub mod sync;

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub use sync::{BlockFetcher, P2pSettings, P2pStatus};

use crate::kernel::Kernel;

/// The running P2P layer.
pub struct P2p {
    status: Arc<Mutex<P2pStatus>>,
    fetcher: BlockFetcher,
    listening: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    manager: Option<JoinHandle<()>>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl P2p {
    pub fn start(kernel: Arc<Kernel>, settings: P2pSettings) -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("bitcoin-p2p")
            .enable_all()
            .build()?;
        let status = Arc::new(Mutex::new(P2pStatus::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (requests, fetches) = std::sync::mpsc::channel();
        let (accepted_tx, accepted) = std::sync::mpsc::channel();
        let listening = match settings.listen {
            Some(addr) => {
                let listener = bind(addr)?;
                let local = listener.local_addr()?;
                let listener = {
                    let _entered = runtime.enter();
                    tokio::net::TcpListener::from_std(listener)?
                };
                runtime.spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok(peer) => {
                                if accepted_tx.send(peer).is_err() {
                                    return;
                                }
                            }
                            // Out of descriptors, say: wait, as Core's accept loop does.
                            Err(e) => {
                                tracing::debug!(error = %e, "accepting a connection");
                                tokio::time::sleep(Duration::from_millis(500)).await;
                            }
                        }
                    }
                });
                Some(local)
            }
            None => None,
        };
        let manager = {
            let handle = runtime.handle().clone();
            let (status, stop) = (status.clone(), stop.clone());
            std::thread::Builder::new().name("bitcoin-p2p-manager".to_owned()).spawn(move || {
                sync::Manager::new(kernel, settings, handle, status, stop, fetches, accepted, listening).run()
            })?
        };
        Ok(Self {
            status,
            fetcher: BlockFetcher::new(requests),
            listening,
            stop,
            manager: Some(manager),
            runtime: Some(runtime),
        })
    }

    /// Where the node listens for peers, if it does.
    pub fn listening_on(&self) -> Option<SocketAddr> {
        self.listening
    }

    /// Fetches old blocks from peers.
    pub fn fetcher(&self) -> BlockFetcher {
        self.fetcher.clone()
    }

    pub fn status(&self) -> P2pStatus {
        self.status.lock().expect("status").clone()
    }

    pub fn is_finished(&self) -> bool {
        self.manager.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn shutdown(mut self) {
        self.stop_now();
    }

    fn stop_now(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(m) = self.manager.take() {
            let _ = m.join();
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
        }
    }
}

/// A listener on `addr`. An IPv6 wildcard takes IPv4 connections too where the system allows;
/// where it has no IPv6, the IPv4 wildcard on the same port stands in.
fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let open = |addr: SocketAddr| -> std::io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(128)?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    };
    match open(addr) {
        Err(e) if addr.ip() == std::net::Ipv6Addr::UNSPECIFIED => {
            open(SocketAddr::from(([0, 0, 0, 0], addr.port()))).map_err(|_| e)
        }
        other => other,
    }
}

impl Drop for P2p {
    fn drop(&mut self) {
        self.stop_now();
    }
}
