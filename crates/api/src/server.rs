//! Running the enabled API listeners.

use std::net::SocketAddr;
use std::sync::Arc;

use megarpc_config::{ApiConfig, ListenerConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::TcpListenerStream;

use crate::grpc::{GrpcApi, pb};
use crate::{QueryService, graphql, jsonrpc, rest};

/// The running listeners.
pub struct ServeHandle {
    /// Each listener's name and bound address.
    pub addrs: Vec<(&'static str, SocketAddr)>,
    tasks: Vec<(&'static str, JoinHandle<Result<(), String>>)>,
}

impl ServeHandle {
    /// Waits for every listener to stop, returning the first error.
    pub async fn wait(self) -> Result<(), String> {
        let mut first_err = None;
        for (name, task) in self.tasks {
            let result = task.await.map_err(|e| e.to_string()).and_then(|r| r);
            if let Err(e) = result {
                tracing::error!(api = name, error = %e, "API listener failed");
                first_err.get_or_insert(format!("{name}: {e}"));
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    pub fn addr(&self, name: &str) -> Option<SocketAddr> {
        self.addrs.iter().find(|(n, _)| *n == name).map(|(_, a)| *a)
    }
}

async fn bind(listener: &ListenerConfig) -> std::io::Result<Option<TcpListener>> {
    if !listener.enabled {
        return Ok(None);
    }
    Ok(Some(TcpListener::bind(listener.socket_addr()).await?))
}

async fn stopped(mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

/// Binds every enabled listener (so bind errors surface here), then serves
/// until `shutdown` turns true.
pub async fn serve(
    cfg: &ApiConfig,
    svc: Arc<QueryService>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<ServeHandle> {
    let mut handle = ServeHandle { addrs: Vec::new(), tasks: Vec::new() };

    let http = [
        ("rest", bind(&cfg.rest).await?, rest::router(svc.clone())),
        ("jsonrpc", bind(&cfg.jsonrpc.listener()).await?, jsonrpc::router(svc.clone())),
        ("graphql", bind(&cfg.graphql).await?, graphql::router(svc.clone())),
    ];
    for (name, listener, router) in http {
        let Some(listener) = listener else { continue };
        handle.addrs.push((name, listener.local_addr()?));
        let shutdown = shutdown.clone();
        handle.tasks.push((
            name,
            tokio::spawn(async move {
                axum::serve(listener, router).with_graceful_shutdown(stopped(shutdown)).await.map_err(|e| e.to_string())
            }),
        ));
    }

    if let Some(listener) = bind(&cfg.grpc).await? {
        handle.addrs.push(("grpc", listener.local_addr()?));
        let reflection = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(pb::FILE_DESCRIPTOR_SET)
            .build_v1()
            .map_err(std::io::Error::other)?;
        let services = GrpcApi::new(svc).services();
        let shutdown = shutdown.clone();
        handle.tasks.push((
            "grpc",
            tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(services.balance)
                    .add_service(services.token)
                    .add_service(services.transfer)
                    .add_service(services.chain)
                    .add_service(services.holdings)
                    .add_service(reflection)
                    .serve_with_incoming_shutdown(TcpListenerStream::new(listener), stopped(shutdown))
                    .await
                    .map_err(|e| e.to_string())
            }),
        ));
    }

    for (name, addr) in &handle.addrs {
        tracing::info!(api = name, %addr, "API listening");
    }
    Ok(handle)
}
