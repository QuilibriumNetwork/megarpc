//! A local JSON-RPC endpoint over megarpc's private queries: any Ethereum SDK, in any language,
//! points its RPC URL at it and gets balances, nonces and holdings by PIR and everything else
//! anonymously (`megarpc_private_client::router` says which is which).
//!
//! It listens on the loopback interface only and is meant for a desktop or a server, where a
//! local port is fine. Phones use the client in process instead (`crates/private-mobile`).
//!
//! Request ids never leave this process: the client sends its own, and each answer goes back
//! under the caller's id.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use megarpc_private_client::Client;
use tokio::sync::watch;

/// The largest request accepted.
const MAX_BODY: usize = 1 << 20;

async fn handle(State(client): State<Arc<Client>>, body: Bytes) -> impl IntoResponse {
    if body.len() > MAX_BODY {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request too large").into_response();
    }
    let reply = client.handle_json(&body).await;
    ([(header::CONTENT_TYPE, "application/json")], reply.to_string()).into_response()
}

/// The proxy's routes: JSON-RPC POSTed to any path.
pub fn router(client: Arc<Client>) -> Router {
    Router::new().fallback(axum::routing::post(handle)).with_state(client)
}

/// Serves on `addr` (a loopback address) until `shutdown`.
pub async fn serve(
    client: Arc<Client>,
    addr: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the proxy answers for this machine's wallet only: listen on a loopback address",
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let task = tokio::spawn(async move {
        axum::serve(listener, router(client))
            .with_graceful_shutdown(async move {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        return;
                    }
                }
            })
            .await
    });
    Ok((bound, task))
}
