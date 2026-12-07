//! The private endpoint over HTTP: `GET /v1/info` (the signed settings, so a client can seal its
//! first request) and `POST /v1` (a sealed request; a sealed reply).
//!
//! Any web origin may call it: requests are sealed and carry no cookies or credentials (a token
//! inside the sealed body is the only authority), so a browser wallet on any site can use it.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{Method, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use tower_http::cors::{Any, CorsLayer};

use crate::service::PrivateService;

/// Requests carry at most a one-shot query (a few MiB) or an upload chunk.
const BODY_LIMIT: usize = 16 << 20;

pub fn router(service: Arc<PrivateService>) -> Router {
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1", post(sealed))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([header::CONTENT_TYPE]),
        )
        .with_state(service)
}

async fn info(State(service): State<Arc<PrivateService>>) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/octet-stream")], service.info_bytes())
}

async fn sealed(State(service): State<Arc<PrivateService>>, body: Bytes) -> impl IntoResponse {
    match service.handle_sealed(&body).await {
        Ok(reply) => ([(header::CONTENT_TYPE, "application/octet-stream")], reply).into_response(),
        // sealed to a key that has rotated out: the client fetches the info again
        Err(crate::Error::UnknownKey) => StatusCode::MISDIRECTED_REQUEST.into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}
