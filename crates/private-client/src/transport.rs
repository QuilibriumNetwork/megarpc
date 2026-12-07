//! What the client needs from its environment: a way to reach megarpc's private endpoint and a
//! clock and randomness.
//!
//! The transport carries opaque bytes. An anonymous network (Quilibrium's onion routing) plugs in
//! here; [`DirectHttp`] is a plain HTTP connection that hides nothing and exists for tests and
//! for the authenticated issuance connection.

use std::time::Duration;

use async_trait::async_trait;

use crate::Result;

/// `Send + Sync` off the web, nothing on it (where everything runs on one thread).
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// Delivers sealed requests to megarpc's private endpoint and brings back its replies.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait Transport: MaybeSendSync {
    /// POSTs `body` to the endpoint's `/v1`. With `unlinkable`, the request must travel a path
    /// unrelated to any other request's (a fresh circuit).
    async fn post(&self, body: Vec<u8>, unlinkable: bool) -> Result<Vec<u8>>;

    /// GETs the endpoint's `/v1/info`.
    async fn info(&self) -> Result<Vec<u8>>;

    /// Whether the transport hides who is asking. A direct connection doesn't.
    fn is_anonymous(&self) -> bool;
}

/// Time and randomness.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait Platform: MaybeSendSync {
    async fn sleep(&self, d: Duration);

    /// Unix seconds.
    fn now(&self) -> u64;

    /// Fills `out` from a cryptographically secure source.
    fn random(&self, out: &mut [u8]);
}

/// A plain HTTP connection to the endpoint. It hides nothing: megarpc sees the caller's
/// address, so a [`crate::Client`] refuses to use it for queries unless told to.
#[cfg(feature = "native")]
#[derive(Clone, Debug)]
pub struct DirectHttp {
    base: String,
    http: reqwest::Client,
}

#[cfg(feature = "native")]
impl DirectHttp {
    /// `base` is the endpoint's URL (`http://host:8549`).
    pub fn new(base: impl Into<String>) -> Self {
        Self { base: base.into().trim_end_matches('/').to_owned(), http: reqwest::Client::new() }
    }
}

#[cfg(feature = "native")]
#[async_trait]
impl Transport for DirectHttp {
    async fn post(&self, body: Vec<u8>, _unlinkable: bool) -> Result<Vec<u8>> {
        let response = self
            .http
            .post(format!("{}/v1", self.base))
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| crate::Error::Transport(e.to_string()))?;
        if !response.status().is_success() {
            return Err(crate::Error::Transport(format!("HTTP {}", response.status())));
        }
        Ok(response.bytes().await.map_err(|e| crate::Error::Transport(e.to_string()))?.to_vec())
    }

    async fn info(&self) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(format!("{}/v1/info", self.base))
            .send()
            .await
            .map_err(|e| crate::Error::Transport(e.to_string()))?;
        Ok(response.bytes().await.map_err(|e| crate::Error::Transport(e.to_string()))?.to_vec())
    }

    fn is_anonymous(&self) -> bool {
        false
    }
}

/// Tokio's clock and the OS's randomness.
#[cfg(feature = "native")]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativePlatform;

#[cfg(feature = "native")]
#[async_trait]
impl Platform for NativePlatform {
    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }

    fn now(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }

    fn random(&self, out: &mut [u8]) {
        getrandom::fill(out).expect("the OS's randomness");
    }
}
