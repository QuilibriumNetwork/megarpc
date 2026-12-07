//! Fetching metadata JSON from token URIs.

use std::time::Duration;

use base64::Engine;
use serde_json::{Map, Value};

/// The most metadata JSON fetched per URI.
const MAX_BYTES: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("unsupported URI scheme: {0}")]
    Scheme(String),
    #[error("fetching {uri}: {source}")]
    Http { uri: String, source: reqwest::Error },
    #[error("fetching {uri}: status {status}")]
    Status { uri: String, status: u16 },
    #[error("{uri}: metadata larger than {MAX_BYTES} bytes")]
    TooLarge { uri: String },
    #[error("{uri}: {detail}")]
    Invalid { uri: String, detail: String },
}

/// Fetches metadata JSON from `http(s)://`, `ipfs://`, `ar://` and `data:`
/// URIs.
#[derive(Clone, Debug)]
pub struct Fetcher {
    client: reqwest::Client,
    ipfs_gateway: String,
}

impl Fetcher {
    pub fn new(ipfs_gateway: &str, timeout: Duration) -> Self {
        let client = reqwest::Client::builder().timeout(timeout).build().expect("static client config");
        let mut ipfs_gateway = ipfs_gateway.to_owned();
        if !ipfs_gateway.ends_with('/') {
            ipfs_gateway.push('/');
        }
        Self { client, ipfs_gateway }
    }

    /// The HTTP URL a token URI resolves to, if it needs fetching.
    pub fn http_url(&self, uri: &str) -> Result<String, FetchError> {
        if let Some(path) = uri.strip_prefix("ipfs://") {
            let path = path.strip_prefix("ipfs/").unwrap_or(path);
            return Ok(format!("{}{path}", self.ipfs_gateway));
        }
        if let Some(path) = uri.strip_prefix("ar://") {
            return Ok(format!("https://arweave.net/{path}"));
        }
        if uri.starts_with("http://") || uri.starts_with("https://") {
            return Ok(uri.to_owned());
        }
        Err(FetchError::Scheme(uri.split(':').next().unwrap_or_default().to_owned()))
    }

    /// Fetches and parses a JSON object.
    pub async fn fetch_json(&self, uri: &str) -> Result<Map<String, Value>, FetchError> {
        let bytes = match uri.strip_prefix("data:") {
            Some(data) => decode_data_uri(uri, data)?,
            None => self.fetch(uri).await?,
        };
        if bytes.len() > MAX_BYTES {
            return Err(FetchError::TooLarge { uri: uri.to_owned() });
        }
        match serde_json::from_slice(&bytes) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(FetchError::Invalid { uri: uri.to_owned(), detail: "not a JSON object".into() }),
            Err(e) => Err(FetchError::Invalid { uri: uri.to_owned(), detail: e.to_string() }),
        }
    }

    async fn fetch(&self, uri: &str) -> Result<Vec<u8>, FetchError> {
        let url = self.http_url(uri)?;
        let http = |source| FetchError::Http { uri: uri.to_owned(), source };
        let mut resp = self.client.get(&url).send().await.map_err(http)?;
        if !resp.status().is_success() {
            return Err(FetchError::Status { uri: uri.to_owned(), status: resp.status().as_u16() });
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(http)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BYTES {
                return Err(FetchError::TooLarge { uri: uri.to_owned() });
            }
        }
        Ok(body)
    }
}

/// Decodes the part of a `data:` URI after the scheme.
fn decode_data_uri(uri: &str, data: &str) -> Result<Vec<u8>, FetchError> {
    let invalid = |detail: &str| FetchError::Invalid { uri: uri.chars().take(64).collect(), detail: detail.to_owned() };
    let (meta, payload) = data.split_once(',').ok_or_else(|| invalid("data URI without a comma"))?;
    if meta.ends_with(";base64") {
        base64::engine::general_purpose::STANDARD.decode(payload).map_err(|e| invalid(&e.to_string()))
    } else {
        Ok(percent_decode(payload))
    }
}

fn percent_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetcher() -> Fetcher {
        Fetcher::new("https://gateway.example/ipfs", Duration::from_secs(5))
    }

    #[test]
    fn resolves_uri_schemes() {
        let f = fetcher();
        assert_eq!(f.http_url("ipfs://Qm123/1.json").unwrap(), "https://gateway.example/ipfs/Qm123/1.json");
        assert_eq!(f.http_url("ipfs://ipfs/Qm123").unwrap(), "https://gateway.example/ipfs/Qm123");
        assert_eq!(f.http_url("ar://abc").unwrap(), "https://arweave.net/abc");
        assert_eq!(f.http_url("https://x.example/1").unwrap(), "https://x.example/1");
        assert!(matches!(f.http_url("ftp://x"), Err(FetchError::Scheme(s)) if s == "ftp"));
    }

    #[tokio::test]
    async fn reads_data_uris() {
        let f = fetcher();
        let b64 = base64::engine::general_purpose::STANDARD.encode(r#"{"name":"A"}"#);
        let json = f.fetch_json(&format!("data:application/json;base64,{b64}")).await.unwrap();
        assert_eq!(json["name"], "A");
        let json = f.fetch_json("data:application/json,%7B%22name%22%3A%22B%22%7D").await.unwrap();
        assert_eq!(json["name"], "B");
        assert!(f.fetch_json("data:application/json,[1]").await.is_err(), "must be an object");
    }
}
