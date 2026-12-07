//! Resolving a commitment: its certificate checked, its payload fetched from the node's own copies,
//! the public bucket or EigenDA's relays, and checked against the certificate's KZG commitment.
//!
//! The bucket is read before the relays: a relay blob and a bucket object that matches the
//! certificate's commitment are the same bytes, and Drop(4) needs no bucket object either way. The
//! V1 disperser and EigenDA's validators aren't asked: they change liveness, never a result.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, address, keccak256};
use alloy_sol_types::SolCall;
use tokio::sync::{Mutex, OnceCell};

use crate::abi;
use crate::cert::{BlobInfo, CertV2, Request, request};
use crate::kzg::{self, MAX_SYMBOLS, Srs};

/// What a batcher transaction's calldata resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Batch data for the OP pipeline (for calldata that isn't alt-DA, the calldata itself).
    Data(Bytes),
    /// No batch data: the op-node skips the item without asking.
    Skip,
    /// The commitment is dropped, for reason 1–4.
    Drop(u8),
    /// A temporary failure: derivation asks again later.
    Retry(String),
    /// The op-node halts.
    Halt(String),
}

/// L1 reads, at the latest block or a given one, without a gas field.
#[async_trait::async_trait]
pub trait L1Reader: Send + Sync + std::fmt::Debug {
    async fn call(&self, to: Address, data: Bytes, block: Option<u64>) -> Result<Bytes, String>;
    async fn block_number(&self) -> Result<u64, String>;
}

/// Where a chain's EigenDA certificates are checked and its payloads found.
#[derive(Clone, Debug)]
pub struct Config {
    /// The V2 certificate verifier router.
    pub router: Address,
    /// The V1 EigenDAServiceManager.
    pub service_manager: Address,
    /// EigenDA's directory (for the relay registry).
    pub directory: Address,
    /// The public bucket's object URL prefix (an object's key follows). Celo Sepolia's refuses
    /// anonymous reads: an answer other than 200 or 404 is the bucket having nothing.
    pub bucket: String,
    /// A hosted eigenda-proxy asked for payloads the other sources no longer hold (Celo's, on Celo
    /// Sepolia); its answers are only candidates, checked against the certificate's commitment as
    /// bucket objects are.
    pub hosted_proxy: Option<String>,
    /// Where the node keeps its own copies of payloads and the SRS.
    pub cache_dir: Option<PathBuf>,
    /// A `g1.point` file to read the SRS from, instead of the cache or a download.
    pub srs_path: Option<PathBuf>,
}

impl Config {
    /// Celo mainnet's.
    pub fn celo_mainnet(cache_dir: Option<PathBuf>) -> Self {
        Self {
            router: address!("0x2ea418AE1852bfC79e18B37E55F278F9c598AA08"),
            service_manager: address!("0x870679e138bcdf293b7ff14dd44b70fc97e12fc0"),
            directory: address!("0x64AB2e9A86FA2E183CB6f01B2D4050c1c2dFAad4"),
            bucket: "https://storage.googleapis.com/eigenda-proxy-cache-mainnet/blobs/".to_owned(),
            hosted_proxy: None,
            cache_dir,
            srs_path: None,
        }
    }

    /// Celo Sepolia's: EigenDA's `sepolia_testnet` directory, Celo's router, the V1 service manager
    /// (no V1 certificate was ever posted), the shipped bucket (unreadable today) and Celo's hosted
    /// proxy.
    pub fn celo_sepolia(cache_dir: Option<PathBuf>) -> Self {
        Self {
            router: address!("0xf4f934A0b5c09d302d9C6f60040754fEebdd6073"),
            service_manager: address!("0x3a5acf46ba6890B8536420F4900AC9BC45Df4764"),
            directory: address!("0x9620dC4B3564198554e4D2b06dEFB7A369D90257"),
            bucket: "https://storage.googleapis.com/eigenda-proxy-cache-celo-sepolia/blobs/".to_owned(),
            hosted_proxy: Some("https://eigenda-proxy.celo-sepolia.celo-testnet.org".to_owned()),
            cache_dir,
            srs_path: None,
        }
    }
}

/// The recency window of offchain derivation version 0, in L1 blocks.
const RECENCY_WINDOW: u64 = 14_400;
/// How long one relay may take.
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest relay reply accepted: 16 MiB and 10 %.
const MAX_RELAY_REPLY: usize = 18_454_937;
/// V1 metadata is read this far below the head.
const V1_CONFIRMATIONS: u64 = 8;

/// The EigenDA resolver.
#[derive(Debug)]
pub struct EigenDa {
    config: Config,
    l1: Arc<dyn L1Reader>,
    http: reqwest::Client,
    relay_http: reqwest::Client,
    srs: OnceCell<Arc<Srs>>,
    relays: Mutex<HashMap<u32, String>>,
    v1_params: OnceCell<(Bytes, Bytes)>,
}

fn retry(why: impl std::fmt::Display) -> Outcome {
    Outcome::Retry(why.to_string())
}

impl EigenDa {
    pub fn new(config: Config, l1: Arc<dyn L1Reader>) -> eyre::Result<Self> {
        let http = reqwest::Client::builder().user_agent("curl/8").timeout(Duration::from_secs(120)).build()?;
        let relay_http = reqwest::Client::builder().http2_prior_knowledge().timeout(RELAY_TIMEOUT).build()?;
        Ok(Self {
            config,
            l1,
            http,
            relay_http,
            srs: OnceCell::new(),
            relays: Mutex::new(HashMap::new()),
            v1_params: OnceCell::new(),
        })
    }

    /// The resolver with an SRS already loaded (tests, or a prefix of it).
    pub fn with_srs(self, srs: Arc<Srs>) -> Self {
        let _ = self.srs.set(srs);
        self
    }

    /// Resolves a batcher transaction's calldata included at L1 block `inclusion`.
    pub async fn resolve(&self, calldata: &Bytes, inclusion: u64) -> Outcome {
        match request(calldata) {
            Request::Ethereum => Outcome::Data(calldata.clone()),
            Request::Skip => Outcome::Skip,
            Request::Halt(why) => Outcome::Halt(why.to_owned()),
            Request::Retry(version) => retry(format!("version byte {version:#04x} isn't served")),
            Request::Cert { version: 0x00, cert } => self.resolve_v1(cert).await,
            // (the commitment: the calldata after its alt-DA version byte)
            Request::Cert { version, cert } => self.resolve_v2(version, cert, &calldata[1..], inclusion).await,
        }
    }

    async fn resolve_v1(&self, cert_bytes: &[u8]) -> Outcome {
        let info = match BlobInfo::parse(cert_bytes) {
            Ok(info) => info,
            Err(e) => return retry(format!("a V1 cert that doesn't parse: {e}")),
        };
        let key = keccak256(cert_bytes);
        let object = match self.object(key).await {
            Ok(Some(object)) => object,
            Ok(None) => return retry(format!("no payload for V1 cert {key}")),
            Err(e) => return retry(e),
        };
        if let Err(e) = self.check_v1(&info, &object.bytes).await {
            return retry(format!("V1 cert {key}'s payload: {e}"));
        }
        self.keep(key, &object).await;
        Outcome::Data(object.bytes)
    }

    async fn resolve_v2(&self, version: u8, cert_bytes: &[u8], commitment: &[u8], inclusion: u64) -> Outcome {
        let cert = match CertV2::parse(version, cert_bytes) {
            Ok(cert) => cert,
            Err(_) => return Outcome::Drop(1),
        };
        // validity
        match self.check_da_cert(&cert).await {
            Ok(1) => {}
            Ok(0) => return retry("checkDACert returned 0"),
            Ok(status) => {
                tracing::warn!(status, rbn = cert.rbn(), "an EigenDA certificate checks invalid: dropped");
                return Outcome::Drop(3);
            }
            Err(e) => return retry(e),
        }
        // type 4
        if let Some(offchain) = cert.offchain_derivation_version {
            if offchain != 0 {
                return Outcome::Drop(1);
            }
            if inclusion != 0 && inclusion > u64::from(cert.rbn()) + RECENCY_WINDOW {
                return Outcome::Drop(2);
            }
        }
        // the payload
        let key = keccak256(cert_bytes);
        let srs = match self.srs().await {
            Ok(srs) => srs,
            Err(e) => return retry(e),
        };
        let Some(expected) = kzg::g1_point(&cert.commitment().commitment) else {
            return retry("the certificate's commitment can't be converted to curve points");
        };
        let n = cert.commitment().length as usize;
        match self.object(key).await {
            Ok(Some(object)) => {
                if object.verified {
                    return Outcome::Data(object.bytes);
                }
                if self.payload_matches(&srs, &object.bytes, n, expected).await {
                    self.keep(key, &object).await;
                    return Outcome::Data(object.bytes);
                }
                tracing::warn!(%key, "the bucket's object doesn't match its certificate's commitment");
            }
            Ok(None) => {}
            Err(e) => tracing::debug!(%key, error = %e, "reading the bucket"),
        }
        let relays = self.relays(&cert, key, srs.clone(), expected).await;
        if let RelayResult::Data(payload) = relays {
            return Outcome::Data(payload);
        }
        // the hosted proxy, in the bucket's place: a 200 body that matches the commitment
        if let Some(payload) = self.hosted_payload(commitment, inclusion, &srs, n, expected).await {
            let object = Object { bytes: payload, verified: true };
            self.keep(key, &object).await;
            return Outcome::Data(object.bytes);
        }
        match relays {
            RelayResult::Undecodable => Outcome::Drop(4),
            RelayResult::Unavailable(why) => retry(why),
            RelayResult::Data(_) => unreachable!("returned above"),
        }
    }

    /// Whether a candidate payload's encoding has the certificate's `n` symbols and commitment.
    async fn payload_matches(&self, srs: &Arc<Srs>, payload: &Bytes, n: usize, expected: ark_bn254::G1Affine) -> bool {
        let payload = payload.clone();
        let srs = srs.clone();
        let checked = tokio::task::spawn_blocking(move || kzg::payload_commitment(&srs, &payload)).await;
        matches!(checked, Ok(Ok((point, symbols))) if symbols == n && point == expected)
    }

    /// A hosted proxy's payload for a commitment, if it answers 200 with one that matches it; any
    /// other answer leaves the source unavailable.
    async fn hosted_payload(
        &self,
        commitment: &[u8],
        inclusion: u64,
        srs: &Arc<Srs>,
        n: usize,
        expected: ark_bn254::G1Affine,
    ) -> Option<Bytes> {
        let host = self.config.hosted_proxy.as_ref()?;
        let url = format!(
            "{}/get/0x{}?l1_inclusion_block_number={inclusion}",
            host.trim_end_matches('/'),
            alloy_primitives::hex::encode(commitment)
        );
        let reply = match self.http.get(url).send().await {
            Ok(reply) if reply.status().as_u16() == 200 => reply,
            Ok(reply) => {
                tracing::debug!(status = reply.status().as_u16(), "the hosted proxy has no payload");
                return None;
            }
            Err(e) => {
                tracing::debug!(error = %e, "the hosted proxy");
                return None;
            }
        };
        let payload = Bytes::from(reply.bytes().await.ok()?);
        if self.payload_matches(srs, &payload, n, expected).await {
            Some(payload)
        } else {
            tracing::warn!("the hosted proxy's payload doesn't match its certificate's commitment");
            None
        }
    }

    /// The relays' answer.
    async fn relays(&self, cert: &CertV2, key: B256, srs: Arc<Srs>, expected: ark_bn254::G1Affine) -> RelayResult {
        let n = cert.commitment().length as usize;
        let Some(blob_key) = abi::blob_key(cert) else {
            return RelayResult::Unavailable("the certificate's blob key can't be computed".to_owned());
        };
        if !n.is_power_of_two() || n > MAX_SYMBOLS {
            return RelayResult::Unavailable(format!("a blob of {n} symbols can't be fetched"));
        }
        let mut keys = cert.relay_keys().to_vec();
        shuffle(&mut keys);
        let mut undecodable = false;
        for relay in keys {
            let blob = match self.relay_blob(relay, blob_key).await {
                Ok(blob) => blob,
                Err(e) => {
                    tracing::debug!(relay, %blob_key, error = %e, "relay");
                    continue;
                }
            };
            let srs = srs.clone();
            let checked = tokio::task::spawn_blocking(move || {
                let coefficients = kzg::blob_coefficients(&blob, n)?;
                let point = srs.commit(&coefficients)?;
                Ok::<_, kzg::KzgError>((point == expected).then(|| kzg::decode_strict(coefficients)))
            })
            .await;
            match checked {
                Ok(Ok(Some(Ok(payload)))) => {
                    let object = Object { bytes: Bytes::from(payload), verified: true };
                    self.keep(key, &object).await;
                    return RelayResult::Data(object.bytes);
                }
                Ok(Ok(Some(Err(_)))) => undecodable = true,
                _ => tracing::debug!(relay, %blob_key, "a relay's blob doesn't match its certificate"),
            }
        }
        if undecodable {
            RelayResult::Undecodable
        } else {
            RelayResult::Unavailable(format!("no source holds the payload of cert {key}"))
        }
    }

    /// `checkDACert` through the router at the latest block, once L1 is past the RBN.
    async fn check_da_cert(&self, cert: &CertV2) -> Result<u8, String> {
        let head = self.l1.block_number().await?;
        if head < u64::from(cert.rbn()) {
            return Err(format!("L1 is at {head}, below the reference block {}", cert.rbn()));
        }
        let out = self.l1.call(self.config.router, abi::check_da_cert_call(cert), None).await?;
        let word = out.get(..32).ok_or("checkDACert returned no word")?;
        if word[..31].iter().any(|b| *b != 0) {
            return Err("checkDACert returned a word above 255".to_owned());
        }
        Ok(word[31])
    }

    /// The V1 checks.
    async fn check_v1(&self, info: &BlobInfo, payload: &Bytes) -> Result<(), String> {
        let meta = &info.batch_metadata;
        for (name, field) in [
            ("x", &info.commitment_x),
            ("y", &info.commitment_y),
            ("batch_root", &meta.batch_header.batch_root),
            ("signatory_record_hash", &meta.signatory_record_hash),
        ] {
            if field.len() != 32 {
                return Err(format!("its {name} isn't 32 bytes"));
            }
        }
        let expected = kzg::v1_point(&info.commitment_x, &info.commitment_y).ok_or("its commitment isn't on G1")?;
        let srs = self.srs().await?;
        let payload = payload.clone();
        let (point, _) = tokio::task::spawn_blocking(move || kzg::payload_commitment(&srs, &payload))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        if point != expected {
            return Err("its payload doesn't match its commitment".to_owned());
        }
        // batch metadata
        let m = abi::v1_metadata_hash(info).ok_or("its metadata fields have the wrong sizes")?;
        let head = self.l1.block_number().await?;
        let call = abi::batchIdToBatchMetadataHashCall { batchId: info.batch_id }.abi_encode();
        let stored = self.l1.call(self.config.service_manager, call.into(), Some(head.saturating_sub(V1_CONFIRMATIONS))).await?;
        let stored = stored.get(..32).map(B256::from_slice).ok_or("no metadata hash")?;
        if stored.is_zero() || stored != m {
            return Err(format!("its batch metadata hash {m} isn't the service manager's {stored}"));
        }
        // inclusion
        let root = abi::v1_merkle_root(info).ok_or("its inclusion proof isn't whole words")?;
        if root.as_slice() != meta.batch_header.batch_root.as_ref() {
            return Err("its inclusion proof doesn't lead to its batch root".to_owned());
        }
        // security parameters
        let (thresholds, required) = self.v1_params().await?;
        let header = &meta.batch_header;
        if info.quorum_params.len() > header.quorum_numbers.len()
            || header.quorum_signed_percentages.len() < info.quorum_params.len()
        {
            return Err("its quorum lists are short".to_owned());
        }
        for (i, param) in info.quorum_params.iter().enumerate() {
            let (quorum, adversary, confirmation) = (
                param.quorum_number as u8,
                param.adversary_threshold_percentage as u8,
                param.confirmation_threshold_percentage as u8,
            );
            if header.quorum_numbers[i] != quorum || adversary > confirmation {
                return Err(format!("quorum param {i} is inconsistent"));
            }
            if let Some(threshold) = thresholds.get(usize::from(quorum))
                && adversary < *threshold
            {
                return Err(format!("quorum {quorum}'s adversary threshold is below the service manager's"));
            }
            if header.quorum_signed_percentages[i] < confirmation {
                return Err(format!("quorum {quorum} signed below its confirmation threshold"));
            }
        }
        for quorum in required.iter() {
            if !info.quorum_params.iter().any(|p| p.quorum_number as u8 == *quorum) {
                return Err(format!("required quorum {quorum} is missing"));
            }
        }
        Ok(())
    }

    async fn v1_params(&self) -> Result<(Bytes, Bytes), String> {
        self.v1_params
            .get_or_try_init(|| async {
                let manager = self.config.service_manager;
                let thresholds = self
                    .l1
                    .call(manager, abi::quorumAdversaryThresholdPercentagesCall {}.abi_encode().into(), None)
                    .await?;
                let thresholds = abi::quorumAdversaryThresholdPercentagesCall::abi_decode_returns(&thresholds)
                    .map_err(|e| e.to_string())?;
                let required =
                    self.l1.call(manager, abi::quorumNumbersRequiredCall {}.abi_encode().into(), None).await?;
                let required =
                    abi::quorumNumbersRequiredCall::abi_decode_returns(&required).map_err(|e| e.to_string())?;
                Ok::<_, String>((thresholds, required))
            })
            .await
            .cloned()
    }

    /// A relay's address, from the relay registry.
    async fn relay_url(&self, relay: u32) -> Result<String, String> {
        if let Some(url) = self.relays.lock().await.get(&relay) {
            return Ok(url.clone());
        }
        let call = abi::getAddressCall { name: "RELAY_REGISTRY".to_owned() }.abi_encode();
        let out = self.l1.call(self.config.directory, call.into(), None).await?;
        let registry = abi::getAddressCall::abi_decode_returns(&out).map_err(|e| e.to_string())?;
        let call = abi::relayKeyToUrlCall { key: relay }.abi_encode();
        let out = self.l1.call(registry, call.into(), None).await?;
        let url = abi::relayKeyToUrlCall::abi_decode_returns(&out).map_err(|e| e.to_string())?;
        if url.is_empty() {
            return Err(format!("relay {relay} isn't registered"));
        }
        self.relays.lock().await.insert(relay, url.clone());
        Ok(url)
    }

    /// `/relay.Relay/GetBlob` over HTTP/2.
    async fn relay_blob(&self, relay: u32, blob_key: B256) -> Result<Vec<u8>, String> {
        let host = self.relay_url(relay).await?;
        let url = format!("https://{host}/relay.Relay/GetBlob");
        let mut body = Vec::with_capacity(39);
        body.push(0);
        body.extend_from_slice(&34u32.to_be_bytes());
        body.extend_from_slice(&[0x0a, 0x20]);
        body.extend_from_slice(blob_key.as_slice());
        let reply = self
            .relay_http
            .post(url)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if let Some(status) = reply.headers().get("grpc-status")
            && status != "0"
        {
            let message = reply.headers().get("grpc-message").and_then(|m| m.to_str().ok()).unwrap_or_default();
            return Err(format!("gRPC status {status:?}: {message}"));
        }
        let bytes = reply.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > MAX_RELAY_REPLY + 5 {
            return Err("the relay's reply is too large".to_owned());
        }
        grpc_blob(&bytes).ok_or_else(|| "the relay's reply isn't a GetBlobReply".to_owned())
    }

    /// A payload by its key: the node's copy, else the bucket's object.
    async fn object(&self, key: B256) -> Result<Option<Object>, String> {
        if let Some(path) = self.cache_path(key)
            && let Ok(bytes) = tokio::fs::read(&path).await
        {
            return Ok(Some(Object { bytes: Bytes::from(bytes), verified: true }));
        }
        let url = format!("{}{}", self.config.bucket, alloy_primitives::hex::encode(key));
        let reply = self.http.get(url).send().await.map_err(|e| e.to_string())?;
        match reply.status().as_u16() {
            200 => Ok(Some(Object { bytes: Bytes::from(reply.bytes().await.map_err(|e| e.to_string())?), verified: false })),
            404 => Ok(None),
            status => Err(format!("the bucket answered {status}")),
        }
    }

    fn cache_path(&self, key: B256) -> Option<PathBuf> {
        let dir = self.config.cache_dir.as_ref()?;
        let hex = alloy_primitives::hex::encode(key);
        Some(dir.join("payloads").join(&hex[..2]).join(hex))
    }

    /// Keeps a checked payload.
    async fn keep(&self, key: B256, object: &Object) {
        if object.verified && self.cache_path(key).as_ref().is_some_and(|p| p.exists()) {
            return;
        }
        let Some(path) = self.cache_path(key) else { return };
        if let Some(dir) = path.parent() {
            let _ = tokio::fs::create_dir_all(dir).await;
        }
        let tmp = path.with_extension("tmp");
        if tokio::fs::write(&tmp, &object.bytes).await.is_ok() {
            let _ = tokio::fs::rename(&tmp, &path).await;
        }
    }

    /// The SRS: from `srs_path`, the cache, or a download (checked against its hash).
    async fn srs(&self) -> Result<Arc<Srs>, String> {
        self.srs
            .get_or_try_init(|| async {
                let cached = self.config.cache_dir.as_ref().map(|d| d.join("g1.point"));
                let path = self.config.srs_path.clone().or(cached.clone().filter(|p| p.exists()));
                let bytes = match path {
                    Some(path) => tokio::fs::read(&path).await.map_err(|e| format!("{}: {e}", path.display()))?,
                    None => {
                        tracing::info!("downloading EigenDA's SRS (32 MiB)");
                        let bytes = self
                            .http
                            .get(kzg::SRS_URL)
                            .send()
                            .await
                            .and_then(reqwest::Response::error_for_status)
                            .map_err(|e| e.to_string())?
                            .bytes()
                            .await
                            .map_err(|e| e.to_string())?;
                        let bytes = bytes[..bytes.len().min(MAX_SYMBOLS * 32)].to_vec();
                        if let Some(path) = &cached {
                            if let Some(dir) = path.parent() {
                                let _ = tokio::fs::create_dir_all(dir).await;
                            }
                            let _ = tokio::fs::write(path, &bytes).await;
                        }
                        bytes
                    }
                };
                let srs = tokio::task::spawn_blocking(move || Srs::from_bytes(&bytes))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(Arc::new(srs))
            })
            .await
            .cloned()
    }
}

/// What the relays gave.
enum RelayResult {
    /// A blob that matches its commitment and decodes.
    Data(Bytes),
    /// A blob that matches its commitment but doesn't decode (Drop(4) unless another source has it).
    Undecodable,
    /// Nothing.
    Unavailable(String),
}

#[derive(Clone, Debug)]
struct Object {
    bytes: Bytes,
    /// Checked already (the node's own copy).
    verified: bool,
}

/// The blob in a gRPC-framed `GetBlobReply` (field 1, bytes).
fn grpc_blob(body: &[u8]) -> Option<Vec<u8>> {
    let (&compressed, rest) = body.split_first()?;
    if compressed != 0 || rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(rest[..4].try_into().ok()?) as usize;
    let message = rest.get(4..4 + len)?;
    if message.is_empty() {
        return Some(Vec::new());
    }
    let (&tag, mut rest) = message.split_first()?;
    if tag != 0x0a {
        return None;
    }
    let mut length = 0usize;
    let mut shift = 0;
    loop {
        let (&byte, next) = rest.split_first()?;
        rest = next;
        length |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 35 {
            return None;
        }
    }
    rest.get(..length).map(<[u8]>::to_vec)
}

/// A random order, without a random-number crate: the clock's nanoseconds as the seed.
fn shuffle(keys: &mut [u32]) {
    let mut seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64) | 1;
    for i in (1..keys.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        keys.swap(i, (seed % (i as u64 + 1)) as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_replies_decode() {
        let mut reply = vec![0, 0, 0, 0, 5, 0x0a, 3, 1, 2, 3];
        assert_eq!(grpc_blob(&reply), Some(vec![1, 2, 3]));
        reply[5] = 0x12;
        assert_eq!(grpc_blob(&reply), None);
    }
}
