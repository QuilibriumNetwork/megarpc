//! Batches posted in EIP-4844 blobs, as Arbitrum One's sequencer has posted them since the Atlas
//! upgrade (March 2024).
//!
//! On L1 a blob batch's `SequencerBatchDelivered` has data location 3, and its serialized form
//! (what the accumulator and the batch posting report's data hash cover, and what its L1 gas is
//! priced by) is the 40-byte header, the byte 0x50, then the posting transaction's blob versioned
//! hashes in order: batch 586,741 (6 blobs) hashes to its report's data hash and prices at 43,542
//! gas, the gas ArbOS charged for it.
//!
//! The batch's payload is in the blobs, each read as its 4,096 field elements' low 31 bytes in
//! order and then the elements' top six bits packed least significant bit first (3,072 bytes):
//! 130,048 bytes a blob. The blobs' bytes, concatenated in the transaction's order, start with an
//! RLP string, the payload (zeros follow it), which reads as a calldata batch's payload does: a
//! header byte (0x00, brotli) and the compressed segments. Batch 1,383,864's three blobs give a
//! 386,186-byte payload, a whole brotli stream of 1,704,167 bytes. Other packings (most
//! significant bit first, the six bits spread over three bytes, groups of four elements, a 254-bit
//! stream) break the brotli stream at the first blob's top bits or have no RLP string.

use std::sync::OnceLock;

use alloy_eips::eip4844::env_settings::EnvKzgSettings;
use alloy_eips::eip4844::{c_kzg, kzg_to_versioned_hash};
use alloy_primitives::{B256, hex};
use alloy_rlp::Header as RlpHeader;
use eyre::{WrapErr, bail, eyre};
use serde::Deserialize;

/// The header byte a blob batch's serialized data has after its 40-byte header.
pub const BLOB_HASHES_HEADER_BYTE: u8 = 0x50;
/// A blob's size: 4,096 field elements of 32 bytes.
pub const BLOB_SIZE: usize = 131_072;
/// The bytes a blob carries.
pub const BLOB_CAPACITY: usize = 4096 * 31 + 4096 * 6 / 8;

/// The payload `blobs` carry, in the posting transaction's order.
pub fn decode(blobs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(blobs.len() * BLOB_CAPACITY);
    for blob in blobs {
        if blob.len() != BLOB_SIZE {
            return Err(format!("a blob of {} bytes", blob.len()));
        }
        let elements = blob.as_chunks::<32>().0;
        for element in elements {
            data.extend_from_slice(&element[1..]);
        }
        let (mut acc, mut bits) = (0u32, 0u32);
        for element in elements {
            acc |= u32::from(element[0] & 0x3f) << bits;
            bits += 6;
            while bits >= 8 {
                data.push(acc as u8);
                acc >>= 8;
                bits -= 8;
            }
        }
    }
    let mut rest = data.as_slice();
    let header = RlpHeader::decode(&mut rest).map_err(|e| format!("the blobs don't start with an RLP string: {e}"))?;
    if header.list {
        return Err("the blobs start with an RLP list".into());
    }
    let payload = rest.get(..header.payload_length).ok_or_else(|| {
        format!("the blobs' RLP string of {} bytes is longer than their {} bytes", header.payload_length, rest.len())
    })?;
    Ok(payload.to_vec())
}

/// The versioned hash of a blob's KZG commitment.
fn versioned_hash(blob: &[u8]) -> eyre::Result<B256> {
    let blob = c_kzg::Blob::from_bytes(blob).map_err(|e| eyre!("{e}"))?;
    let commitment = EnvKzgSettings::Default.get().blob_to_kzg_commitment(&blob).map_err(|e| eyre!("{e}"))?;
    Ok(kzg_to_versioned_hash(commitment.as_slice()))
}

/// Where blobs are read: a beacon node's API (which keeps blobs about 18 days, and since Fulu
/// serves them all only as a supernode), then a blob server for the rest (`GET blobs/<hash>`,
/// answering the blob's `data`, as taiko-client's `--blob.server`). Every blob is checked against
/// its versioned hash by its KZG commitment.
#[derive(Debug)]
pub struct BlobSource {
    http: reqwest::Client,
    beacon: Option<reqwest::Url>,
    blob_server: Option<reqwest::Url>,
    /// The beacon chain's genesis time and seconds a slot.
    clock: OnceLock<(u64, u64)>,
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

#[derive(Deserialize)]
struct Genesis {
    genesis_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
struct Spec {
    seconds_per_slot: String,
}

impl BlobSource {
    pub fn new(beacon: Option<reqwest::Url>, blob_server: Option<reqwest::Url>) -> Self {
        let directory = |mut url: reqwest::Url| {
            if !url.path().ends_with('/') {
                url.set_path(&format!("{}/", url.path()));
            }
            url
        };
        Self {
            http: reqwest::Client::new(),
            beacon: beacon.map(directory),
            blob_server: blob_server.map(directory),
            clock: OnceLock::new(),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.beacon.is_some() || self.blob_server.is_some()
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: reqwest::Url) -> eyre::Result<T> {
        let response = self
            .http
            .get(url)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| eyre!("{}", e.without_url()))?;
        let status = response.status();
        if !status.is_success() {
            bail!("status {status}");
        }
        response.json().await.map_err(|e| eyre!("{}", e.without_url()))
    }

    async fn slot_of(&self, beacon: &reqwest::Url, timestamp: u64) -> eyre::Result<u64> {
        let (genesis, seconds) = match self.clock.get() {
            Some(clock) => *clock,
            None => {
                let genesis: Data<Genesis> =
                    self.get(beacon.join("eth/v1/beacon/genesis")?).await.wrap_err("the beacon genesis")?;
                let spec: Data<Spec> =
                    self.get(beacon.join("eth/v1/config/spec")?).await.wrap_err("the beacon spec")?;
                let clock = (genesis.data.genesis_time.parse()?, spec.data.seconds_per_slot.parse()?);
                *self.clock.get_or_init(|| clock)
            }
        };
        let since =
            timestamp.checked_sub(genesis).ok_or_else(|| eyre!("L1 time {timestamp} is before the beacon genesis"))?;
        Ok(since / seconds.max(1))
    }

    /// The blobs with `hashes` that an L1 block at `timestamp` carries, in that order.
    pub async fn blobs(&self, timestamp: u64, hashes: &[B256]) -> eyre::Result<Vec<Vec<u8>>> {
        let mut found: Vec<Option<Vec<u8>>> = vec![None; hashes.len()];
        if let Some(beacon) = &self.beacon {
            match self.beacon_blobs(beacon, timestamp, hashes).await {
                Ok(blobs) => {
                    for blob in blobs {
                        let hash = versioned_hash_off_runtime(blob.clone()).await?;
                        for (i, wanted) in hashes.iter().enumerate() {
                            if *wanted == hash && found[i].is_none() {
                                found[i] = Some(blob.clone());
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!(timestamp, error = %e, "the beacon API didn't give the blobs"),
            }
        }
        for (i, hash) in hashes.iter().enumerate() {
            if found[i].is_some() {
                continue;
            }
            let Some(server) = &self.blob_server else {
                bail!(
                    "blob {hash} (L1 time {timestamp}) isn't on the beacon API, and no blob server is set (execution.l1.blob_server)"
                );
            };
            #[derive(Deserialize)]
            struct Served {
                data: String,
            }
            let served: Served = self
                .get(server.join(&format!("blobs/{hash}"))?)
                .await
                .wrap_err_with(|| format!("blob {hash} from the blob server"))?;
            let blob = hex::decode(&served.data)?;
            if versioned_hash_off_runtime(blob.clone()).await? != *hash {
                bail!("the blob server's blob for {hash} has another commitment");
            }
            found[i] = Some(blob);
        }
        Ok(found.into_iter().map(|b| b.expect("each found")).collect())
    }

    async fn beacon_blobs(&self, beacon: &reqwest::Url, timestamp: u64, hashes: &[B256]) -> eyre::Result<Vec<Vec<u8>>> {
        let slot = self.slot_of(beacon, timestamp).await?;
        let mut url = beacon.join(&format!("eth/v1/beacon/blobs/{slot}"))?;
        for hash in hashes {
            url.query_pairs_mut().append_pair("versioned_hashes", &hash.to_string());
        }
        let blobs: Data<Vec<String>> = self.get(url).await.wrap_err_with(|| format!("the blobs of slot {slot}"))?;
        blobs.data.iter().map(|b| Ok(hex::decode(b)?)).collect()
    }
}

/// The commitment, on the blocking pool: the first loads the trusted setup (seconds).
async fn versioned_hash_off_runtime(blob: Vec<u8>) -> eyre::Result<B256> {
    tokio::task::spawn_blocking(move || versioned_hash(&blob)).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payload laid into blobs as Arbitrum One's are (the inverse of [`decode`]).
    fn encode(payload: &[u8]) -> Vec<Vec<u8>> {
        let mut data = alloy_rlp::encode(payload);
        let blobs = data.len().div_ceil(BLOB_CAPACITY).max(1);
        data.resize(blobs * BLOB_CAPACITY, 0);
        data.chunks(BLOB_CAPACITY)
            .map(|chunk| {
                let (low, high) = chunk.split_at(4096 * 31);
                let mut blob = vec![0u8; BLOB_SIZE];
                for (i, element) in blob.as_chunks_mut::<32>().0.iter_mut().enumerate() {
                    element[1..].copy_from_slice(&low[i * 31..(i + 1) * 31]);
                    let bit = i * 6;
                    let word = u32::from(high[bit / 8]) | high.get(bit / 8 + 1).map_or(0, |b| u32::from(*b) << 8);
                    element[0] = ((word >> (bit % 8)) & 0x3f) as u8;
                }
                blob
            })
            .collect()
    }

    #[test]
    fn a_payload_spans_blobs_with_their_top_bits() {
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let blobs = encode(&payload);
        assert_eq!(blobs.len(), 3);
        assert!(
            blobs.iter().flatten().step_by(32).all(|top| top >> 6 == 0),
            "field elements keep their top two bits clear"
        );
        assert_eq!(decode(&blobs).unwrap(), payload);
        assert!(decode(&[vec![0; 100]]).is_err());
    }
}
