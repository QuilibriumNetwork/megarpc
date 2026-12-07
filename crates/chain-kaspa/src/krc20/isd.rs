//! Kasplex's Initial State Download: the KRC-20 state at a recent chain block, from a Kasplex
//! node, as its own nodes start (go-krc20d's `explorer/isd.go`; the protocol ported from
//! go-krc20d, github.com/kasplex/go-krc20d, 6d21c86, Copyright (c) 2024 Kasplex, MIT license).
//!
//! The seed URL answers with a snapshot node's websocket address. Over the websocket each
//! message is a JSON header line and, for data, `key=value` rows, one per line:
//! 1. `{"cmd":1}` asks for a snapshot; the node answers with its number and DAA score (or
//!    "preparing", until it has one).
//! 2. `{"cmd":2,"sn":…,"daaScore":…}` pulls the next rows, until a header says `done`: the state
//!    rows (`st…`), then the last hour of the node's chain blocks (`rtdvspc_…`) and executed
//!    batches (`rtdrollback_…`), then its sync record (`rtdsynced`).
//!
//! The state is checked twice before anything is kept: the MuHash of its rows (all but the
//! statistics) must be the state commitment the last batch recorded, and that batch's
//! checkpoint must be the one Kasplex's public API gives for the last accepted operation.

use std::time::Duration;

use alloy_primitives::{B256, hex};
use futures::{SinkExt, StreamExt};
use kaspa_muhash::MuHash;
use megarpc_store::HoldingsStore;
use serde::Deserialize;
use tokio_tungstenite::tungstenite::Message;

use super::ops::Numbering;
use super::state;
use super::{Error, Head, Imported, Importer, Krc20Config, SnapshotPoint};

const TIMEOUT: Duration = Duration::from_secs(33);
/// How long to wait for a node still preparing its snapshot (Kasplex's nodes confirm one over
/// 300 DAA scores first).
const PREPARE_TRIES: u32 = 40;
const PREPARE_WAIT: Duration = Duration::from_millis(6_789);
const MAX_MESSAGE: usize = 64 << 20;
/// How far back to look for the last accepted operation in Kasplex's archive, in windows of 10
/// DAA scores.
const ARCHIVE_WINDOWS: u64 = 600;
const USER_AGENT: &str = "megarpc";

const CMD_REQUEST: u8 = 1;
const CMD_PULL: u8 = 2;

#[derive(Deserialize)]
struct IsdHeader {
    #[serde(default)]
    err: String,
    #[serde(default)]
    sn: u64,
    #[serde(default, rename = "daaScore")]
    daa_score: u64,
    #[serde(default)]
    done: bool,
}

#[derive(Deserialize)]
struct Vspc {
    #[serde(default, rename = "daaScore")]
    daa_score: u64,
    #[serde(default)]
    hash: String,
}

#[derive(Deserialize)]
struct Rollback {
    #[serde(default, rename = "daascoreend")]
    daa_score_end: u64,
    #[serde(default, rename = "checkpointafter")]
    checkpoint_after: String,
    #[serde(default, rename = "stcommitmentafter")]
    commitment_after: String,
    #[serde(default, rename = "opscorelast")]
    op_score_last: u64,
    #[serde(default, rename = "txidlast")]
    tx_id_last: String,
}

fn err(message: impl Into<String>) -> Error {
    Error::Snapshot(message.into())
}

/// A downloaded, checked snapshot.
#[derive(Debug)]
pub struct Downloaded {
    pub head: Head,
    pub imported: Imported,
}

/// What the stream of rows came to.
#[derive(Default)]
struct Tail {
    vspc: Option<(Vec<u8>, Vspc)>,
    rollback: Option<(Vec<u8>, Rollback)>,
}

/// Downloads Kasplex's snapshot into the store (state rows and token info), checks it, and
/// returns its head. The store keeps the rows even if a check fails; the caller clears it.
/// `api` (Kasplex's public API) must agree on the snapshot's checkpoint, unless empty.
pub fn download(store: &HoldingsStore, config: &Krc20Config) -> Result<Downloaded, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| err(format!("starting a runtime: {e}")))?;
    runtime.block_on(download_async(store, config))
}

type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Sends a header line.
async fn send(ws: &mut Socket, header: String) -> Result<(), Error> {
    let mut data = header.into_bytes();
    data.push(b'\n');
    tokio::time::timeout(TIMEOUT, ws.send(Message::Binary(data.into())))
        .await
        .map_err(|_| err("sending: timed out"))?
        .map_err(|e| err(format!("sending: {e}")))
}

/// The next binary message, split into its header and body.
async fn receive(ws: &mut Socket) -> Result<(IsdHeader, Vec<u8>), Error> {
    loop {
        let message = tokio::time::timeout(TIMEOUT, ws.next())
            .await
            .map_err(|_| err("receiving: timed out"))?
            .ok_or_else(|| err("the node closed the connection"))?
            .map_err(|e| err(format!("receiving: {e}")))?;
        let Message::Binary(data) = message else { continue };
        let end = data
            .iter()
            .position(|&b| b == b'\n')
            .filter(|&i| i > 0)
            .ok_or_else(|| err("a message without a header"))?;
        let header: IsdHeader = serde_json::from_slice(&data[..end]).map_err(|e| err(format!("a header: {e}")))?;
        return Ok((header, data[end + 1..].to_vec()));
    }
}

async fn download_async(store: &HoldingsStore, config: &Krc20Config) -> Result<Downloaded, Error> {
    let http = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(13))
        .build()
        .map_err(|e| err(e.to_string()))?;
    let url = if config.seed.to_ascii_lowercase().starts_with("http") {
        let text = http
            .get(&config.seed)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| err(format!("asking the seed {} for a node: {e}", config.seed)))?
            .text()
            .await
            .map_err(|e| err(e.to_string()))?;
        text.trim().to_owned()
    } else {
        config.seed.trim().to_owned()
    };
    tracing::info!(chain = %config.chain_id, node = %url, "downloading Kasplex's KRC-20 snapshot");
    let mut ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    ws_config.max_message_size = Some(MAX_MESSAGE);
    ws_config.max_frame_size = Some(MAX_MESSAGE);
    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(13),
        tokio_tungstenite::connect_async_with_config(url.as_str(), Some(ws_config), false),
    )
    .await
    .map_err(|_| err(format!("connecting to {url}: timed out")))?
    .map_err(|e| err(format!("connecting to {url}: {e}")))?;

    let (mut sn, mut daa_score) = (0, 0);
    for _ in 0..PREPARE_TRIES {
        send(&mut ws, format!("{{\"cmd\":{CMD_REQUEST}}}")).await?;
        let (header, _) = receive(&mut ws).await?;
        if header.err.is_empty() {
            (sn, daa_score) = (header.sn, header.daa_score);
            break;
        }
        tracing::info!(chain = %config.chain_id, status = %header.err, "Kasplex's snapshot isn't ready yet");
        tokio::time::sleep(PREPARE_WAIT).await;
    }
    if sn == 0 {
        return Err(err("the node had no snapshot ready"));
    }
    tracing::info!(chain = %config.chain_id, sn, daa_score, "pulling Kasplex's KRC-20 snapshot");

    let mut loader = Loader::new(store, config);
    let mut empty = 0;
    let mut bytes = 0u64;
    let mut logged = 0u64;
    loop {
        send(&mut ws, format!("{{\"cmd\":{CMD_PULL},\"sn\":{sn},\"daaScore\":{daa_score}}}")).await?;
        let (header, body) = receive(&mut ws).await?;
        if !header.err.is_empty() {
            return Err(err(format!("the node: {}", header.err)));
        }
        if header.done {
            break;
        }
        if body.is_empty() {
            empty += 1;
            if empty > 3 {
                return Err(err("the node sent no data"));
            }
            continue;
        }
        bytes += body.len() as u64;
        let mut rest = body.as_slice();
        while !rest.is_empty() {
            let end = rest.iter().position(|&b| b == b'\n').filter(|&i| i > 0).ok_or_else(|| err("malformed rows"))?;
            loader.row(&rest[..end])?;
            rest = &rest[end + 1..];
        }
        if loader.importer.counts.rows >= logged + 2_000_000 {
            logged = loader.importer.counts.rows;
            tracing::info!(chain = %config.chain_id, rows = logged, mb = bytes >> 20, "KRC-20 snapshot rows in");
        }
    }
    let _ = ws.close(None).await;
    let mut checked = loader.check()?;
    if !config.api.is_empty() {
        let accepted = check_checkpoint(&http, config, checked.head.op_score, &checked.head.checkpoint).await?;
        checked.head.accepted_score = Some(accepted);
    }
    checked.finish()
}

/// Takes a snapshot's rows (`key=value`, as the node sends them) into the store, and checks
/// them once all are in.
pub struct Loader<'a> {
    importer: Importer<'a>,
    muhash: MuHash,
    tail: Tail,
    chain: megarpc_types::ChainId,
}

impl<'a> Loader<'a> {
    pub fn new(store: &'a HoldingsStore, config: &Krc20Config) -> Self {
        Self {
            importer: Importer::new(store, config),
            muhash: MuHash::new(),
            tail: Tail::default(),
            chain: config.chain_id,
        }
    }

    /// One row.
    pub fn row(&mut self, row: &[u8]) -> Result<(), Error> {
        let eq = row.iter().position(|&b| b == b'=').filter(|&i| i > 0).ok_or_else(|| err("a row without a key"))?;
        let (key, value) = (&row[..eq], &row[eq + 1..]);
        if state::is_state_row(key) {
            if key.starts_with(state::STATS) {
                return Ok(());
            }
            self.muhash.add_element(row);
            self.importer.row(key, value)?;
        } else if key.starts_with(b"rtdvspc_") {
            if self.tail.vspc.as_ref().is_none_or(|(k, _)| key > k.as_slice()) {
                let v: Vspc = serde_json::from_slice(value).map_err(|e| err(format!("a chain block: {e}")))?;
                self.tail.vspc = Some((key.to_vec(), v));
            }
        } else if key.starts_with(b"rtdrollback_")
            && self.tail.rollback.as_ref().is_none_or(|(k, _)| key > k.as_slice())
        {
            let r: Rollback = serde_json::from_slice(value).map_err(|e| err(format!("a batch record: {e}")))?;
            self.tail.rollback = Some((key.to_vec(), r));
        }
        Ok(())
    }

    /// Checks the rows against the commitment the snapshot's last batch recorded.
    pub fn check(mut self) -> Result<Checked<'a>, Error> {
        let (_, vspc) = self.tail.vspc.ok_or_else(|| err("no chain blocks"))?;
        let (_, rollback) = self.tail.rollback.ok_or_else(|| err("no batch record"))?;
        let commitment = self.muhash.serialize();
        if hex::encode(commitment) != rollback.commitment_after {
            return Err(err(format!(
                "the rows' MuHash isn't the state commitment the snapshot's last batch recorded ({}…)",
                rollback.commitment_after.get(..16).unwrap_or_default()
            )));
        }
        if rollback.daa_score_end != vspc.daa_score {
            return Err(err(format!(
                "the last batch ends at DAA score {}, the last chain block is at {}",
                rollback.daa_score_end, vspc.daa_score
            )));
        }
        let hash = B256::from_slice(&hex::decode(&vspc.hash).map_err(|e| err(format!("a block hash: {e}")))?);
        let numbering = Numbering {
            daa_score: vspc.daa_score,
            next: if rollback.op_score_last / 10_000 == vspc.daa_score {
                rollback.op_score_last + 1
            } else {
                vspc.daa_score * 10_000
            },
        };
        let head = Head {
            snapshot: SnapshotPoint {
                daa_score: vspc.daa_score,
                hash,
                op_score: rollback.op_score_last,
                checkpoint: rollback.checkpoint_after.clone(),
            },
            active: false,
            checkpoint: rollback.checkpoint_after,
            commitment: commitment.to_vec(),
            op_score: rollback.op_score_last,
            op_tx: rollback.tx_id_last,
            accepted_score: None,
            numbering,
        };
        Ok(Checked { importer: self.importer, head, chain: self.chain })
    }
}

/// A snapshot whose rows match its commitment.
pub struct Checked<'a> {
    importer: Importer<'a>,
    pub head: Head,
    chain: megarpc_types::ChainId,
}

impl Checked<'_> {
    /// Writes the rest and the head.
    pub fn finish(self) -> Result<Downloaded, Error> {
        let imported = self.importer.finish(&self.head)?;
        let head = self.head;
        tracing::info!(chain = %self.chain, rows = imported.rows, balances = imported.balances, tokens = imported.tokens,
            daa_score = head.snapshot.daa_score, block = %head.snapshot.hash, checkpoint = %head.checkpoint,
            "Kasplex's KRC-20 snapshot is in and checked");
        Ok(Downloaded { head, imported })
    }
}

#[derive(Deserialize)]
struct ApiOps {
    #[serde(default)]
    result: Option<Vec<ApiOp>>,
}

#[derive(Deserialize)]
struct ApiOp {
    #[serde(default, rename = "opAccept")]
    accept: String,
    #[serde(default)]
    checkpoint: String,
}

#[derive(Deserialize)]
struct ArchiveOps {
    #[serde(default)]
    result: Option<Vec<ArchiveOp>>,
}

#[derive(Deserialize)]
struct ArchiveOp {
    opscore: u64,
    state: String,
}

#[derive(Deserialize)]
struct ArchiveState {
    #[serde(default)]
    opaccept: i64,
    #[serde(default)]
    checkpoint: String,
}

/// Checks the snapshot's checkpoint against the one Kasplex's API gives for the last accepted
/// operation at or before the snapshot's last operation; returns that operation's score.
pub async fn check_checkpoint(
    http: &reqwest::Client,
    config: &Krc20Config,
    op_score: u64,
    checkpoint: &str,
) -> Result<u64, Error> {
    let api = config.api.trim_end_matches('/');
    // Kasplex's API refuses (403) a range it hasn't reached yet: wait for it a little.
    let get = async |url: String| -> Result<Vec<u8>, Error> {
        let mut tries = 0;
        loop {
            let response =
                http.get(&url).send().await.map_err(|e| err(format!("asking Kasplex's API ({url}): {e}")))?;
            if response.status() == reqwest::StatusCode::FORBIDDEN && tries < 6 {
                tries += 1;
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
            let response =
                response.error_for_status().map_err(|e| err(format!("asking Kasplex's API ({url}): {e}")))?;
            return response.bytes().await.map(|b| b.to_vec()).map_err(|e| err(e.to_string()));
        }
    };
    let ops: ApiOps = serde_json::from_slice(&get(format!("{api}/v1/krc20/op/{op_score}")).await?)
        .map_err(|e| err(format!("Kasplex's API: {e}")))?;
    let mut expected =
        ops.result.unwrap_or_default().into_iter().find(|o| o.accept == "1").map(|o| (op_score, o.checkpoint));
    // The last operation failed: find the last accepted one before it in the archive.
    let mut window = op_score / 100_000;
    for _ in 0..ARCHIVE_WINDOWS {
        if expected.is_some() {
            break;
        }
        let page: ArchiveOps = serde_json::from_slice(&get(format!("{api}/v1/archive/oplist/{window}")).await?)
            .map_err(|e| err(format!("Kasplex's archive: {e}")))?;
        let mut accepted: Vec<(u64, String)> = Vec::new();
        for op in page.result.unwrap_or_default() {
            let state: ArchiveState =
                serde_json::from_str(&op.state).map_err(|e| err(format!("Kasplex's archive: {e}")))?;
            if op.opscore <= op_score && state.opaccept == 1 {
                accepted.push((op.opscore, state.checkpoint));
            }
        }
        expected = accepted.into_iter().max_by_key(|(s, _)| *s);
        window = window.saturating_sub(1);
    }
    let (score, expected) = expected.ok_or_else(|| err("Kasplex's API gave no accepted operation to check against"))?;
    if expected != checkpoint {
        return Err(err(format!(
            "the snapshot's checkpoint {checkpoint} isn't Kasplex's API's for op {score} ({expected})"
        )));
    }
    tracing::info!(chain = %config.chain_id, %checkpoint, op = score, "the KRC-20 snapshot's checkpoint is Kasplex's");
    Ok(score)
}
