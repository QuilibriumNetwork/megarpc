//! What Bor's block execution reads from Heimdall, Polygon's consensus layer: validator spans
//! (committed to the validator contract at sprint starts before Rio) and state-sync event records
//! (Ethereum's bridge messages, committed to the state receiver at sprint starts), as Heimdall
//! v2's REST API serves them (Bor's `consensus/bor/heimdall/client.go`).

use std::fmt;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes};
use alloy_rlp::{Encodable, RlpEncodable};
use base64::Engine;
use serde::Deserialize;

/// Polygon mainnet's public Heimdall API.
pub const MAINNET_API: &str = "https://heimdall-api.polygon.technology";
/// Amoy's.
pub const AMOY_API: &str = "https://heimdall-api-amoy.polygon.technology";

/// Event records Bor asks Heimdall for at a time (`stateFetchLimit`).
pub const STATE_SYNC_PAGE: usize = 50;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum HeimdallError {
    #[error("Heimdall: {0}")]
    Request(String),
    #[error("Heimdall's {what}: {why}")]
    Malformed { what: String, why: String },
    #[error("Heimdall has no span {0}")]
    NoSpan(u64),
}

/// A validator as Bor commits it to the validator contract (Heimdall's `MinimalVal`).
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable)]
pub struct MinimalVal {
    pub id: u64,
    pub voting_power: u64,
    pub signer: Address,
}

/// A span: the blocks a validator set produces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub id: u64,
    pub start_block: u64,
    pub end_block: u64,
    pub chain_id: String,
    pub validators: Vec<MinimalVal>,
    pub producers: Vec<MinimalVal>,
}

/// An instant as Heimdall records it: Unix seconds and nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordTime {
    pub secs: i64,
    pub nanos: u32,
}

impl RecordTime {
    /// Whether it is strictly before `secs` (Go's `Time.Before(time.Unix(secs, 0))`).
    pub fn before(&self, secs: i64) -> bool {
        self.secs < secs
    }

    /// Parses RFC 3339 in UTC (`2020-05-30T17:44:16.708587165Z`), as Heimdall writes it.
    pub fn parse(s: &str) -> Option<Self> {
        let (date, time) = s.strip_suffix('Z')?.split_once('T')?;
        let mut date = date.splitn(3, '-').map(str::parse::<i64>);
        let (year, month, day) = (date.next()?.ok()?, date.next()?.ok()?, date.next()?.ok()?);
        let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
        let mut clock = clock.splitn(3, ':').map(str::parse::<i64>);
        let (hour, minute, second) = (clock.next()?.ok()?, clock.next()?.ok()?, clock.next()?.ok()?);
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let nanos = if fraction.is_empty() { 0 } else { format!("{fraction:0<9}").parse().ok()? };
        let secs = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
        Some(Self { secs, nanos })
    }

    /// RFC 3339 with nanoseconds in UTC, as Bor asks Heimdall (`time.RFC3339Nano`: trailing
    /// zeros of the fraction dropped).
    pub fn format(&self) -> String {
        let days = self.secs.div_euclid(86_400);
        let rest = self.secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let mut out =
            format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}", rest / 3_600, rest % 3_600 / 60, rest % 60);
        if self.nanos > 0 {
            let fraction = format!("{:09}", self.nanos);
            out.push('.');
            out.push_str(fraction.trim_end_matches('0'));
        }
        out.push('Z');
        out
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// A state-sync event record: a message from Ethereum's state sender to a Polygon contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRecord {
    pub id: u64,
    pub contract: Address,
    pub data: Bytes,
    pub tx_hash: B256,
    pub log_index: u64,
    pub chain_id: String,
    pub time: RecordTime,
}

impl EventRecord {
    /// The record as `commitState` takes it (Bor's `clerk.EventRecord`, RLP-encoded).
    pub fn commit_bytes(&self) -> Vec<u8> {
        #[derive(RlpEncodable)]
        struct Record<'a> {
            id: u64,
            contract: Address,
            data: &'a [u8],
            tx_hash: B256,
            log_index: u64,
            chain_id: &'a [u8],
        }
        let record = Record {
            id: self.id,
            contract: self.contract,
            data: &self.data,
            tx_hash: self.tx_hash,
            log_index: self.log_index,
            chain_id: self.chain_id.as_bytes(),
        };
        let mut out = Vec::with_capacity(record.length());
        record.encode(&mut out);
        out
    }
}

/// Where block execution reads Heimdall's data from.
pub trait Heimdall: Send + Sync + fmt::Debug {
    /// Span `id`.
    fn span(&self, id: u64) -> Result<Span, HeimdallError>;

    /// A page of event records with ids from `from_id` on, recorded before `to` (Unix seconds),
    /// in id order: up to [`STATE_SYNC_PAGE`].
    fn state_syncs(&self, from_id: u64, to: i64) -> Result<Vec<EventRecord>, HeimdallError>;
}

/// Heimdall v2's REST API.
#[derive(Clone, Debug)]
pub struct HeimdallClient {
    client: reqwest::Client,
    url: String,
}

#[derive(Deserialize)]
struct Num(#[serde(deserialize_with = "num")] u64);

fn num<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    s.parse().map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
struct RawVal {
    val_id: Num,
    voting_power: Num,
    signer: Address,
}

impl From<RawVal> for MinimalVal {
    fn from(v: RawVal) -> Self {
        Self { id: v.val_id.0, voting_power: v.voting_power.0, signer: v.signer }
    }
}

#[derive(Deserialize)]
struct RawSet {
    validators: Vec<RawVal>,
}

#[derive(Deserialize)]
struct RawSpan {
    id: Num,
    start_block: Num,
    end_block: Num,
    validator_set: RawSet,
    selected_producers: Vec<RawVal>,
    bor_chain_id: String,
}

#[derive(Deserialize)]
struct SpanResponse {
    span: RawSpan,
}

#[derive(Deserialize)]
struct RawRecord {
    id: Num,
    contract: Address,
    data: Option<String>,
    tx_hash: B256,
    log_index: Num,
    bor_chain_id: String,
    record_time: String,
}

#[derive(Deserialize)]
struct RecordsResponse {
    event_records: Option<Vec<RawRecord>>,
}

impl HeimdallClient {
    pub fn new(url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .user_agent("curl/8")
            .timeout(Duration::from_secs(30))
            .build()
            .expect("an HTTP client");
        Self { client, url: url.into().trim_end_matches('/').to_owned() }
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Option<T>, HeimdallError> {
        let url = format!("{}/{path}", self.url);
        let mut delay = Duration::from_millis(250);
        for attempt in 0.. {
            let response = match self.client.get(&url).send().await {
                Ok(r) => r,
                Err(e) if attempt < 8 => {
                    tracing::debug!(%url, error = %e, "retrying Heimdall");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(10));
                    continue;
                }
                Err(e) => return Err(HeimdallError::Request(format!("{url}: {e}"))),
            };
            let status = response.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if (status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS) && attempt < 8 {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(10));
                continue;
            }
            if !status.is_success() {
                return Err(HeimdallError::Request(format!("{url}: {status}")));
            }
            return response
                .json::<T>()
                .await
                .map(Some)
                .map_err(|e| HeimdallError::Malformed { what: url.clone(), why: e.to_string() });
        }
        unreachable!()
    }

    pub async fn span(&self, id: u64) -> Result<Span, HeimdallError> {
        let raw = self.get::<SpanResponse>(&format!("bor/spans/{id}")).await?.ok_or(HeimdallError::NoSpan(id))?.span;
        Ok(Span {
            id: raw.id.0,
            start_block: raw.start_block.0,
            end_block: raw.end_block.0,
            chain_id: raw.bor_chain_id,
            validators: raw.validator_set.validators.into_iter().map(Into::into).collect(),
            producers: raw.selected_producers.into_iter().map(Into::into).collect(),
        })
    }

    /// As Bor's `StateSyncEvents`: one page, filtered to ids from `from_id` recorded before `to`.
    pub async fn state_syncs(&self, from_id: u64, to: i64) -> Result<Vec<EventRecord>, HeimdallError> {
        let to_time = RecordTime { secs: to, nanos: 0 }.format();
        let path = format!("clerk/time?from_id={from_id}&to_time={to_time}&pagination.limit={STATE_SYNC_PAGE}");
        let records = self.get::<RecordsResponse>(&path).await?.and_then(|r| r.event_records).unwrap_or_default();
        let mut out = Vec::with_capacity(records.len());
        for raw in records {
            let malformed = |why: String| HeimdallError::Malformed { what: format!("event record {}", raw.id.0), why };
            let time = RecordTime::parse(&raw.record_time).ok_or_else(|| malformed(raw.record_time.clone()))?;
            let data = match raw.data.as_deref() {
                None | Some("") => Bytes::new(),
                Some(b64) => {
                    base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| malformed(e.to_string()))?.into()
                }
            };
            if raw.id.0 >= from_id && time.before(to) {
                out.push(EventRecord {
                    id: raw.id.0,
                    contract: raw.contract,
                    data,
                    tx_hash: raw.tx_hash,
                    log_index: raw.log_index.0,
                    chain_id: raw.bor_chain_id,
                    time,
                });
            }
        }
        Ok(out)
    }
}

/// A milestone: Heimdall's validators finalizing Bor's blocks up to `end_block`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Milestone {
    pub start_block: u64,
    pub end_block: u64,
    /// The hash of block `end_block`.
    pub hash: B256,
}

#[derive(Deserialize)]
struct RawMilestone {
    start_block: Num,
    end_block: Num,
    hash: String,
}

#[derive(Deserialize)]
struct MilestoneResponse {
    milestone: RawMilestone,
}

impl HeimdallClient {
    /// The latest milestone.
    pub async fn latest_milestone(&self) -> Result<Milestone, HeimdallError> {
        let raw = self
            .get::<MilestoneResponse>("milestones/latest")
            .await?
            .ok_or_else(|| HeimdallError::Request("no milestone yet".to_owned()))?
            .milestone;
        let malformed = |why: String| HeimdallError::Malformed { what: "the latest milestone".to_owned(), why };
        let hash = base64::engine::general_purpose::STANDARD.decode(&raw.hash).map_err(|e| malformed(e.to_string()))?;
        let hash = B256::try_from(hash.as_slice()).map_err(|e| malformed(e.to_string()))?;
        Ok(Milestone { start_block: raw.start_block.0, end_block: raw.end_block.0, hash })
    }
}

/// What [`BlockingHeimdall`] has fetched: event records by id, how far they are known complete,
/// and spans.
#[derive(Debug, Default)]
struct Cache {
    records: std::collections::BTreeMap<u64, EventRecord>,
    /// No records follow id `.0` recorded before `.1` (a short page's end).
    horizon: Option<(u64, i64)>,
    spans: std::collections::BTreeMap<u64, Span>,
}

/// How far behind the clock prefetching asks for records (Heimdall answers nothing for cut-offs
/// ahead of it).
const PREFETCH_LAG_SECS: i64 = 60;

/// The most records kept (older ones are dropped first: blocks commit them in id order).
const MAX_CACHED_RECORDS: usize = 20_000;

/// [`HeimdallClient`] for synchronous callers (block execution), each request on a thread of its
/// own blocking on `handle` (so a caller inside the runtime doesn't block it). Event records are
/// fetched ahead (a page recorded up to a minute ago) and served from the cache: records are
/// immutable, and their times grow with their ids, so the ones before a cut-off are a run of ids.
#[derive(Debug)]
pub struct BlockingHeimdall {
    pub client: HeimdallClient,
    pub handle: tokio::runtime::Handle,
    cache: std::sync::Mutex<Cache>,
}

impl BlockingHeimdall {
    pub fn new(client: HeimdallClient, handle: tokio::runtime::Handle) -> Self {
        Self { client, handle, cache: Default::default() }
    }

    fn block_on<T: Send>(&self, f: impl std::future::Future<Output = T> + Send) -> T {
        std::thread::scope(|scope| scope.spawn(|| self.handle.block_on(f)).join().expect("a Heimdall request thread"))
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The cached run of records from `from_id` recorded before `to`, if the cache shows where
    /// it ends (a later record, a full page, or the known end of Heimdall's records).
    fn cached(&self, from_id: u64, to: i64) -> Option<Vec<EventRecord>> {
        let cache = self.cache();
        let mut out = Vec::new();
        let mut id = from_id;
        loop {
            let Some(record) = cache.records.get(&id) else {
                return cache.horizon.filter(|(last, until)| *last + 1 == id && *until >= to).map(|_| out);
            };
            if !record.time.before(to) {
                return Some(out);
            }
            out.push(record.clone());
            if out.len() == STATE_SYNC_PAGE {
                return Some(out);
            }
            id += 1;
        }
    }
}

impl Heimdall for BlockingHeimdall {
    fn span(&self, id: u64) -> Result<Span, HeimdallError> {
        if let Some(span) = self.cache().spans.get(&id) {
            return Ok(span.clone());
        }
        let span = self.block_on(self.client.span(id))?;
        self.cache().spans.insert(id, span.clone());
        Ok(span)
    }

    fn state_syncs(&self, from_id: u64, to: i64) -> Result<Vec<EventRecord>, HeimdallError> {
        if let Some(records) = self.cached(from_id, to) {
            return Ok(records);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default();
        let fetch_to = to.max(now - PREFETCH_LAG_SECS);
        let page = self.block_on(self.client.state_syncs(from_id, fetch_to))?;
        {
            let mut cache = self.cache();
            if page.len() < STATE_SYNC_PAGE {
                let last = page.last().map_or(from_id - 1, |r| r.id);
                cache.horizon = Some((last, fetch_to));
            }
            for record in &page {
                cache.records.insert(record.id, record.clone());
            }
            while cache.records.len() > MAX_CACHED_RECORDS {
                cache.records.pop_first();
            }
        }
        self.cached(from_id, to)
            .ok_or_else(|| HeimdallError::Request(format!("event records from {from_id} aren't contiguous")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_times_round_trip() {
        let t = RecordTime::parse("2020-05-30T17:44:16.708587165Z").unwrap();
        assert_eq!(t, RecordTime { secs: 1_590_860_656, nanos: 708_587_165 });
        assert_eq!(t.format(), "2020-05-30T17:44:16.708587165Z");
        assert_eq!(RecordTime { secs: 1_700_000_000, nanos: 0 }.format(), "2023-11-14T22:13:20Z");
        assert_eq!(RecordTime::parse("2023-11-14T22:13:20.5Z").unwrap().nanos, 500_000_000);
        assert!(t.before(1_590_860_657) && !t.before(1_590_860_656));
        assert!(RecordTime::parse("2023-13-01T00:00:00Z").is_none());
    }
}
